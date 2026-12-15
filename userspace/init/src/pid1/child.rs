//! What a new process does before it becomes a unit's program: it takes on
//! the streams, the user, the limits and the confinement the unit asks for.
//! It ends with the status systemd gives the step that failed, so a service
//! never runs with less confinement than its unit names.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{
    chown, symlink, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use abi::Personality;
use unit::config::exec::{
    Command, Credential, DirectoryKind, Exec, Limit, Privileges, Stream, ALL_CAPABILITIES,
};
use unit::manager::{Role, Spawn, Task};
use unit::words::{self, Environment};

use super::programs::Programs;
use crate::held;
use crate::sys::{self, c_string, check};
use crate::users::{self, User};

/// Why a process did not get to run its program: the status it ends with and
/// what went wrong.
#[derive(Debug)]
pub struct Failure {
    pub status: i32,
    pub problem: String,
}

const CHDIR: i32 = 200;
const NICE: i32 = 201;
const FDS: i32 = 202;
const EXEC: i32 = 203;
const LIMITS: i32 = 205;
const OOM_ADJUST: i32 = 206;
const STDIN: i32 = 208;
const STDOUT: i32 = 209;
const IOPRIO: i32 = 211;
const GROUP: i32 = 216;
const USER: i32 = 217;
const CAPABILITIES: i32 = 218;
const CGROUP: i32 = 219;
const STDERR: i32 = 222;
const NO_NEW_PRIVILEGES: i32 = 227;
const SECCOMP: i32 = 228;
const CREDENTIALS: i32 = 243;

/// Adds what was being done and the status to an error.
trait Step<T> {
    fn step(self, status: i32, doing: impl FnOnce() -> String) -> Result<T, Failure>;
}

impl<T, E: std::fmt::Display> Step<T> for Result<T, E> {
    fn step(self, status: i32, doing: impl FnOnce() -> String) -> Result<T, Failure> {
        self.map_err(|error| Failure {
            status,
            problem: format!("{}: {error}", doing()),
        })
    }
}

/// What the manager hands a new process.
pub struct Handed {
    pub cgroup: Option<Membership>,
    /// The unit's stream to the journal.
    pub journal: Option<OwnedFd>,
    /// Descriptors to pass on, with their names for `LISTEN_FDNAMES`.
    pub descriptors: Vec<(RawFd, String)>,
    /// How many of them, the first ones, are sockets of socket units.
    pub sockets: usize,
    /// Whether the sockets and the connection are to be non-blocking.
    pub non_blocking: bool,
    /// The connection the service is for.
    pub connection: Option<OwnedFd>,
    pub environment: Environment,
}

/// The cgroup a process joins.
pub struct Membership {
    /// Where to write its ID.
    pub door: File,
    /// The groups that are left to the unit's user to divide.
    pub delegated: Vec<String>,
}

/// Where the credentials of a unit are.
pub fn credentials_directory(unit: &str) -> String {
    format!("/run/credentials/{unit}")
}

/// Runs the task of `spawn` in this process. Returns only if it fails.
pub fn run(spawn: &Spawn, mut handed: Handed, programs: &Programs) -> Failure {
    let result = match &spawn.task {
        Task::Run(command) => join(&mut handed)
            .and_then(|()| command_line(spawn, command, handed, programs))
            .map(|never| match never {}),
        Task::Mount {
            what,
            place,
            kind,
            options,
            directory_mode,
        } => mount(what, place, kind, options, *directory_mode, programs),
        Task::Unmount { place } => sys::unmount(place, 0).step(32, || format!("unmount {place}")),
    };
    result.err().unwrap_or(Failure {
        status: 0,
        problem: String::new(),
    })
}

fn join(handed: &mut Handed) -> Result<(), Failure> {
    match &mut handed.cgroup {
        Some(cgroup) => cgroup
            .door
            .write_all(b"0")
            .step(CGROUP, || "join the unit's cgroup".to_string()),
        None => Ok(()),
    }
}

/// Leaves the groups in `delegated` to `owner`: to make others below them, to
/// move processes among those and to choose their controllers. The limits stay
/// the manager's.
fn delegate(delegated: &[String], (uid, gid): (u32, u32)) -> Result<(), Failure> {
    const FILES: [&str; 5] = [
        "cgroup.procs",
        "cgroup.threads",
        "cgroup.subtree_control",
        "memory.oom.group",
        "memory.reclaim",
    ];
    for path in delegated {
        let files = FILES.iter().map(|file| format!("{path}/{file}"));
        for path in [path.clone()].into_iter().chain(files) {
            match chown(&path, Some(uid), Some(gid)) {
                // Of a controller the group does not have.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                result => result.step(CGROUP, || format!("hand over {path}"))?,
            }
        }
    }
    Ok(())
}

fn mount(
    what: &str,
    place: &str,
    kind: &str,
    options: &str,
    mode: u32,
    programs: &Programs,
) -> Result<(), Failure> {
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(place);
    let doing = || format!("mount {what} on {place}");
    let direct = unit::mount::options(options).filter(|_| !kind.is_empty() && kind != "auto");
    let Some(direct) = direct else {
        // Only the `mount` program knows what to make of these.
        let program = programs.find("mount", &[]).step(EXEC, doing)?;
        let mut arguments = vec!["mount", what, place];
        for (flag, value) in [("-t", kind), ("-o", options)] {
            if !value.is_empty() {
                arguments.extend([flag, value]);
            }
        }
        let arguments: Vec<String> = arguments.iter().map(|text| text.to_string()).collect();
        return Err(execute(&program, &arguments, programs.environment()));
    };
    sys::mount(what, place, kind, direct.flags as _, &direct.data).step(32, doing)?;
    if direct.propagation != 0 {
        sys::mount("", place, "", direct.propagation as _, "").step(32, doing)?;
    }
    Ok(())
}

/// Replaces this process with a program. Returns only if that fails.
fn execute(program: &str, arguments: &[String], environment: &Environment) -> Failure {
    let pointers = |strings: &[CString]| -> Vec<*const libc::c_char> {
        strings
            .iter()
            .map(|string| string.as_ptr())
            .chain([std::ptr::null()])
            .collect()
    };
    let arguments: Vec<CString> = arguments.iter().map(|text| c_string(text)).collect();
    let environment: Vec<CString> = environment
        .iter()
        .map(|(name, value)| c_string(&format!("{name}={value}")))
        .collect();
    let path = c_string(program);
    // SAFETY: both arrays end in a null pointer and, like their strings,
    // outlive the call.
    unsafe {
        libc::execve(
            path.as_ptr(),
            pointers(&arguments).as_ptr(),
            pointers(&environment).as_ptr(),
        )
    };
    Failure {
        status: EXEC,
        problem: format!("run {program}: {}", io::Error::last_os_error()),
    }
}

/// Who the process becomes.
struct Identity {
    user: Option<User>,
    gid: Option<u32>,
    groups: Vec<u32>,
}

impl Identity {
    fn find(unit: &str, exec: &Exec) -> Result<Identity, Failure> {
        let known = exec.user.as_deref().map(|name| (name, users::user(name)));
        let user = match known {
            Some((_, Some(user))) => Some(user),
            Some((name, None)) if exec.dynamic_user => Some(users::dynamic(name)),
            Some((name, None)) => {
                return Err(Failure {
                    status: USER,
                    problem: format!("find the user {name}"),
                })
            }
            None if exec.dynamic_user => Some(users::dynamic(unit)),
            None => None,
        };
        let find = |name: &String| {
            users::group(name).ok_or_else(|| Failure {
                status: GROUP,
                problem: format!("find the group {name}"),
            })
        };
        let gid = match &exec.group {
            // The group of a dynamic user has its name.
            Some(name) if exec.dynamic_user && users::group(name).is_none() => {
                user.as_ref().map(|user| user.gid)
            }
            Some(name) => Some(find(name)?),
            None => user.as_ref().map(|user| user.gid),
        };
        let mut groups: Vec<u32> = exec
            .supplementary_groups
            .iter()
            .map(find)
            .collect::<Result<_, _>>()?;
        if let Some(user) = &user {
            groups.extend(users::memberships(&user.name));
            groups.extend(gid);
        }
        groups.sort_unstable();
        groups.dedup();
        Ok(Identity { user, gid, groups })
    }
}

enum Never {}

fn command_line(
    spawn: &Spawn,
    command: &Command,
    mut handed: Handed,
    programs: &Programs,
) -> Result<Never, Failure> {
    let exec = &*spawn.exec;
    let unit = spawn.group.name.as_str();
    // SAFETY: no pointers. It fails only for a group's leader, which a new
    // process is not.
    unsafe { libc::setsid() };

    let identity = Identity::find(unit, exec)?;
    let mut environment = std::mem::take(&mut handed.environment);
    if exec.user.is_some() || exec.dynamic_user {
        if let Some(user) = &identity.user {
            for (name, value) in [
                ("USER", &user.name),
                ("LOGNAME", &user.name),
                ("HOME", &user.home),
                ("SHELL", &user.shell),
            ] {
                environment.insert(name.to_string(), value.clone());
            }
        }
    }
    environment.extend(spawn.environment.iter().cloned());
    let pid = std::process::id().to_string();
    environment.insert("SYSTEMD_EXEC_PID".to_string(), pid.clone());

    if let Some(connection) = &handed.connection {
        remote(connection, &mut environment);
    }
    let is_main = spawn.role == Role::Main;
    streams(exec, &handed, is_main, &mut environment)?;
    scheduling(exec)?;

    let owner = (
        identity.user.as_ref().map_or(0, |user| user.uid),
        identity.gid.unwrap_or(0),
    );
    if let Some(cgroup) = &handed.cgroup {
        delegate(&cgroup.delegated, owner)?;
    }
    directories(exec, owner, &mut environment)?;
    credentials(unit, exec, owner, &mut environment)?;

    let passed = handed.descriptors.len() + usize::from(handed.connection.is_some());
    let names: Vec<&str> = match &handed.connection {
        Some(_) => vec!["connection"],
        None => handed.descriptors.iter().map(|(_, name)| &**name).collect(),
    };
    if passed > 0 {
        environment.insert("LISTEN_PID".to_string(), pid);
        environment.insert("LISTEN_FDS".to_string(), passed.to_string());
        environment.insert("LISTEN_FDNAMES".to_string(), names.join(":"));
    }

    environment.extend(exec.environment.iter().cloned());
    for (pattern, optional) in &exec.environment_files {
        let files = sys::glob(pattern);
        if files.is_empty() && !optional {
            return Err(Failure {
                status: EXEC,
                problem: format!("find the environment file {pattern}"),
            });
        }
        for file in files {
            let text = fs::read_to_string(&file).step(EXEC, || format!("read {file}"))?;
            environment.extend(words::environment_file(&text));
        }
    }
    environment.retain(|name, value| {
        !exec.unset_environment.iter().any(|unset| {
            unset
                .split_once('=')
                .map_or(unset == name, |(n, v)| n == name && v == value)
        })
    });

    let arguments = match command.literal {
        true => command.arguments.clone(),
        false => words::expand_arguments(&command.arguments, &environment).0,
    };
    let program = programs
        .find(&command.program, &exec.search_path)
        .step(EXEC, || "start".to_string())?;

    confine(exec, command.privileges, &identity)?;
    working_directory(exec, &identity)?;
    place_descriptors(&handed).step(FDS, || "pass descriptors".to_string())?;
    sys::reset_signals(exec.ignore_sigpipe);
    if command.privileges != Privileges::Full {
        filter(exec)?;
    }
    Err(execute(&program, &arguments, &environment))
}

/// Says who is at the other end of a connection, if it has an address.
fn remote(connection: &OwnedFd, environment: &mut Environment) {
    let address = connection
        .try_clone()
        .and_then(|connection| TcpStream::from(connection).peer_addr());
    if let Ok(address) = address {
        let ip = address.ip().to_canonical().to_string();
        environment.insert("REMOTE_ADDR".to_string(), ip);
        environment.insert("REMOTE_PORT".to_string(), address.port().to_string());
    }
}

/// Puts what the service is passed at descriptor 3 and up.
fn place_descriptors(handed: &Handed) -> io::Result<()> {
    let descriptors: Vec<RawFd> = match &handed.connection {
        Some(connection) => vec![connection.as_raw_fd()],
        None => handed.descriptors.iter().map(|(fd, _)| *fd).collect(),
    };
    let sockets = match &handed.connection {
        Some(_) => 1,
        None => handed.sockets,
    };
    for fd in &descriptors[..sockets] {
        sys::set_non_blocking(*fd, handed.non_blocking)?;
    }
    let first = 3;
    let above = first + descriptors.len() as RawFd;
    // Out of the way of the places they go to first.
    let moved = descriptors
        .iter()
        // SAFETY: no pointers.
        .map(|fd| sys::owned(unsafe { libc::fcntl(*fd, libc::F_DUPFD_CLOEXEC, above) }))
        .collect::<io::Result<Vec<_>>>()?;
    for (place, fd) in (first..).zip(&moved) {
        // SAFETY: the process ends or becomes another program before anything
        // that owned the descriptor at `place` uses it.
        check(unsafe { libc::dup2(fd.as_raw_fd(), place) })?;
    }
    Ok(())
}

// The standard streams.

fn streams(
    exec: &Exec,
    handed: &Handed,
    is_main: bool,
    environment: &mut Environment,
) -> Result<(), Failure> {
    let open_terminal = || -> io::Result<OwnedFd> {
        let terminal = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&exec.tty_path)?;
        Ok(terminal.into())
    };
    let null = |write: bool| -> io::Result<OwnedFd> {
        let null = OpenOptions::new()
            .read(!write)
            .write(write)
            .open("/dev/null")?;
        Ok(null.into())
    };
    let named = |name: &str| -> io::Result<OwnedFd> {
        let found = handed.descriptors.iter().find(|(_, known)| known == name);
        let (fd, _) = found.ok_or_else(|| missing("there is no such descriptor"))?;
        duplicate(*fd)
    };
    let socket = || -> io::Result<OwnedFd> {
        let fd = match (&handed.connection, handed.descriptors.as_slice()) {
            (Some(connection), _) => connection.as_raw_fd(),
            (None, [(fd, _)]) => *fd,
            // The commands around the main one go without.
            (None, []) if !is_main => {
                let null = File::options().read(true).write(true).open("/dev/null")?;
                return Ok(null.into());
            }
            _ => return Err(missing("the service has not exactly one socket")),
        };
        duplicate(fd)
    };

    let input = match &exec.stdin {
        Stream::Tty => {
            if exec.tty_hangup {
                if let Ok(terminal) = open_terminal() {
                    hang_up(&terminal);
                }
            }
            let terminal = open_terminal();
            if let Ok(terminal) = &terminal {
                take_terminal(terminal, exec);
            }
            terminal
        }
        Stream::Socket => socket(),
        Stream::Named(name) => named(name),
        Stream::File(path) => File::open(path).map(OwnedFd::from),
        Stream::Data => data(&exec.stdin_data),
        _ => null(false),
    };
    place(input, 0).step(STDIN, || "set up standard input".to_string())?;

    let shared_input = matches!(exec.stdin, Stream::Tty | Stream::Socket | Stream::Named(_));
    let outputs = [(1, &exec.stdout, STDOUT), (2, &exec.stderr, STDERR)];
    for (target, stream, status) in outputs {
        let write = |path: &str, append: bool, truncate: bool| -> io::Result<OwnedFd> {
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .append(append)
                .truncate(truncate)
                .mode(0o666 & !exec.umask)
                .open(path)?;
            Ok(file.into())
        };
        let output = match stream {
            Stream::Inherit if target == 2 => duplicate(1),
            Stream::Inherit if shared_input => duplicate(0),
            Stream::Journal | Stream::Kmsg | Stream::Console => match &handed.journal {
                Some(journal) => duplicate(journal.as_raw_fd()),
                None => null(true),
            },
            Stream::Tty => open_terminal(),
            Stream::Socket => socket(),
            Stream::Named(name) => named(name),
            Stream::File(path) => write(path, false, false),
            Stream::Append(path) => write(path, true, false),
            Stream::Truncate(path) => write(path, false, true),
            Stream::Inherit | Stream::Null | Stream::Data => null(true),
        };
        place(output, target).step(status, || format!("set up descriptor {target}"))?;
    }
    // Lets a program see whether its output is the journal's.
    let stream = handed.journal.as_ref().and_then(|journal| {
        let file = File::from(duplicate(journal.as_raw_fd()).ok()?);
        let file = file.metadata().ok()?;
        Some(format!("{}:{}", file.dev(), file.ino()))
    });
    if let Some(stream) = stream {
        environment.insert("JOURNAL_STREAM".to_string(), stream);
    }
    Ok(())
}

fn missing(problem: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, problem)
}

fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: no pointers.
    sys::owned(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) })
}

/// Makes `stream` the descriptor `target`, which stays open on exec.
fn place(stream: io::Result<OwnedFd>, target: RawFd) -> io::Result<()> {
    let stream = stream?;
    // SAFETY: nothing owns the standard descriptors.
    unsafe {
        match stream.as_raw_fd() == target {
            true => {
                std::mem::forget(stream);
                check(libc::fcntl(target, libc::F_SETFD, 0)).map(drop)
            }
            false => check(libc::dup2(stream.as_raw_fd(), target)).map(drop),
        }
    }
}

/// A descriptor that reads `data`.
fn data(data: &[u8]) -> io::Result<OwnedFd> {
    let name = c_string("standard-input");
    // SAFETY: `name` outlives the call.
    let file = sys::owned(unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) })?;
    let mut file = File::from(file);
    file.write_all(data)?;
    io::Seek::rewind(&mut file)?;
    Ok(file.into())
}

/// How long a terminal gets to send what was written to it.
const DRAIN: Duration = Duration::from_secs(1);

/// Waits until a terminal has sent what was written to it, or for [`DRAIN`]
/// if its other end holds it back.
fn drain(terminal: &OwnedFd) {
    let fd = terminal.as_raw_fd();
    let deadline = Instant::now() + DRAIN;
    loop {
        let mut left: libc::c_int = 0;
        // SAFETY: `left` outlives the call.
        if unsafe { libc::ioctl(fd, libc::TIOCOUTQ as _, &mut left) } != 0 {
            return;
        }
        if left == 0 {
            // The line may still be sending the last bytes it took.
            // SAFETY: no pointers.
            unsafe { libc::tcdrain(fd) };
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// Ends what others do with a terminal: they read its end, and the session
/// that has it loses it. Descriptors from before are of no use after. The
/// kernel drops what the terminal has yet to send, which may be the last
/// words of a service on the console, so those go out first.
fn hang_up(terminal: &OwnedFd) {
    const TIOCVHANGUP: libc::c_ulong = 0x5437;
    drain(terminal);
    // SAFETY: no pointers.
    unsafe { libc::ioctl(terminal.as_raw_fd(), TIOCVHANGUP as _) };
}

/// Makes a terminal this session's own, as it was when new.
fn take_terminal(terminal: &OwnedFd, exec: &Exec) {
    let fd = terminal.as_raw_fd();
    // SAFETY: `state` outlives the calls that use it. What fails leaves the
    // terminal as it is.
    unsafe {
        if exec.tty_reset {
            let mut state: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut state) == 0 {
                state.c_iflag = libc::ICRNL | libc::IMAXBEL | libc::IUTF8;
                state.c_oflag = libc::OPOST | libc::ONLCR;
                state.c_cflag |= libc::CREAD | libc::CLOCAL;
                state.c_lflag = libc::ISIG
                    | libc::ICANON
                    | libc::IEXTEN
                    | libc::ECHO
                    | libc::ECHOE
                    | libc::ECHOK
                    | libc::ECHOCTL
                    | libc::ECHOKE;
                libc::tcsetattr(fd, libc::TCSANOW, &state);
            }
        }
        libc::ioctl(fd, libc::TIOCSCTTY, 1);
    }
}

// Scheduling and limits.

fn scheduling(exec: &Exec) -> Result<(), Failure> {
    if let Some(adjust) = exec.oom_score_adjust {
        fs::write("/proc/self/oom_score_adj", adjust.to_string())
            .step(OOM_ADJUST, || "set OOMScoreAdjust".to_string())?;
    }
    if let Some(nice) = exec.nice {
        // SAFETY: no pointers.
        check(unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) })
            .step(NICE, || "set Nice".to_string())?;
    }
    if let Some(class) = exec.io_class {
        const PROCESS: i32 = 1;
        let priority = class << 13 | exec.io_priority;
        // SAFETY: no pointers.
        let result = unsafe { libc::syscall(libc::SYS_ioprio_set, PROCESS, 0, priority) };
        check(result as i32).step(IOPRIO, || "set the I/O priority".to_string())?;
    }
    for Limit {
        resource,
        soft,
        hard,
    } in &exec.limits
    {
        let limit = libc::rlimit {
            rlim_cur: *soft,
            rlim_max: *hard,
        };
        // SAFETY: `limit` outlives the call.
        check(unsafe { libc::setrlimit(*resource as _, &limit) })
            .step(LIMITS, || "set the resource limits".to_string())?;
    }
    // SAFETY: no pointers.
    unsafe { libc::umask(exec.umask as libc::mode_t) };
    Ok(())
}

// Directories and credentials.

/// Makes `path` and the directories above it.
pub fn make_directories(path: &str) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
}

fn directories(
    exec: &Exec,
    (uid, gid): (u32, u32),
    environment: &mut Environment,
) -> Result<(), Failure> {
    for (kind, directories) in DirectoryKind::ALL.into_iter().zip(&exec.directories) {
        if directories.list.is_empty() {
            continue;
        }
        // SAFETY: no pointers. The modes below are exact.
        let umask = unsafe { libc::umask(0o022) };
        let mut paths = Vec::new();
        for wanted in &directories.list {
            let path = format!("{}/{}", kind.root(), wanted.path);
            directory(&path, directories.mode, kind, uid, gid)
                .step(kind.exit_status(), || format!("make {path}"))?;
            for link in &wanted.links {
                let link = format!("{}/{link}", kind.root());
                let made = match symlink(&path, &link) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                    made => made,
                };
                made.step(kind.exit_status(), || format!("link {link}"))?;
            }
            paths.push(path);
        }
        // SAFETY: no pointers.
        unsafe { libc::umask(umask) };
        environment.insert(kind.variable().to_string(), paths.join(":"));
    }
    Ok(())
}

fn directory(path: &str, mode: u32, kind: DirectoryKind, uid: u32, gid: u32) -> io::Result<()> {
    let directory = held::reach(Path::new(path), Some(mode))?;
    let found = directory.metadata()?;
    // `/etc` stays root's.
    if kind != DirectoryKind::Configuration && (found.uid(), found.gid()) != (uid, gid) {
        directory.give(uid, gid)?;
    }
    fs::set_permissions(directory.path(), Permissions::from_mode(mode))
}

fn credentials(
    unit: &str,
    exec: &Exec,
    (uid, gid): (u32, u32),
    environment: &mut Environment,
) -> Result<(), Failure> {
    if exec.credentials.is_empty() {
        return Ok(());
    }
    let place = credentials_directory(unit);
    let fill = || -> Result<(), Failure> {
        make_directories("/run/credentials")?;
        match fs::DirBuilder::new().mode(0o700).create(&place) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error.into()),
            _ => {}
        }
        for credential in &exec.credentials {
            let (id, value) = match credential {
                Credential::Set { id, value } => (id, value.clone()),
                Credential::Load { id, path } => {
                    let value = load(path).step(CREDENTIALS, || format!("load {path}"))?;
                    (id, value)
                }
            };
            let path = format!("{place}/{id}");
            // Another command of the unit may have left it.
            let _ = fs::remove_file(&path);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&path)?;
            file.write_all(&value)?;
            chown(&path, Some(uid), Some(gid))?;
        }
        chown(&place, Some(uid), Some(gid))?;
        Ok(())
    };
    fill()?;
    environment.insert("CREDENTIALS_DIRECTORY".to_string(), place.clone());
    Ok(())
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        Failure {
            status: CREDENTIALS,
            problem: format!("set up the credentials: {error}"),
        }
    }
}

/// The contents of a file, or what a socket sends.
fn load(path: &str) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::FileTypeExt;
    const MOST: u64 = 1 << 20;
    let is_socket = fs::metadata(path)?.file_type().is_socket();
    let mut value = Vec::new();
    match is_socket {
        true => {
            let socket = std::os::unix::net::UnixStream::connect(path)?;
            socket.take(MOST).read_to_end(&mut value)?
        }
        false => File::open(path)?.take(MOST).read_to_end(&mut value)?,
    };
    Ok(value)
}

// Privileges.

fn confine(exec: &Exec, privileges: Privileges, identity: &Identity) -> Result<(), Failure> {
    if privileges == Privileges::Full {
        return Ok(());
    }
    let whole = privileges == Privileges::Unit;
    let known = known_capabilities();
    if let Some(bounding) = exec.bounding.filter(|_| whole) {
        for capability in (0..64).filter(|bit| known & !bounding & 1 << bit != 0) {
            prctl(libc::PR_CAPBSET_DROP, capability, 0)
                .step(CAPABILITIES, || "set CapabilityBoundingSet".to_string())?;
        }
    }
    let ambient = if whole { exec.ambient & known } else { 0 };
    let user = identity.user.as_ref().filter(|_| whole);
    if whole && (user.is_some() || identity.gid.is_some() || !identity.groups.is_empty()) {
        let groups = &identity.groups;
        // SAFETY: the pointer and length are those of `groups`.
        check(unsafe { libc::setgroups(groups.len() as _, groups.as_ptr()) })
            .step(GROUP, || "set the supplementary groups".to_string())?;
        if let Some(gid) = identity.gid {
            // SAFETY: no pointers.
            check(unsafe { libc::setresgid(gid, gid, gid) })
                .step(GROUP, || "set Group".to_string())?;
        }
    }
    if let Some(user) = user.filter(|user| user.uid != 0) {
        if ambient != 0 {
            prctl(libc::PR_SET_KEEPCAPS, 1, 0)
                .step(CAPABILITIES, || "keep capabilities".to_string())?;
        }
        let uid = user.uid;
        // SAFETY: no pointers.
        check(unsafe { libc::setresuid(uid, uid, uid) }).step(USER, || "set User".to_string())?;
        // Capabilities kept only to become ambient go now, all others went
        // with root's user ID.
        if ambient != 0 {
            set_capabilities(ambient, ambient)
                .step(CAPABILITIES, || "set the capabilities".to_string())?;
        }
    } else if ambient != 0 || exec.bounding.is_some() && whole {
        let held = known & exec.bounding.unwrap_or(u64::MAX);
        set_capabilities(held, ambient & held)
            .step(CAPABILITIES, || "set the capabilities".to_string())?;
    }
    for capability in (0..64).filter(|bit| ambient & 1 << bit != 0) {
        prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_RAISE as _,
            capability,
        )
        .step(CAPABILITIES, || "set AmbientCapabilities".to_string())?;
    }
    let needs_filter = exec.call_filter.is_some() || exec.native_calls_only;
    // Without CAP_SYS_ADMIN the kernel takes a filter only from a process
    // that can gain no privileges.
    if exec.no_new_privileges || needs_filter && user.is_some_and(|user| user.uid != 0) {
        prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0)
            .step(NO_NEW_PRIVILEGES, || "set NoNewPrivileges".to_string())?;
    }
    Ok(())
}

fn prctl(option: i32, first: u64, second: u64) -> io::Result<()> {
    // SAFETY: none of the options used takes a pointer.
    check(unsafe { libc::prctl(option, first, second, 0u64, 0u64) }).map(drop)
}

/// The capabilities this kernel has.
fn known_capabilities() -> u64 {
    let last = fs::read_to_string("/proc/sys/kernel/cap_last_cap").ok();
    match last.and_then(|text| text.trim().parse::<u32>().ok()) {
        Some(last) if last < 63 => ALL_CAPABILITIES & ((1 << (last + 1)) - 1),
        _ => ALL_CAPABILITIES,
    }
}

fn set_capabilities(held: u64, inheritable: u64) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let part = |shift: u32| Data {
        effective: (held >> shift) as u32,
        permitted: (held >> shift) as u32,
        inheritable: (inheritable >> shift) as u32,
    };
    let data = [part(0), part(32)];
    // SAFETY: the structures are the kernel's and outlive the call.
    let result = unsafe { libc::syscall(libc::SYS_capset, &raw const header, data.as_ptr()) };
    check(result as i32).map(drop)
}

fn working_directory(exec: &Exec, identity: &Identity) -> Result<(), Failure> {
    let Some(wanted) = &exec.working_directory else {
        return std::env::set_current_dir("/").step(CHDIR, || "change to /".to_string());
    };
    let path = match (wanted.path.as_str(), &identity.user) {
        ("~", Some(user)) => &user.home,
        ("~", None) => "/root",
        (path, _) => path,
    };
    match std::env::set_current_dir(path) {
        Err(_) if wanted.optional => std::env::set_current_dir("/"),
        result => result,
    }
    .step(CHDIR, || format!("change to {path}"))
}

fn filter(exec: &Exec) -> Result<(), Failure> {
    let personality = match cfg!(target_arch = "x86_64") {
        true => Personality::LinuxX86_64,
        false => Personality::LinuxAarch64,
    };
    let Some(program) = unit::seccomp::compile(exec, personality, false) else {
        return Ok(());
    };
    let program = libc::sock_fprog {
        len: program.len() as u16,
        // An `Instruction` is laid out as the kernel's `sock_filter`.
        filter: program.as_ptr().cast_mut().cast(),
    };
    const SET_MODE_FILTER: u32 = 1;
    // SAFETY: the program and its instructions outlive the call.
    let result =
        unsafe { libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, 0, &raw const program) };
    check(result as i32)
        .map(drop)
        .step(SECCOMP, || "set SystemCallFilter".to_string())
}
