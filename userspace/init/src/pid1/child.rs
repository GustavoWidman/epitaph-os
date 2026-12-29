//! What a new process does before it becomes a unit's program: it takes on
//! the streams, the user, the limits and the confinement the unit asks for.
//! It ends with the status systemd gives the step that failed, so a service
//! never runs with less confinement than its unit names.

mod descriptors;
use crate::interpreter;
use service_script as script;

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, IsTerminal, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{
    chown, fchown, DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use unit::config::exec::{Command, Exec, Limit, Privileges, Stream, WorkingDirectory};
use unit::config::program::Program;
use unit::config::sandbox::{Namespace, PrivateUsers, ProtectControlGroups, ProtectHostname};
use unit::manager::{Role, Spawn, Task};
use unit::mounts::{Plan, Start};
use unit::words::{self, Environment};

use super::directories::{clean, credentials, directories};
use super::failure::*;
use super::pam;
use super::privileges::{self, Confinement, Identity};
use super::programs::Programs;
use super::{shared, stage};
use crate::held::Held;
use crate::namespaces as ns;
use crate::sys::{self, c_string, check};

/// What the manager hands a new process.
pub struct Handed {
    pub cgroup: Option<Membership>,
    pub credential_pipe: Option<OwnedFd>,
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
    /// Who the process becomes, if that could be found.
    pub identity: Option<Result<Identity, Failure>>,
    /// What it shares with the other processes of the unit.
    pub shared: Option<shared::Handle>,
    /// The notification socket, if it is told of one.
    pub notify: Option<&'static str>,
}

/// The cgroup a process joins.
pub struct Membership {
    pub path: String,
    /// Where to write its ID.
    pub door: File,
    /// The same for a group below that one, which the process goes to once
    /// the first is the root of its cgroup namespace.
    pub inner: Option<File>,
    /// The groups that are left to the unit's user to divide.
    pub delegated: Vec<String>,
}

/// Runs the task of `spawn` in this process, with the program of `command` if
/// it takes one. Returns only if it fails.
pub fn run(
    spawn: &Spawn,
    command: Option<&Command>,
    mut handed: Handed,
    programs: &Programs,
    complain_fd: RawFd,
    report_fd: Option<RawFd>,
) -> Failure {
    let owned = own_descriptors(spawn, &handed, complain_fd, report_fd);
    let result = owned.and_then(|()| {
        if command.is_some() {
            join(&mut handed)?;
        }
        if let Task::Mount {
            what,
            place,
            options,
            directory_mode,
            remount: false,
            ..
        } = &spawn.task
        {
            make_place(what, place, options, *directory_mode);
        }
        if let Some(command) = command {
            match command_line(spawn, command, handed, programs, complain_fd, report_fd)? {}
        }
        match &spawn.task {
            Task::Run(_) => unreachable!("a program has a command"),
            Task::Mount {
                what,
                place,
                kind,
                options,
                remount,
                ..
            } => mount(what, place, kind, &with_remount(options, *remount)),
            Task::Swapon { what, flags } => {
                sys::swapon(what, *flags).step(1, || format!("swapon {what}"))
            }
            Task::Swapoff { what } => sys::swapoff(what).step(1, || format!("swapoff {what}")),
            Task::Unmount { place } => unmount(place).step(32, || format!("unmount {place}")),
            Task::Remove { paths } => clean(paths),
        }
    });
    result.err().unwrap_or(Failure {
        status: 0,
        problem: String::new(),
    })
}

/// Leaves the process with the descriptors it was handed and with the limits
/// that a program starts with.
fn own_descriptors(
    spawn: &Spawn,
    handed: &Handed,
    complain_fd: RawFd,
    report_fd: Option<RawFd>,
) -> Result<(), Failure> {
    let mut kept = vec![complain_fd];
    kept.extend(report_fd);
    kept.extend(handed.descriptors.iter().map(|(fd, _)| *fd));
    let mut keep = |fd: Option<RawFd>| kept.extend(fd);
    keep(handed.credential_pipe.as_ref().map(AsRawFd::as_raw_fd));
    keep(handed.journal.as_ref().map(AsRawFd::as_raw_fd));
    keep(handed.connection.as_ref().map(AsRawFd::as_raw_fd));
    if let Some(cgroup) = &handed.cgroup {
        keep(Some(cgroup.door.as_raw_fd()));
        keep(cgroup.inner.as_ref().map(AsRawFd::as_raw_fd));
    }
    if let Some(shared) = &handed.shared {
        let shared = shared.borrow();
        keep(shared.network().map(AsRawFd::as_raw_fd));
        keep(shared.ipc().map(AsRawFd::as_raw_fd));
    }
    for stream in &spawn.streams {
        keep(stream.as_ref().map(|fd| fd.as_raw_fd()));
    }
    // SAFETY: this process ends or becomes another program without a use of
    // the manager's own descriptors.
    unsafe { sys::close_others(kept) }
        .and_then(|()| sys::restore_file_limit())
        .step(LIMITS, || "leave the manager's descriptors".to_string())
}

/// Where a process tells the manager what it runs without.
struct Complaints {
    unit: String,
    fd: RawFd,
}

impl Complaints {
    /// `error` is why the process has no namespace of `kind`.
    fn without(&self, kind: Namespace, error: &io::Error) {
        let code = error.raw_os_error().unwrap_or(libc::EIO);
        let text = format!("{}\n!{} {code}", self.unit, kind.as_str());
        let _ = sys::write_all(self.fd, text.as_bytes());
    }
}

/// Reads what [`Complaints::without`] wrote after the unit's name.
pub fn without(text: &str) -> Option<(Namespace, io::Error)> {
    let (kind, code) = text.strip_prefix('!')?.split_once(' ')?;
    let error = io::Error::from_raw_os_error(code.parse().ok()?);
    Some((Namespace::parse(kind)?, error))
}

/// Resumes a service child after the external PAM helper opened its session.
pub fn resume(arguments: &[String]) -> ! {
    let (mut continuation, environment, complain, report) = match pam::load(arguments) {
        Ok(loaded) => loaded,
        Err(failure) => {
            eprintln!("epitaph-pam-resume: {}", failure.problem);
            sys::exit(failure.status);
        }
    };
    let unit = continuation.unit.clone();
    let failure = match sys::getgroups() {
        Ok(groups) => {
            continuation.identity.merge_groups(&groups);
            continuation.confinement.ambient |= sys::ambient_capabilities();
            let complaints = Complaints {
                unit: unit.clone(),
                fd: complain.as_raw_fd(),
            };
            match finish(continuation, environment, None, &complaints) {
                Ok(never) => match never {},
                Err(failure) => failure,
            }
        }
        Err(error) => Failure {
            status: GROUP,
            problem: format!("read supplementary groups after PAM: {error}"),
        },
    };
    let text = format!("{unit}\n{}", failure.problem);
    let _ = sys::write_all(complain.as_raw_fd(), text.as_bytes());
    if let Some(report) = &report {
        let _ = sys::write_all(report.as_raw_fd(), b"!");
    }
    sys::exit(failure.status);
}

fn join(handed: &mut Handed) -> Result<(), Failure> {
    match &mut handed.cgroup {
        Some(cgroup) => go_through(&mut cgroup.door),
        None => Ok(()),
    }
}

fn go_through(door: &mut File) -> Result<(), Failure> {
    door.write_all(b"0")
        .step(CGROUP, || "join the unit's cgroup".to_string())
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

/// What starts the `mount` program for `task`, if a system call cannot make
/// that mount, or if its type is one that the kernel does not know and there
/// is a program for, as for `sshfs`.
pub fn mount_command(task: &Task, programs: &Programs) -> Option<Command> {
    let Task::Mount {
        what,
        place,
        kind,
        options,
        remount,
        ..
    } = task
    else {
        return None;
    };
    let options = with_remount(options, *remount);
    // Most types are known, which spares a search for their program.
    let has_program = || {
        let find = || programs.find_helper(&format!("mount.{kind}"), &[]);
        !remount && !is_known(kind) && find().is_ok()
    };
    if !unit::mount::needs_program(kind, &options) && !has_program() {
        return None;
    }
    let program = programs.find_helper("mount", &[]);
    Some(Command {
        program: program.unwrap_or_else(|_| "mount".to_string()),
        script: None,
        standalone: None,
        arguments: unit::mount::arguments(what, place, kind, &options),
        ignore_failure: false,
        shell: false,
        literal: true,
        privileges: Privileges::Unit,
    })
}

/// Whether the kernel lists the filesystem type `kind`.
fn is_known(kind: &str) -> bool {
    fs::read_to_string("/proc/filesystems").is_ok_and(|types| {
        types
            .lines()
            .any(|line| line.split('\t').nth(1) == Some(kind))
    })
}

fn with_remount(options: &str, remount: bool) -> Cow<'_, str> {
    match remount {
        true => Cow::Owned(format!("{options},remount")),
        false => Cow::Borrowed(options),
    }
}

/// Mounts with the system call.
fn mount(what: &str, place: &str, kind: &str, options: &str) -> Result<(), Failure> {
    let options = unit::mount::options(options).unwrap_or_default();
    for call in options.calls() {
        let (what, kind, data) = match call.full {
            true => (what, kind, options.data.as_str()),
            false => ("", "", ""),
        };
        sys::mount(what, place, kind, call.flags as _, data).map_err(|error| Failure {
            status: 32,
            problem: match error.raw_os_error() {
                Some(libc::ENODEV) => {
                    format!("mount {place}: there is no filesystem type {kind}")
                }
                _ => format!("mount {what} on {place}: {error}"),
            },
        })?;
    }
    Ok(())
}

/// Takes away every mount at `place`, of which there may be several on top of
/// each other, or none if somebody else was faster. The automount below them
/// stays.
fn unmount(place: &str) -> io::Result<()> {
    for _ in 0..32 {
        let mounts = fs::read("/proc/self/mountinfo").unwrap_or_default();
        if unit::mount_table::only_waits(&mounts, place) {
            break;
        }
        match sys::unmount(place, 0) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Makes what the mount needs to be there, as far as it can: the call that
/// mounts says what is missing.
fn make_place(what: &str, place: &str, options: &str, mode: u32) {
    let make = |path: &str| {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(path);
    };
    let has = |name: &str| options.split(',').any(|option| option == name);
    let is_bind = has("bind") || has("rbind");
    if is_bind && fs::metadata(what).is_ok_and(|source| !source.is_dir()) {
        if let Some(parent) = Path::new(place).parent().and_then(Path::to_str) {
            make(parent);
        }
        let _ = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode & 0o666)
            .open(place);
        return;
    }
    make(place);
    if is_bind {
        make(what);
    }
    for option in options.split(',') {
        if let Some(("upperdir" | "workdir", path)) = option.split_once('=') {
            make(path);
        }
    }
}

fn execute(program: &str, arguments: &[String], environment: &Environment) -> Failure {
    script::execute(program, arguments, environment).into()
}

impl From<script::Failure> for Failure {
    fn from(error: script::Failure) -> Self {
        Self {
            status: error.status,
            problem: error.problem,
        }
    }
}

enum Never {}

/// The settings as far as this kernel has the namespaces for them. What is
/// missing costs the service a cgroup namespace, but not the rest.
fn possible(exec: &Exec) -> Cow<'_, Exec> {
    let protect = exec.sandbox.protect_control_groups;
    if !protect.needs_namespace() || Path::new("/proc/self/ns/cgroup").exists() {
        return Cow::Borrowed(exec);
    }
    let mut exec = exec.clone();
    exec.sandbox.protect_control_groups = match protect {
        ProtectControlGroups::Strict => ProtectControlGroups::Yes,
        _ => ProtectControlGroups::No,
    };
    Cow::Owned(exec)
}

/// Everything needed to finish setting up and execing a service after PAM.
pub struct Continuation {
    pub unit: String,
    pub namespaces: Namespaces,
    pub cgroup_ns: bool,
    pub inner_cgroup: Option<File>,
    pub plan: Option<Plan>,
    pub root_directory: Option<String>,
    pub protect_hostname: ProtectHostname,
    pub hostname: Option<String>,
    pub confined: bool,
    pub takes_user: bool,
    pub identity: Identity,
    pub private_users: PrivateUsers,
    pub standalone: Option<std::rc::Rc<Program>>,
    pub command_program: String,
    pub command_arguments: Vec<String>,
    pub command_literal: bool,
    pub search_path: Vec<String>,
    pub programs: Programs,
    pub working_directory: Option<WorkingDirectory>,
    pub descriptors: Vec<RawFd>,
    pub sockets: usize,
    pub non_blocking: bool,
    pub connection: Option<OwnedFd>,
    pub ignore_sigpipe: bool,
    pub confinement: Confinement,
}

fn command_line(
    spawn: &Spawn,
    command: &Command,
    mut handed: Handed,
    programs: &Programs,
    complain_fd: RawFd,
    report_fd: Option<RawFd>,
) -> Result<Never, Failure> {
    let unit = spawn.group.name.as_str();
    let confined = command.privileges != Privileges::Full;
    let complaints = Complaints {
        unit: unit.to_string(),
        fd: complain_fd,
    };
    let exec = possible(&spawn.exec);
    if confined && matches!(exec, Cow::Owned(_)) {
        let error = io::Error::from_raw_os_error(libc::ENOSYS);
        complaints.without(Namespace::Cgroup, &error);
    }
    let exec = &*exec;
    // An automount point asks for a mount whoever comes to it, but for the
    // process group of the manager that serves it. `mount` stays in that one,
    // or it would wait for the mount that it is to make.
    if !matches!(spawn.task, Task::Mount { .. }) {
        // SAFETY: no pointers. It fails only for a group's leader, which a new
        // process is not.
        unsafe { libc::setsid() };
    }

    let identity = handed.identity.take().unwrap_or_else(|| {
        Err(Failure {
            status: USER,
            problem: "find its user".to_string(),
        })
    })?;
    let is_main = spawn.role == Role::Main;
    let [tmp, var_tmp] = match &handed.shared {
        Some(shared) => shared.borrow().directories(),
        None => [None, None],
    };
    let start = Start {
        unit,
        exec,
        confined,
        rooted: spawn.rooted,
        main: is_main,
        tmp: tmp.as_deref(),
        var_tmp: var_tmp.as_deref(),
        notify: handed.notify,
    };
    let mut plan = Plan::new(&start);
    let namespaces = Namespaces::open(exec, &handed)?;

    let mut environment = std::mem::take(&mut handed.environment);
    if let Some(socket) = start.notify_path() {
        environment.insert("NOTIFY_SOCKET".to_string(), socket.to_string());
    }
    let sandbox = &exec.sandbox;
    if confined && sandbox.private_tmp != sandbox.private_var_tmp {
        // It is up before /var may be there, so only /tmp is its own.
        environment.insert("TMPDIR".to_string(), "/tmp".to_string());
    }
    let who = match &identity.user {
        Some(user) => exec.login_environment(&user.name, &user.home, &user.shell),
        None => exec.login_environment("root", "/root", "/bin/sh"),
    };
    for (name, value) in who {
        environment.insert(name.to_string(), value);
    }
    environment.extend(spawn.environment.iter().cloned());
    let pid = std::process::id().to_string();
    environment.insert("SYSTEMD_EXEC_PID".to_string(), pid.clone());
    // Some libraries send no signs of life without it.
    if environment.contains_key("WATCHDOG_USEC") {
        environment.insert("WATCHDOG_PID".to_string(), pid.clone());
    }

    if let Some(connection) = &handed.connection {
        remote(connection, &mut environment);
    }
    streams(spawn, &handed, is_main, &mut environment)?;
    handed.journal = None;
    scheduling(exec)?;

    let owner = (identity.uid().unwrap_or(0), identity.gid.unwrap_or(0));
    if let Some(cgroup) = &handed.cgroup {
        delegate(&cgroup.delegated, owner)?;
        let protect = if confined {
            exec.sandbox.protect_control_groups
        } else {
            ProtectControlGroups::No
        };
        super::pressure::setup(
            &cgroup.path,
            &spawn.group.resources,
            owner,
            protect,
            plan.as_mut(),
            &mut environment,
        );
    }
    directories(exec, owner, plan.is_some(), &mut environment)?;
    if !spawn.fresh_credentials {
        if let Some(pipe) = handed.credential_pipe.take() {
            // The main child closes the write end after populating the directory.
            sys::receive_byte(&pipe);
        }
    }
    credentials(unit, spawn.fresh_credentials, exec, owner, &mut environment)?;
    drop(handed.credential_pipe.take());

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
            let text = match fs::read_to_string(&file) {
                Err(_) if *optional => continue,
                read => read.step(EXEC, || format!("read {file}"))?,
            };
            environment.extend(words::environment_file(&text));
        }
    }
    if exec.is_on_terminal() && !environment.contains_key("TERM") {
        let line = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let console = fs::read_to_string("/sys/class/tty/console/active").unwrap_or_default();
        let console = console.split_whitespace().last();
        for (name, value) in exec.terminal_environment(&unit::command_line::words(&line), console) {
            environment.insert(name.to_string(), value);
        }
    }
    environment.retain(|name, value| {
        !exec.unset_environment.iter().any(|unset| {
            unset
                .split_once('=')
                .map_or(unset == name, |(n, v)| n == name && v == value)
        })
    });
    // SAFETY: no pointers.
    unsafe { libc::umask(exec.umask as libc::mode_t) };
    identity.join_keyring(exec.sandbox.keyring)?;
    if confined {
        limits(exec)?;
    }

    if let Some(id) = exec.utmp_id {
        let line = if exec.tty_path_set {
            exec.tty_path
                .strip_prefix("/dev/")
                .unwrap_or(&exec.tty_path)
        } else {
            ""
        };
        if let Err(error) = super::utmp::init(id, line) {
            eprintln!("{unit}: settings not applied: UtmpIdentifier ({error})");
        }
    }

    if let Some(uid) = identity.uid() {
        give_terminal(uid).step(STDIN, || "give it its terminal".to_string())?;
    }

    let takes_user = command.privileges == Privileges::Unit;
    let root_directory = exec
        .sandbox
        .root_directory
        .clone()
        .filter(|_| spawn.rooted && exec.sandbox.has_root());
    let continuation = Continuation {
        unit: unit.to_string(),
        namespaces,
        cgroup_ns: confined && exec.sandbox.protect_control_groups.needs_namespace(),
        inner_cgroup: handed.cgroup.and_then(|cgroup| cgroup.inner),
        plan,
        root_directory,
        protect_hostname: if confined {
            exec.sandbox.protect_hostname
        } else {
            ProtectHostname::No
        },
        hostname: exec.sandbox.hostname.clone(),
        confined,
        takes_user,
        identity,
        private_users: exec.sandbox.private_users,
        standalone: command.standalone.clone(),
        command_program: command.program.clone(),
        command_arguments: command.arguments.clone(),
        command_literal: command.literal,
        search_path: exec.search_path.clone(),
        programs: Programs::from_parts(
            programs.own().to_string(),
            programs.package().map(str::to_string),
            programs.path_env().map(str::to_string),
        ),
        working_directory: exec.working_directory.clone(),
        descriptors: handed.descriptors.into_iter().map(|(fd, _)| fd).collect(),
        sockets: handed.sockets,
        non_blocking: handed.non_blocking,
        connection: handed.connection,
        ignore_sigpipe: exec.ignore_sigpipe,
        confinement: Confinement::from_exec(exec),
    };

    if let Some(pam_service) = exec.pam_name.as_deref().filter(|_| takes_user) {
        let tty = pam_tty(exec);
        return Err(pam::start(
            pam_service,
            tty.as_deref(),
            &continuation,
            &environment,
            complain_fd,
            report_fd,
        ));
    }

    let script = command.script.as_deref().filter(|script| {
        // The plain filter also covers the stricter case where the kernel
        // cannot enforce MemoryDenyWriteExecute independently.
        (!confined
            || continuation
                .confinement
                .filter_plain
                .as_deref()
                .is_none_or(|code| script.allowed_by(privileges::PERSONALITY, code)))
            && script::ordinary_environment(&environment)
            && script.accepts(&environment)
    });
    finish(continuation, environment, script, &complaints)
}

fn pam_tty(exec: &Exec) -> Option<String> {
    if !exec.tty_path_set && exec.stdin != Stream::Tty {
        return None;
    }
    let tty = exec.tty_path.as_str();
    if tty == "/dev/console" || tty == "console" {
        return fs::read_to_string("/sys/class/tty/console/active")
            .ok()
            .and_then(|names| names.split_whitespace().next_back().map(str::to_string))
            .map(|name| format!("/dev/{name}"));
    }
    Some(match tty.starts_with("/dev/") {
        true => tty.to_string(),
        false => format!("/dev/{tty}"),
    })
}

fn finish(
    mut c: Continuation,
    environment: Environment,
    script: Option<&Program>,
    complaints: &Complaints,
) -> Result<Never, Failure> {
    // PAM may have changed the environment. Prepare both descriptors
    // before entering any namespaces or dropping privileges.
    let image = c.standalone.as_ref().and_then(|program| {
        if !script::ordinary_environment(&environment)
            || !program.accepts(&environment)
            || (c.confined
                && c.confinement.filter_plain.as_deref().is_some_and(|code| {
                    !program.standalone_allowed_by(privileges::PERSONALITY, code)
                }))
        {
            return None;
        }
        let passed = c.descriptors.len() + usize::from(c.connection.is_some());
        interpreter::Image::prepare(program, 3 + passed as RawFd).ok()
    });
    let script = script.and_then(|s| {
        // The streams and passed descriptors occupy a contiguous prefix
        // after placement. A filter may forbid close_range, so retain
        // the individual closes for filtered services.
        let cleanup = if c.confined && c.confinement.has_filter() {
            descriptors::Cleanup::Listed(descriptors::inherited().ok()?)
        } else {
            descriptors::Cleanup::Above(
                3 + c.descriptors.len().max(usize::from(c.connection.is_some())) as u32,
            )
        };
        Some((s, cleanup))
    });
    c.namespaces.enter()?;
    if c.cgroup_ns {
        ns::unshare(libc::CLONE_NEWCGROUP)
            .step(NAMESPACE, || "make a cgroup namespace".to_string())?;
    }
    if let Some(inner) = c.inner_cgroup.as_mut() {
        go_through(inner)?;
    }
    match &mut c.plan {
        Some(plan) => stage::enter(plan, |error| complaints.without(Namespace::Mount, error))
            .step(NAMESPACE, || "set up mounts for it".to_string())?,
        None => change_root(c.root_directory.as_deref())?,
    }
    if c.confined {
        let without = |error: &io::Error| complaints.without(Namespace::Uts, error);
        hostname(c.protect_hostname, c.hostname.as_deref(), without)?;
    }
    if c.takes_user {
        c.identity.enter_groups()?;
    }
    if c.confined {
        c.namespaces.enter_users()?;
        privileges::enter_user_namespace(c.private_users, &c.identity)?;
    }
    drop(c.namespaces);

    let arguments = match c.command_literal {
        true => c.command_arguments.clone(),
        false => words::expand_arguments(&c.command_arguments, &environment).0,
    };
    let program = c
        .programs
        .find(&c.command_program, &c.search_path)
        .step(EXEC, || "start".to_string())?;

    let user = c.identity.uid().filter(|_| c.takes_user);
    let rights = match c.confined {
        true => Some(privileges::give_up(&c.confinement, user)?),
        false => None,
    };
    working_directory(c.working_directory.as_ref(), &c.identity)?;
    place_descriptors(
        &c.descriptors,
        c.sockets,
        c.non_blocking,
        c.connection.as_ref(),
    )
    .step(FDS, || "pass descriptors".to_string())?;
    sys::reset_signals(c.ignore_sigpipe);
    if let Some(rights) = rights {
        privileges::lock(&c.confinement, &rights)?;
    }
    if let Some(image) = image {
        // An unsuccessful exec has not run any part of the script. Close
        // the handoff descriptors before falling back to the wrapper.
        image.execute(&program, &environment, c.ignore_sigpipe);
    }
    if let Some((script, fds)) = script {
        run_program(script, fds, environment, &program, &c.unit);
    }
    Err(execute(&program, &arguments, &environment))
}

/// Run a program in a child that keeps only its standard descriptors, and
/// end the child.
pub(super) fn interpret(
    program: &Program,
    environment: Environment,
    name: &str,
    label: impl std::fmt::Display,
) -> ! {
    let fds = descriptors::Cleanup::Above(3);
    run_program(program, fds, environment, name, label)
}

fn run_program(
    program: &Program,
    fds: descriptors::Cleanup,
    environment: Environment,
    name: &str,
    label: impl std::fmt::Display,
) -> ! {
    // SAFETY: this single-threaded child now exits without unwinding.
    // The Type=exec acknowledgement and manager error pipe close here
    // too. Later failures go to the service's stderr.
    let result = unsafe { fds.close() }
        .step(EXEC, || "close manager descriptors".into())
        .and_then(|()| script::run_named(program, environment, name).map_err(Into::into));
    match result {
        Ok(status) => sys::exit(status),
        Err(failure) => {
            if !failure.problem.is_empty() {
                let _ = writeln!(io::stderr(), "{label}: {}", failure.problem);
            }
            sys::exit(failure.status);
        }
    }
}

/// The namespaces a process goes into that are there already.
pub struct Namespaces {
    pub network: Option<OwnedFd>,
    pub ipc: Option<OwnedFd>,
    pub users: Option<OwnedFd>,
}

impl Namespaces {
    pub(super) fn raw_fds(&self) -> impl Iterator<Item = RawFd> + '_ {
        [&self.network, &self.ipc, &self.users]
            .into_iter()
            .filter_map(|fd| fd.as_ref().map(AsRawFd::as_raw_fd))
    }
    /// Opens them by the paths that are right before the process has mounts
    /// of its own.
    fn open(exec: &Exec, handed: &Handed) -> Result<Namespaces, Failure> {
        let sandbox = &exec.sandbox;
        let shared = handed.shared.as_ref().map(|shared| shared.borrow());
        let shared = shared.as_deref();
        let open = |path: &Option<String>, own, status| {
            shared::namespace(path.as_ref(), own)
                .step(status, || format!("open {}", path.as_deref().unwrap_or("")))
        };
        let own_network = shared.and_then(|shared| shared.network());
        let own_ipc = shared.and_then(|shared| shared.ipc());
        Ok(Namespaces {
            network: match sandbox.needs_network_namespace() {
                true => open(&sandbox.network_namespace, own_network, NETWORK)?,
                false => None,
            },
            ipc: match sandbox.needs_ipc_namespace() {
                true => open(&sandbox.ipc_namespace, own_ipc, NAMESPACE)?,
                false => None,
            },
            users: open(&sandbox.user_namespace, None, NAMESPACE)?,
        })
    }

    fn enter(&self) -> Result<(), Failure> {
        for (namespace, kind, status, name) in [
            (&self.network, libc::CLONE_NEWNET, NETWORK, "network"),
            (&self.ipc, libc::CLONE_NEWIPC, NAMESPACE, "IPC"),
        ] {
            if let Some(namespace) = namespace {
                let entered = match ns::enter(namespace, kind) {
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
                    entered => entered,
                };
                entered.step(status, || format!("enter the {name} namespace"))?;
            }
        }
        Ok(())
    }

    fn enter_users(&self) -> Result<(), Failure> {
        match &self.users {
            Some(namespace) => ns::enter(namespace, libc::CLONE_NEWUSER)
                .step(USER, || "enter the user namespace".to_string()),
            None => Ok(()),
        }
    }
}

/// `RootDirectory=` for a process that has no other mounts of its own.
fn change_root(root: Option<&str>) -> Result<(), Failure> {
    let Some(root) = root else {
        return Ok(());
    };
    let path = c_string(root);
    // SAFETY: `path` outlives the call.
    check(unsafe { libc::chroot(path.as_ptr()) })
        .and_then(|_| std::env::set_current_dir("/"))
        .step(CHROOT, || format!("make {root} the root"))
}

/// Gives the process a host name nobody else sees it change, or tells
/// `without` why it cannot have one.
fn hostname(
    protect: ProtectHostname,
    name: Option<&str>,
    without: impl FnOnce(&io::Error),
) -> Result<(), Failure> {
    if protect == ProtectHostname::No {
        return Ok(());
    }
    match ns::unshare(libc::CLONE_NEWUTS) {
        Err(error) if ns::is_unavailable(&error) => {
            without(&error);
            return Ok(());
        }
        made => made.step(NAMESPACE, || "make a UTS namespace".to_string())?,
    }
    let Some(name) = name else {
        return Ok(());
    };
    // SAFETY: the pointer and length are those of `name`.
    check(unsafe { libc::sethostname(name.as_ptr().cast(), name.len() as _) })
        .map(drop)
        .step(NAMESPACE, || format!("set the host name {name}"))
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
fn place_descriptors(
    descriptors: &[RawFd],
    sockets: usize,
    non_blocking: bool,
    connection: Option<&OwnedFd>,
) -> io::Result<()> {
    let descriptors: Vec<RawFd> = match connection {
        Some(connection) => vec![connection.as_raw_fd()],
        None => descriptors.to_vec(),
    };
    let sockets = match connection {
        Some(_) => 1,
        None => sockets,
    };
    for fd in &descriptors[..sockets] {
        sys::set_non_blocking(*fd, non_blocking)?;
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
    spawn: &Spawn,
    handed: &Handed,
    is_main: bool,
    environment: &mut Environment,
) -> Result<(), Failure> {
    let exec = &spawn.exec;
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
        let _ = sys::set_non_blocking(*fd, false);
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

    let is_input = |stream: &Stream| match (stream, &exec.stdin) {
        (Stream::File(output), Stream::File(input)) => output == input,
        _ => false,
    };
    let is_apart = exec.stdin != Stream::Tty && exec.is_on_terminal();
    if is_main && is_apart && (exec.tty_reset || exec.tty_hangup) {
        // Its program opens the terminal itself.
        if let Ok(terminal) = open_terminal() {
            if exec.tty_reset {
                reset_terminal(&terminal);
            }
            if exec.tty_hangup {
                hang_up(&terminal);
            }
        }
    }
    let input = if let Some(fd) = &spawn.streams[0] {
        duplicate(fd.as_raw_fd())
    } else {
        match &exec.stdin {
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
            Stream::File(path) => {
                let is_output = is_input(&exec.stdout) || is_input(&exec.stderr);
                let access = if is_output {
                    libc::O_RDWR
                } else {
                    libc::O_RDONLY
                };
                stream_file(path, access, exec.umask)
            }
            Stream::Data => data(&exec.stdin_data),
            _ => null(false),
        }
    };
    place(input, 0).step(STDIN, || "set up standard input".to_string())?;

    let shared_input = matches!(exec.stdin, Stream::Tty | Stream::Socket | Stream::Named(_));
    let outputs = [(1, &exec.stdout, STDOUT), (2, &exec.stderr, STDERR)];
    for (target, stream, status) in outputs {
        let write = |path, flags| stream_file(path, libc::O_WRONLY | flags, exec.umask);
        if let Some(fd) = &spawn.streams[target as usize] {
            place(duplicate(fd.as_raw_fd()), target)
                .step(status, || format!("set up descriptor {target}"))?;
            continue;
        }
        // Both write at one place in a file, not each over the other.
        let is_shared = *stream == Stream::Inherit || *stream == exec.stdout;
        let output = match stream {
            _ if target == 2 && is_shared => duplicate(1),
            stream if is_input(stream) => duplicate(0),
            Stream::Inherit if shared_input => duplicate(0),
            Stream::Journal | Stream::Kmsg | Stream::Console => match &handed.journal {
                Some(journal) => duplicate(journal.as_raw_fd()),
                None => null(true),
            },
            Stream::Tty => open_terminal(),
            Stream::Socket => socket(),
            Stream::Named(name) => named(name),
            Stream::File(path) => write(path, 0),
            Stream::Append(path) => write(path, libc::O_APPEND),
            Stream::Truncate(path) => write(path, libc::O_TRUNC),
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

/// Opens a file for a standard stream, or connects to it if it is a socket.
/// It is made if it is to be written. A terminal does not become that of the
/// service.
fn stream_file(path: &str, flags: i32, umask: u32) -> io::Result<OwnedFd> {
    let access = flags & libc::O_ACCMODE;
    let create = match access {
        libc::O_RDONLY => 0,
        _ => libc::O_CREAT,
    };
    let flags = flags | create | libc::O_NOCTTY | libc::O_CLOEXEC;
    let name = c_string(path);
    // SAFETY: `name` outlives the call.
    let file = sys::owned(unsafe { libc::open(name.as_ptr(), flags, 0o666 & !umask) });
    match file {
        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
            let stream = UnixStream::connect(path)?;
            match access {
                libc::O_RDONLY => stream.shutdown(Shutdown::Write)?,
                libc::O_WRONLY => stream.shutdown(Shutdown::Read)?,
                _ => {}
            }
            Ok(stream.into())
        }
        file => file,
    }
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

/// Undoes what the programs before did to a terminal: a virtual console shows
/// text and hears the keyboard again, and lines are edited as when it was new.
/// What fails leaves the terminal as it is.
fn reset_terminal(terminal: &impl AsRawFd) {
    const KDSETMODE: libc::c_ulong = 0x4b3a;
    const TEXT: i32 = 0;
    const KDSKBMODE: libc::c_ulong = 0x4b45;
    const TRANSLATED: i32 = 1;
    const UNICODE: i32 = 3;
    const CONTROLS: [(usize, u8); 15] = [
        (libc::VINTR, 0o3),
        (libc::VQUIT, 0o34),
        (libc::VERASE, 0o177),
        (libc::VKILL, 0o25),
        (libc::VEOF, 0o4),
        (libc::VSTART, 0o21),
        (libc::VSTOP, 0o23),
        (libc::VSUSP, 0o32),
        (libc::VLNEXT, 0o26),
        (libc::VWERASE, 0o27),
        (libc::VREPRINT, 0o22),
        (libc::VEOL, 0),
        (libc::VEOL2, 0),
        (libc::VTIME, 0),
        (libc::VMIN, 1),
    ];
    const IUCLC: libc::tcflag_t = 0o1000;
    let fd = terminal.as_raw_fd();
    let encoding = fs::read("/sys/module/vt/parameters/default_utf8");
    let keyboard = match encoding.ok().as_deref() {
        Some([b'0' | b'N', ..]) => TRANSLATED,
        _ => UNICODE,
    };
    // SAFETY: `state` outlives the calls that use it.
    unsafe {
        libc::ioctl(fd, libc::TIOCNXCL);
        libc::ioctl(fd, KDSETMODE as _, TEXT);
        libc::ioctl(fd, KDSKBMODE as _, keyboard);
        let mut state: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut state) == 0 {
            state.c_iflag &=
                !(libc::IGNBRK | libc::BRKINT | libc::ISTRIP | libc::INLCR | libc::IGNCR | IUCLC);
            state.c_iflag |= libc::ICRNL | libc::IMAXBEL | libc::IUTF8;
            state.c_oflag |= libc::OPOST | libc::ONLCR;
            state.c_cflag |= libc::CREAD;
            state.c_lflag = libc::ISIG
                | libc::ICANON
                | libc::IEXTEN
                | libc::ECHO
                | libc::ECHOE
                | libc::ECHOK
                | libc::ECHOCTL
                | libc::ECHOKE;
            for (index, value) in CONTROLS {
                state.c_cc[index] = value;
            }
            libc::tcsetattr(fd, libc::TCSANOW, &state);
        }
        // What was typed for the program before is not for the next one. What
        // that one wrote may still be on its way out.
        libc::tcflush(fd, libc::TCIFLUSH);
    }
}

/// Makes a terminal this session's own.
fn take_terminal(terminal: &OwnedFd, exec: &Exec) {
    if exec.tty_reset {
        reset_terminal(terminal);
    }
    // SAFETY: no pointers.
    unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCSCTTY, 1) };
}

/// Who may write to a terminal besides its user: the programs of its group.
const TERMINAL_MODE: u32 = 0o620;

/// Gives the terminal that is standard input to the user of the service, who
/// could not open it by its name otherwise.
fn give_terminal(uid: u32) -> io::Result<()> {
    let input = io::stdin();
    if !input.is_terminal() {
        return Ok(());
    }
    // SAFETY: no pointers.
    check(unsafe { libc::fchmod(input.as_raw_fd(), TERMINAL_MODE as _) })?;
    fchown(input, Some(uid), None)
}

/// Gives the terminal at `path` back to root once its service has ended, and
/// resets it if it is a virtual console. A line that is stuck could hold the
/// manager up when it closes it, and is reset for the next service that asks.
pub(super) fn take_terminal_back(path: &str, reset: bool) -> io::Result<()> {
    let terminal = Held::open(fs::canonicalize(path)?)?;
    let found = terminal.metadata()?;
    let is_virtual = libc::major(found.rdev()) == 4 && libc::minor(found.rdev()) < 64;
    if reset && is_virtual && found.file_type().is_char_device() {
        let options = libc::O_NOCTTY | libc::O_NONBLOCK;
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(options)
            .open(terminal.path())?;
        reset_terminal(&opened);
    }
    if !found.file_type().is_char_device() || found.uid() == 0 {
        return Ok(());
    }
    fs::set_permissions(terminal.path(), Permissions::from_mode(TERMINAL_MODE))?;
    terminal.chown(Some(0), None)
}

// Scheduling and limits.

fn scheduling(exec: &Exec) -> Result<(), Failure> {
    if let Some(adjust) = exec.oom_score_adjust {
        fs::write("/proc/self/oom_score_adj", adjust.to_string())
            .step(OOM_ADJUST, || "set OOMScoreAdjust".to_string())?;
    }
    if let Some(filter) = exec.coredump_filter {
        match fs::write("/proc/self/coredump_filter", format!("{filter:#x}")) {
            // A user namespace may keep the process from changing it.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            result => result.step(LIMITS, || "set CoredumpFilter".to_string())?,
        }
    }
    if let Some(wanted) = exec.scheduling {
        set_policy(wanted.policy, wanted.priority, exec.scheduling_reset)
            .step(SCHEDULER, || "set CPUSchedulingPolicy".to_string())?;
    }
    // After the policy, which comes with a nice value of 0.
    if let Some(nice) = exec.nice {
        // SAFETY: no pointers.
        check(unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, nice) })
            .step(NICE, || "set Nice".to_string())?;
    }
    if let Some(last) = exec.affinity.iter().max() {
        let mut mask = vec![0u64; *last as usize / 64 + 1];
        for cpu in &exec.affinity {
            mask[*cpu as usize / 64] |= 1 << (cpu % 64);
        }
        // SAFETY: the size and pointer are those of `mask`.
        check(unsafe { libc::sched_setaffinity(0, size_of_val(&mask[..]), mask.as_ptr().cast()) })
            .step(AFFINITY, || "set CPUAffinity".to_string())?;
    }
    if let Some(class) = exec.io_class {
        const PROCESS: i32 = 1;
        let priority = class << 13 | exec.io_priority;
        // SAFETY: no pointers.
        let result = unsafe { libc::syscall(libc::SYS_ioprio_set, PROCESS, 0, priority) };
        check(result as i32).step(IOPRIO, || "set the I/O priority".to_string())?;
    }
    if let Some(slack) = exec.timer_slack {
        privileges::prctl(libc::PR_SET_TIMERSLACK, slack, 0)
            .step(TIMER_SLACK, || "set TimerSlackNSec".to_string())?;
    }
    Ok(())
}

fn set_policy(policy: u32, priority: u32, reset: bool) -> io::Result<()> {
    /// The kernel's `sched_attr`, as far as these settings go.
    #[repr(C)]
    struct Attributes {
        size: u32,
        policy: u32,
        flags: u64,
        nice: i32,
        priority: u32,
        runtime: u64,
        deadline: u64,
        period: u64,
    }
    const RESET_ON_FORK: u64 = 1;
    let attributes = Attributes {
        size: size_of::<Attributes>() as u32,
        policy,
        flags: if reset { RESET_ON_FORK } else { 0 },
        nice: 0,
        priority,
        runtime: 0,
        deadline: 0,
        period: 0,
    };
    // SAFETY: the structure outlives the call.
    let result = unsafe { libc::syscall(libc::SYS_sched_setattr, 0, &raw const attributes, 0) };
    match check(result as i32) {
        // A kernel without the policy.
        // SAFETY: no pointers.
        Err(error)
            if error.raw_os_error() == Some(libc::EINVAL)
                && unsafe { libc::sched_get_priority_min(policy as i32) } < 0 =>
        {
            Ok(())
        }
        result => result.map(drop),
    }
}

fn limits(exec: &Exec) -> Result<(), Failure> {
    let set = |resource: u32, soft: u64, hard: u64| {
        set_closest(resource, soft, hard).step(LIMITS, || "set the resource limits".to_string())
    };
    for Limit {
        resource,
        soft,
        hard,
    } in &exec.limits
    {
        set(*resource, *soft, *hard)?;
    }
    let realtime = libc::RLIMIT_RTPRIO as u32;
    let is_given = exec.limits.iter().any(|limit| limit.resource == realtime);
    match exec.sandbox.restrict_realtime && !is_given {
        true => set(realtime, 0, 0),
        false => Ok(()),
    }
}

/// Sets a limit, or comes as close to it as a manager that may not raise
/// hard limits can.
fn set_closest(resource: u32, soft: u64, hard: u64) -> io::Result<()> {
    let set = |rlim_cur, rlim_max| {
        let limit = libc::rlimit { rlim_cur, rlim_max };
        // SAFETY: `limit` outlives the call.
        check(unsafe { libc::setrlimit(resource as _, &limit) }).map(drop)
    };
    let denied = match set(soft, hard) {
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => error,
        result => return result,
    };
    // Nobody may have more open files than `fs.nr_open`, `infinity` neither.
    let most = super::setup::nr_open();
    if resource == libc::RLIMIT_NOFILE as u32 && hard > most {
        return set(soft.min(most), most);
    }
    let mut highest = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `highest` outlives the call.
    check(unsafe { libc::getrlimit(resource as _, &mut highest) })?;
    if hard <= highest.rlim_max {
        return Err(denied);
    }
    set(soft.min(highest.rlim_max), highest.rlim_max)
}

fn working_directory(
    wanted: Option<&WorkingDirectory>,
    identity: &Identity,
) -> Result<(), Failure> {
    let Some(wanted) = wanted else {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_process_runs_without_reaches_the_manager() {
        let (ours, theirs) = sys::socket_pair(libc::SOCK_DGRAM).unwrap();
        let complaints = Complaints {
            unit: "a.service".to_string(),
            fd: theirs.as_raw_fd(),
        };
        let read = || {
            let mut buffer = [0; 256];
            let length = sys::receive(&ours, &mut buffer).unwrap().length;
            let text = String::from_utf8(buffer[..length].to_vec()).unwrap();
            let (unit, problem) = text.split_once('\n').unwrap();
            assert_eq!(unit, "a.service");
            let (kind, error) = without(problem).unwrap();
            (kind, error.raw_os_error())
        };
        let denied = io::Error::from_raw_os_error(libc::EPERM);
        for kind in [Namespace::Mount, Namespace::Uts, Namespace::Cgroup] {
            complaints.without(kind, &denied);
            assert_eq!(read(), (kind, Some(libc::EPERM)));
        }
        assert!(without("start /bin/x: not found").is_none());

        // SAFETY: no pointers.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // The kernel lets an ordinary user make neither of these.
        let result = hostname(ProtectHostname::Private, Some("own"), |error| {
            complaints.without(Namespace::Uts, error)
        });
        assert!(result.is_ok());
        assert_eq!(read(), (Namespace::Uts, Some(libc::EPERM)));
        let exec = Exec {
            no_new_privileges: true,
            sandbox: unit::config::sandbox::Sandbox {
                protect_kernel_logs: true,
                ..Exec::default().sandbox
            },
            ..Exec::default()
        };
        let mut plan = Plan::new(&Start {
            unit: "a.service",
            exec: &exec,
            confined: true,
            rooted: true,
            main: true,
            tmp: None,
            var_tmp: None,
            notify: None,
        })
        .unwrap();
        let enter = |plan: &mut Plan| {
            stage::enter(plan, |error| complaints.without(Namespace::Mount, error))
        };
        enter(&mut plan).unwrap();
        assert_eq!(read(), (Namespace::Mount, Some(libc::EPERM)));
        plan.required = true;
        assert!(enter(&mut plan).is_err());
    }
}
