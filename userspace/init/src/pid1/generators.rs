//! Generators: programs that write units at boot and at each reload. A helper
//! process runs them in a mount namespace in which the system is read-only,
//! and in a control group that ends with them, so that the manager goes on
//! meanwhile.
//!
//! The units are written into directories beside the live ones, which take
//! their place when all have ended.

use std::fs;
use std::io::{self, PipeReader, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use unit::bus;
use unit::generate;
use unit::manager::{Event, Pid};
use unit::mount_table;
use unit::specifier::Host;
use unit::systemctl::Reply;
use unit::value::{Usec, SEC};
use unit::virtualization::is_container;
use unit::words::{self, Environment};

use super::setup::{self, generator_at, names_in, Directories, STAGED, STAGING};
use super::{kernel, Init, Source};
use crate::namespaces::{self as ns, Attributes, ATTR_RDONLY};
use crate::sys;

/// The name the helper is started by.
pub const NAME: &str = "epitaph-generators";

const ENVIRONMENT_GENERATORS: [&str; 4] = [
    "/run/systemd/system-environment-generators",
    "/etc/systemd/system-environment-generators",
    "/usr/local/lib/systemd/system-environment-generators",
    "/usr/lib/systemd/system-environment-generators",
];

/// How long all generators may take, unless `TIMEOUT_VARIABLE` says.
const TIMEOUT: Usec = 90 * SEC;
/// Seconds that take the place of the usual time, for a test of a generator
/// that hangs.
const TIMEOUT_VARIABLE: &str = "EPITAPH_GENERATOR_TIMEOUT";

const GROUP: &str = "/sys/fs/cgroup/epitaph-generators";
/// The longest line of a generator that is kept in one piece.
const LINE: usize = 4096;
/// The record that says that the generators write into the live directories.
const IN_PLACE: &str = "in-place";

/// A line of a generator, or about one, for the log.
pub struct Said {
    pub priority: u8,
    pub text: String,
}

impl Said {
    pub fn timed_out() -> Said {
        Said {
            priority: 3,
            text: "the generators timed out".to_string(),
        }
    }
}

/// Whether there is a generator to run.
pub fn are_there_any() -> bool {
    let programs = generate::programs(&generate::DIRECTORIES, &names_in, &generator_at);
    programs.into_values().any(|program| program.is_some())
}

/// The helper while it runs.
pub struct Run {
    pub pid: Pid,
    /// Nothing once it was read to its end.
    pub output: Option<PipeReader>,
    /// When what has not ended is ended.
    pub deadline: Usec,
    partial: Vec<u8>,
    in_place: bool,
}

/// How long the generators may take with `environment`.
fn timeout(environment: &Environment) -> Usec {
    let asked = environment.get(TIMEOUT_VARIABLE);
    let seconds = asked.and_then(|seconds| seconds.parse::<Usec>().ok());
    seconds
        .filter(|&seconds| seconds > 0)
        .map_or(TIMEOUT, |seconds| seconds.saturating_mul(SEC).min(TIMEOUT))
}

impl Run {
    /// Starts the helper, whose generators have `environment` on top of what
    /// the manager has, with the directories of [`STAGED`] ready.
    pub fn start(environment: &Environment) -> io::Result<Run> {
        let timeout = timeout(environment);
        for directory in STAGED.all().into_iter().chain(Directories::LIVE.all()) {
            fs::create_dir_all(directory)?;
        }
        let (reader, writer) = io::pipe()?;
        sys::set_non_blocking(reader.as_raw_fd(), true)?;
        // Without the group the generators themselves are ended all the same.
        let _ = fs::create_dir(GROUP);
        let mut helper = Command::new("/proc/self/exe");
        // SAFETY: only system calls, in a child of a process with one thread.
        unsafe { helper.pre_exec(sys::lower_file_limit) };
        let child = helper
            .arg0(NAME)
            .arg(timeout.to_string())
            .envs(environment)
            .stdin(Stdio::null())
            .stdout(writer.try_clone()?)
            .stderr(writer)
            .spawn()?;
        Ok(Run {
            pid: child.id() as Pid,
            output: Some(reader),
            // The helper ends by itself a moment before.
            deadline: sys::clock().monotonic + timeout,
            partial: Vec::new(),
            in_place: false,
        })
    }

    /// What has arrived from the generators.
    pub fn read(&mut self) -> Vec<Said> {
        let mut said = Vec::new();
        let mut buffer = [0; LINE];
        // Bounded, as what is left stays readable.
        for _ in 0..64 {
            let Some(output) = &mut self.output else {
                break;
            };
            match output.read(&mut buffer) {
                Ok(0) => self.output = None,
                Ok(length) => self.partial.extend_from_slice(&buffer[..length]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => self.output = None,
            }
            while let Some(end) = self.partial.iter().position(|&byte| byte == b'\n') {
                let line: Vec<u8> = self.partial.drain(..=end).collect();
                self.take(&line[..end], &mut said);
            }
            if self.partial.len() > 2 * LINE {
                let line = std::mem::take(&mut self.partial);
                self.take(&line, &mut said);
            }
        }
        said
    }

    fn take(&mut self, line: &[u8], said: &mut Vec<Said>) {
        let line = String::from_utf8_lossy(line);
        if line == IN_PLACE {
            self.in_place = true;
            return;
        }
        let (priority, text) = line
            .split_once('\t')
            .and_then(|(priority, text)| Some((priority.parse().ok()?, text)))
            .unwrap_or((4, &line));
        said.push(Said {
            priority,
            text: text.to_string(),
        });
    }

    /// Ends what the generators started. With `ran` their units take the place
    /// of those of the last run, and without it those stay.
    pub fn finish(mut self, ran: bool) -> (Vec<Said>, io::Result<()>) {
        let _ = fs::write(format!("{GROUP}/cgroup.kill"), "1");
        let said = self.read();
        // While the processes die this fails with `EBUSY`, and the next run
        // takes the group that is there.
        let _ = fs::remove_dir(GROUP);
        let placed = match ran && !self.in_place {
            true => place(),
            false => Ok(()),
        };
        let _ = fs::remove_dir_all(STAGING);
        (said, placed)
    }
}

/// Puts the directories that were written beside the live ones in their place.
fn place() -> io::Result<()> {
    for (staged, live) in STAGED.all().into_iter().zip(Directories::LIVE.all()) {
        if fs::metadata(live).is_ok() {
            sys::exchange(staged, live)?;
        } else {
            fs::rename(staged, live)?;
        }
    }
    Ok(())
}

/// What generators are told of the machine, on top of `environment`.
pub fn environment_of(environment: &Environment, host: &Host, first_boot: bool) -> Environment {
    let mut environment = environment.clone();
    let mut set = |name: &str, value: String| environment.insert(name.to_string(), value);
    set("SYSTEMD_SCOPE", "system".to_string());
    set("SYSTEMD_IN_INITRD", "0".to_string());
    set("SYSTEMD_FIRST_BOOT", u8::from(first_boot).to_string());
    set("SYSTEMD_ARCHITECTURE", host.architecture.clone());
    let name = host.virtualization;
    if !name.is_empty() {
        let kind = if is_container(name) {
            "container"
        } else {
            "vm"
        };
        set("SYSTEMD_VIRTUALIZATION", format!("{kind}:{name}"));
    }
    environment
}

/// Writes the units that are made rather than read before any is loaded, the
/// generators' with them, which it waits for. Those have `environment`, and
/// `own` is the manager's. Returns what they said and what was wrong.
pub fn at_boot(
    writer: bool,
    own: &Environment,
    environment: &Environment,
) -> (Vec<Said>, Vec<String>) {
    if !are_there_any() {
        let problems = setup::generate(writer, own, &Directories::LIVE);
        return (Vec::new(), problems);
    }
    let mut problems = setup::generate(writer, own, &STAGED);
    let mut said = Vec::new();
    if let Err(error) = run_at_boot(environment, &mut said) {
        problems.push(format!("going on without generators: {error}"));
        problems.extend(setup::generate(writer, own, &Directories::LIVE));
    }
    (said, problems)
}

fn run_at_boot(environment: &Environment, said: &mut Vec<Said>) -> io::Result<()> {
    let mut run = Run::start(environment)?;
    let helper = sys::pidfd_open(run.pid)?;
    let status = loop {
        said.append(&mut run.read());
        let mut status = 0;
        // SAFETY: the kernel writes the status.
        if unsafe { libc::waitpid(run.pid, &mut status, libc::WNOHANG) } == run.pid {
            break Some(status);
        }
        let left = run.deadline.saturating_sub(sys::clock().monotonic);
        if left == 0 {
            said.push(Said::timed_out());
            break None;
        }
        let mut watched = vec![helper.as_raw_fd()];
        watched.extend(run.output.as_ref().map(AsRawFd::as_raw_fd));
        sys::wait_readable(&watched, Duration::from_micros(left));
    };
    let ran = status.is_none_or(|status| status == 0);
    let (mut rest, placed) = run.finish(ran);
    said.append(&mut rest);
    match ran {
        true => placed,
        false => Err(io::Error::other("the helper that runs them failed")),
    }
}

/// Who waits for the reload that follows the generators.
pub enum Asker {
    /// A client of the control socket.
    Control(u64),
    Bus {
        token: u64,
        destination: Option<String>,
        serial: u32,
    },
}

/// Generators that run for a reload.
pub struct Generating {
    pub run: Run,
    /// The watch for what they say.
    token: Option<u64>,
    askers: Vec<Asker>,
    /// Who asked for another reload since they started, if one was.
    again: Option<Vec<Asker>>,
}

impl Init {
    /// Writes the units anew. `true` if the reload is queued, and `false` if
    /// generators run first: then whoever asked waits, with
    /// [`Init::await_reload`].
    pub(super) fn reload(&mut self) -> bool {
        if let Some(generating) = &mut self.generating {
            // They may not have seen what this one is for.
            generating.again.get_or_insert_default();
            return false;
        }
        self.learn_kernel();
        let settings = setup::system_settings();
        let kernel = kernel(self.inherited_limits, &self.host);
        let (defaults, unsupported) = settings.unit_defaults(&kernel);
        self.manager.set_unit_defaults(defaults);
        let environments = setup::environments(&settings);
        self.environment = environments.services;
        let watchdog = self.manager.watchdog().configure(&settings);
        let keys = self.ctrl_alt_del.configure(&settings);
        for problem in unsupported.into_iter().chain(watchdog).chain(keys) {
            self.say(None, 4, problem);
        }
        let writer = self.log.writer.as_ref().is_some_and(|w| w.enabled);
        let any = are_there_any();
        let directories = if any { &STAGED } else { &Directories::LIVE };
        for problem in setup::generate(writer, &environments.manager, directories) {
            self.say(None, 4, problem);
        }
        if any {
            let services = self.manager.service_environment(&self.environment);
            let environment = environment_of(&services, &self.host, self.first_boot);
            match Run::start(&environment) {
                Ok(run) => {
                    let output = run.output.as_ref().and_then(|o| o.try_clone().ok());
                    let token =
                        output.and_then(|output| self.add_or_say(Source::Generators(output)));
                    self.generating = Some(Generating {
                        run,
                        token,
                        askers: Vec::new(),
                        again: None,
                    });
                    self.events.push_back(Event::Generating);
                    return false;
                }
                Err(error) => {
                    let _ = fs::remove_dir_all(STAGING);
                    let text = format!("cannot run the generators, so their units stay: {error}");
                    self.say(None, 4, text);
                }
            }
        }
        self.events.push_back(Event::DaemonReload);
        true
    }

    pub(super) fn is_generators_helper(&self, pid: Pid) -> bool {
        let helper = self
            .generating
            .as_ref()
            .map(|generating| generating.run.pid);
        helper == Some(pid)
    }

    pub(super) fn await_reload(&mut self, asker: Asker) {
        if let Some(generating) = &mut self.generating {
            match &mut generating.again {
                Some(next) => next.push(asker),
                None => generating.askers.push(asker),
            }
        }
    }

    /// Reads what the generators said. `false` once there is no more.
    pub(super) fn hear_generators(&mut self) -> bool {
        let Some(generating) = &mut self.generating else {
            return false;
        };
        let said = generating.run.read();
        let more = generating.run.output.is_some();
        for line in said {
            self.say(None, line.priority, line.text);
        }
        more
    }

    /// When the generators that run are ended.
    pub(super) fn generators_deadline(&self) -> Option<Usec> {
        self.generating
            .as_ref()
            .map(|generating| generating.run.deadline)
    }

    /// Ends what is left of the generators and reloads with their units, or,
    /// if their helper failed, with those of before.
    pub(super) fn finish_generators(&mut self, ran: bool) {
        let Some(Generating {
            run,
            token,
            askers,
            again,
        }) = self.generating.take()
        else {
            return;
        };
        if let Some(Source::Generators(output)) =
            token.and_then(|token| self.sources.remove(&token))
        {
            self.epoll.remove(&output);
        }
        let (said, placed) = run.finish(ran);
        for line in said {
            self.say(None, line.priority, line.text);
        }
        if !ran {
            self.say(None, 4, "the generators did not run: their units stay");
        }
        if let Err(error) = placed {
            self.say(
                None,
                3,
                format!("cannot place the generated units: {error}"),
            );
        }
        self.events.push_back(Event::DaemonReload);
        self.catch_up();
        self.answer_reloaded(askers);
        let Some(next) = again else {
            return;
        };
        if self.reload() {
            self.catch_up();
            self.answer_reloaded(next);
        } else if let Some(generating) = &mut self.generating {
            generating.askers = next;
        }
    }

    fn answer_reloaded(&mut self, askers: Vec<Asker>) {
        for asker in askers {
            match asker {
                Asker::Control(token) => {
                    if let Some(Source::Client(client)) = self.sources.get_mut(&token) {
                        client.answer(&Reply::default());
                        self.write_again(token);
                    }
                }
                Asker::Bus {
                    token,
                    destination,
                    serial,
                } => self.send_reply(token, destination, bus::reply(serial, Ok(None))),
            }
        }
    }
}

fn say(priority: u8, text: &str) {
    // The manager reads until this process ends.
    let _ = writeln!(io::stdout(), "{priority}\t{text}");
}

/// The helper.
pub fn helper(arguments: &[String]) -> ! {
    // Generators start with what a program expects, not with what the manager
    // has for itself: its signals are blocked, for one.
    sys::reset_signals(false);
    // SAFETY: no pointers.
    unsafe { libc::umask(0o022) };
    if let Err(error) = sys::keep_standard_descriptors() {
        say(
            4,
            &format!("cannot close the manager's descriptors: {error}"),
        );
    }
    let timeout = arguments.first().and_then(|timeout| timeout.parse().ok());
    let timeout = Duration::from_micros(timeout.unwrap_or(TIMEOUT));
    // The deadline is the helper's to tell; the manager's comes after it.
    let budget = timeout.saturating_sub(Duration::from_millis(500));
    let deadline = Instant::now() + budget;
    // All that starts from here on ends with the group.
    if let Err(error) = fs::write(format!("{GROUP}/cgroup.procs"), "0") {
        say(
            4,
            &format!("cannot make a group for the generators: {error}"),
        );
    }
    let directories = match sandbox() {
        Ok(()) => Directories::LIVE,
        Err(error) if ns::is_unavailable(&error) => {
            // What is there is written, and the generators add to it.
            if let Err(error) = place() {
                say(3, &format!("cannot write the units: {error}"));
                std::process::exit(1);
            }
            say(6, "no mount namespace: the generators see the whole system");
            let _ = writeln!(io::stdout(), "{IN_PLACE}");
            Directories::LIVE
        }
        Err(error) => {
            say(3, &format!("cannot set up the generators' mounts: {error}"));
            std::process::exit(1);
        }
    };
    // The variables that only the manager reads stay its own.
    let mut environment: Environment = std::env::vars()
        .filter(|(name, _)| !name.starts_with("EPITAPH_"))
        .collect();
    let found = |directories: &[&str; 4]| {
        let programs = generate::programs(directories, &names_in, &generator_at);
        programs.into_values().flatten().collect::<Vec<_>>()
    };
    // One after the other, each seeing what those before printed.
    for program in found(&ENVIRONMENT_GENERATORS) {
        let output = run(&[&program], &[], &environment, deadline, true);
        environment.extend(words::environment_file(&output));
    }
    let generators = found(&generate::DIRECTORIES);
    run(
        &generators,
        &directories.all(),
        &environment,
        deadline,
        false,
    );
    std::process::exit(0);
}

/// A mount namespace in which only `/sys`, `/run`, `/proc`, `/dev/shm` and a
/// `/tmp` of its own can be written, with the directories of [`STAGED`] in the
/// places of the live ones.
fn sandbox() -> io::Result<()> {
    ns::unshare(libc::CLONE_NEWNS)?;
    sys::mount("", "/", "", libc::MS_SLAVE | libc::MS_REC, "")?;
    if fs::metadata("/tmp").is_ok_and(|tmp| tmp.is_dir()) {
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        if let Err(error) = sys::mount("tmpfs", "/tmp", "tmpfs", flags, "mode=01777") {
            say(
                4,
                &format!("cannot give the generators a /tmp of their own: {error}"),
            );
        }
    }
    for (staged, live) in STAGED.all().into_iter().zip(Directories::LIVE.all()) {
        sys::mount(staged, live, "", libc::MS_BIND, "")?;
    }
    let read = |text: &mut Vec<u8>| fs::File::open("/proc/self/mountinfo")?.read_to_end(text);
    let mounts = mount_table::Table::default().update(read)?;
    let written = ["/sys", "/run", "/proc", "/dev/shm", "/tmp"];
    for mount in mounts.came {
        let is_below = |directory: &&str| {
            let rest = mount.place.strip_prefix(*directory);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        if written.iter().any(is_below) {
            continue;
        }
        let read_only = Attributes {
            set: ATTR_RDONLY,
            ..Attributes::default()
        };
        // One under another mount cannot be reached, and needs nothing.
        if let Err(error) = ns::change(&mount.place, read_only) {
            if error.raw_os_error() != Some(libc::EINVAL) {
                say(
                    4,
                    &format!("cannot make {} read-only: {error}", mount.place),
                );
            }
        }
    }
    Ok(())
}

struct Running {
    program: String,
    child: Child,
    /// Readable once the child has ended.
    process: Option<OwnedFd>,
    output: Option<PipeReader>,
    partial: Vec<u8>,
    ended: bool,
}

/// Runs the programs beside each other until they end or `deadline` comes.
/// What they print is logged under their names, but with `capture` what goes
/// to standard output is returned.
fn run(
    programs: &[impl AsRef<str>],
    arguments: &[&str],
    environment: &Environment,
    deadline: Instant,
    capture: bool,
) -> String {
    let mut captured = Vec::new();
    let mut running = Vec::new();
    for program in programs {
        let program = program.as_ref().to_string();
        let started = io::pipe().and_then(|(reader, writer)| {
            sys::set_non_blocking(reader.as_raw_fd(), true)?;
            let mut command = Command::new(&program);
            command
                .args(arguments)
                .env_clear()
                .envs(environment)
                .stdin(Stdio::null())
                .stderr(writer.try_clone()?);
            let printed = match capture {
                true => Stdio::piped(),
                false => Stdio::from(writer),
            };
            Ok((command.stdout(printed).spawn()?, reader))
        });
        match started {
            Ok((child, reader)) => running.push(Running {
                program,
                process: sys::pidfd_open(child.id() as Pid).ok(),
                child,
                output: Some(reader),
                partial: Vec::new(),
                ended: false,
            }),
            Err(error) => say(4, &format!("{program}: cannot run: {error}")),
        }
    }
    let mut printed: Vec<_> = running
        .iter_mut()
        .filter_map(|one| one.child.stdout.take())
        .collect();
    for stream in &printed {
        let _ = sys::set_non_blocking(stream.as_raw_fd(), true);
    }
    loop {
        for one in &mut running {
            drain(&mut one.output, &mut one.partial);
            report(&one.program, &mut one.partial, false);
            if one.ended {
                continue;
            }
            match one.child.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => {
                    one.ended = true;
                    if let Some(code) = status.code().filter(|&code| code != 0) {
                        say(
                            4,
                            &format!("{} failed with exit status {code}", one.program),
                        );
                    } else if let Some(signal) = status.signal() {
                        say(4, &format!("{} was ended by signal {signal}", one.program));
                    }
                }
                Err(error) => {
                    one.ended = true;
                    say(4, &format!("{}: {error}", one.program));
                }
            }
        }
        let mut buffer = [0; LINE];
        printed.retain_mut(|stream| loop {
            match stream.read(&mut buffer) {
                Ok(0) => break false,
                Ok(length) => {
                    // An environment is not this long.
                    if captured.len() < 1 << 20 {
                        captured.extend_from_slice(&buffer[..length]);
                    }
                }
                Err(_) => break true,
            }
        });
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || running.iter().all(|one| one.ended) {
            break;
        }
        let mut watched: Vec<_> = printed.iter().map(AsRawFd::as_raw_fd).collect();
        let mut blind = false;
        for one in &running {
            watched.extend(one.output.as_ref().map(AsRawFd::as_raw_fd));
            if !one.ended {
                watched.extend(one.process.as_ref().map(AsRawFd::as_raw_fd));
                blind |= one.process.is_none();
            }
        }
        // Without a descriptor of a process its end is looked for.
        let wait = if blind {
            left.min(Duration::from_millis(10))
        } else {
            left
        };
        sys::wait_readable(&watched, wait);
    }
    for one in &mut running {
        drain(&mut one.output, &mut one.partial);
        report(&one.program, &mut one.partial, true);
        if !one.ended {
            say(3, &format!("{} timed out", one.program));
            let _ = one.child.kill();
        }
    }
    String::from_utf8_lossy(&captured).into_owned()
}

/// Takes what is there to read, a bounded part at a time.
fn drain(output: &mut Option<PipeReader>, to: &mut Vec<u8>) {
    let mut buffer = [0; LINE];
    for _ in 0..16 {
        let Some(reader) = output else {
            return;
        };
        match reader.read(&mut buffer) {
            Ok(0) => *output = None,
            Ok(length) => to.extend_from_slice(&buffer[..length]),
            Err(_) => return,
        }
    }
}

/// Logs the lines of `program` that are whole, or at its end all.
fn report(program: &str, text: &mut Vec<u8>, at_end: bool) {
    let name = program.rsplit('/').next().unwrap_or(program);
    loop {
        let line = match text.iter().position(|&byte| byte == b'\n') {
            Some(end) => text.drain(..=end).take(end).collect::<Vec<_>>(),
            None if text.len() >= LINE || at_end && !text.is_empty() => std::mem::take(text),
            None => return,
        };
        say(6, &format!("{name}: {}", String::from_utf8_lossy(&line)));
    }
}
