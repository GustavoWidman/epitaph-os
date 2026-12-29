//! The service manager: an event loop that performs what
//! [`unit::manager::Manager`] asks for and tells it what comes of it.

mod activation;
#[cfg(feature = "activation-test")]
mod activation_watch;
mod automounts;
mod bus;
mod cgroups;
mod checks;
mod child;
mod client;
mod console;
mod devices;
mod directories;
mod failure;
mod file_calls;
mod firewall;
mod generators;
mod leftovers;
mod log;
mod mains;
mod networks;
mod pam;
mod paths;
mod perform;
mod prefetch;
mod pressure;
mod privileges;
mod processes;
mod programs;
mod setup;
mod shared;
mod shutdown;
mod sockets;
mod stage;
mod udev;
mod unit_files;
mod utmp;
mod varlink;
mod writer;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, PipeReader, Read};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime};

use unit::command_line::default_unit;
use unit::config::exec::{DirectoryKind, Stream as Output};
use unit::config::{Condition, EmergencyAction, JobMode};
use unit::ctrl_alt_del::{self, CtrlAltDel};
use unit::dynamic::DynamicUsers;
use unit::journal::{Identity, Journal, Process, SourceTime};
use unit::journalctl::{refusal, Reading};
use unit::load::snapshot::Snapshot;
use unit::load::Loader;
use unit::manager::{
    Action, Boot, Clock, Event, Group, InheritedLimits, Manager, Notification, Pid, Request, Spawn,
    Store, SwapArea, Task, UnitId, Whom,
};
use unit::mount_table;
use unit::name::{Kind, Name};
use unit::quota::{Limits, Quota};
use unit::specifier::Host;
use unit::system_conf::Kernel;
use unit::systemctl::{self, Call, Reply, Usage};
use unit::turns::Turns;
use unit::value::{format_size, format_span, Exit, Usec, MSEC, SEC, SIGKILL};
use unit::virtualization::is_container;
use unit::watchdog::{self, Ping, Watchdog};
use unit::words::Environment;

use self::cgroups::{Cgroups, Headroom};
use self::checks::Checks;
use self::client::{Client, State};
use self::leftovers::Owner;
use self::log::{Endpoints, Log, Stream};
use self::paths::Paths;
use self::processes::{command_line, program};
use self::programs::Programs;
use self::setup::Disk;
use crate::root;
use crate::sys::{self, Epoll, Sender};
use crate::wire;

const NOTIFY: &str = "/run/systemd/notify";
const STAMPS: &str = "/var/lib/systemd/timers";
/// Connections of the tools and to the journal's varlink socket.
const CLIENTS: Limits = Limits {
    total: 128,
    others: 96,
    each: 32,
};
/// Connections to `/run/systemd/journal/stdout`, as many as journald takes.
const STREAMS: Limits = Limits {
    total: 4096,
    others: 3584,
    each: 512,
};
/// How many notifications are read before the others get their turn.
const NOTIFICATIONS: usize = 64;
/// How many are read at most to find those from before a moment: more than
/// the socket holds, in case the clock is set back meanwhile.
const EARLIER_NOTIFICATIONS: usize = 1 << 16;
/// How many ended children are taken in at a time.
const EXITS: usize = 256;
/// How many connections a listener takes before the others get their turn.
const ACCEPTS: usize = 64;
/// How long a listener rests when there is no descriptor left for a
/// connection. It stays ready, so waiting for it would not wait.
const REST: Usec = SEC / 10;

/// What a descriptor in the event loop is for.
enum Source {
    Signals(OwnedFd),
    JournalWriter(OwnedFd),
    /// The console, which [`Log`] owns.
    Console,
    Notify(OwnedFd),
    /// New processes say here why they cannot become their program.
    Complaints(OwnedFd),
    /// What the generators that run for a reload say.
    Generators(PipeReader),
    Syslog(OwnedFd),
    Native(OwnedFd),
    Prefetch(File),
    /// The answer of the child for a call about unit files.
    FileCall(Box<file_calls::Report>),
    Kernel(File),
    Streams(OwnedFd),
    Stream(Box<Stream>),
    BusListener(OwnedFd),
    BusPeer(Box<bus::Peer>),
    VarlinkListener(OwnedFd),
    VarlinkPeer(Box<varlink::Peer>),
    Control(OwnedFd),
    JournalListener(OwnedFd),
    Client(Box<Client>),
    /// A descriptor of a socket unit, which [`Init::sockets`] owns.
    Socket(UnitId),
    /// Closed once the process runs its program.
    Executed {
        unit: UnitId,
        pid: Pid,
        pipe: OwnedFd,
    },
    /// The main process of a unit that is the child of another.
    Main {
        unit: UnitId,
        pid: Pid,
        process: OwnedFd,
    },
    /// `cgroup.events` and `memory.events` of a unit, which [`Cgroups`] owns.
    Group(UnitId),
    /// The same of a unit that ended and left processes behind.
    Leftover(UnitId, Name),
    /// The `cgroup.events` of a unit that is to freeze or thaw.
    Freezer {
        unit: UnitId,
        events: File,
        frozen: bool,
    },
    Paths(UnitId, Box<Paths>),
    /// The pipe that an autofs asks through.
    Automount(UnitId, OwnedFd),
    Mounts(File),
    Swaps(File),
    Udev(Box<Paths>),
    /// The machine's time zone.
    Zone(Box<Paths>),
    /// Tells when the wall clock is set.
    Clock(OwnedFd),
}

impl Source {
    /// Where it goes among the events of one wait: what a process said goes
    /// before its end, and its end before that of its unit.
    fn rank(&self) -> u8 {
        match self {
            Source::Executed { .. } => 0,
            Source::Complaints(_)
            | Source::Stream(_)
            | Source::Notify(_)
            | Source::JournalWriter(_) => 1,
            Source::Signals(_) => 2,
            Source::Group(_) | Source::Leftover(..) => 4,
            _ => 3,
        }
    }
}

/// The descriptors of a socket unit.
#[derive(Default)]
struct Listening {
    open: Vec<sockets::Listener>,
    /// Their places in the event loop while they are watched.
    tokens: Vec<u64>,
}

impl Listening {
    /// The descriptor that is watched as `token`.
    fn watched(&self, token: u64) -> Option<&OwnedFd> {
        let place = self.tokens.iter().position(|known| *known == token)?;
        Some(&self.open.get(place)?.fd)
    }
}

/// A user or a group that a unit runs as, and whether its IPC objects are to
/// go with the last such unit.
type Claim = (u32, bool);

/// The user and the group of each unit that has processes of its own.
type Owners = HashMap<Name, [Option<Claim>; 2]>;

fn owner_of(owners: &Owners, unit: &Name) -> [Option<u32>; 2] {
    let claims = owners.get(unit).copied().unwrap_or_default();
    claims.map(|claim| Some(claim?.0))
}

type Units = Manager<Snapshot<Disk>>;

#[derive(Clone, Copy)]
struct TrialCheck {
    next: Usec,
    grace: u64,
}

impl TrialCheck {
    /// That of a boot with this command line, if it is on trial.
    fn of(command_line: &str) -> Option<Self> {
        let seconds = command_line
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("epitaph.trial="))
            .next_back()
            .and_then(|seconds| seconds.parse::<u32>().ok())
            .filter(|&seconds| seconds > 0)?;
        Some(Self {
            next: 0,
            grace: u64::from((seconds / 3).clamp(1, 90)),
        })
    }
}

struct Init {
    homes: ::activation::home::Results,
    sysctl: Option<::activation::sysctl::Sysctl>,
    devices: udev::Database,
    mounts: mount_table::Table,
    manager: Units,
    warned_settings: bool,
    host: Host,
    /// The limits that the manager began with.
    inherited_limits: InheritedLimits,
    first_boot: bool,
    command_line: String,
    trial_check: Option<TrialCheck>,
    ctrl_alt_del: CtrlAltDel,
    turns: Turns,
    epoll: Epoll,
    sources: HashMap<u64, Source>,
    /// The generators that run for a reload.
    generating: Option<generators::Generating>,
    last_token: u64,
    client_places: Quota,
    stream_places: Quota,
    /// Listeners that nothing waits for until then.
    resting: Vec<(u64, Usec)>,
    /// What programs log to and nothing is read from while the journal's
    /// writer is behind.
    held: BTreeSet<u64>,
    /// The one of them that took the last room there was.
    last_heard: u64,
    /// When the log last heard of one.
    rest_told: Option<Usec>,
    bus: bus::Bus,
    file_calls: file_calls::FileCalls,
    varlink: varlink::Varlink,
    /// What happened and the manager has not heard of yet.
    events: VecDeque<Event>,
    children: HashMap<Pid, UnitId>,
    /// The main processes that are the children of others.
    watched: HashMap<UnitId, mains::Watched>,
    /// Whether more children may have ended than were taken in.
    unreaped: bool,
    utmp: HashMap<Pid, [u8; 4]>,
    cgroups: Cgroups,
    /// Where each group is in the event loop.
    groups: HashMap<Name, u64>,
    /// The sources that wait for a group to freeze or thaw.
    freezing: HashMap<Name, u64>,
    programs: Programs,
    environment: Environment,
    complain: OwnedFd,
    sockets: HashMap<Name, Listening>,
    connections: HashMap<u64, OwnedFd>,
    last_connection: u64,
    /// The descriptors of notifications that the manager is yet to hear of.
    passed: HashMap<u64, Vec<OwnedFd>>,
    last_passed: u64,
    /// What services stored with `FDSTORE=1`.
    stored: HashMap<Name, Vec<(OwnedFd, String)>>,
    /// A control command can start while the main child still sets up.
    credential_readers: HashMap<Name, OwnedFd>,
    /// What the processes of each unit have in common.
    shared: HashMap<Name, shared::Handle>,
    /// The users and groups of the units that run.
    owners: Owners,
    dynamic_users: DynamicUsers,
    paths: HashMap<UnitId, u64>,
    automounts: HashMap<UnitId, automounts::Place>,
    log: Log,
    end: Option<EmergencyAction>,
}

/// Internal `argv[0]` used when the PAM helper execs back into this binary.
pub const PAM_RESUME: &str = pam::RESUME_NAME;
pub const GENERATORS: &str = generators::NAME;
pub use generators::helper as run_generators;

/// Resumes a service child after the PAM helper opened its session.
pub fn resume_pam(arguments: &[String]) -> ! {
    child::resume(arguments);
}

/// Runs the system until it is switched off.
pub fn run() -> ! {
    std::panic::set_hook(Box::new(|info| {
        // Nobody hears of Ctrl-Alt-Del any more, so it is the kernel's.
        let _ = sys::hear_ctrl_alt_del(false);
        // The kernel panics when this process ends, so it stays.
        let text = format!("<0>the service manager failed: {info}\n");
        let _ = fs::write("/dev/kmsg", &text);
        let _ = fs::write("/dev/console", &text);
        loop {
            // SAFETY: no pointers.
            unsafe { libc::pause() };
        }
    }));
    let mut init = match Init::start() {
        Ok(init) => init,
        Err(error) => panic!("{error}"),
    };
    loop {
        init.turn();
        if let Some(action) = init.end {
            // Neither a disk nor a filesystem that no longer answers may keep
            // the machine from its end.
            let restart = matches!(
                action,
                EmergencyAction::Reboot | EmergencyAction::RebootForce
            );
            let watchdog = init.manager.watchdog().end(restart);
            if let Some(seconds) = watchdog {
                let _ = set_watchdog(seconds);
            }
            init.drain_writer();
            // Among them may be the device of a filesystem whose server is
            // gone. While somebody holds it, who unmounts the filesystem
            // waits for the server's next start.
            init.stored.clear();
            init.passed.clear();
            // What comes after them needs time before the machine resets too.
            let half = Duration::from_secs(watchdog.unwrap_or(u32::MAX).into()) / 2;
            let patience = Duration::from_micros(init.manager.stop_timeout()).min(half);
            shutdown::end(action, patience, &mut init.log, &init.manager);
        }
    }
}

/// When the first program of the initramfs began, if it said so.
fn initrd_began() -> Clock {
    let said = std::env::var(root::BEGAN).unwrap_or_default();
    std::env::remove_var(root::BEGAN);
    let mut times = said.split(' ').map_while(|word| word.parse().ok());
    match (times.next(), times.next()) {
        (Some(monotonic), Some(realtime)) => Clock {
            monotonic,
            realtime,
        },
        _ => Clock::default(),
    }
}

/// Has the kernel reset the machine in `seconds`, unless it hears of this
/// again before.
fn set_watchdog(seconds: u32) -> io::Result<()> {
    fs::write(watchdog::FILE, seconds.to_string())
}

/// The seconds the kernel has left, which right after it was told are all
/// that it waits.
fn watchdog_left() -> Option<u64> {
    let text = fs::read_to_string(watchdog::FILE).ok()?;
    text.trim().parse().ok().filter(|&seconds| seconds > 0)
}

/// What the defaults of units depend on.
fn kernel(limits: InheritedLimits, host: &Host) -> Kernel {
    Kernel {
        limits,
        nr_open: setup::nr_open(),
        tasks: host.tasks,
    }
}

impl Init {
    fn start() -> io::Result<Init> {
        let userspace = sys::clock();
        // SAFETY: no pointers.
        unsafe {
            libc::setsid();
            libc::umask(0o022);
        }
        #[cfg(feature = "activation-test")]
        activation_watch::arm()?;
        let mut problems = Vec::new();
        let mut pending = activation::activate(&mut problems);
        if let Err(error) = setup::settle_clock() {
            let text = "cannot set the clock from a hardware clock in local time";
            problems.push(format!("{text}: {error}"));
        }
        problems.extend(setup::mount_kernel_filesystems());
        setup::datagram_queues();
        std::env::set_current_dir("/")?;
        // What a child inherits is /dev/null, or it has not set it up.
        let null = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")?;
        for fd in 0..3 {
            // SAFETY: the standard descriptors have no owner.
            sys::check(unsafe { libc::dup2(null.as_raw_fd(), fd) })?;
        }
        if let Err(error) = stage::prepare() {
            problems.push(format!("cannot prepare the mounts of services: {error}"));
        }
        if let Err(error) = setup::start_loopback() {
            problems.push(format!("cannot start the loopback device: {error}"));
        }
        for directory in ["/run/systemd/system", "/run/systemd/ask-password", STAMPS] {
            let _ = directories::make_directories(directory);
        }
        // Says that a manager with systemd's interfaces runs this system.
        let (host, first_boot, identity) = setup::host(&mut problems);
        if !is_container(host.virtualization) {
            setup::hold_core_dumps();
        }
        let mut tmpfiles_done = false;
        let mut homes = ::activation::home::Results::new();
        let mut sysctl = None;
        if let Ok(Some(activation)) = &mut pending {
            homes = std::mem::take(&mut activation.homes);
            sysctl = activation.sysctl.take();
            if let Some(rules) = activation.tmpfiles.take() {
                crate::tools::tmpfiles::boot(rules.items, &host, &mut problems);
                tmpfiles_done = !rules.residual;
            }
        }
        if let Err(error) = setup::install_translator(&host) {
            problems.push(format!("cannot install the translator: {error}"));
        }
        let command_line = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let settings = setup::system_settings();
        let log = Log::new(identity, &command_line, &settings, &mut problems);
        let writer = log.writer.is_some();
        let environments = setup::environments(&settings);
        for (name, value) in &environments.manager {
            std::env::set_var(name, value);
        }
        let generating = sys::clock();
        let generators_see = generators::environment_of(&environments.services, &host, first_boot);
        let (generators_said, wrong) =
            generators::at_boot(writer, &environments.manager, &generators_see);
        problems.extend(wrong);
        let generated = sys::clock();

        let paths = setup::unit_paths(&environments.manager);
        let mut loader =
            Loader::new(setup::units(), host.clone(), paths).providing(setup::provided(writer));
        let inherited_limits = sys::limits();
        let (defaults, unsupported) = settings.unit_defaults(&kernel(inherited_limits, &host));
        loader.set_defaults(defaults);
        problems.extend(unsupported);
        let seed = u64::from_str_radix(host.boot_id.get(..16).unwrap_or("0"), 16).unwrap_or(0);
        let (complaints, complain) = sys::socket_pair(libc::SOCK_DGRAM)?;
        let mut manager = Manager::new(loader, generated, seed);
        manager.configure_log(&settings, &command_line);
        *manager.watchdog() = Watchdog::new(&command_line);
        problems.extend(manager.watchdog().configure(&settings));
        let mut ctrl_alt_del = CtrlAltDel::default();
        problems.extend(ctrl_alt_del.configure(&settings));
        manager.set_inherited_limits(inherited_limits);
        manager.set_boot(Boot {
            initrd: initrd_began(),
            userspace,
            generators: [generating, generated],
            finish: Clock::default(),
        });
        let mut init = Init {
            homes,
            sysctl,
            devices: udev::Database::default(),
            mounts: mount_table::Table::default(),
            manager,
            warned_settings: false,
            log,
            host,
            inherited_limits,
            first_boot,
            trial_check: TrialCheck::of(&command_line),
            ctrl_alt_del,
            turns: Turns::default(),
            command_line,
            epoll: Epoll::new()?,
            sources: HashMap::new(),
            last_token: 0,
            client_places: Quota::new(CLIENTS),
            stream_places: Quota::new(STREAMS),
            resting: Vec::new(),
            held: BTreeSet::new(),
            last_heard: 0,
            rest_told: None,
            bus: bus::Bus::default(),
            file_calls: file_calls::FileCalls::default(),
            varlink: varlink::Varlink::default(),
            events: VecDeque::new(),
            children: HashMap::new(),
            watched: HashMap::new(),
            unreaped: false,
            utmp: HashMap::new(),
            cgroups: Cgroups::default(),
            groups: HashMap::new(),
            freezing: HashMap::new(),
            programs: Programs::new(environments.manager),
            environment: environments.services,
            complain,
            sockets: HashMap::new(),
            connections: HashMap::new(),
            last_connection: 0,
            passed: HashMap::new(),
            last_passed: 0,
            stored: HashMap::new(),
            shared: HashMap::new(),
            credential_readers: HashMap::new(),
            owners: HashMap::new(),
            dynamic_users: DynamicUsers::default(),
            paths: HashMap::new(),
            automounts: HashMap::new(),
            generating: None,
            end: None,
        };
        init.open_sources(complaints)?;
        init.drive_writer();
        let kernel = &init.host.kernel_release;
        let started = format!("the service manager runs on Linux {kernel}");
        init.say(None, 6, started);
        if let Ok(Some(activation)) = &mut pending {
            if let Some(message) = activation.residual.take() {
                init.say(None, 6, message);
            }
            if let Some(timing) = activation.timing.take() {
                init.say(None, 6, timing);
            }
        }
        if let Some(report) = std::env::var_os("EPITAPH_STAGE_2_REPORT") {
            std::env::remove_var("EPITAPH_STAGE_2_REPORT");
            init.say(
                None,
                6,
                format!(
                    "activation in Bash: stage 2. See {}",
                    report.to_string_lossy()
                ),
            );
        }
        for line in generators_said {
            init.say(None, line.priority, line.text);
        }
        for problem in problems {
            init.say(None, 4, problem);
        }

        init.read_settings();
        let wanted =
            default_unit(&init.command_line).unwrap_or_else(|| Name::new("default.target"));
        if let Err(error) = pending.and_then(|pending| {
            if let Some(pending) = pending {
                // Load and link the boot graph while nft runs. No transaction
                // can dispatch a unit until at least one ruleset is in force.
                init.manager.look_up(&wanted);
                if tmpfiles_done {
                    // The upstream units accept partial tmpfiles failures.
                    // Keep them active for ordering, reload and manual restart.
                    for unit in [
                        "systemd-tmpfiles-setup-dev-early.service",
                        "systemd-tmpfiles-setup-dev.service",
                        "systemd-tmpfiles-setup.service",
                    ] {
                        let name = Name::new(unit);
                        if !init.manager.completed_oneshot(&name, true) {
                            init.say(Some(&name), 3, "expected a persistent oneshot service");
                        }
                    }
                }
                #[cfg(feature = "activation-test")]
                let firewall = pending.firewall;
                init.record_firewall(pending)?;
                #[cfg(feature = "activation-test")]
                activation_watch::before_units(firewall)?;
            }
            Ok(())
        }) {
            init.say(
                None,
                3,
                format!("cannot install a firewall: {error}. Unit starts are inhibited"),
            );
            init.manager.inhibit_starts();
            return Ok(init);
        }

        // The programs that activation runs would inherit it.
        if let Err(error) = sys::raise_file_limit() {
            init.say(None, 4, format!("cannot have more descriptors: {error}"));
        }
        init.read_mounts();
        init.events.extend(init.devices.read(None));
        init.read_swaps();
        init.events.push_back(Event::Request {
            client: None,
            request: Request::Start,
            units: vec![wanted],
            mode: JobMode::Replace,
        });
        Ok(init)
    }

    fn open_sources(&mut self, complaints: OwnedFd) -> io::Result<()> {
        let signals = [
            libc::SIGCHLD,
            libc::SIGTERM,
            libc::SIGINT,
            libc::SIGHUP,
            libc::SIGPWR,
            libc::SIGRTMIN() + 3,
            libc::SIGRTMIN() + 4,
            libc::SIGRTMIN() + 5,
            libc::SIGRTMIN() + 6,
        ];
        self.add(Source::Signals(sys::signal_descriptor(&signals)?))?;
        if let Err(error) = sys::hear_ctrl_alt_del(true) {
            // In a container the keyboard is another's.
            if !matches!(error.raw_os_error(), Some(libc::EPERM | libc::EINVAL)) {
                self.say(None, 4, format!("cannot hear of Ctrl-Alt-Del: {error}"));
            }
        }
        self.add(Source::Complaints(complaints))?;
        let notify = sockets::unix(NOTIFY, libc::SOCK_DGRAM)?;
        fs::set_permissions(NOTIFY, PermissionsExt::from_mode(0o777))?;
        sys::set_option(&notify, libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
        let _ = sys::set_option(&notify, libc::SOL_SOCKET, libc::SO_TIMESTAMP, 1);
        self.add(Source::Notify(notify))?;
        let endpoints = Endpoints::open()?;
        self.add(Source::Syslog(endpoints.syslog))?;
        self.log.native_token = self.add(Source::Native(endpoints.native))?;
        self.add(Source::Streams(endpoints.streams))?;
        self.log.console_token = self.add(Source::Console)?;
        if let Some(kernel) = log::open_kernel() {
            self.add(Source::Kernel(kernel))?;
        }
        let control = sockets::unix(wire::SOCKET, libc::SOCK_STREAM)?;
        fs::set_permissions(wire::SOCKET, PermissionsExt::from_mode(0o666))?;
        // SAFETY: no pointers.
        sys::check(unsafe { libc::listen(control.as_raw_fd(), 16) })?;
        self.add(Source::Control(control))?;
        if self.log.writer.is_some() {
            let path = "/run/systemd/journal/io.systemd.journal";
            let listener = sys::public_listener(|| sockets::unix(path, libc::SOCK_STREAM))?;
            fs::set_permissions(path, PermissionsExt::from_mode(0o666))?;
            self.add(Source::JournalListener(listener))?;
        }
        // The manager's own tools do not need the private socket, so a
        // failure to bind it leaves the system running without it.
        match bus::listen() {
            Ok(listener) => {
                self.add_or_say(Source::BusListener(listener));
            }
            Err(error) => {
                let text = format!("cannot listen on the private D-Bus socket: {error}");
                self.say(None, 3, text);
            }
        }
        for path in varlink::SOCKETS {
            match varlink::listen(path) {
                Ok(listener) => {
                    self.add_or_say(Source::VarlinkListener(listener));
                }
                Err(error) => self.say(None, 3, format!("cannot listen on {path}: {error}")),
            }
        }
        match Paths::new(vec![(
            unit::config::trigger::Watch::Changed,
            udev::DATA.into(),
        )]) {
            Ok(paths) => {
                self.add_or_say(Source::Udev(Box::new(paths)));
            }
            Err(error) => {
                self.say(None, 4, format!("cannot watch the udev database: {error}"));
            }
        }
        match Paths::new(vec![(
            unit::config::trigger::Watch::Changed,
            setup::LOCAL_ZONE.into(),
        )]) {
            Ok(paths) => {
                self.add_or_say(Source::Zone(Box::new(paths)));
            }
            Err(error) => {
                self.say(None, 4, format!("cannot watch the time zone: {error}"));
            }
        }
        match sys::clock_watch() {
            Ok(watch) => {
                self.add_or_say(Source::Clock(watch));
            }
            Err(error) => {
                self.say(None, 4, format!("cannot watch the clock: {error}"));
            }
        }
        if let Ok(mounts) = File::open("/proc/self/mountinfo") {
            // Where the table cannot be waited on it is read when asked for.
            let _ = self.add(Source::Mounts(mounts));
        }
        if let Ok(swaps) = File::open("/proc/swaps") {
            self.add_or_say(Source::Swaps(swaps));
        }
        Ok(())
    }

    /// Puts a source into the event loop and returns its token.
    fn add(&mut self, source: Source) -> io::Result<u64> {
        self.last_token += 1;
        let token = self.last_token;
        let (fd, events): (&dyn AsRawFd, i32) = match &source {
            Source::Signals(fd)
            | Source::JournalWriter(fd)
            | Source::Notify(fd)
            | Source::Complaints(fd)
            | Source::Syslog(fd)
            | Source::Native(fd)
            | Source::Streams(fd)
            | Source::BusListener(fd)
            | Source::VarlinkListener(fd)
            | Source::JournalListener(fd)
            | Source::Control(fd)
            | Source::Clock(fd)
            | Source::Automount(_, fd)
            | Source::Main { process: fd, .. }
            | Source::Executed { pipe: fd, .. } => (fd, libc::EPOLLIN),
            Source::Generators(output) => (output, libc::EPOLLIN),
            Source::Stream(stream) => (&stream.socket, libc::EPOLLIN),
            Source::BusPeer(peer) => (&peer.socket, peer.interest()),
            Source::VarlinkPeer(peer) => (&peer.socket, libc::EPOLLIN),
            Source::Client(client) => (&client.socket, libc::EPOLLIN),
            Source::Paths(_, paths) | Source::Udev(paths) | Source::Zone(paths) => {
                (paths.descriptor(), libc::EPOLLIN)
            }
            Source::Kernel(file) | Source::Prefetch(file) => (file, libc::EPOLLIN),
            Source::FileCall(report) => (report.as_ref(), libc::EPOLLIN),
            Source::Mounts(file) | Source::Swaps(file) | Source::Freezer { events: file, .. } => {
                (file, libc::EPOLLPRI)
            }
            // Their owners add them.
            Source::Console | Source::Socket(_) | Source::Group(_) | Source::Leftover(..) => {
                self.sources.insert(token, source);
                return Ok(token);
            }
        };
        self.epoll.add(&fd.as_raw_fd(), events, token)?;
        self.sources.insert(token, source);
        Ok(token)
    }

    /// Reads again what the kernel said at boot, as another one may have begun
    /// under the running programs. That one may be on trial while the boot was
    /// confirmed long ago, and told nobody of devices that are gone.
    fn learn_kernel(&mut self) {
        self.command_line = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        self.trial_check = TrialCheck::of(&self.command_line);
        self.manager.watchdog().follow(&self.command_line);
        let release = setup::kernel_release();
        if release != self.host.kernel_release {
            self.say(None, 6, format!("the kernel is Linux {release} now"));
            self.manager.set_kernel_release(release.clone());
            self.host.kernel_release = release;
        }
        self.events.extend(self.devices.read(None));
    }

    // Reserve grace seconds for stopping services and syncing before the
    // kernel resets the machine. A login can cancel or extend the deadline.
    fn check_trial(&mut self) {
        let Some(TrialCheck { next, grace }) = self.trial_check else {
            return;
        };
        let now = sys::clock().monotonic;
        if now < next {
            return;
        }
        let seconds = fs::read_to_string("/proc/sys/kernel/epitaph_trial")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        self.trial_check = match seconds {
            None | Some(0) => None,
            Some(left) if left > grace => Some(TrialCheck {
                next: now + SEC,
                grace,
            }),
            Some(_) => {
                self.say(None, 4, "trial ending, rebooting");
                self.start_unit("reboot.target", JobMode::ReplaceIrreversibly);
                None
            }
        };
    }

    /// Tells the kernel that this loop still turns. A boot on trial has a
    /// deadline already.
    fn renew_watchdog(&mut self) {
        if self.trial_check.is_some() {
            return;
        }
        let now = sys::clock();
        let Some(seconds) = self.manager.watchdog().renew(now.monotonic) else {
            return;
        };
        match set_watchdog(seconds) {
            Ok(()) => {
                let ping = watchdog_left().map(|seconds| Ping { seconds, at: now });
                self.manager.set_ping(ping);
            }
            Err(error) => {
                self.manager.watchdog().give_up();
                self.manager.set_ping(None);
                self.say(None, 4, format!("the kernel takes no watchdog: {error}"));
            }
        }
    }

    /// Waits for something to happen and deals with it.
    fn turn(&mut self) {
        self.check_trial();
        self.renew_watchdog();
        self.read_held();
        let due = self.manager.deadline();
        // It rests until the end of a trial, as `renew_watchdog` does.
        let watchdog = self.manager.watchdog().next();
        let watchdog = watchdog.filter(|_| self.trial_check.is_none());
        let deadline = due
            .into_iter()
            .chain(self.bus.deadline())
            .chain(self.generators_deadline())
            .chain(self.trial_check.map(|check| check.next))
            .chain(watchdog)
            .chain(self.resting.iter().map(|(_, until)| *until))
            .chain(
                self.log
                    .writer
                    .as_ref()
                    .and_then(writer::Supervisor::deadline),
            )
            .min();
        // A native packet may still have records after its fd goes quiet.
        let native = self.log.native_token;
        let pending = self.log.pending() && !self.held.contains(&native);
        let idle = self.events.is_empty() && !pending && !self.unreaped;
        let timeout = match self.turns.wait(deadline, sys::clock().monotonic) {
            _ if !idle => 0,
            None => -1,
            Some(left) => i32::try_from(left.div_ceil(1000)).unwrap_or(i32::MAX),
        };
        let mut ready = self.epoll.wait(timeout);
        if !idle || !ready.is_empty() {
            self.turns.heard();
        }
        if pending && !ready.iter().any(|&(token, _)| token == native) {
            ready.push((native, libc::EPOLLIN as u32));
        }
        self.expire_bus();
        self.resume();
        ready.sort_by_key(|(token, _)| self.sources.get(token).map_or(u8::MAX, Source::rank));
        // What is due does not wait for everybody else to fall silent.
        if ready.is_empty() && self.events.is_empty()
            || due.is_some_and(|due| due <= sys::clock().monotonic)
        {
            self.events.push_back(Event::Tick);
        }
        if self.unreaped {
            self.reap();
        }
        let is_over = |deadline| deadline <= sys::clock().monotonic;
        if self.generators_deadline().is_some_and(is_over) {
            let line = generators::Said::timed_out();
            self.say(None, line.priority, line.text);
            self.finish_generators(true);
        }
        for (token, events) in ready {
            self.ready(token, events);
        }
        self.catch_up();
        self.serve_readers();
        self.drive_controls();
        self.drive_writer();
        self.watch_console();
    }

    /// Deals with everything that has happened.
    fn catch_up(&mut self) {
        while let Some(event) = self.events.pop_front() {
            self.handle(event);
        }
    }

    fn say(&mut self, unit: Option<&Name>, priority: u8, text: impl Into<String>) {
        self.log.say(&self.manager, unit, priority, text);
    }

    /// Hands an event to the manager and performs what it asks for, with the
    /// answers going back before anything else.
    fn handle(&mut self, event: Event) {
        if matches!(event, Event::DaemonReload) {
            self.homes.clear();
            self.read_settings();
        }
        let asked = match &event {
            Event::Request { client, .. } => *client,
            Event::Notified { unit, pid, message } => {
                self.store(*unit, *pid, message);
                None
            }
            _ => None,
        };
        let boot = self.sysctl.is_some() && matches!(event, Event::Request { client: None, .. });
        let mut actions = VecDeque::from(self.inform(event));
        // A custom boot target may leave sysctl out of its transaction.
        if boot {
            let scheduled = actions.iter().any(|action| match action {
                Action::JobNew { unit, .. } => {
                    self.manager.name_of(*unit).as_str() == activation::SYSCTL
                }
                _ => false,
            });
            if !scheduled {
                self.sysctl = None;
            }
        }
        if let Some(status) = self.manager.loader().files().take_status() {
            match status {
                Ok(()) => self.say(None, 6, "using the generation's unit snapshot"),
                Err(error) => self.say(None, 5, format!("reading units from disk: {error}")),
            }
        }
        // JobNew precedes JobReply, even for a job already finished by
        // the time handle returns. Identify its requester from this batch.
        let anchor = actions.iter().find_map(|a| match a {
            Action::JobReply {
                client,
                result: Ok(id),
            } => Some((*id, *client)),
            _ => None,
        });
        while let Some(action) = actions.pop_front() {
            if let Some(answer) = self.perform(action, anchor) {
                actions.extend(self.inform(answer));
            }
        }
        if let Some(token) = asked {
            self.planned(token);
        }
    }

    /// Answers a client that does not wait for the jobs it asked for.
    fn planned(&mut self, token: u64) {
        if let Some(Source::Client(client)) = self.sources.get_mut(&token) {
            if let State::Waiting { wait: false, .. } = client.state {
                client.finish();
                self.write_again(token);
            }
        }
    }

    /// Takes a connection, if one waits and there is a descriptor for it.
    fn accept(&mut self, token: u64, listener: &OwnedFd) -> Option<OwnedFd> {
        match sys::accept(listener, libc::SOCK_NONBLOCK) {
            Ok(socket) => Some(socket),
            Err(error) => {
                if sys::is_exhausted(&error) {
                    self.rest(token, listener.as_raw_fd(), &error);
                }
                None
            }
        }
    }

    /// Leaves a listener alone for a while.
    fn rest(&mut self, token: u64, listener: RawFd, error: &io::Error) {
        if self.resting.iter().any(|(known, _)| *known == token)
            || self.epoll.modify(&listener, 0, token).is_err()
        {
            return;
        }
        let now = sys::clock().monotonic;
        self.resting.push((token, now + REST));
        // It goes on for as long as whoever has them all holds on to them.
        if self.rest_told.is_none_or(|told| now >= told + 10 * SEC) {
            self.rest_told = Some(now);
            self.say(None, 3, format!("cannot take a connection: {error}"));
        }
    }

    /// Waits again for the listeners that have rested.
    fn resume(&mut self) {
        if self.resting.is_empty() {
            return;
        }
        let now = sys::clock().monotonic;
        let due = |&(token, until): &(u64, Usec)| (until <= now).then_some(token);
        let tokens: Vec<u64> = self.resting.iter().filter_map(due).collect();
        self.resting.retain(|(_, until)| *until > now);
        for token in tokens {
            let listener = match self.sources.get(&token) {
                Some(
                    Source::Streams(fd)
                    | Source::BusListener(fd)
                    | Source::VarlinkListener(fd)
                    | Source::Control(fd)
                    | Source::JournalListener(fd),
                ) => fd,
                // It may have been closed since.
                Some(Source::Socket(unit)) => {
                    let name = self.manager.known_name(*unit);
                    let Some(fd) = name
                        .and_then(|name| self.sockets.get(name))
                        .and_then(|listening| listening.watched(token))
                    else {
                        continue;
                    };
                    fd
                }
                _ => continue,
            };
            let _ = self.epoll.modify(listener, libc::EPOLLIN, token);
        }
    }

    // What happens.

    fn ready(&mut self, token: u64, events: u32) {
        // It is out of the map while it is looked at, and goes back if more
        // can come of it.
        let Some(mut source) = self.sources.remove(&token) else {
            return;
        };
        if self.hold(token, &source) {
            self.sources.insert(token, source);
            return;
        }
        let mut keep = true;
        let journal_link = matches!(source, Source::JournalListener(_));
        match &mut source {
            Source::JournalWriter(fd) => keep = self.writer_ready(fd, events),
            Source::Console => {
                for console in self.log.consoles() {
                    console.write();
                }
            }
            Source::Signals(fd) => {
                for signal in sys::read_signals(fd) {
                    self.signalled(signal);
                }
            }
            Source::Notify(fd) => {
                for _ in 0..NOTIFICATIONS {
                    if self.read_notification(fd).is_none() {
                        break;
                    }
                }
            }
            Source::Complaints(fd) => self.read_complaints(fd),
            Source::Generators(output) => {
                keep = self.hear_generators();
                if !keep {
                    self.epoll.remove(output);
                }
            }
            Source::Syslog(fd) | Source::Native(fd) => {
                let Init {
                    log,
                    children,
                    manager,
                    ..
                } = self;
                let lookup = |pid, unit: Option<&str>| describe(children, manager, pid, unit);
                // Yield after 64 records or a quarter MiB, whichever
                // comes first. Always finish the current record.
                let mut bytes = 0;
                for _ in 0..64 {
                    let read = match token == log.native_token {
                        true => log.read_native(manager, fd, &lookup),
                        false => log.read_syslog(manager, fd, &lookup),
                    };
                    let Some(length) = read else { break };
                    bytes += length;
                    if bytes >= 256 << 10 || log.is_full() {
                        break;
                    }
                }
            }
            Source::Prefetch(file) => {
                use std::io::Read;
                let mut message = String::new();
                let _ = file.read_to_string(&mut message);
                if !message.is_empty() {
                    self.say(None, 6, message);
                }
                keep = false;
            }
            Source::FileCall(report) => keep = report.read(),
            Source::Kernel(file) => {
                let mut left = 64;
                while left > 0 && !self.log.is_full() && self.log.read_kernel(&self.manager, file) {
                    left -= 1;
                }
            }
            Source::Streams(fd) => {
                if let Some(socket) = self.accept(token, fd) {
                    let _ = sys::set_option(&socket, libc::SOL_SOCKET, libc::SO_PASSCRED, 1);
                    let place =
                        |sender: Sender| Some((sender, self.stream_places.take(sender.uid)?));
                    if let Some((sender, place)) = sys::peer(&socket).ok().and_then(place) {
                        let stream = Stream::connected(socket, sender, place);
                        self.add_or_say(Source::Stream(Box::new(stream)));
                    }
                }
            }
            Source::Stream(stream) => {
                let (children, manager) = (&self.children, &self.manager);
                let lookup = |pid, unit: Option<&str>| describe(children, manager, pid, unit);
                keep = stream.read(&mut self.log, manager, &lookup);
                // A child may still hold the same open file. Closing our
                // descriptor alone can leave the hangup ready forever.
                if !keep {
                    self.epoll.remove(&stream.socket);
                }
            }
            Source::BusListener(fd) => self.accept_bus(token, fd),
            Source::BusPeer(_) => {
                self.sources.insert(token, source);
                return self.serve_bus(token, events);
            }
            Source::VarlinkListener(fd) => self.accept_varlink(token, fd),
            Source::VarlinkPeer(_) => {
                self.sources.insert(token, source);
                return self.serve_varlink(token, events);
            }
            Source::Control(fd) | Source::JournalListener(fd) => {
                for _ in 0..ACCEPTS {
                    let Some(socket) = self.accept(token, fd) else {
                        break;
                    };
                    if let Some(mut client) = Client::new(socket, &self.client_places) {
                        client.journal_link = journal_link;
                        self.add_or_say(Source::Client(Box::new(client)));
                    }
                }
            }
            Source::Client(client) => {
                let has = |event: i32| events & event as u32 != 0;
                keep = match has(libc::EPOLLIN) {
                    true => self.read_client(token, client),
                    false => !has(libc::EPOLLERR | libc::EPOLLHUP),
                };
                keep = keep && self.write_client(token, client);
            }
            Source::Socket(unit) => {
                // The manager stops the watch or accepts the connection.
                let unit = *unit;
                self.sources.insert(token, source);
                return self.events.push_back(Event::Ready { unit });
            }
            Source::Executed { unit, pid, pipe } => {
                keep = false;
                let failed = sys::receive_byte(pipe);
                if !failed {
                    let (unit, pid) = (*unit, *pid);
                    self.events.push_back(Event::Executed { unit, pid });
                }
            }
            Source::Main { unit, pid, process } => {
                keep = false;
                self.main_ended(*unit, *pid, process);
            }
            Source::Group(unit) => {
                let unit = *unit;
                // The last process may have ended just now.
                self.reap();
                if let Some(name) = self.manager.known_name(unit) {
                    if self.cgroups.has_starved(name) {
                        self.events.push_back(Event::Starved { unit });
                    }
                    if self.cgroups.is_empty(name) {
                        if let Some(processes) = self.cgroups.killed_by_oomd(name) {
                            self.events
                                .push_back(Event::KilledByOomd { unit, processes });
                        }
                        self.log.attribution.stopped(name);
                        self.events.push_back(Event::Empty { unit });
                    }
                }
            }
            Source::Freezer {
                unit,
                events,
                frozen,
            } => {
                if cgroups::settled(events, *frozen) {
                    keep = false;
                    self.freezing.retain(|_, waiting| *waiting != token);
                    let (unit, frozen) = (*unit, *frozen);
                    self.events.push_back(Event::Froze {
                        unit,
                        frozen,
                        result: Ok(()),
                    });
                }
            }
            Source::Leftover(unit, name) => {
                self.reap();
                if self.clear_leftover(name) {
                    self.groups.remove(name);
                    self.events.push_back(Event::Released { unit: *unit });
                    keep = false;
                }
            }
            Source::Paths(unit, paths) => {
                let changed = paths.read();
                self.events.push_back(Event::PathChanged {
                    unit: *unit,
                    holds: paths.holds(),
                    changed,
                });
            }
            Source::Automount(unit, pipe) => keep = self.read_automount(*unit, pipe, events),
            Source::Udev(paths) => {
                if let Some(event) = self.devices.changed(paths) {
                    self.events.push_back(event);
                }
            }
            Source::Zone(paths) => {
                // The link can point elsewhere without a change to any zone.
                paths.read();
                self.events.push_back(Event::Zone);
            }
            Source::Clock(watch) => {
                if sys::clock_was_set(watch) {
                    self.events.push_back(Event::ClockSet);
                }
            }
            Source::Mounts(_) => self.read_mounts(),
            Source::Swaps(_) => self.read_swaps(),
        }
        if keep {
            if self.hold(token, &source) {
                self.last_heard = token;
            }
            self.sources.insert(token, source);
        } else if let Source::FileCall(report) = source {
            self.file_call_done(*report);
        }
    }

    fn read_mounts(&mut self) {
        let read = |text: &mut Vec<u8>| File::open("/proc/self/mountinfo")?.read_to_end(text);
        if let Ok(changes) = self.mounts.update(read) {
            self.events.push_back(Event::Mounts(changes));
        }
    }

    fn read_swaps(&mut self) {
        let Ok(mut areas) = swaps() else {
            return;
        };
        if !areas.is_empty() {
            // The kernel prints the resolved device, while fstab may name
            // a link under /dev/disk. Keep a single unit for the area.
            for name in self.manager.loader().known() {
                if name.kind() != Kind::Swap {
                    continue;
                }
                let Some(path) = name.path() else { continue };
                let Ok(real) = fs::canonicalize(&path) else {
                    continue;
                };
                if let Some(found) = areas
                    .iter_mut()
                    .find(|found| Path::new(&found.area) == real)
                {
                    found.path = path;
                }
            }
        }
        self.events.push_back(Event::Swaps(areas));
    }

    fn add_or_say(&mut self, source: Source) -> Option<u64> {
        match self.add(source) {
            Ok(token) => Some(token),
            Err(error) => {
                let text = format!("cannot watch a descriptor: {error}");
                self.say(None, 3, text);
                None
            }
        }
    }

    fn signalled(&mut self, signal: i32) {
        let (unit, mode) = match signal {
            libc::SIGCHLD => return self.reap(),
            libc::SIGHUP => {
                self.reload();
                return;
            }
            // From the kernel for the keys, and from who runs a container.
            libc::SIGINT => {
                if let Some(action) = self.ctrl_alt_del.press(sys::clock().monotonic) {
                    self.say(None, 4, "Ctrl-Alt-Del again and again, ending the system");
                    self.perform(Action::System(action), None);
                    return;
                }
                (ctrl_alt_del::TARGET, JobMode::ReplaceIrreversibly)
            }
            libc::SIGTERM => return,
            signal if signal == libc::SIGPWR => ("sigpwr.target", JobMode::Replace),
            signal if signal == libc::SIGRTMIN() + 3 => {
                ("halt.target", JobMode::ReplaceIrreversibly)
            }
            signal if signal == libc::SIGRTMIN() + 4 => {
                ("poweroff.target", JobMode::ReplaceIrreversibly)
            }
            signal if signal == libc::SIGRTMIN() + 6 => {
                ("kexec.target", JobMode::ReplaceIrreversibly)
            }
            _ => ("reboot.target", JobMode::ReplaceIrreversibly),
        };
        self.start_unit(unit, mode);
    }

    fn start_unit(&mut self, unit: &str, mode: JobMode) {
        self.events.push_back(Event::Request {
            client: None,
            request: Request::Start,
            units: vec![Name::new(unit)],
            mode,
        });
    }

    fn read_settings(&mut self) {
        let barriers = setup::barriers().unwrap_or_else(|error| {
            if !self.warned_settings {
                self.say(None, 4, format!("{error}. Using systemd barriers"));
                self.warned_settings = true;
            }
            unit::defaults::Barriers::Systemd
        });
        self.manager.set_barriers(barriers);
    }

    /// Takes in the children that have ended, after what they said before.
    fn reap(&mut self) {
        let mut ended = Vec::new();
        let mut generated = None;
        self.unreaped = true;
        for _ in 0..EXITS {
            let Some((pid, exit)) = sys::reap() else {
                self.unreaped = false;
                break;
            };
            if self.writer_reaped(pid, exit) {
                continue;
            }
            if self.is_generators_helper(pid) {
                generated = Some(exit == Exit::SUCCESS);
                continue;
            }
            // Without a unit it is an orphan, and the group of its unit
            // tells when it was the last.
            let unit = self.children.get(&pid).copied();
            if let Some(unit) = unit.or_else(|| self.led_by(pid)) {
                ended.push((pid, unit, exit));
            } else {
                self.log.attribution.forget(pid);
            }
        }
        if let Some(ran) = generated {
            self.finish_generators(ran);
        }
        if ended.is_empty() {
            return;
        }
        for (pid, ..) in &ended {
            self.hear(*pid);
        }
        self.hear_notifications();
        for (pid, unit, exit) in ended {
            // Until its last output was read, that came from this process.
            self.log.attribution.forget(pid);
            self.children.remove(&pid);
            // It may outlive its unit.
            let name = self.manager.known_name(unit);
            if let Some(id) = self.utmp.remove(&pid) {
                if let Err(error) = utmp::dead(id, pid, exit) {
                    self.log.say(
                        &self.manager,
                        name,
                        4,
                        format!("cannot update utmp: {error}"),
                    );
                }
            }
            let killed = matches!(
                exit,
                Exit::Signal {
                    signal: SIGKILL,
                    ..
                }
            );
            let starved = killed && name.is_some_and(|name| self.cgroups.has_starved(name));
            let by_oomd = name
                .filter(|_| killed)
                .and_then(|name| self.cgroups.killed_by_oomd(name));
            if let Some(processes) = by_oomd {
                self.events
                    .push_back(Event::KilledByOomd { unit, processes });
            }
            self.events.push_back(Event::Exited {
                unit,
                pid,
                exit,
                starved,
            });
        }
    }

    /// Takes in the notifications that are there by now. Those that others
    /// go on sending meanwhile wait for their turn. How many the socket holds
    /// is up to the kernel, so the time at which each came tells them apart.
    fn hear_notifications(&mut self) {
        let now = sys::clock().realtime;
        let notify = |(token, source): (&u64, &Source)| {
            matches!(source, Source::Notify(_)).then_some(*token)
        };
        let Some(token) = self.sources.iter().find_map(notify) else {
            return;
        };
        let Some(source) = self.sources.remove(&token) else {
            return;
        };
        if let Source::Notify(fd) = &source {
            for _ in 0..EARLIER_NOTIFICATIONS {
                match self.read_notification(fd) {
                    Some(SourceTime::Socket(time)) if time > now => break,
                    Some(_) => {}
                    None => break,
                }
            }
        }
        self.sources.insert(token, source);
    }

    /// Reads what a process that has ended left behind: that it ran its
    /// program and its output.
    fn hear(&mut self, pid: Pid) {
        let of_process = |source: &Source| match source {
            Source::Executed { pid: child, .. } => *child == pid,
            Source::Stream(stream) => stream.pid == Some(pid),
            Source::Complaints(_) => true,
            _ => false,
        };
        let mut tokens: Vec<u64> = self
            .sources
            .iter()
            .filter(|(_, source)| of_process(source))
            .map(|(token, _)| *token)
            .collect();
        tokens.sort_unstable();
        for token in tokens {
            self.ready(token, libc::EPOLLIN as u32);
        }
    }

    fn read_complaints(&mut self, fd: &OwnedFd) {
        let mut buffer = [0; 4096];
        while let Ok(message) = sys::receive(fd, &mut buffer) {
            let text = String::from_utf8_lossy(&buffer[..message.length]).into_owned();
            if let Some((unit, problem)) = text.split_once('\n') {
                let unit = Name::parse(unit);
                match (child::without(problem), &unit) {
                    (Some((kind, error)), Some(unit)) => self.without(unit, kind, &error),
                    _ => self.say(unit.as_ref(), 3, format!("cannot {problem}")),
                }
            }
        }
    }

    /// Takes one message of `sd_notify(3)`. Returns when it came, if there
    /// was one.
    fn read_notification(&mut self, fd: &OwnedFd) -> Option<SourceTime> {
        let mut buffer = [0; 4096];
        let message = sys::receive(fd, &mut buffer).ok()?;
        let time = message.source;
        let text = String::from_utf8_lossy(&buffer[..message.length]).into_owned();
        let Some(sender) = message.sender else {
            return Some(time);
        };
        let pid = sender.pid;
        let name = unit_behind(&self.children, &self.manager, pid);
        let unit = name.as_ref().and_then(|name| self.manager.find(name));
        let (Some(unit), Some(name)) = (unit, name) else {
            return Some(time);
        };
        let mut descriptors = message.descriptors;
        let mut message = Notification::parse(&text);
        match mains::named(&message, &mut descriptors, &name, sender.uid) {
            Ok(pid) => message.main_pid = pid,
            Err(problem) => {
                message.main_pid = None;
                message.problem = Some(problem);
            }
        }
        if !descriptors.is_empty() {
            self.last_passed += 1;
            self.passed.insert(self.last_passed, descriptors);
            message.passed = Some(self.last_passed);
        }
        self.events
            .push_back(Event::Notified { unit, pid, message });
        Some(time)
    }

    /// Keeps the descriptors of a message with `FDSTORE=1`, or drops those
    /// that `FDSTOREREMOVE=1` names, if its sender has a say in the unit.
    /// `sd_notify_barrier` waits for its descriptor to close, which it does
    /// here, once all before it is taken in.
    fn store(&mut self, unit: UnitId, pid: Pid, message: &Notification) {
        let passed = message.passed.and_then(|id| self.passed.remove(&id));
        let Some(wanted) = &message.store else {
            return;
        };
        if !self.manager.takes_notifications(unit, pid) {
            return;
        }
        let name = self.manager.name_of(unit);
        let (label, descriptors) = match wanted {
            Store::Remove(label) => {
                if let Some(stored) = self.stored.get_mut(name) {
                    stored.retain(|(_, held)| held != label);
                }
                return;
            }
            Store::Keep(label) => (label, passed.unwrap_or_default()),
        };
        if !descriptors.is_empty() {
            let most = match &self.manager.config(unit).body {
                unit::config::Body::Service(service) => service.fd_store_max as usize,
                _ => 0,
            };
            let stored = self.stored.entry(name.clone()).or_default();
            for descriptor in descriptors {
                let is_known = |(held, _): &(OwnedFd, String)| sys::is_same_file(held, &descriptor);
                if stored.len() < most && !stored.iter().any(is_known) {
                    stored.push((descriptor, label.clone()));
                }
            }
        }
    }

    // The tools.

    fn clients(&mut self) -> impl Iterator<Item = (u64, &mut Client)> {
        self.sources
            .iter_mut()
            .filter_map(|(token, source)| match source {
                Source::Client(client) => Some((*token, &mut **client)),
                _ => None,
            })
    }

    /// Reads a client's request and begins to answer it. Returns whether the
    /// client is still there.
    fn read_client(&mut self, token: u64, client: &mut Client) -> bool {
        match client.read() {
            Ok(Some(arguments)) => self.serve(token, client, &arguments),
            Ok(None) => {}
            Err(()) => return false,
        }
        true
    }

    fn serve(&mut self, token: u64, client: &mut Client, arguments: &[String]) {
        let (tool, arguments) = match arguments {
            [tool, arguments @ ..] => (tool.as_str(), arguments),
            [] => ("", arguments),
        };
        if tool == "journalctl" {
            if matches!(arguments, [flag] if flag == "--writer-state") {
                let reply = match &self.log.writer {
                    Some(writer) if client.is_root => Reply {
                        out: writer.status(self.log.journal.bytes()),
                        ..Reply::default()
                    },
                    Some(_) => Reply::refused("Access denied"),
                    None => Reply::refused("journal writer disabled"),
                };
                return client.answer(&reply);
            }
            if let Some(writer) = self.log.writer.as_mut().filter(|w| w.enabled) {
                use journal::handoff::Operation::*;
                if let [arg] = arguments {
                    let request = match arg.as_str() {
                        "--sync" if !client.is_root => Some(Publish),
                        "--sync" => Some(Sync),
                        "--offline" if client.journal_link => Some(Sync),
                        "--publish" if client.journal_link => Some(Publish),
                        "--flush" => Some(Flush),
                        "--rotate" => Some(Rotate),
                        "--relinquish-var" | "--smart-relinquish-var" => Some(Relinquish),
                        _ => None,
                    };
                    if let Some(op) = request {
                        return writer.request(token, client, op);
                    }
                }
            }
            let now = sys::clock().realtime;
            match Reading::parse(arguments, &self.host.boot_id, now, self.manager.zones()) {
                Err(problem) => {
                    let failed = self.log.writer.as_ref().is_some_and(|w| w.failed);
                    client.answer(&Reply::refused(refusal(&problem, failed)));
                }
                Ok(None) if self.log.writer.as_ref().is_some_and(|w| w.enabled) => {
                    client.answer(&Reply::refused("Invalid parameter"))
                }
                Ok(None) => client.answer(&Reply::default()),
                Ok(Some(_)) if !client.can_read_journal() => {
                    client.answer(&Reply::refused("Access denied: the journal requires root or membership in systemd-journal."));
                }
                Ok(Some(reading)) => {
                    let next = reading.start(&self.log.journal);
                    client.state = State::Reading {
                        reading,
                        next,
                        last: None,
                    };
                }
            }
            return;
        }
        let call = match systemctl::parse(arguments, crate::tools::kexec::is_loaded()) {
            Ok(call) => call,
            Err(problem) => return client.answer(&Reply::refused(problem)),
        };
        if call.changes_state() && !client.is_root {
            return client.answer(&Reply::refused("Access denied: only root may do this."));
        }
        let call = match call {
            Call::Matching(matching) => matching.expand(&self.manager),
            call => Some(call),
        };
        // A pattern that no unit matches asks for nothing.
        let Some(call) = call else {
            return client.answer(&Reply::default());
        };
        match call {
            // Expanded above.
            Call::Matching(_) => client.answer(&Reply::default()),
            Call::Query(query) => {
                if let Some(showing) = query.showing(&self.manager) {
                    client.state = State::Showing(Box::new(showing), Headroom::default());
                    return;
                }
                let reply = query.answer(
                    &mut self.manager,
                    &Machine {
                        client,
                        stored: &self.stored,
                        owners: &self.owners,
                        cgroups: &self.cgroups,
                        log: &self.log,
                        headroom: &RefCell::default(),
                    },
                );
                client.answer(&reply);
                // What it loaded to look at goes again.
                self.events.push_back(Event::Tick);
            }
            Call::Jobs {
                request,
                units,
                mode,
                wait,
                quiet,
            } => {
                client.state = State::Waiting {
                    problems: Vec::new(),
                    results: Vec::new(),
                    wait,
                    quiet,
                };
                self.events.push_back(Event::Request {
                    client: Some(token),
                    request,
                    units,
                    mode,
                });
            }
            Call::ResetFailed(units) => {
                self.events.push_back(Event::ResetFailed(units));
                self.catch_up();
                client.answer(&Reply::default());
            }
            Call::Environment { unset, items } => {
                let items: Vec<_> = items.iter().map(String::as_str).collect();
                let result = if unset {
                    self.manager.modify_environment(&items, &[])
                } else {
                    self.manager.modify_environment(&[], &items)
                };
                match result {
                    Ok(()) => client.answer(&Reply::default()),
                    Err((_, problem)) => client.answer(&Reply::refused(problem)),
                }
            }
            Call::DaemonReload => {
                if self.reload() {
                    self.catch_up();
                    client.answer(&Reply::default());
                } else {
                    client.state = State::Reloading;
                    self.await_reload(generators::Asker::Control(token));
                }
            }
            Call::System(action) => {
                self.end = Some(action);
                client.answer(&Reply::default());
            }
        }
    }

    /// Writes what there is for a client. Returns whether it stays.
    fn write_client(&mut self, token: u64, client: &mut Client) -> bool {
        // One unit for each time around the loop.
        if !client.is_blocked() {
            self.show_next(client);
        }
        let shows = matches!(client.state, State::Showing(..));
        match client.write(&self.log) {
            Ok(more) => {
                let more = more || shows;
                let out = if more { libc::EPOLLOUT } else { 0 };
                let events = libc::EPOLLIN | out;
                self.epoll.modify(&client.socket, events, token).is_ok()
            }
            Err(()) => false,
        }
    }

    /// Gives those who follow the journal what is new in it.
    fn serve_readers(&mut self) {
        let end = self.log.journal.range().end;
        let behind: Vec<u64> = self
            .clients()
            .filter(|(_, client)| match client.state {
                State::Reading { next, .. } => next < end && !client.is_blocked(),
                _ => false,
            })
            .map(|(token, _)| token)
            .collect();
        for token in behind {
            self.write_again(token);
        }
    }

    /// Makes the next part of an answer to `systemctl show`.
    fn show_next(&mut self, client: &mut Client) {
        let State::Showing(showing, headroom) = &mut client.state else {
            return;
        };
        let mut showing = std::mem::take(showing);
        let headroom = RefCell::new(std::mem::take(headroom));
        let machine = Machine {
            client,
            stored: &self.stored,
            owners: &self.owners,
            cgroups: &self.cgroups,
            log: &self.log,
            headroom: &headroom,
        };
        if let Some(text) = showing.next(&mut self.manager, &machine) {
            client.show(&text);
        }
        if showing.is_over() {
            client.answer(&showing.reply);
            // What it loaded to look at goes again.
            self.events.push_back(Event::Tick);
        } else {
            client.state = State::Showing(showing, headroom.into_inner());
        }
    }

    fn write_again(&mut self, token: u64) {
        if let Some(Source::Client(mut client)) = self.sources.remove(&token) {
            if self.write_client(token, &mut client) {
                self.sources.insert(token, Source::Client(client));
            }
        }
    }

    /// Tells a client about its jobs: what cannot be done, and what has
    /// ended.
    fn tell(
        &mut self,
        token: u64,
        news: impl FnOnce(&mut Vec<String>, &mut Vec<(Name, unit::manager::JobResult)>),
    ) {
        let over = !self.manager.is_waiting(token);
        let Some(Source::Client(client)) = self.sources.get_mut(&token) else {
            return;
        };
        if let State::Waiting {
            problems, results, ..
        } = &mut client.state
        {
            news(problems, results);
            if over {
                client.finish();
                self.write_again(token);
            }
        }
    }
}

/// The unit a process belongs to: that of its group, or the one that started
/// it if the group is gone.
fn unit_behind(children: &HashMap<Pid, UnitId>, manager: &Units, pid: Pid) -> Option<Name> {
    unit_in(children, manager, pid, cgroups::path_of(pid).as_deref())
}

fn unit_in(
    children: &HashMap<Pid, UnitId>,
    manager: &Units,
    pid: Pid,
    group: Option<&str>,
) -> Option<Name> {
    let known = || manager.known_name(*children.get(&pid)?).cloned();
    let owned = || manager.known_name(manager.owner(pid)?).cloned();
    group
        .and_then(cgroups::unit_in)
        .or_else(known)
        .or_else(owned)
}

/// What the journal says of a process: its unit, its program, its group and
/// what it has of the unit, or of `known` if the process is gone: the
/// invocation and the fields that the unit adds.
fn describe(
    children: &HashMap<Pid, UnitId>,
    manager: &Units,
    pid: Pid,
    known: Option<&str>,
) -> (Option<Name>, Process) {
    let mut process = processes::describe(pid);
    let group = cgroups::path_of(pid);
    if let Some(group) = group.as_deref().filter(|path| *path != "/") {
        process.set_group(group);
    }
    let unit = unit_in(children, manager, pid, group.as_deref());
    let name = unit.clone().or_else(|| known.and_then(Name::parse));
    if let Some(id) = name.and_then(|name| manager.find(&name)) {
        // The user's own manager gives its units their invocations.
        if !process.has_user_unit() {
            process.set_invocation(manager.invocation(id));
        }
        process.set_extra(manager.log_fields(id));
    }
    (unit, process)
}

/// What `systemctl` shows beyond what the manager knows.
struct Machine<'a> {
    client: &'a Client,
    stored: &'a HashMap<Name, Vec<(OwnedFd, String)>>,
    owners: &'a Owners,
    cgroups: &'a Cgroups,
    log: &'a Log,
    /// Kept for as long as the request that the answer is to.
    headroom: &'a RefCell<Headroom>,
}

impl systemctl::System for Machine<'_> {
    fn usage(&self, unit: &Name) -> Usage {
        self.cgroups.usage(unit, &mut self.headroom.borrow_mut())
    }

    fn processes(&self, unit: &Name) -> Vec<(Pid, String)> {
        let pids = self.cgroups.processes(unit).into_iter();
        pids.filter_map(|pid| Some((pid, command_line(pid)?)))
            .collect()
    }

    fn program(&self, pid: Pid) -> Option<String> {
        program(pid)
    }

    fn stored(&self, unit: &Name) -> usize {
        self.stored.get(unit).map_or(0, Vec::len)
    }

    fn owner(&self, unit: &Name) -> [Option<u32>; 2] {
        owner_of(self.owners, unit)
    }

    fn journal(&self) -> Option<&Journal> {
        self.client.can_read_journal().then_some(&self.log.journal)
    }

    fn identity(&self) -> &Identity {
        &self.log.identity
    }

    fn unit_of(&self, pid: Pid) -> Option<Name> {
        cgroups::unit_of(pid)
    }
}

/// The first field of /proc/swaps uses the same octal escapes as mountinfo.
fn swaps() -> io::Result<Vec<SwapArea>> {
    let table = fs::read_to_string("/proc/swaps")?;
    Ok(table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let area = mount_table::unescape(fields.next()?);
            Some(SwapArea {
                path: area.clone(),
                area,
                priority: fields.nth(3)?.parse().ok()?,
            })
        })
        .collect())
}
