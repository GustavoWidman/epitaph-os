//! The execution environment of a unit's processes: the settings
//! `systemd.exec(5)` describes.

use super::sandbox::Sandbox;
use super::{asks_nothing, flag, list, number, span, Outcome, Scope};
use crate::value::{self, Usec, INFINITY, SEC};
use crate::{journal, seccomp, words};

/// A command line of `ExecStart=` and its siblings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    /// The path of the program, or a bare name to look up.
    pub program: String,
    /// A validated replacement for this exact wrapper invocation.
    pub script: Option<std::rc::Rc<super::program::Program>>,
    /// A wrapper that needs a fresh process image after confinement.
    pub standalone: Option<std::rc::Rc<super::program::Program>>,
    /// Every argument, `argv[0]` first, with variables not yet expanded.
    pub arguments: Vec<String>,
    /// `-`: a failure counts as success.
    pub ignore_failure: bool,
    /// `:`: variables are not expanded.
    pub literal: bool,
    /// `|`: the words are a script that a shell runs.
    pub shell: bool,
    pub privileges: Privileges,
}

impl Command {
    /// What a `|` command runs: the shell, with the words as its script.
    pub fn through_shell(mut self) -> Command {
        if let [_, words @ ..] = self.arguments.as_slice() {
            if !words.is_empty() {
                let script = words.join(" ");
                self.arguments.truncate(1);
                self.arguments.extend(["-c".to_string(), script]);
            }
        }
        self
    }
}

/// Look up a bare command name as the NixOS systemd package does.
/// An explicit ExecSearchPath replaces the compiled-in default.
pub fn find_command(
    name: &str,
    search: &[String],
    package: &str,
    available: impl Fn(&str) -> bool,
) -> Option<String> {
    if search.is_empty() {
        let path = format!("{package}/bin/{name}");
        return available(&path).then_some(path);
    }
    search
        .iter()
        .filter(|dir| dir.starts_with('/'))
        .map(|dir| format!("{dir}/{name}"))
        .find(|path| available(path))
}

/// How many entries a unit's processes may add to the log in how long.
/// Nothing is refused if either is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRate {
    pub interval: Usec,
    pub burst: u32,
}

impl Default for LogRate {
    fn default() -> LogRate {
        LogRate {
            interval: 30 * SEC,
            burst: 10_000,
        }
    }
}

/// How much of the unit's confinement a command runs under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privileges {
    Unit,
    /// `!`: without taking on the unit's user and groups.
    NoUser,
    /// `+`: without any of it.
    Full,
}

/// Adds the command lines of `value` to `commands`; an empty value drops
/// those before it.
pub(super) fn commands(
    commands: &mut Vec<Command>,
    value: &str,
    scope: &Scope<'_>,
) -> Result<Outcome, String> {
    if value.is_empty() {
        commands.clear();
        return Ok(Outcome::Applied);
    }
    let mut words = words::Words::new(value);
    let mut line: Vec<String> = Vec::new();
    let mut added = Vec::new();
    loop {
        let word = words.next_of_command().map_err(|error| error.to_string())?;
        match word {
            Some(word) if word.text != ";" || !word.bare => {
                line.push(scope.expand(&word.text)?);
            }
            separator => {
                if !line.is_empty() {
                    added.push(command(std::mem::take(&mut line))?);
                }
                if separator.is_none() {
                    break;
                }
            }
        }
    }
    commands.extend(added);
    Ok(Outcome::Applied)
}

fn command(mut line: Vec<String>) -> Result<Command, String> {
    let first = line.remove(0);
    let mut command = Command {
        program: String::new(),
        script: None,
        standalone: None,
        arguments: Vec::new(),
        ignore_failure: false,
        literal: false,
        shell: false,
        privileges: Privileges::Unit,
    };
    let mut named = false;
    let mut path = first.as_str();
    while let Some(prefix) = path.chars().next().filter(|c| "-@:+!|".contains(*c)) {
        match prefix {
            '-' => command.ignore_failure = true,
            '@' => named = true,
            ':' => command.literal = true,
            '+' => command.privileges = Privileges::Full,
            '|' => command.shell = true,
            _ => command.privileges = Privileges::NoUser,
        }
        path = &path[1..];
    }
    if command.shell {
        // `@` asks for a login shell. The words stay apart until it runs.
        let shell = if named { "-sh" } else { "sh" };
        command.program = "/bin/sh".to_string();
        command.arguments = vec![shell.to_string()];
        let first = Some(path.to_string()).filter(|word| !word.is_empty());
        command.arguments.extend(first.into_iter().chain(line));
        return Ok(command);
    }
    let valid = path.starts_with('/') || !path.contains('/');
    if path.is_empty() || !valid {
        return Err(format!(
            "neither a program's name nor an absolute path: {first}"
        ));
    }
    command.program = path.to_string();
    if named {
        if line.is_empty() {
            return Err("@ needs a second word, the name to run as".to_string());
        }
    } else {
        line.insert(0, path.to_string());
    }
    command.arguments = line;
    Ok(command)
}

/// Where a standard stream goes or comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stream {
    /// For output, where the stream before it goes: standard error follows
    /// standard output, and output an input that is a terminal or a socket.
    Inherit,
    Null,
    Journal,
    /// The journal and the kernel log.
    Kmsg,
    Console,
    Tty,
    Socket,
    /// A descriptor of a socket unit, by name.
    Named(String),
    File(String),
    Append(String),
    Truncate(String),
    Data,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryKind {
    Runtime,
    State,
    Cache,
    Logs,
    Configuration,
}

impl DirectoryKind {
    pub const ALL: [DirectoryKind; 5] = [
        DirectoryKind::Runtime,
        DirectoryKind::State,
        DirectoryKind::Cache,
        DirectoryKind::Logs,
        DirectoryKind::Configuration,
    ];

    pub fn root(self) -> &'static str {
        match self {
            DirectoryKind::Runtime => "/run",
            DirectoryKind::State => "/var/lib",
            DirectoryKind::Cache => "/var/cache",
            DirectoryKind::Logs => "/var/log",
            DirectoryKind::Configuration => "/etc",
        }
    }

    pub fn variable(self) -> &'static str {
        match self {
            DirectoryKind::Runtime => "RUNTIME_DIRECTORY",
            DirectoryKind::State => "STATE_DIRECTORY",
            DirectoryKind::Cache => "CACHE_DIRECTORY",
            DirectoryKind::Logs => "LOGS_DIRECTORY",
            DirectoryKind::Configuration => "CONFIGURATION_DIRECTORY",
        }
    }

    /// The status a service exits with when its directory cannot be made.
    pub fn exit_status(self) -> i32 {
        match self {
            DirectoryKind::Runtime => 233,
            DirectoryKind::State => 238,
            DirectoryKind::Cache => 239,
            DirectoryKind::Logs => 240,
            DirectoryKind::Configuration => 241,
        }
    }
}

/// An entry of `StateDirectory=` and its siblings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    /// Below the root of its kind.
    pub path: String,
    /// Links to it, below the same root.
    pub links: Vec<String>,
    pub read_only: bool,
    /// Another entry of the list holds it.
    pub nested: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directories {
    pub list: Vec<Directory>,
    pub mode: u32,
}

impl Directories {
    /// Puts every directory behind those that hold it.
    pub(super) fn settle(&mut self) {
        self.list
            .sort_by(|a, b| a.path.split('/').cmp(b.path.split('/')));
        for at in 1..self.list.len() {
            let (before, rest) = self.list.split_at_mut(at);
            let path = &rest[0].path;
            rest[0].nested = before.iter().any(|holder| {
                path.strip_prefix(&holder.path)
                    .is_some_and(|rest| rest.starts_with('/'))
            });
        }
    }
}

impl Default for Directories {
    fn default() -> Self {
        Directories {
            list: Vec::new(),
            mode: 0o755,
        }
    }
}

/// `RuntimeDirectoryPreserve=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Preserve {
    #[default]
    No,
    Yes,
    Restart,
}

impl Preserve {
    pub(super) fn parse(value: &str) -> Result<Self, String> {
        Ok(match value {
            "restart" => Preserve::Restart,
            _ if flag(value)? => Preserve::Yes,
            _ => Preserve::No,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Preserve::No => "no",
            Preserve::Yes => "yes",
            Preserve::Restart => "restart",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credential {
    /// An absolute file, directory or socket path, or a name in the credential stores.
    Load {
        id: String,
        path: String,
    },
    Set {
        id: String,
        value: Vec<u8>,
    },
}

/// The resource limits by their `Limit*=` names, in the order of
/// `RLIMIT_*`, which is the same on every architecture Epitaph runs on.
pub const LIMITS: [&str; 16] = [
    "CPU",
    "FSIZE",
    "DATA",
    "STACK",
    "CORE",
    "RSS",
    "NPROC",
    "NOFILE",
    "MEMLOCK",
    "AS",
    "LOCKS",
    "SIGPENDING",
    "MSGQUEUE",
    "NICE",
    "RTPRIO",
    "RTTIME",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    /// `RLIMIT_*`.
    pub resource: u32,
    pub soft: u64,
    pub hard: u64,
}

/// The soft and the hard value of `Limit*=` for `resource`.
pub(crate) fn resource_limit(resource: usize, value: &str) -> Result<(u64, u64), String> {
    let one = |text: &str| match LIMITS[resource] {
        "CPU" => value::span(text).map(|span| match span {
            INFINITY => INFINITY,
            span => span.div_ceil(SEC),
        }),
        "RTTIME" => value::span(text),
        // `Nice` as a niceness, +5 or -5, stands for 20 minus it.
        "NICE" if text.starts_with(['+', '-']) => text
            .parse::<i64>()
            .ok()
            .and_then(|nice| u64::try_from(20 - nice).ok()),
        _ => value::size(text),
    };
    let (soft, hard) = value.split_once(':').unwrap_or((value, value));
    let soft = one(soft).ok_or("not a resource limit")?;
    let hard = one(hard).ok_or("not a resource limit")?;
    if soft > hard {
        return Err("the soft limit is above the hard one".to_string());
    }
    Ok((soft, hard))
}

const CAPABILITIES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// Every capability, as a set with one bit each.
pub const ALL_CAPABILITIES: u64 = (1 << CAPABILITIES.len()) - 1;

/// The names of the capabilities in `set`, as in `capabilities(7)`.
pub fn capability_names(set: u64) -> impl Iterator<Item = &'static str> {
    let names = CAPABILITIES.iter().enumerate();
    names.filter_map(move |(bit, name)| (set & 1 << bit != 0).then_some(*name))
}

/// The number of a capability named as in `capabilities(7)`.
pub fn capability(name: &str) -> Option<u32> {
    CAPABILITIES
        .iter()
        .position(|known| known.eq_ignore_ascii_case(name))
        .map(|number| number as u32)
}

/// Applies one `CapabilityBoundingSet=` or `AmbientCapabilities=` to `set`,
/// which is `None` until one did. The first assignment makes the set, with
/// `~` every capability but the named, later ones add to it or take away,
/// and an empty one leaves nothing.
fn capabilities(set: Option<u64>, value: &str) -> Result<u64, String> {
    let (invert, names) = match value.strip_prefix('~') {
        Some(names) => (true, names),
        None => (false, value),
    };
    let mut bits = 0;
    for name in names.split_whitespace() {
        bits |= 1 << capability(name).ok_or(format!("no such capability: {name}"))?;
    }
    Ok(match (set.filter(|_| bits != 0), invert) {
        (None, true) => ALL_CAPABILITIES & !bits,
        (None, false) => bits,
        (Some(set), true) => set & !bits,
        (Some(set), false) => set | bits,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkingDirectory {
    pub path: String,
    /// `-`: start in `/` if it does not exist.
    pub optional: bool,
}

/// `SystemCallFilter=` as written: names and `@groups`, an allow list unless
/// the first assignment starts with `~`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallFilter {
    pub deny_list: bool,
    /// Each entry, whether a later `~` takes it away again, and the error
    /// its calls fail with.
    pub entries: Vec<FilterEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterEntry {
    pub name: String,
    pub inverted: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exec {
    pub working_directory: Option<WorkingDirectory>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub supplementary_groups: Vec<String>,
    pub dynamic_user: bool,
    pub pam_name: Option<String>,
    pub environment: Vec<(String, String)>,
    /// Each file, and whether it may be missing.
    pub environment_files: Vec<(String, bool)>,
    pub pass_environment: Vec<String>,
    /// Names, or `NAME=value` pairs, that the process does not get.
    pub unset_environment: Vec<String>,
    /// Where to look a bare program name up, before the default path.
    pub search_path: Vec<String>,
    pub umask: u32,
    pub limits: Vec<Limit>,
    pub nice: Option<i32>,
    pub oom_score_adjust: Option<i32>,
    /// How long removing its directories may take, once somebody asks for it.
    pub timeout_clean: Usec,
    /// Which memory a core dump has, if the unit says.
    pub coredump_filter: Option<u64>,
    /// The bounding set, if the unit narrows it.
    pub bounding: Option<u64>,
    pub ambient: u64,
    pub no_new_privileges: bool,
    pub call_filter: Option<CallFilter>,
    /// The error filtered calls fail with instead of `SIGSYS`.
    pub call_error: Option<String>,
    /// `SystemCallArchitectures=native`.
    pub native_calls_only: bool,
    pub stdin: Stream,
    pub stdin_data: Vec<u8>,
    pub stdout: Stream,
    pub stderr: Stream,
    pub tty_path: String,
    pub utmp_id: Option<[u8; 4]>,
    pub tty_path_set: bool,
    pub tty_reset: bool,
    pub tty_hangup: bool,
    pub syslog_identifier: Option<String>,
    /// The priority of lines without one of their own.
    pub syslog_level: u8,
    pub syslog_facility: u16,
    pub syslog_prefix: bool,
    pub log_level_max: u8,
    pub log_rate: LogRate,
    /// What each entry of its processes in the journal has besides, as
    /// `NAME=value`.
    pub log_extra_fields: Vec<String>,
    pub directories: [Directories; 5],
    pub runtime_preserve: Preserve,
    pub credentials: Vec<Credential>,
    pub ignore_sigpipe: bool,
    pub slice: Option<String>,
    pub io_class: Option<i32>,
    pub io_priority: i32,
    pub scheduling: Option<Scheduling>,
    /// What the process forks gets neither its policy nor a negative
    /// niceness.
    pub scheduling_reset: bool,
    /// The CPUs it may run on, if not all.
    pub affinity: Vec<u32>,
    /// In nanoseconds.
    pub timer_slack: Option<u64>,
    pub sandbox: Sandbox,
}

/// `CPUSchedulingPolicy=` and `CPUSchedulingPriority=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scheduling {
    /// `SCHED_*`.
    pub policy: u32,
    pub priority: u32,
}

const POLICIES: [(&str, u32); 6] = [
    ("other", 0),
    ("fifo", 1),
    ("rr", 2),
    ("batch", 3),
    ("idle", 5),
    ("ext", 7),
];

impl Scheduling {
    /// Moves the priority into the range of the policy.
    fn settle(&mut self) {
        self.priority = match self.policy {
            1 | 2 => self.priority.clamp(1, 99),
            _ => 0,
        };
    }
}

impl Default for Exec {
    fn default() -> Self {
        Exec {
            working_directory: None,
            user: None,
            group: None,
            supplementary_groups: Vec::new(),
            dynamic_user: false,
            pam_name: None,
            environment: Vec::new(),
            environment_files: Vec::new(),
            pass_environment: Vec::new(),
            unset_environment: Vec::new(),
            search_path: Vec::new(),
            umask: 0o022,
            limits: Vec::new(),
            nice: None,
            oom_score_adjust: None,
            timeout_clean: INFINITY,
            coredump_filter: None,
            bounding: None,
            ambient: 0,
            no_new_privileges: false,
            call_filter: None,
            call_error: None,
            native_calls_only: false,
            stdin: Stream::Null,
            stdin_data: Vec::new(),
            stdout: Stream::Inherit,
            stderr: Stream::Inherit,
            tty_path: "/dev/console".to_string(),
            utmp_id: None,
            tty_path_set: false,
            tty_reset: false,
            tty_hangup: false,
            syslog_identifier: None,
            syslog_level: 6,
            syslog_facility: 3,
            syslog_prefix: true,
            log_level_max: 7,
            log_rate: LogRate::default(),
            log_extra_fields: Vec::new(),
            directories: Default::default(),
            runtime_preserve: Preserve::No,
            credentials: Vec::new(),
            ignore_sigpipe: true,
            slice: None,
            io_class: None,
            io_priority: 4,
            scheduling: None,
            scheduling_reset: false,
            affinity: Vec::new(),
            timer_slack: None,
            sandbox: Sandbox::default(),
        }
    }
}

/// The settings that need something the manager or the system lacks: images,
/// BPF, NUMA or a login record. The service runs without them.
pub const NOT_APPLIED: &[&str] = &[
    "BPFDelegateAttachments",
    "BPFDelegateCommands",
    "BPFDelegateMaps",
    "BPFDelegatePrograms",
    "CacheDirectoryAccounting",
    "CacheDirectoryQuota",
    "ConfigurationDirectoryQuota",
    "ExtensionImagePolicy",
    "LogFilterPatterns",
    "LogsDirectoryAccounting",
    "LogsDirectoryQuota",
    "MemoryKSM",
    "MemoryTHP",
    "MountImagePolicy",
    "NUMAMask",
    "NUMAPolicy",
    "PrivateBPF",
    "RestrictFileSystems",
    "RootHashSignature",
    "RootImageOptions",
    "RootImagePolicy",
    "SetLoginEnvironment",
    "StateDirectoryAccounting",
    "StateDirectoryQuota",
    "SystemCallLog",
    "TTYColumns",
    "TTYRows",
    "TTYVTDisallocate",
    "UtmpMode",
];

/// The settings that change what files or identities a process sees, and need
/// what the manager or the system lacks. Running without them would run a
/// different service, so the unit does not load.
const REFUSED: &[&str] = &[
    "AppArmorProfile",
    "ExtensionDirectories",
    "ExtensionImages",
    "ImportCredentialEncrypted",
    "LoadCredentialEncrypted",
    "LogNamespace",
    "MountImages",
    "Personality",
    "RootEphemeral",
    "RootHash",
    "RootImage",
    "RootMStack",
    "RootVerity",
    "SELinuxContext",
    "SetCredentialEncrypted",
    "SmackProcessLabel",
];

/// What `default` stands for: anonymous memory, ELF headers and private memory
/// of huge pages. A kernel can be built to begin with something else.
pub const COREDUMP_FILTER: u64 = 0x33;

/// Reads names of kinds of memory and hexadecimal masks as the bits of
/// `/proc/<pid>/coredump_filter`.
fn coredump_filter(value: &str) -> Option<u64> {
    const KINDS: [&str; 9] = [
        "private-anonymous",
        "shared-anonymous",
        "private-file-backed",
        "shared-file-backed",
        "elf-headers",
        "private-huge",
        "shared-huge",
        "private-dax",
        "shared-dax",
    ];
    value.split_whitespace().try_fold(0, |mask, word| {
        let kind = KINDS.iter().position(|kind| *kind == word);
        Some(match (word, kind) {
            // Later kernels may have more.
            ("all", _) => u64::from(u32::MAX),
            ("default", _) => mask | COREDUMP_FILTER,
            (_, Some(bit)) => mask | 1 << bit,
            _ => {
                let digits = word.strip_prefix("0x").unwrap_or(word);
                mask | u64::from_str_radix(digits, 16).ok()?
            }
        })
    })
}

/// The shells of users who may not log in.
const NO_SHELL: [&str; 8] = [
    "/bin/nologin",
    "/sbin/nologin",
    "/usr/bin/nologin",
    "/usr/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/true",
    "/usr/bin/true",
];

impl Exec {
    /// Whether the terminal of `TTYPath=` is the unit's to use.
    pub fn has_terminal(&self) -> bool {
        self.tty_path_set
            || self.tty_reset
            || self.tty_hangup
            || [&self.stdin, &self.stdout, &self.stderr].contains(&&Stream::Tty)
    }

    /// Whether its processes may use the terminal of `TTYPath=`.
    pub fn is_on_terminal(&self) -> bool {
        self.tty_path_set || [&self.stdin, &self.stdout, &self.stderr].contains(&&Stream::Tty)
    }

    /// For the commands beside a daemon whose input is a terminal. They may
    /// write to it, but it stays that of the daemon's session: it would be hung
    /// up when a session that took it over ends.
    pub fn leave_terminal(&mut self) {
        if self.stdin == Stream::Tty {
            self.stdin = Stream::Null;
            if self.stdout == Stream::Inherit {
                self.stdout = Stream::Tty;
            }
        }
    }

    /// The variables that tell a process what terminal it is on, if its
    /// environment does not. The kernel's command line, of which these are the
    /// `words`, may say so for each. A virtual console is known, and of any
    /// other one it is taken that it does what almost all do. `console` is the
    /// terminal behind `/dev/console`.
    pub fn terminal_environment(
        &self,
        words: &[String],
        console: Option<&str>,
    ) -> Vec<(&'static str, String)> {
        let said = |key: &str| {
            let mut values = words.iter().rev().filter_map(|word| word.split_once('='));
            let (_, value) = values.find(|(name, _)| *name == key)?;
            Some(value.to_string())
        };
        let name = self.tty_path.trim_start_matches("/dev/");
        let is_console = name == "console";
        if let Some(term) = said("TERM").filter(|_| is_console) {
            let colors = ["COLORTERM", "NO_COLOR"];
            let colors = colors
                .into_iter()
                .filter_map(|name| Some((name, said(name)?)));
            return [("TERM", term)].into_iter().chain(colors).collect();
        }
        if let Some(term) = said(&format!("systemd.tty.term.{name}")) {
            return vec![("TERM", term)];
        }
        let behind = console.filter(|_| is_console).unwrap_or(name);
        let number = behind.strip_prefix("tty").map(str::parse::<u32>);
        let mut variables = Vec::new();
        if matches!(number, Some(Ok(_))) {
            variables.push(("TERM", "linux".to_string()));
        } else {
            variables.push(("TERM", "vt220".to_string()));
            if !is_console {
                variables.push(("COLORTERM", "truecolor".to_string()));
            }
        }
        variables
    }

    /// The variables that tell a process who it is. `USER` is always there.
    /// The others are for a service that names its user, without a home or a
    /// shell that are of no use.
    pub fn login_environment(
        &self,
        user: &str,
        home: &str,
        shell: &str,
    ) -> Vec<(&'static str, String)> {
        let mut variables = vec![("USER", user.to_string())];
        if self.user.is_some() || self.dynamic_user || self.pam_name.is_some() {
            variables.push(("LOGNAME", user.to_string()));
            if !home.trim_matches('/').is_empty() {
                variables.push(("HOME", home.to_string()));
            }
            if !shell.is_empty() && !NO_SHELL.contains(&shell) {
                variables.push(("SHELL", shell.to_string()));
            }
        }
        variables
    }

    /// Settles the standard streams that no setting named: output goes to the
    /// journal, unless the input is something that it can go to as well.
    pub(super) fn settle_streams(&mut self) {
        if self.stdin == Stream::Null && !self.stdin_data.is_empty() {
            self.stdin = Stream::Data;
        }
        let inherits = matches!(self.stdin, Stream::Tty | Stream::Socket | Stream::Named(_));
        if self.stdout == Stream::Inherit && !inherits {
            self.stdout = Stream::Journal;
        }
    }

    /// Settles the priority once the policy it is for is known.
    pub(super) fn settle_scheduling(&mut self) {
        if let Some(scheduling) = &mut self.scheduling {
            scheduling.settle();
        }
    }

    fn add_log_fields(&mut self, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        let fields = &mut self.log_extra_fields;
        if value.is_empty() {
            fields.clear();
        }
        let mut invalid = Vec::new();
        for word in words::split(value).map_err(|error| error.to_string())? {
            let field = scope.expand(&word)?;
            if !field
                .split_once('=')
                .is_some_and(|(name, _)| journal::is_field(name.as_bytes()))
            {
                invalid.push(field);
                continue;
            }
            let size: usize = fields.iter().map(String::len).sum();
            if fields.len() == journal::EXTRA_FIELDS || size + field.len() > journal::EXTRA_BYTES {
                return Ok(Outcome::Partly("too many fields".to_string()));
            }
            fields.push(field);
        }
        Ok(match invalid.is_empty() {
            true => Outcome::Applied,
            false => Outcome::Partly(format!("not journal fields: {}", invalid.join(" "))),
        })
    }

    /// Applies `key`, if it is one of the execution environment's.
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        if NOT_APPLIED.binary_search(&key).is_ok() {
            return Ok(if asks_nothing(value) {
                Outcome::Applied
            } else {
                Outcome::NotApplied
            });
        }
        if REFUSED.contains(&key) {
            if asks_nothing(value) {
                return Ok(Outcome::Applied);
            }
            return Ok(Outcome::Refused(format!("{key}= is not supported")));
        }
        if let Some(limit) = key.strip_prefix("Limit") {
            if let Some(resource) = LIMITS.iter().position(|name| *name == limit) {
                return self.limit(resource as u32, value);
            }
        }
        for (index, kind) in DirectoryKind::ALL.into_iter().enumerate() {
            let name = directory_key(kind);
            if key == name {
                return self.directory(index, value, scope);
            }
            if key.strip_prefix(name) == Some("Mode") {
                self.directories[index].mode = value::mode(value).ok_or("not a file mode")?;
                return Ok(Outcome::Applied);
            }
        }
        match key {
            "WorkingDirectory" => {
                let value = scope.expand(value)?;
                let (optional, path) = match value.strip_prefix('-') {
                    Some(path) => (true, path),
                    None => (false, value.as_str()),
                };
                self.working_directory = match path {
                    "" => None,
                    path if path.starts_with('/') || path == "~" => Some(WorkingDirectory {
                        path: path.to_string(),
                        optional,
                    }),
                    _ => return Err("not an absolute path".to_string()),
                };
            }
            "User" => self.user = account(value, scope)?,
            "Group" => self.group = account(value, scope)?,
            "SupplementaryGroups" => {
                if value.is_empty() {
                    self.supplementary_groups.clear();
                }
                for group in value.split_whitespace() {
                    self.supplementary_groups.extend(account(group, scope)?);
                }
            }
            "DynamicUser" => self.dynamic_user = flag(value)?,
            "PAMName" => {
                let name = scope.expand(value)?;
                self.pam_name = (!name.is_empty()).then_some(name);
            }
            "Environment" => {
                if value.is_empty() {
                    self.environment.clear();
                }
                for word in words::split(value).map_err(|error| error.to_string())? {
                    let word = scope.expand(&word)?;
                    let (name, value) = words::variable(&word)
                        .ok_or_else(|| format!("not a variable assignment: {word}"))?;
                    self.environment.push((name.to_string(), value.to_string()));
                }
            }
            "EnvironmentFile" => {
                let value = scope.expand(value)?;
                match value.strip_prefix('-') {
                    _ if value.is_empty() => self.environment_files.clear(),
                    Some(path) => self.environment_files.push((path.to_string(), true)),
                    None => self.environment_files.push((value, false)),
                }
            }
            "PassEnvironment" => list(&mut self.pass_environment, value, scope)?,
            "UnsetEnvironment" => list(&mut self.unset_environment, value, scope)?,
            "ExecSearchPath" => {
                if value.is_empty() {
                    self.search_path.clear();
                }
                for path in value.split(':').filter(|path| !path.is_empty()) {
                    self.search_path.push(scope.expand(path)?);
                }
            }
            "UMask" => self.umask = value::mode(value).ok_or("not a file mode")?,
            "Nice" => self.nice = Some(number(value, -20, 19)?),
            "OOMScoreAdjust" => self.oom_score_adjust = Some(number(value, -1000, 1000)?),
            "CoredumpFilter" => {
                self.coredump_filter = match value {
                    "" => None,
                    _ => {
                        let more = coredump_filter(value).ok_or("not a kind of memory")?;
                        Some(self.coredump_filter.unwrap_or(0) | more)
                    }
                };
            }
            "CPUSchedulingPolicy" => {
                self.scheduling = match value {
                    "" => None,
                    _ => {
                        let known = POLICIES.iter().find(|(name, _)| *name == value);
                        let mut scheduling = self.scheduling.unwrap_or_default();
                        scheduling.policy = known.ok_or("not a scheduling policy")?.1;
                        Some(scheduling)
                    }
                };
            }
            "CPUSchedulingPriority" => {
                let priority = number(value, 0, 99)? as u32;
                self.scheduling.get_or_insert_default().priority = priority;
            }
            "CPUSchedulingResetOnFork" => self.scheduling_reset = flag(value)?,
            "CPUAffinity" => {
                if value == "numa" {
                    return Ok(Outcome::NotApplied);
                }
                if value.is_empty() {
                    self.affinity.clear();
                }
                self.affinity.extend(value::cpus(value)?);
                self.affinity.sort_unstable();
                self.affinity.dedup();
            }
            "TimerSlackNSec" => {
                self.timer_slack = match value {
                    "" => None,
                    _ => Some(value::nanoseconds(value).ok_or("not a time span")?),
                };
            }
            "IOSchedulingClass" => {
                self.io_class = Some(match value {
                    "0" | "none" => 0,
                    "1" | "realtime" => 1,
                    "2" | "best-effort" => 2,
                    "3" | "idle" => 3,
                    _ => return Err("not an I/O scheduling class".to_string()),
                });
            }
            "IOSchedulingPriority" => {
                self.io_priority = number(value, 0, 7)?;
                self.io_class.get_or_insert(2);
            }
            "CapabilityBoundingSet" => {
                self.bounding = Some(capabilities(self.bounding, value)?);
            }
            "AmbientCapabilities" => {
                let set = Some(self.ambient).filter(|set| *set != 0);
                self.ambient = capabilities(set, value)?;
            }
            "NoNewPrivileges" => self.no_new_privileges = flag(value)?,
            "SystemCallFilter" => return self.filter(value),
            "SystemCallErrorNumber" => {
                self.call_error = match value {
                    "" | "kill" => None,
                    _ if seccomp::errno(value).is_some() => Some(value.to_string()),
                    _ => return Err("not an error number".to_string()),
                };
            }
            "SystemCallArchitectures" => match value {
                "" => self.native_calls_only = false,
                "native" => self.native_calls_only = true,
                _ => return Ok(Outcome::NotApplied),
            },
            "StandardInput" => {
                self.stdin = match value {
                    "null" | "" => Stream::Null,
                    "tty" | "tty-force" | "tty-fail" => Stream::Tty,
                    "data" => Stream::Data,
                    _ => stream(value, scope)?,
                };
            }
            "StandardInputText" => {
                if value.is_empty() {
                    self.stdin_data.clear();
                } else {
                    let words = words::split(&format!("\"{}\"", value.replace('"', "\\\"")))
                        .map_err(|error| error.to_string())?;
                    self.stdin_data
                        .extend(scope.expand(&words.concat())?.bytes());
                    self.stdin_data.push(b'\n');
                }
            }
            "StandardInputData" => {
                if value.is_empty() {
                    self.stdin_data.clear();
                }
                self.stdin_data.extend(base64(value).ok_or("not Base64")?);
            }
            "StandardOutput" => self.stdout = stream(value, scope)?,
            "StandardError" => self.stderr = stream(value, scope)?,
            "TTYPath" => {
                self.tty_path = scope.expand(value)?;
                self.tty_path_set = !value.is_empty();
            }
            "UtmpIdentifier" => {
                let text = scope.expand(value)?;
                self.utmp_id = (!text.is_empty()).then(|| {
                    // ut_id is a four-byte suffix, right-padded for short IDs.
                    let tail = &text.as_bytes()[text.len().saturating_sub(4)..];
                    let mut id = [0; 4];
                    id[..tail.len()].copy_from_slice(tail);
                    id
                });
            }
            "TTYReset" => self.tty_reset = flag(value)?,
            "TTYVHangup" => self.tty_hangup = flag(value)?,
            "SyslogIdentifier" => {
                self.syslog_identifier = Some(scope.expand(value)?).filter(|name| !name.is_empty());
            }
            "SyslogLevel" => self.syslog_level = priority(value)?,
            "SyslogLevelPrefix" => self.syslog_prefix = flag(value)?,
            "SyslogFacility" => self.syslog_facility = facility(value)?,
            "LogLevelMax" => self.log_level_max = priority(value)?,
            "TimeoutCleanSec" => self.timeout_clean = span(value)?,
            "LogRateLimitIntervalSec" => self.log_rate.interval = span(value)?,
            "LogRateLimitBurst" => {
                self.log_rate.burst = value.parse().map_err(|_| "not a number")?;
            }
            "LogExtraFields" => return self.add_log_fields(value, scope),
            "RuntimeDirectoryPreserve" => {
                self.runtime_preserve = Preserve::parse(value)?;
            }
            "LoadCredential" | "SetCredential" | "ImportCredential" => {
                return self.credential(key, value, scope);
            }
            "IgnoreSIGPIPE" => self.ignore_sigpipe = flag(value)?,
            "Slice" => self.slice = Some(scope.expand(value)?),
            _ => return self.sandbox.set(key, value, scope),
        }
        Ok(Outcome::Applied)
    }

    fn limit(&mut self, resource: u32, value: &str) -> Result<Outcome, String> {
        self.limits.retain(|limit| limit.resource != resource);
        if value.is_empty() {
            return Ok(Outcome::Applied);
        }
        let (soft, hard) = resource_limit(resource as usize, value)?;
        self.limits.push(Limit {
            resource,
            soft,
            hard,
        });
        Ok(Outcome::Applied)
    }

    fn directory(
        &mut self,
        index: usize,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        let list = &mut self.directories[index].list;
        if value.is_empty() {
            list.clear();
        }
        for word in words::split(value).map_err(|error| error.to_string())? {
            let word = scope.expand(&word)?;
            let mut parts = word.split(':');
            let path = parts.next().unwrap_or_default().to_string();
            let link = parts.next().filter(|link| !link.is_empty());
            let read_only = match parts.next() {
                None | Some("") => false,
                Some("ro") => true,
                Some(flags) => return Err(format!("no such flag: {flags}")),
            };
            let safe = |path: &str| path.split('/').all(|part| !matches!(part, "" | "." | ".."));
            if !safe(&path) || link.is_some_and(|link| !safe(link)) {
                return Err(format!("not a relative path: {word}"));
            }
            // It is where those of dynamic users are.
            if path.split('/').next() == Some("private") {
                return Err("private is not the unit's to use".to_string());
            }
            let links = link.map(str::to_string);
            match list.iter_mut().find(|known| known.path == path) {
                Some(known) => {
                    known.links.extend(links);
                    known.read_only |= read_only;
                }
                None => list.push(Directory {
                    path,
                    links: links.into_iter().collect(),
                    read_only,
                    nested: false,
                }),
            }
        }
        Ok(Outcome::Applied)
    }

    fn credential(&mut self, key: &str, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
        if value.is_empty() {
            // `LoadCredential=` and `SetCredential=` are a list each.
            self.credentials.retain(|credential| match credential {
                Credential::Load { .. } => key != "LoadCredential",
                Credential::Set { .. } => key != "SetCredential",
            });
            return Ok(Outcome::Applied);
        }
        // A pattern over the credentials given to the whole system, of which
        // there are none.
        if key == "ImportCredential" {
            return Ok(Outcome::Applied);
        }
        let (id, rest) = value.split_once(':').unwrap_or((value, ""));
        let id = scope.expand(id)?;
        let valid = |name: &str| {
            !matches!(name, "" | "." | "..") && name.len() <= 255 && !name.contains(['/', '\0'])
        };
        if !valid(&id) {
            return Err("not a credential name".to_string());
        }
        self.credentials.push(if key == "SetCredential" {
            let words = words::split(&format!("\"{}\"", rest.replace('"', "\\\"")))
                .map_err(|error| error.to_string())?;
            Credential::Set {
                id,
                value: words.concat().into_bytes(),
            }
        } else {
            let path = if rest.is_empty() {
                id.clone()
            } else {
                scope.expand(rest)?
            };
            if !path.starts_with('/') && !valid(&path) {
                return Err("not a credential name or absolute path".to_string());
            }
            Credential::Load { id, path }
        });
        Ok(Outcome::Applied)
    }

    fn filter(&mut self, value: &str) -> Result<Outcome, String> {
        let (inverted, names) = match value.strip_prefix('~') {
            Some(names) => (true, names),
            None => (false, value),
        };
        if names.trim().is_empty() && !inverted {
            self.call_filter = None;
            return Ok(Outcome::Applied);
        }
        let filter = self.call_filter.get_or_insert(CallFilter {
            deny_list: inverted,
            entries: Vec::new(),
        });
        let mut unknown = Vec::new();
        for word in names.split_whitespace() {
            let (name, error) = match word.split_once(':') {
                Some((name, error)) => (name, Some(error.to_string())),
                None => (word, None),
            };
            let takes = |error: &String| error == "kill" || seccomp::errno(error).is_some();
            if error.as_ref().is_some_and(|error| !takes(error)) {
                return Err(format!("{word}: not an error number"));
            }
            if !seccomp::is_known(name) {
                if name.starts_with('@') {
                    return Err(format!("no group {name}"));
                }
                unknown.push(name);
                continue;
            }
            filter.entries.push(FilterEntry {
                name: name.to_string(),
                inverted: inverted != filter.deny_list,
                error,
            });
        }
        // Filters are written for every architecture there is, and name
        // calls that others have.
        match unknown.is_empty() {
            true => Ok(Outcome::Applied),
            false => Ok(Outcome::Partly(format!(
                "no such calls: {}",
                unknown.join(" ")
            ))),
        }
    }
}

fn directory_key(kind: DirectoryKind) -> &'static str {
    match kind {
        DirectoryKind::Runtime => "RuntimeDirectory",
        DirectoryKind::State => "StateDirectory",
        DirectoryKind::Cache => "CacheDirectory",
        DirectoryKind::Logs => "LogsDirectory",
        DirectoryKind::Configuration => "ConfigurationDirectory",
    }
}

/// A user or group by name or number. An account that does not exist fails
/// when the service starts.
fn account(value: &str, scope: &Scope<'_>) -> Result<Option<String>, String> {
    let name = scope.expand(value)?;
    let valid = name
        .bytes()
        .all(|byte| byte > b' ' && !b":/\x7f".contains(&byte))
        && !name.starts_with('-');
    if !valid {
        return Err(format!("not a user or group name: {name}"));
    }
    Ok(Some(name).filter(|name| !name.is_empty()))
}

fn stream(value: &str, scope: &Scope<'_>) -> Result<Stream, String> {
    let path = |path: &str| {
        let path = scope.expand(path)?;
        if path.starts_with('/') {
            Ok(path)
        } else {
            Err("not an absolute path".to_string())
        }
    };
    Ok(match value {
        "inherit" | "" => Stream::Inherit,
        "null" => Stream::Null,
        "tty" => Stream::Tty,
        "journal" | "syslog" => Stream::Journal,
        "kmsg" => Stream::Kmsg,
        "journal+console" | "syslog+console" | "kmsg+console" => Stream::Console,
        "socket" | "fd" => Stream::Socket,
        _ => match value.split_once(':') {
            Some(("file", rest)) => Stream::File(path(rest)?),
            Some(("append", rest)) => Stream::Append(path(rest)?),
            Some(("truncate", rest)) => Stream::Truncate(path(rest)?),
            Some(("fd", name)) => Stream::Named(name.to_string()),
            _ => return Err("not a standard stream".to_string()),
        },
    })
}

fn facility(value: &str) -> Result<u16, String> {
    const FACILITIES: [&str; 24] = [
        "kern",
        "user",
        "mail",
        "daemon",
        "auth",
        "syslog",
        "lpr",
        "news",
        "uucp",
        "cron",
        "authpriv",
        "ftp",
        "ntp",
        "security",
        "console",
        "solaris-cron",
        "local0",
        "local1",
        "local2",
        "local3",
        "local4",
        "local5",
        "local6",
        "local7",
    ];
    FACILITIES
        .iter()
        .position(|name| *name == value)
        .or_else(|| value.parse().ok().filter(|n| *n < FACILITIES.len()))
        .map(|n| n as u16)
        .ok_or_else(|| "not a log facility".to_string())
}

/// The syslog priorities, in order.
pub const PRIORITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];

/// A syslog priority by name or number.
pub fn priority(value: &str) -> Result<u8, String> {
    PRIORITIES
        .iter()
        .position(|name| *name == value)
        .or_else(|| value.parse().ok().filter(|level| *level < 8))
        .map(|level| level as u8)
        .ok_or_else(|| "not a log priority".to_string())
}

fn base64(text: &str) -> Option<Vec<u8>> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut decoded = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if byte == b'=' {
            break;
        }
        let digit = DIGITS.iter().position(|known| *known == byte)?;
        buffer = buffer << 6 | digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push((buffer >> bits) as u8);
        }
    }
    Some(decoded)
}
