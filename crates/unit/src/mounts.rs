//! The mounts a process of a unit sees, as a plan: what its settings ask to
//! have mounted where, sorted so that nothing hides what is mounted after it,
//! with one entry for each place.
//!
//! Whoever carries the plan out mounts the entries in order on a copy of the
//! root. An entry whose path leads through a symbolic link is moved to where
//! the link points with [`Plan::moved`], which sorts the plan again. At the
//! end [`Plan::changes`] says which mounts to make read-only, and which not to
//! run programs or set-user-ID programs from.

use crate::codec::{Decoder, Encoder};
use crate::config::exec::{DirectoryKind, Exec};
use crate::config::sandbox::{
    Place, PrivateTmp, PrivateUsers, Propagation, ProtectControlGroups, ProtectHome,
    ProtectHostname, ProtectProc, ProtectSystem,
};
use crate::mount;

/// Where the root of a service is put together.
pub const STAGE: &str = "/run/systemd/mount-rootfs";
/// The filesystem below the `/tmp` and `/var/tmp` of
/// `PrivateTmp=disconnected`, which the service does not see itself.
const PRIVATE_TMP: &str = "/run/systemd/unit-private-tmp";
/// A directory nobody can write to, for a private `/tmp` that cannot be made.
pub const EMPTY: &str = "/run/systemd/empty";
/// Holds a copy of the host's `os-release`.
pub const OS_RELEASE: &str = "/run/systemd/propagate/.os-release-stage";
/// The notification socket of a service with a root of its own.
const NOTIFY: &str = "/run/host/notify";
/// Where the credentials of every unit are.
pub const CREDENTIALS: &str = "/run/credentials";

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;

/// What a unit's settings leave open about one of its processes.
#[derive(Clone, Debug)]
pub struct Start<'a> {
    pub unit: &'a str,
    pub exec: &'a Exec,
    /// Whether the command runs with the unit's confinement.
    pub confined: bool,
    /// Whether the command runs in `RootDirectory=`.
    pub rooted: bool,
    /// Whether this is the main process.
    pub main: bool,
    /// The host's directories behind a connected `/tmp` and `/var/tmp`, or
    /// [`EMPTY`].
    pub tmp: Option<&'a str>,
    pub var_tmp: Option<&'a str>,
    /// The notification socket, if the process is told of one.
    pub notify: Option<&'a str>,
}

impl Start<'_> {
    fn has_root(&self) -> bool {
        self.rooted && self.exec.sandbox.has_root()
    }

    /// Whether the process is the first of a PID namespace.
    pub fn needs_pid_namespace(&self) -> bool {
        self.main && self.exec.sandbox.private_pids
    }

    /// Where the process finds the notification socket.
    pub fn notify_path(&self) -> Option<&str> {
        let moved = self.confined && self.has_root() && self.exec.sandbox.mounts_api();
        self.notify.map(|path| if moved { NOTIFY } else { path })
    }

    fn needs_namespace(&self) -> bool {
        let sandbox = &self.exec.sandbox;
        let listed = [
            &sandbox.read_write,
            &sandbox.read_only,
            &sandbox.inaccessible,
            &sandbox.exec,
            &sandbox.no_exec,
        ];
        let directories = || self.exec.directories.iter().flat_map(|kind| &kind.list);
        let private = DirectoryKind::ALL
            .into_iter()
            .zip(&self.exec.directories)
            .any(|(kind, directories)| {
                kind != DirectoryKind::Runtime
                    && self.exec.is_private(kind)
                    && !directories.list.is_empty()
            });
        listed.iter().any(|places| !places.is_empty())
            || !sandbox.binds.is_empty()
            || !sandbox.temporary.is_empty()
            || !matches!(sandbox.propagation, None | Some(Propagation::Shared))
            || sandbox.private_devices
            || sandbox.private_tmp != PrivateTmp::No
            || sandbox
                .private_mounts
                .unwrap_or(sandbox.needs_network_namespace())
            || sandbox.protect_system != ProtectSystem::No
            || sandbox.protect_home != ProtectHome::No
            || sandbox.protect_kernel_tunables
            || sandbox.protect_kernel_modules
            || sandbox.protect_kernel_logs
            || sandbox.protect_control_groups != ProtectControlGroups::No
            || sandbox.protect_proc != ProtectProc::Default
            || sandbox.only_processes
            || sandbox.needs_ipc_namespace()
            || self.needs_pid_namespace()
            || sandbox.has_root() && (sandbox.mounts_api() || directories().next().is_some())
            || private
            || sandbox.binds_log_sockets()
            || directories().any(|directory| directory.read_only)
    }
}

/// What to mount. Of two entries for one place the first in this order is
/// kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// Something of the same type that nobody can read.
    Inaccessible,
    /// What is at `source` on the host.
    Bind {
        source: String,
        /// With the mounts below it.
        recursive: bool,
        /// Make the source a directory with this mode.
        make: Option<u32>,
    },
    /// The unit's own directory on the host.
    PrivateTmp {
        source: String,
    },
    /// A `/dev` with only the devices that stand for none.
    PrivateDevices,
    /// The host's, unless something is mounted there.
    HostDevices,
    /// An empty read-only directory.
    Empty,
    /// The one of the network namespace.
    PrivateSysfs,
    /// The host's, unless something is mounted there.
    HostSysfs,
    /// The one of the PID namespace.
    Proc {
        options: String,
    },
    /// The one of the cgroup namespace.
    ControlGroups,
    /// What is there already, for its flags to be changed.
    ReadOnly,
    ReadWrite,
    NoExec,
    Exec,
    Tmpfs {
        flags: u64,
        options: String,
    },
    /// An empty `/run`, unless something is mounted there.
    Run,
    /// The filesystem behind [`PRIVATE_TMP`], on the host's side.
    Backing,
    /// The one of the IPC namespace.
    Mqueue,
    /// Writable because it is of no use otherwise.
    Writable,
}

impl What {
    fn rank(&self) -> u32 {
        match self {
            What::Inaccessible => 0,
            What::Bind {
                recursive: false, ..
            } => 1,
            What::Bind {
                recursive: true, ..
            } => 2,
            What::PrivateTmp { .. } => 3,
            What::PrivateDevices => 4,
            What::HostDevices => 5,
            What::Empty => 6,
            What::PrivateSysfs => 7,
            What::HostSysfs => 8,
            What::Proc { .. } => 9,
            What::ControlGroups => 10,
            What::ReadOnly => 11,
            What::ReadWrite => 12,
            What::NoExec => 13,
            What::Exec => 14,
            What::Tmpfs { .. } => 15,
            What::Run => 16,
            What::Backing => 17,
            What::Mqueue => 18,
            What::Writable => 19,
        }
    }

    /// The flags and options of a filesystem that is made for the entry.
    pub fn filesystem(&self) -> Option<(&'static str, u64, &str)> {
        const HIDDEN: u64 = MS_NOSUID | MS_NOEXEC | MS_NODEV;
        Some(match self {
            What::Empty => (
                "tmpfs",
                HIDDEN | MS_STRICTATIME,
                "mode=0755,size=4m,nr_inodes=1k",
            ),
            What::Tmpfs { flags, options } => ("tmpfs", *flags, options),
            What::Run => (
                "tmpfs",
                MS_NOSUID | MS_NODEV | MS_STRICTATIME,
                "mode=0755,size=20%,nr_inodes=800k",
            ),
            What::Backing => (
                "tmpfs",
                MS_NODEV | MS_STRICTATIME,
                "mode=0700,size=10%,nr_inodes=400k",
            ),
            What::PrivateSysfs => ("sysfs", HIDDEN, ""),
            What::Proc { options } => ("proc", HIDDEN, options),
            What::ControlGroups => ("cgroup2", HIDDEN, ""),
            What::Mqueue => ("mqueue", HIDDEN | MS_RELATIME, ""),
            _ => return None,
        })
    }

    /// Whether the flags of the entry hold for the mounts below it.
    fn spreads(&self) -> bool {
        !matches!(self, What::Empty | What::Tmpfs { .. } | What::Backing)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Pending,
    Mounted,
    /// There was nothing to do for it.
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Where, as the service sees it.
    pub path: String,
    pub what: What,
    /// It is skipped if what it is about does not exist.
    pub optional: bool,
    read_only: bool,
    no_suid: bool,
    no_exec: bool,
    exec: bool,
    pub state: State,
    /// How many symbolic links its path led through so far.
    pub followed: u32,
}

impl Entry {
    fn new(path: &str, what: What) -> Entry {
        Entry {
            path: path.to_string(),
            what,
            optional: false,
            read_only: false,
            no_suid: false,
            no_exec: false,
            exec: false,
            state: State::Pending,
            followed: 0,
        }
    }

    fn optional(self) -> Entry {
        Entry {
            optional: true,
            ..self
        }
    }

    fn read_only(self) -> Entry {
        Entry {
            read_only: true,
            ..self
        }
    }

    /// Whether the path is on the host's side, not the service's.
    pub fn is_outside(&self) -> bool {
        self.what == What::Backing
    }

    fn is_read_only(&self) -> bool {
        self.read_only || matches!(self.what, What::ReadOnly | What::Inaccessible)
    }

    fn is_no_exec(&self) -> bool {
        self.no_exec
            || matches!(
                self.what,
                What::NoExec
                    | What::Inaccessible
                    | What::PrivateSysfs
                    | What::HostSysfs
                    | What::Proc { .. }
                    | What::ControlGroups
            )
    }

    fn is_exec(&self) -> bool {
        self.exec || self.what == What::Exec
    }
}

/// A link to make: what it points to and where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub target: String,
    pub path: String,
}

/// How the flags of one mount are to change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub read_only: bool,
    /// Set or cleared, if it changes.
    pub no_exec: Option<bool>,
    pub no_suid: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The directory on the host that becomes the root, if it is not a copy
    /// of the host's own.
    pub root: Option<String>,
    pub entries: Vec<Entry>,
    pub links: Vec<Link>,
    pub propagation: Propagation,
    /// Whether the process must not run if mounts cannot be made: it would
    /// see other files, not only more of them.
    pub required: bool,
    /// No mount the plan touches runs set-user-ID programs.
    no_suid: bool,
}

impl Plan {
    /// The plan for a process, if it has mounts of its own.
    pub fn new(start: &Start<'_>) -> Option<Plan> {
        if !start.needs_namespace() {
            return None;
        }
        let exec = start.exec;
        let sandbox = &exec.sandbox;
        let root = sandbox.root_directory.clone().filter(|_| start.has_root());
        let mut plan = Plan {
            root,
            entries: Vec::new(),
            links: Vec::new(),
            propagation: sandbox.propagation.unwrap_or(Propagation::Shared),
            required: false,
            no_suid: start.confined && exec.no_new_privileges,
        };
        plan.places(&sandbox.read_write, What::ReadWrite);
        plan.binds(start);
        plan.directories(start);
        let moves = |entry: &Entry| matches!(&entry.what, What::Bind { source, .. } if *source != entry.path);
        plan.required = plan.root.is_some()
            || exec.dynamic_user
            || !sandbox.temporary.is_empty()
            || plan.entries.iter().any(moves);
        for temporary in &sandbox.temporary {
            plan.temporary(&temporary.path, &temporary.options);
        }
        plan.credentials(start);
        if start.confined {
            plan.places(&sandbox.read_only, What::ReadOnly);
            plan.places(&sandbox.inaccessible, What::Inaccessible);
            plan.places(&sandbox.exec, What::Exec);
            plan.places(&sandbox.no_exec, What::NoExec);
            plan.private_tmp(start);
            plan.kernel(exec);
            plan.homes(sandbox.protect_home);
            plan.system(sandbox.protect_system);
            plan.api(start);
            plan.host(start);
        }
        plan.settle();
        Some(plan)
    }

    /// Keep the unit's PSI trigger writable under ProtectControlGroups.
    pub fn allow_pressure(&mut self, path: &str) {
        self.add(path, What::ReadWrite);
        self.settle();
    }

    fn add(&mut self, path: &str, what: What) -> &mut Entry {
        self.entries.push(Entry::new(path, what));
        self.entries.last_mut().expect("it was just added")
    }

    fn places(&mut self, places: &[Place], what: What) {
        for place in places {
            // Without `+` a path is the host's, and of no use to a service
            // that does not see it.
            let path = match &self.root {
                Some(root) if !place.below_root => match below(&place.path, root) {
                    Some("") => "/",
                    Some(path) => path,
                    None => continue,
                },
                _ => &place.path,
            };
            let mut entry = Entry::new(path, what.clone());
            entry.optional = place.optional;
            self.entries.push(entry);
        }
    }

    fn binds(&mut self, start: &Start<'_>) {
        for bind in &start.exec.sandbox.binds {
            let what = What::Bind {
                source: bind.source.clone(),
                recursive: bind.recursive,
                make: None,
            };
            let entry = self.add(&bind.destination, what);
            entry.optional = bind.optional;
            entry.read_only = bind.read_only;
        }
    }

    /// Keeps the unit's own directories writable, wherever they are.
    fn directories(&mut self, start: &Start<'_>) {
        let exec = start.exec;
        for (kind, directories) in DirectoryKind::ALL.into_iter().zip(&exec.directories) {
            let root = kind.root();
            let private = exec.is_private(kind);
            if private && self.root.is_none() && !directories.list.is_empty() {
                self.add(&format!("{root}/private"), What::Empty).read_only = true;
            }
            for directory in &directories.list {
                let public = format!("{root}/{}", directory.path);
                let source = match private {
                    true => format!("{root}/private/{}", directory.path),
                    false => public.clone(),
                };
                for link in &directory.links {
                    self.links.push(Link {
                        target: public.clone(),
                        path: format!("{root}/{link}"),
                    });
                }
                if directory.nested && !directory.read_only {
                    continue;
                }
                let linked = private && self.root.is_none();
                if linked && !directory.nested {
                    self.links.push(Link {
                        target: source.clone(),
                        path: public.clone(),
                    });
                }
                let place = if linked { source.clone() } else { public };
                let what = What::Bind {
                    source,
                    recursive: true,
                    make: None,
                };
                let entry = self.add(&place, what);
                entry.no_suid = exec.dynamic_user;
                entry.read_only = directory.read_only;
            }
        }
    }

    fn temporary(&mut self, path: &str, options: &str) {
        let given = mount::options(options).unwrap_or_default();
        // The defaults, where the options do not say the opposite.
        let mut flags = given.flags;
        for (flag, opposite) in [(MS_NODEV, "dev"), (MS_STRICTATIME, "relatime")] {
            if !options.split(',').any(|option| option == opposite) {
                flags |= flag;
            }
        }
        let data = match given.data.as_str() {
            "" => "mode=0755,size=10%,nr_inodes=400k".to_string(),
            data => format!("mode=0755,size=10%,nr_inodes=400k,{data}"),
        };
        let what = What::Tmpfs {
            flags: flags & !MS_RDONLY,
            options: data,
        };
        self.add(path, what).read_only = flags & MS_RDONLY != 0;
    }

    /// Shows the unit its own credentials and nobody else's.
    fn credentials(&mut self, start: &Start<'_>) {
        if start.exec.credentials.is_empty() {
            let entry = Entry::new(CREDENTIALS, What::Inaccessible);
            self.entries.push(entry.optional());
            return;
        }
        let all = What::Tmpfs {
            flags: MS_NODEV | MS_STRICTATIME | MS_NOSUID | MS_NOEXEC,
            options: "mode=0755,size=4m,nr_inodes=1k".to_string(),
        };
        self.add(CREDENTIALS, all).read_only = true;
        let own = format!("{CREDENTIALS}/{}", start.unit);
        let what = What::Bind {
            source: own.clone(),
            recursive: false,
            make: None,
        };
        self.add(&own, what).read_only = true;
    }

    fn private_tmp(&mut self, start: &Start<'_>) {
        let sandbox = &start.exec.sandbox;
        let both = [
            ("/tmp", "tmp", sandbox.private_tmp, start.tmp),
            (
                "/var/tmp",
                "var-tmp",
                sandbox.private_var_tmp,
                start.var_tmp,
            ),
        ];
        if both
            .iter()
            .any(|(_, _, kind, _)| *kind == PrivateTmp::Disconnected)
        {
            self.add(PRIVATE_TMP, What::Backing);
        }
        for (path, name, kind, source) in both {
            match (kind, source) {
                (PrivateTmp::Connected, Some(source)) => {
                    let what = What::PrivateTmp {
                        source: source.to_string(),
                    };
                    self.add(path, what).read_only = source == EMPTY;
                }
                (PrivateTmp::Disconnected, _) => {
                    let what = What::Bind {
                        source: format!("{PRIVATE_TMP}/{name}"),
                        recursive: false,
                        make: Some(0o1777),
                    };
                    self.add(path, what);
                }
                _ => {}
            }
        }
    }

    fn kernel(&mut self, exec: &Exec) {
        let sandbox = &exec.sandbox;
        if sandbox.private_devices {
            self.add("/dev", What::PrivateDevices);
        }
        let mut table = |what: What, optional: bool, paths: &[&str]| {
            for path in paths {
                let mut entry = Entry::new(path, what.clone());
                entry.optional = optional;
                self.entries.push(entry);
            }
        };
        if sandbox.protect_kernel_tunables {
            let files = [
                "/proc/acpi",
                "/proc/apm",
                "/proc/asound",
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/latency_stats",
                "/proc/mtrr",
                "/proc/scsi",
                "/proc/sys",
                "/proc/sysrq-trigger",
                "/proc/timer_stats",
                "/sys/fs/bpf",
                "/sys/kernel/debug",
                "/sys/kernel/tracing",
            ];
            table(What::ReadOnly, true, &files);
            table(What::Inaccessible, true, &["/proc/kallsyms", "/proc/kcore"]);
            table(What::ReadOnly, false, &["/sys"]);
            table(What::Writable, false, &["/sys/fs/cgroup"]);
            table(What::Writable, true, &["/sys/fs/selinux"]);
        }
        if sandbox.protect_kernel_modules {
            table(What::Inaccessible, true, &["/usr/lib/modules"]);
        }
        if sandbox.protect_kernel_logs {
            table(What::Inaccessible, true, &["/proc/kmsg", "/dev/kmsg"]);
        }
        if sandbox.protect_hostname == ProtectHostname::Yes {
            let names = ["/proc/sys/kernel/hostname", "/proc/sys/kernel/domainname"];
            table(What::ReadOnly, sandbox.only_processes, &names);
        }
        match sandbox.protect_control_groups {
            ProtectControlGroups::No => {}
            ProtectControlGroups::Yes => table(What::ReadOnly, false, &["/sys/fs/cgroup"]),
            ProtectControlGroups::Private => {
                table(What::ControlGroups, false, &["/sys/fs/cgroup"]);
            }
            ProtectControlGroups::Strict => {
                self.add("/sys/fs/cgroup", What::ControlGroups).read_only = true;
            }
        }
    }

    fn homes(&mut self, protect: ProtectHome) {
        for path in ["/home", "/run/user", "/root"] {
            let what = match protect {
                ProtectHome::No => continue,
                ProtectHome::Yes => What::Inaccessible,
                ProtectHome::ReadOnly => What::ReadOnly,
                ProtectHome::Tmpfs => What::Tmpfs {
                    flags: MS_NODEV | MS_STRICTATIME,
                    options: match path {
                        "/root" => "mode=0700,size=4m,nr_inodes=1k",
                        _ => "mode=0755,size=4m,nr_inodes=1k",
                    }
                    .to_string(),
                },
            };
            let entry = Entry::new(path, what).optional();
            self.entries.push(match protect {
                ProtectHome::Tmpfs => entry.read_only(),
                _ => entry,
            });
        }
    }

    fn system(&mut self, protect: ProtectSystem) {
        let table: &[(&str, What, bool)] = match protect {
            ProtectSystem::No => &[],
            ProtectSystem::Yes => &[
                ("/usr", What::ReadOnly, false),
                ("/boot", What::ReadOnly, true),
                ("/efi", What::ReadOnly, true),
            ],
            ProtectSystem::Full => &[
                ("/usr", What::ReadOnly, false),
                ("/boot", What::ReadOnly, true),
                ("/efi", What::ReadOnly, true),
                ("/etc", What::ReadOnly, false),
            ],
            ProtectSystem::Strict => &[
                ("/", What::ReadOnly, false),
                ("/proc", What::Writable, false),
                ("/sys", What::Writable, false),
                ("/dev", What::Writable, false),
                // `ProtectHome=` is about these.
                ("/home", What::Writable, true),
                ("/run/user", What::Writable, true),
                ("/root", What::Writable, true),
            ],
        };
        for (path, what, optional) in table {
            self.add(path, what.clone()).optional = *optional;
        }
    }

    /// The kernel's filesystems, which the settings about them need.
    fn api(&mut self, start: &Start<'_>) {
        let sandbox = &start.exec.sandbox;
        let limited = sandbox.protect_proc != ProtectProc::Default || sandbox.only_processes;
        if sandbox.mounts_api()
            || sandbox.protect_control_groups != ProtectControlGroups::No
            || sandbox.protect_kernel_tunables
            || limited
            || start.needs_pid_namespace()
        {
            let mut options = String::new();
            if limited {
                options = format!("hidepid={}", sandbox.protect_proc.hidepid());
            }
            if sandbox.only_processes {
                options.push_str(",subset=pid");
            }
            self.add("/proc", What::Proc { options });
            self.add("/dev", What::HostDevices);
            self.add("/sys", What::HostSysfs);
            self.add("/run", What::Run);
        }
        if sandbox.needs_network_namespace() {
            self.add("/sys", What::PrivateSysfs);
        }
        if sandbox.needs_ipc_namespace() {
            self.add("/dev/mqueue", What::Mqueue);
        }
    }

    /// What a service with a root of its own gets of the host.
    fn host(&mut self, start: &Start<'_>) {
        let sandbox = &start.exec.sandbox;
        let mut bind = |source: &str, path: &str, optional: bool| {
            let what = What::Bind {
                source: source.to_string(),
                recursive: false,
                make: None,
            };
            let mut entry = Entry::new(path, what).read_only();
            entry.optional = optional;
            self.entries.push(entry);
        };
        if sandbox.binds_log_sockets() {
            for socket in ["socket", "stdout", "dev-log"] {
                let path = format!("/run/systemd/journal/{socket}");
                bind(&path, &path, true);
            }
        }
        if !start.has_root() || !sandbox.mounts_api() {
            return;
        }
        bind(OS_RELEASE, "/run/host/.os-release-stage", true);
        if let Some(socket) = start.notify {
            bind(socket, NOTIFY, false);
        }
        self.links.push(Link {
            target: "/run/host/.os-release-stage/os-release".to_string(),
            path: "/run/host/os-release".to_string(),
        });
    }

    /// Sorts the entries and drops those that others make pointless.
    fn settle(&mut self) {
        self.entries.sort_by(|a, b| {
            b.is_outside()
                .cmp(&a.is_outside())
                .then_with(|| a.path.split('/').cmp(b.path.split('/')))
                .then_with(|| a.what.rank().cmp(&b.what.rank()))
        });
        // Every duplicate has to go before an entry is measured by the one
        // above it, or the weaker of two would outlive the stricter.
        let mut single: Vec<Entry> = Vec::new();
        for entry in std::mem::take(&mut self.entries) {
            let twin = single.last_mut().filter(|last| {
                last.path == entry.path
                    && last.state == State::Pending
                    && entry.state == State::Pending
            });
            match twin {
                Some(last) => {
                    last.read_only |= entry.is_read_only();
                    last.no_exec |= entry.is_no_exec();
                    last.exec |= entry.is_exec();
                }
                None => single.push(entry),
            }
        }
        let mut kept: Vec<Entry> = Vec::new();
        for entry in single {
            let hidden = |by: &Entry| {
                by.what == What::Inaccessible
                    && by.path != entry.path
                    && below(&entry.path, &by.path).is_some()
            };
            if !entry.is_outside() && kept.iter().any(hidden) {
                continue;
            }
            let flags_only = matches!(
                entry.what,
                What::ReadOnly | What::ReadWrite | What::Writable
            );
            let holder = kept
                .iter()
                .rev()
                .find(|holder| !holder.is_outside() && below(&entry.path, &holder.path).is_some());
            if flags_only && holder.is_some_and(|holder| holder.what == entry.what) {
                continue;
            }
            kept.push(entry);
        }
        self.entries = kept;
    }

    /// Moves the entry at `index` to `path`, where a symbolic link on its way
    /// leads, and sorts the plan again.
    pub fn moved(&mut self, index: usize, path: String) {
        let entry = &mut self.entries[index];
        entry.path = path;
        entry.followed += 1;
        self.settle();
    }

    /// How the flags of the mounts at `mounts`, as the service sees them, have
    /// to change. The entry nearest above a mount decides.
    pub fn changes<'a>(&self, mounts: &[&'a str]) -> Vec<(&'a str, Change)> {
        let decide = |mount: &str| {
            let above = |entry: &&Entry| !entry.is_outside() && below(mount, &entry.path).is_some();
            let reaches = |entry: &Entry| {
                entry.state == State::Mounted && (entry.what.spreads() || entry.path == mount)
            };
            let mut change = Change::default();
            let nearest = self.entries.iter().rfind(above);
            if let Some(entry) = nearest.filter(|entry| reaches(entry)) {
                change.read_only = entry.is_read_only()
                    || entry.what == What::PrivateDevices && entry.path == mount;
                change.no_exec = match (entry.is_no_exec(), entry.is_exec()) {
                    (true, _) => Some(true),
                    (false, true) => Some(false),
                    (false, false) => None,
                };
                change.no_suid = entry.no_suid;
            }
            change.no_suid |= self.no_suid && self.entries.iter().filter(above).any(reaches);
            change
        };
        let mut changes: Vec<(&str, Change)> = Vec::new();
        for mount in mounts {
            let seen = changes.iter().any(|(known, _)| known == mount);
            let change = decide(mount);
            if !seen && change != Change::default() {
                changes.push((mount, change));
            }
        }
        changes
    }

    /// Serializes the mount plan for passing across an exec boundary.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Encoder::new();
        out.opt_str(self.root.as_deref());
        out.u32(self.entries.len() as u32);
        for entry in &self.entries {
            out.str(&entry.path);
            encode_what(&mut out, &entry.what);
            let flags = u8::from(entry.optional)
                | (u8::from(entry.read_only) << 1)
                | (u8::from(entry.no_suid) << 2)
                | (u8::from(entry.no_exec) << 3)
                | (u8::from(entry.exec) << 4);
            out.u8(flags);
            out.u8(match entry.state {
                State::Pending => 0,
                State::Mounted => 1,
                State::Skipped => 2,
            });
            out.u32(entry.followed);
        }
        out.u32(self.links.len() as u32);
        for link in &self.links {
            out.str(&link.target);
            out.str(&link.path);
        }
        out.u8(match self.propagation {
            Propagation::Shared => 0,
            Propagation::Slave => 1,
            Propagation::Private => 2,
        });
        out.u8(u8::from(self.required) | (u8::from(self.no_suid) << 1));
        out.into_bytes()
    }

    /// Reconstructs a mount plan produced by [`Plan::encode`].
    pub fn decode(bytes: &[u8]) -> Option<Plan> {
        let mut input = Decoder::new(bytes);
        let root = input.opt_str()?;
        let entry_count = input.u32()? as usize;
        let mut entries = Vec::with_capacity(entry_count.min(4096));
        for _ in 0..entry_count {
            let path = input.str()?;
            let what = decode_what(&mut input)?;
            let flags = input.u8()?;
            let state = match input.u8()? {
                0 => State::Pending,
                1 => State::Mounted,
                2 => State::Skipped,
                _ => return None,
            };
            let followed = input.u32()?;
            entries.push(Entry {
                path,
                what,
                optional: flags & 1 != 0,
                read_only: flags & (1 << 1) != 0,
                no_suid: flags & (1 << 2) != 0,
                no_exec: flags & (1 << 3) != 0,
                exec: flags & (1 << 4) != 0,
                state,
                followed,
            });
        }
        let link_count = input.u32()? as usize;
        let mut links = Vec::with_capacity(link_count.min(4096));
        for _ in 0..link_count {
            let target = input.str()?;
            let path = input.str()?;
            links.push(Link { target, path });
        }
        let propagation = match input.u8()? {
            0 => Propagation::Shared,
            1 => Propagation::Slave,
            2 => Propagation::Private,
            _ => return None,
        };
        let flags = input.u8()?;
        input.finish()?;
        Some(Plan {
            root,
            entries,
            links,
            propagation,
            required: flags & 1 != 0,
            no_suid: flags & (1 << 1) != 0,
        })
    }
}

fn encode_what(out: &mut Encoder, what: &What) {
    match what {
        What::Inaccessible => out.u8(0),
        What::Bind {
            source,
            recursive,
            make,
        } => {
            out.u8(1);
            out.str(source);
            out.bool(*recursive);
            out.opt_u32(*make);
        }
        What::PrivateTmp { source } => {
            out.u8(2);
            out.str(source);
        }
        What::PrivateDevices => out.u8(3),
        What::HostDevices => out.u8(4),
        What::Empty => out.u8(5),
        What::PrivateSysfs => out.u8(6),
        What::HostSysfs => out.u8(7),
        What::Proc { options } => {
            out.u8(8);
            out.str(options);
        }
        What::ControlGroups => out.u8(9),
        What::ReadOnly => out.u8(10),
        What::ReadWrite => out.u8(11),
        What::NoExec => out.u8(12),
        What::Exec => out.u8(13),
        What::Tmpfs { flags, options } => {
            out.u8(14);
            out.u64(*flags);
            out.str(options);
        }
        What::Run => out.u8(15),
        What::Backing => out.u8(16),
        What::Mqueue => out.u8(17),
        What::Writable => out.u8(18),
    }
}

fn decode_what(input: &mut Decoder<'_>) -> Option<What> {
    Some(match input.u8()? {
        0 => What::Inaccessible,
        1 => What::Bind {
            source: input.str()?,
            recursive: input.bool()?,
            make: input.opt_u32()?,
        },
        2 => What::PrivateTmp {
            source: input.str()?,
        },
        3 => What::PrivateDevices,
        4 => What::HostDevices,
        5 => What::Empty,
        6 => What::PrivateSysfs,
        7 => What::HostSysfs,
        8 => What::Proc {
            options: input.str()?,
        },
        9 => What::ControlGroups,
        10 => What::ReadOnly,
        11 => What::ReadWrite,
        12 => What::NoExec,
        13 => What::Exec,
        14 => What::Tmpfs {
            flags: input.u64()?,
            options: input.str()?,
        },
        15 => What::Run,
        16 => What::Backing,
        17 => What::Mqueue,
        18 => What::Writable,
        _ => return None,
    })
}

/// What is left of `path` below `directory`, with its slash.
pub fn below<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    if directory == "/" {
        return Some(path);
    }
    path.strip_prefix(directory)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The lines of `uid_map` or `gid_map` for `PrivateUsers=`, with `id` the
/// unit's own.
pub fn id_map(users: PrivateUsers, id: u32) -> Option<String> {
    Some(match users {
        PrivateUsers::No => return None,
        PrivateUsers::Own if id == 0 => "0 0 1\n".to_string(),
        PrivateUsers::Own => format!("0 0 1\n{id} {id} 1\n"),
        PrivateUsers::Identity => "0 0 65536\n".to_string(),
        PrivateUsers::Full => format!("0 0 {}\n", u32::MAX),
    })
}
