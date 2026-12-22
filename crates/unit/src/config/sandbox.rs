//! The settings that take files, devices, networks and kernel interfaces away
//! from a unit's processes: the sandboxing `systemd.exec(5)` describes.

use std::fmt;

use super::exec::{DirectoryKind, Exec, Preserve};
use super::{flag, Outcome, Scope};
use crate::name::{normalize_path, Name};
use crate::{dynamic, value, words};

/// `PrivateTmp=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateTmp {
    #[default]
    No,
    /// A directory of its own on the host's filesystem.
    Connected,
    /// A tmpfs nobody else sees.
    Disconnected,
}

impl PrivateTmp {
    pub fn as_str(self) -> &'static str {
        match self {
            PrivateTmp::No => "no",
            PrivateTmp::Connected => "connected",
            PrivateTmp::Disconnected => "disconnected",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtectSystem {
    #[default]
    No,
    Yes,
    Full,
    Strict,
}

impl ProtectSystem {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectSystem::No => "no",
            ProtectSystem::Yes => "yes",
            ProtectSystem::Full => "full",
            ProtectSystem::Strict => "strict",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtectHome {
    #[default]
    No,
    Yes,
    ReadOnly,
    Tmpfs,
}

impl ProtectHome {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectHome::No => "no",
            ProtectHome::Yes => "yes",
            ProtectHome::ReadOnly => "read-only",
            ProtectHome::Tmpfs => "tmpfs",
        }
    }
}

/// `ProtectProc=`: what becomes of the processes of other users in `/proc`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtectProc {
    #[default]
    Default,
    NoAccess,
    Invisible,
    Ptraceable,
}

impl ProtectProc {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectProc::Default => "default",
            other => other.hidepid(),
        }
    }

    /// The value of procfs's `hidepid=`.
    pub fn hidepid(self) -> &'static str {
        match self {
            ProtectProc::Default => "off",
            ProtectProc::NoAccess => "noaccess",
            ProtectProc::Invisible => "invisible",
            ProtectProc::Ptraceable => "ptraceable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtectControlGroups {
    #[default]
    No,
    /// Read-only.
    Yes,
    /// In a cgroup namespace.
    Private,
    /// In a cgroup namespace, read-only.
    Strict,
}

impl ProtectControlGroups {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectControlGroups::No => "no",
            ProtectControlGroups::Yes => "yes",
            ProtectControlGroups::Private => "private",
            ProtectControlGroups::Strict => "strict",
        }
    }

    pub fn needs_namespace(self) -> bool {
        matches!(
            self,
            ProtectControlGroups::Private | ProtectControlGroups::Strict
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProtectHostname {
    #[default]
    No,
    Yes,
    /// In a UTS namespace whose names it may change.
    Private,
}

impl ProtectHostname {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtectHostname::No => "no",
            ProtectHostname::Yes => "yes",
            ProtectHostname::Private => "private",
        }
    }
}

/// `PrivateUsers=`: which ids a user namespace of the service's own maps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivateUsers {
    #[default]
    No,
    /// Root and the unit's user and group.
    Own,
    /// The first 65536 ids.
    Identity,
    /// Every id.
    Full,
}

impl PrivateUsers {
    pub fn as_str(self) -> &'static str {
        match self {
            PrivateUsers::No => "no",
            PrivateUsers::Own => "self",
            PrivateUsers::Identity => "identity",
            PrivateUsers::Full => "full",
        }
    }
}

/// Which way mounts and unmounts spread between the service's mount namespace
/// and those it makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Propagation {
    Shared,
    Slave,
    Private,
}

impl Propagation {
    pub const ALL: [Propagation; 3] = [
        Propagation::Shared,
        Propagation::Slave,
        Propagation::Private,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Propagation::Shared => "shared",
            Propagation::Slave => "slave",
            Propagation::Private => "private",
        }
    }

    /// The `MS_*` flag of `mount(2)`.
    pub fn flag(self) -> u64 {
        match self {
            Propagation::Shared => 1 << 20,
            Propagation::Slave => 1 << 19,
            Propagation::Private => 1 << 18,
        }
    }
}

/// `KeyringMode=`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Keyring {
    Inherit,
    #[default]
    Private,
    /// A session keyring that links the user's.
    Shared,
}

impl Keyring {
    pub fn as_str(self) -> &'static str {
        match self {
            Keyring::Inherit => "inherit",
            Keyring::Private => "private",
            Keyring::Shared => "shared",
        }
    }
}

/// A path of `ReadWritePaths=` and its siblings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub path: String,
    /// `-`: it may be missing.
    pub optional: bool,
    /// `+`: it is below `RootDirectory=`.
    pub below_root: bool,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = |set, mark| if set { mark } else { "" };
        let optional = mark(self.optional, "-");
        write!(f, "{optional}{}{}", mark(self.below_root, "+"), self.path)
    }
}

/// An entry of `BindPaths=` or `BindReadOnlyPaths=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub source: String,
    pub destination: String,
    /// `-`: the source may be missing.
    pub optional: bool,
    /// With the mounts below the source.
    pub recursive: bool,
    pub read_only: bool,
}

/// An entry of `TemporaryFileSystem=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Temporary {
    pub path: String,
    pub options: String,
}

/// `RestrictAddressFamilies=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressFamilies {
    /// Only the named ones may be used, instead of all but them.
    pub allow_list: bool,
    pub families: Vec<u32>,
}

/// A kind of namespace by its name in `RestrictNamespaces=` and its
/// `CLONE_NEW*` bit.
pub const NAMESPACES: [(&str, u32); 8] = [
    ("cgroup", 0x0200_0000),
    ("ipc", 0x0800_0000),
    ("net", 0x4000_0000),
    ("mnt", 0x0002_0000),
    ("pid", 0x2000_0000),
    ("user", 0x1000_0000),
    ("uts", 0x0400_0000),
    ("time", 0x0000_0080),
];

const ALL_NAMESPACES: u32 = {
    let mut all = 0;
    let mut at = 0;
    while at < NAMESPACES.len() {
        all |= NAMESPACES[at].1;
        at += 1;
    }
    all
};

/// The address families by name. Their numbers are the same everywhere.
const ADDRESS_FAMILIES: [(&str, u32); 47] = [
    ("AF_UNSPEC", 0),
    ("AF_UNIX", 1),
    ("AF_LOCAL", 1),
    ("AF_INET", 2),
    ("AF_AX25", 3),
    ("AF_IPX", 4),
    ("AF_APPLETALK", 5),
    ("AF_NETROM", 6),
    ("AF_BRIDGE", 7),
    ("AF_ATMPVC", 8),
    ("AF_X25", 9),
    ("AF_INET6", 10),
    ("AF_ROSE", 11),
    ("AF_DECnet", 12),
    ("AF_NETBEUI", 13),
    ("AF_SECURITY", 14),
    ("AF_KEY", 15),
    ("AF_NETLINK", 16),
    ("AF_ROUTE", 16),
    ("AF_PACKET", 17),
    ("AF_ASH", 18),
    ("AF_ECONET", 19),
    ("AF_ATMSVC", 20),
    ("AF_RDS", 21),
    ("AF_SNA", 22),
    ("AF_IRDA", 23),
    ("AF_PPPOX", 24),
    ("AF_WANPIPE", 25),
    ("AF_LLC", 26),
    ("AF_IB", 27),
    ("AF_MPLS", 28),
    ("AF_CAN", 29),
    ("AF_TIPC", 30),
    ("AF_BLUETOOTH", 31),
    ("AF_IUCV", 32),
    ("AF_RXRPC", 33),
    ("AF_ISDN", 34),
    ("AF_PHONET", 35),
    ("AF_IEEE802154", 36),
    ("AF_CAIF", 37),
    ("AF_ALG", 38),
    ("AF_NFC", 39),
    ("AF_VSOCK", 40),
    ("AF_KCM", 41),
    ("AF_QIPCRTR", 42),
    ("AF_SMC", 43),
    ("AF_XDP", 44),
];

/// The name of an address family. Of two the common one comes first above.
pub fn family_name(number: u32) -> Option<&'static str> {
    let known = ADDRESS_FAMILIES
        .iter()
        .find(|(_, family)| *family == number);
    known.map(|(name, _)| *name)
}

/// The bits of `SecureBits=` by name.
const SECURE_BITS: [(&str, u32); 6] = [
    ("noroot", 1 << 0),
    ("noroot-locked", 1 << 1),
    ("no-setuid-fixup", 1 << 2),
    ("no-setuid-fixup-locked", 1 << 3),
    ("keep-caps", 1 << 4),
    ("keep-caps-locked", 1 << 5),
];

const CAP_SYS_MODULE: u64 = 1 << 16;
const CAP_SYS_RAWIO: u64 = 1 << 17;
const CAP_SYS_TIME: u64 = 1 << 25;
const CAP_MKNOD: u64 = 1 << 27;
const CAP_SYSLOG: u64 = 1 << 34;
const CAP_WAKE_ALARM: u64 = 1 << 35;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sandbox {
    pub private_tmp: PrivateTmp,
    /// What `private_tmp` comes to for `/var/tmp`.
    pub private_var_tmp: PrivateTmp,
    pub private_devices: bool,
    pub private_mounts: Option<bool>,
    pub propagation: Option<Propagation>,
    pub mount_api: Option<bool>,
    pub bind_log_sockets: Option<bool>,
    pub protect_system: ProtectSystem,
    pub protect_home: ProtectHome,
    pub protect_proc: ProtectProc,
    /// `ProcSubset=pid`: `/proc` shows nothing but processes.
    pub only_processes: bool,
    pub read_write: Vec<Place>,
    pub read_only: Vec<Place>,
    pub inaccessible: Vec<Place>,
    pub exec: Vec<Place>,
    pub no_exec: Vec<Place>,
    pub binds: Vec<Bind>,
    pub temporary: Vec<Temporary>,
    pub root_directory: Option<String>,
    /// Only `ExecStart=` runs in `root_directory`.
    pub root_start_only: bool,
    pub protect_clock: bool,
    pub protect_control_groups: ProtectControlGroups,
    pub protect_hostname: ProtectHostname,
    /// The host name in the service's UTS namespace.
    pub hostname: Option<String>,
    pub protect_kernel_logs: bool,
    pub protect_kernel_modules: bool,
    pub protect_kernel_tunables: bool,
    pub private_users: PrivateUsers,
    pub private_network: bool,
    pub private_ipc: bool,
    pub private_pids: bool,
    pub network_namespace: Option<String>,
    pub ipc_namespace: Option<String>,
    pub user_namespace: Option<String>,
    /// The `CLONE_NEW*` bits of the namespaces it may still make and enter,
    /// if it may not all.
    pub namespaces: Option<u32>,
    pub address_families: Option<AddressFamilies>,
    pub restrict_realtime: bool,
    pub restrict_suid_sgid: bool,
    pub lock_personality: bool,
    pub memory_deny_write_execute: bool,
    pub remove_ipc: bool,
    pub secure_bits: u32,
    pub keyring: Keyring,
}

impl Sandbox {
    /// Applies `key`, if it is one of these settings.
    pub(super) fn set(
        &mut self,
        key: &str,
        value: &str,
        scope: &Scope<'_>,
    ) -> Result<Outcome, String> {
        match key {
            "PrivateTmp" => {
                self.private_tmp = choice(
                    value,
                    PrivateTmp::Connected,
                    &[
                        ("connected", PrivateTmp::Connected),
                        ("disconnected", PrivateTmp::Disconnected),
                    ],
                )?;
            }
            "PrivateDevices" => self.private_devices = switch(value)?,
            "PrivateMounts" => self.private_mounts = maybe(value)?,
            "MountAPIVFS" => self.mount_api = maybe(value)?,
            "BindLogSockets" => self.bind_log_sockets = maybe(value)?,
            "MountFlags" => {
                self.propagation = match value {
                    "" => None,
                    "shared" => Some(Propagation::Shared),
                    "slave" => Some(Propagation::Slave),
                    "private" => Some(Propagation::Private),
                    _ => return Err("not a kind of mount propagation".to_string()),
                };
            }
            "ProtectSystem" => {
                self.protect_system = choice(
                    value,
                    ProtectSystem::Yes,
                    &[
                        ("full", ProtectSystem::Full),
                        ("strict", ProtectSystem::Strict),
                    ],
                )?;
            }
            "ProtectHome" => {
                self.protect_home = choice(
                    value,
                    ProtectHome::Yes,
                    &[
                        ("read-only", ProtectHome::ReadOnly),
                        ("tmpfs", ProtectHome::Tmpfs),
                    ],
                )?;
            }
            "ProtectProc" => {
                self.protect_proc = match value {
                    "" | "default" => ProtectProc::Default,
                    "noaccess" => ProtectProc::NoAccess,
                    "invisible" => ProtectProc::Invisible,
                    "ptraceable" => ProtectProc::Ptraceable,
                    _ => return Err("not a value of hidepid=".to_string()),
                };
            }
            "ProcSubset" => {
                self.only_processes = match value {
                    "" | "all" => false,
                    "pid" => true,
                    _ => return Err("not a subset of /proc".to_string()),
                };
            }
            "ReadWritePaths" | "ReadWriteDirectories" => {
                return places(&mut self.read_write, value, scope);
            }
            "ReadOnlyPaths" | "ReadOnlyDirectories" => {
                return places(&mut self.read_only, value, scope);
            }
            "InaccessiblePaths" | "InaccessibleDirectories" => {
                return places(&mut self.inaccessible, value, scope);
            }
            "ExecPaths" => return places(&mut self.exec, value, scope),
            "NoExecPaths" => return places(&mut self.no_exec, value, scope),
            "BindPaths" | "BindReadOnlyPaths" => {
                let read_only = key == "BindReadOnlyPaths";
                return entries(&mut self.binds, value, |word| bind(word, read_only, scope));
            }
            "TemporaryFileSystem" => {
                return entries(&mut self.temporary, value, |word| {
                    let (place, options) = word.split_once(':').unwrap_or((word, ""));
                    Ok(Temporary {
                        path: path(place, scope)?,
                        options: options.to_string(),
                    })
                });
            }
            "RootDirectory" => {
                self.root_directory = match value {
                    "" => None,
                    _ => Some(path(value, scope)?),
                };
            }
            "ProtectClock" => self.protect_clock = switch(value)?,
            "ProtectControlGroups" => {
                self.protect_control_groups = choice(
                    value,
                    ProtectControlGroups::Yes,
                    &[
                        ("private", ProtectControlGroups::Private),
                        ("strict", ProtectControlGroups::Strict),
                    ],
                )?;
            }
            "ProtectHostname" => {
                let (kind, name) = match value.split_once(':') {
                    Some((kind, name)) => (kind, Some(scope.expand(name)?)),
                    None => (value, None),
                };
                let known = [("private", ProtectHostname::Private)];
                let protect = choice(kind, ProtectHostname::Yes, &known)?;
                if let Some(name) = &name {
                    if protect == ProtectHostname::No || !is_hostname(name) {
                        return Err("not a host name to set".to_string());
                    }
                }
                (self.protect_hostname, self.hostname) = (protect, name);
            }
            "ProtectKernelLogs" => self.protect_kernel_logs = switch(value)?,
            "ProtectKernelModules" => self.protect_kernel_modules = switch(value)?,
            "ProtectKernelTunables" => self.protect_kernel_tunables = switch(value)?,
            "PrivateUsers" => {
                if value == "managed" {
                    return Ok(Outcome::Refused(
                        "PrivateUsers=managed needs a service that hands out ids".to_string(),
                    ));
                }
                self.private_users = choice(
                    value,
                    PrivateUsers::Own,
                    &[
                        ("self", PrivateUsers::Own),
                        ("identity", PrivateUsers::Identity),
                        ("full", PrivateUsers::Full),
                    ],
                )?;
            }
            "PrivateNetwork" => self.private_network = switch(value)?,
            "PrivateIPC" => self.private_ipc = switch(value)?,
            "PrivatePIDs" => self.private_pids = switch(value)?,
            "NetworkNamespacePath" | "IPCNamespacePath" | "UserNamespacePath" => {
                let place = match value {
                    "" => None,
                    _ => Some(path(value, scope)?),
                };
                match key {
                    "NetworkNamespacePath" => self.network_namespace = place,
                    "IPCNamespacePath" => self.ipc_namespace = place,
                    _ => self.user_namespace = place,
                }
            }
            "RestrictNamespaces" => self.restrict_namespaces(value)?,
            "RestrictAddressFamilies" => return self.restrict_families(value),
            "RestrictRealtime" => self.restrict_realtime = switch(value)?,
            "RestrictSUIDSGID" => self.restrict_suid_sgid = switch(value)?,
            "LockPersonality" => self.lock_personality = switch(value)?,
            "MemoryDenyWriteExecute" => self.memory_deny_write_execute = switch(value)?,
            "RemoveIPC" => self.remove_ipc = switch(value)?,
            "SecureBits" => {
                if value.is_empty() {
                    self.secure_bits = 0;
                }
                for word in value.split_whitespace() {
                    let bit = SECURE_BITS.iter().find(|(name, _)| *name == word);
                    let (_, bit) = bit.ok_or_else(|| format!("no such bit: {word}"))?;
                    self.secure_bits |= bit;
                }
            }
            "KeyringMode" => {
                self.keyring = match value {
                    "" | "private" => Keyring::Private,
                    "inherit" => Keyring::Inherit,
                    "shared" => Keyring::Shared,
                    _ => return Err("not a keyring mode".to_string()),
                };
            }
            _ => return Ok(Outcome::Unknown),
        }
        Ok(Outcome::Applied)
    }

    fn restrict_namespaces(&mut self, value: &str) -> Result<(), String> {
        let (inverted, names) = match value.strip_prefix('~') {
            Some(names) => (true, names),
            None => (false, value),
        };
        let retained = match value::boolean(value) {
            _ if value.is_empty() => None,
            Some(true) => Some(0),
            Some(false) => None,
            None => {
                let mut named = 0;
                for word in names.split_whitespace() {
                    let kind = NAMESPACES.iter().find(|(name, _)| *name == word);
                    named |= kind.ok_or_else(|| format!("no such namespace: {word}"))?.1;
                }
                Some(match (self.namespaces, inverted) {
                    (None, true) => ALL_NAMESPACES & !named,
                    (None, false) => named,
                    (Some(retained), true) => retained & !named,
                    (Some(retained), false) => retained | named,
                })
            }
        };
        self.namespaces = retained.filter(|retained| *retained != ALL_NAMESPACES);
        Ok(())
    }

    fn restrict_families(&mut self, value: &str) -> Result<Outcome, String> {
        let (inverted, names) = match value.strip_prefix('~') {
            Some(names) => (true, names),
            None => (false, value),
        };
        if value.is_empty() || value == "none" {
            self.address_families = (value == "none").then_some(AddressFamilies {
                allow_list: true,
                families: Vec::new(),
            });
            return Ok(Outcome::Applied);
        }
        let set = self.address_families.get_or_insert(AddressFamilies {
            allow_list: !inverted,
            families: Vec::new(),
        });
        let mut unknown = Vec::new();
        for word in names.split_whitespace() {
            let Some((_, family)) = ADDRESS_FAMILIES.iter().find(|(name, _)| *name == word) else {
                unknown.push(word);
                continue;
            };
            set.families.retain(|known| known != family);
            if set.allow_list != inverted {
                set.families.push(*family);
            }
        }
        Ok(match unknown.is_empty() {
            true => Outcome::Applied,
            false => Outcome::Partly(format!("no such address families: {}", unknown.join(" "))),
        })
    }

    /// Whether the unit has a root other than the host's.
    pub fn has_root(&self) -> bool {
        self.root_directory.as_deref().is_some_and(|it| it != "/")
    }

    pub fn needs_network_namespace(&self) -> bool {
        self.private_network || self.network_namespace.is_some()
    }

    pub fn needs_ipc_namespace(&self) -> bool {
        self.private_ipc || self.ipc_namespace.is_some()
    }

    /// Whether `/proc`, `/sys`, `/dev` and `/run` are to be there.
    pub fn mounts_api(&self) -> bool {
        self.mount_api.unwrap_or(self.has_root())
    }

    /// Whether the journal's sockets are to be there.
    pub fn binds_log_sockets(&self) -> bool {
        self.bind_log_sockets
            .unwrap_or(self.mounts_api() || self.has_root() && self.private_devices)
    }
}

/// A kind of namespace that a process may run without, where the kernel has
/// none or does not let the manager make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Namespace {
    Mount,
    Uts,
    Cgroup,
}

impl Namespace {
    const ALL: [Namespace; 3] = [Namespace::Mount, Namespace::Uts, Namespace::Cgroup];

    pub fn as_str(self) -> &'static str {
        match self {
            Namespace::Mount => "mount",
            Namespace::Uts => "uts",
            Namespace::Cgroup => "cgroup",
        }
    }

    pub fn parse(name: &str) -> Option<Namespace> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// The settings in `sandbox` that need such a namespace for what they do,
    /// or for a part of it.
    pub fn settings(self, sandbox: &Sandbox) -> Vec<&'static str> {
        let binds = |read_only| sandbox.binds.iter().any(|bind| bind.read_only == read_only);
        let rows: &[(&'static str, bool)] = match self {
            Namespace::Cgroup => &[(
                "ProtectControlGroups",
                sandbox.protect_control_groups.needs_namespace(),
            )],
            Namespace::Uts => &[(
                "ProtectHostname",
                sandbox.protect_hostname != ProtectHostname::No,
            )],
            Namespace::Mount => &[
                ("BindLogSockets", sandbox.binds_log_sockets()),
                ("BindPaths", binds(false)),
                ("BindReadOnlyPaths", binds(true)),
                ("ExecPaths", !sandbox.exec.is_empty()),
                ("InaccessiblePaths", !sandbox.inaccessible.is_empty()),
                (
                    "MountFlags",
                    !matches!(sandbox.propagation, None | Some(Propagation::Shared)),
                ),
                ("NoExecPaths", !sandbox.no_exec.is_empty()),
                ("PrivateDevices", sandbox.private_devices),
                ("PrivateMounts", sandbox.private_mounts == Some(true)),
                ("PrivateTmp", sandbox.private_tmp != PrivateTmp::No),
                ("ProcSubset", sandbox.only_processes),
                (
                    "ProtectControlGroups",
                    sandbox.protect_control_groups != ProtectControlGroups::No,
                ),
                ("ProtectHome", sandbox.protect_home != ProtectHome::No),
                ("ProtectKernelLogs", sandbox.protect_kernel_logs),
                ("ProtectKernelModules", sandbox.protect_kernel_modules),
                ("ProtectKernelTunables", sandbox.protect_kernel_tunables),
                ("ProtectProc", sandbox.protect_proc != ProtectProc::Default),
                ("ProtectSystem", sandbox.protect_system != ProtectSystem::No),
                ("ReadOnlyPaths", !sandbox.read_only.is_empty()),
            ],
        };
        let asked = rows.iter().filter(|(_, asks)| *asks);
        asked.map(|(name, _)| *name).collect()
    }
}

impl Exec {
    /// Applies what the sandboxing settings imply for each other and for the
    /// capabilities. `default_dependencies` says whether the unit waits for
    /// `/var` to be mounted, or `var_mounted` that it does so on its own. A
    /// user that exists only while the unit `name` runs has the name of it.
    pub(super) fn settle_sandbox(
        &mut self,
        name: &Name,
        default_dependencies: bool,
        var_mounted: bool,
    ) {
        let sandbox = &mut self.sandbox;
        if self.dynamic_user {
            let user = self.user.get_or_insert_with(|| dynamic::user_name(name));
            self.group.get_or_insert_with(|| user.clone());
            // Nothing the user owns may outlive the service: the next one
            // may get the same id.
            if sandbox.private_tmp == PrivateTmp::No {
                sandbox.private_tmp = PrivateTmp::Disconnected;
            }
            sandbox.remove_ipc = true;
            sandbox.protect_system = ProtectSystem::Strict;
            if sandbox.protect_home == ProtectHome::No {
                sandbox.protect_home = ProtectHome::ReadOnly;
            }
            sandbox.restrict_suid_sgid = true;
            self.no_new_privileges = true;
        }
        let waits = default_dependencies || sandbox.has_root() || var_mounted;
        sandbox.private_var_tmp = match sandbox.private_tmp {
            PrivateTmp::Disconnected if !waits => PrivateTmp::No,
            kind => kind,
        };
        let mut lost = 0;
        for (setting, capabilities) in [
            (sandbox.private_devices, CAP_MKNOD | CAP_SYS_RAWIO),
            (sandbox.protect_kernel_modules, CAP_SYS_MODULE),
            (sandbox.protect_kernel_logs, CAP_SYSLOG),
            (sandbox.protect_clock, CAP_SYS_TIME | CAP_WAKE_ALARM),
        ] {
            if setting {
                lost |= capabilities;
            }
        }
        if lost != 0 {
            let bounding = self.bounding.unwrap_or(super::exec::ALL_CAPABILITIES);
            self.bounding = Some(bounding & !lost);
        }
        for directories in &mut self.directories {
            directories.settle();
        }
    }

    /// Whether the directories of `kind` are out of reach of everyone but the
    /// service, below a `private` that only root may enter: the owner is a
    /// user that exists only while the service runs.
    pub fn is_private(&self, kind: DirectoryKind) -> bool {
        self.dynamic_user
            && match kind {
                DirectoryKind::Configuration => false,
                DirectoryKind::Runtime => self.runtime_preserve != Preserve::No,
                _ => true,
            }
    }

    /// What no process can be run with, if the settings ask for it.
    pub(super) fn contradiction(&self, is_service: bool) -> Option<String> {
        let sandbox = &self.sandbox;
        let directory = self.working_directory.as_ref().map(|it| it.path.as_str());
        let problem = if sandbox.private_pids && !is_service {
            "PrivatePIDs= is for services"
        } else if sandbox.private_pids && self.pam_name.is_some() {
            "PAMName= with PrivatePIDs="
        } else if sandbox.user_namespace.is_some() && sandbox.private_users != PrivateUsers::No {
            "PrivateUsers= with UserNamespacePath="
        } else if self.dynamic_user && directory == Some("~") {
            "WorkingDirectory=~ with DynamicUser=, whose user has no home"
        } else {
            return None;
        };
        Some(problem.to_string())
    }

    /// Whether any setting is kept with a system call filter.
    pub fn has_filter(&self) -> bool {
        let sandbox = &self.sandbox;
        self.call_filter.is_some()
            || self.native_calls_only
            || sandbox.lock_personality
            || sandbox.memory_deny_write_execute
            || sandbox.private_devices
            || sandbox.protect_clock
            || sandbox.protect_hostname == ProtectHostname::Yes
            || sandbox.protect_kernel_tunables
            || sandbox.protect_kernel_modules
            || sandbox.protect_kernel_logs
            || sandbox.address_families.is_some()
            || sandbox.namespaces.is_some()
            || sandbox.restrict_realtime
            || sandbox.restrict_suid_sgid
    }
}

/// A boolean that an empty value resets.
fn switch(value: &str) -> Result<bool, String> {
    if value.is_empty() {
        return Ok(false);
    }
    flag(value)
}

/// A boolean that an empty value leaves to the other settings.
fn maybe(value: &str) -> Result<Option<bool>, String> {
    match value {
        "" => Ok(None),
        _ => flag(value).map(Some),
    }
}

/// A value that is a boolean or one of `more`.
fn choice<T: Copy + Default>(value: &str, yes: T, more: &[(&str, T)]) -> Result<T, String> {
    if let Some((_, named)) = more.iter().find(|(name, _)| *name == value) {
        return Ok(*named);
    }
    match value::boolean(value) {
        _ if value.is_empty() => Ok(T::default()),
        Some(true) => Ok(yes),
        Some(false) => Ok(T::default()),
        None => {
            let names: Vec<&str> = more.iter().map(|(name, _)| *name).collect();
            Err(format!("neither a boolean nor {}", names.join(" or ")))
        }
    }
}

fn path(text: &str, scope: &Scope<'_>) -> Result<String, String> {
    let path = scope.expand(text)?;
    normalize_path(&path).ok_or(format!("not an absolute path: {path}"))
}

/// Adds what `parse` makes of each word of `value`, and skips the words that
/// make no sense. An empty value empties the list.
fn entries<T>(
    list: &mut Vec<T>,
    value: &str,
    parse: impl Fn(&str) -> Result<T, String>,
) -> Result<Outcome, String> {
    if value.is_empty() {
        list.clear();
        return Ok(Outcome::Applied);
    }
    let mut problems = Vec::new();
    for word in words::split(value).map_err(|error| error.to_string())? {
        match parse(&word) {
            Ok(entry) => list.push(entry),
            Err(problem) => problems.push(problem),
        }
    }
    Ok(match problems.is_empty() {
        true => Outcome::Applied,
        false => Outcome::Partly(problems.join(", ")),
    })
}

fn places(list: &mut Vec<Place>, value: &str, scope: &Scope<'_>) -> Result<Outcome, String> {
    entries(list, value, |word| {
        let (optional, rest) = strip(word, '-');
        let (below_root, rest) = strip(rest, '+');
        Ok(Place {
            path: path(rest, scope)?,
            optional,
            below_root,
        })
    })
}

fn strip(text: &str, prefix: char) -> (bool, &str) {
    match text.strip_prefix(prefix) {
        Some(rest) => (true, rest),
        None => (false, text),
    }
}

fn bind(word: &str, read_only: bool, scope: &Scope<'_>) -> Result<Bind, String> {
    let (optional, word) = strip(word, '-');
    let mut parts = word.split(':');
    let source = path(parts.next().unwrap_or_default(), scope)?;
    let destination = match parts.next() {
        Some(destination) => path(destination, scope)?,
        None => source.clone(),
    };
    let recursive = match parts.next() {
        None | Some("" | "rbind") => true,
        Some("norbind") => false,
        Some(option) => return Err(format!("neither rbind nor norbind: {option}")),
    };
    Ok(Bind {
        source,
        destination,
        optional,
        recursive,
        read_only,
    })
}

fn is_hostname(name: &str) -> bool {
    let label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    name.len() <= 64 && name.split('.').all(label)
}
