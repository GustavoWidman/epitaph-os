//! Properties of what a unit's processes run in: their environment, who they
//! are and what is kept from them.
//!
//! There is a row only for what the supervisor carries out. A setting that is
//! read and left alone is in `SettingsNotApplied`, and has none here.

use std::collections::BTreeSet;
use std::net::IpAddr;

use dbus::Value;
use dbus::Value::{Bool, Bytes, Struct, I32, U32, U64};

use super::properties::{bind_rules, optional, row, string, strings, Table};
use crate::config::exec::{Directories, DirectoryKind, Exec, Stream, LIMITS};
use crate::config::resources::DevicePolicy;
use crate::config::sandbox::{
    family_name, Place, PrivateTmp, PrivateUsers, Propagation, ProtectControlGroups,
    ProtectHostname,
};
use crate::config::Unit;
use crate::manager::InheritedLimits;
use crate::seccomp;

/// `SystemCallErrorNumber` of a unit whose filtered calls end the process.
const KILLS: i32 = i32::MAX - 1;
/// `MS_REC`, of a bind mount with those below it.
pub(in crate::manager) const RECURSIVE: u64 = 1 << 14;

/// Each variable at the place where it is first set, with its last value.
fn environment(set: &[(String, String)]) -> Value {
    let first = set
        .iter()
        .enumerate()
        .filter(|(at, (name, _))| !set[..*at].iter().any(|(before, _)| before == name));
    strings(first.map(|(_, (name, _))| {
        let last = set.iter().rev().find(|(other, _)| other == name);
        format!("{name}={}", last.map_or("", |(_, value)| value))
    }))
}

fn places(places: &[Place]) -> Value {
    strings(places.iter().map(Place::to_string))
}

fn binds(exec: &Exec, read_only: bool) -> Value {
    let binds = exec.sandbox.binds.iter();
    let fields = binds.filter(|it| it.read_only == read_only).map(|it| {
        Struct(vec![
            string(&it.source),
            string(&it.destination),
            Bool(it.optional),
            U64(if it.recursive { RECURSIVE } else { 0 }),
        ])
    });
    Value::Array("(ssbt)".into(), fields.collect())
}

/// Whether the list is of what is allowed, and the list.
fn list(allows: bool, names: Vec<String>) -> Value {
    Struct(vec![Bool(allows), strings(names)])
}

fn families(exec: &Exec) -> Value {
    let Some(set) = &exec.sandbox.address_families else {
        return list(false, Vec::new());
    };
    let names = set.families.iter().filter_map(|it| family_name(*it));
    let mut names: Vec<String> = names.map(str::to_string).collect();
    names.sort_unstable();
    list(set.allow_list, names)
}

/// The directories with each link to them. One without links has an empty one,
/// so that its flag, 1 for a directory that is read-only, is told too.
fn links(directories: &Directories) -> Value {
    let mut links = Vec::new();
    for directory in &directories.list {
        let mut add = |link: &str| {
            links.push(Struct(vec![
                string(&directory.path),
                string(link),
                U64(directory.read_only.into()),
            ]));
        };
        match directory.links.as_slice() {
            [] => add(""),
            all => all.iter().for_each(|link| add(link)),
        }
    }
    Value::Array("(sst)".into(), links)
}

macro_rules! switches {
    ($($name:literal => $field:ident,)*) => {
        &[$(row($name, "b", |it, _| Bool(it.sandbox.$field)),)*]
    };
}

pub(super) const SWITCHES: Table<Exec> = switches! {
    "PrivateDevices" => private_devices,
    "PrivateIPC" => private_ipc,
    "PrivateNetwork" => private_network,
    "ProtectClock" => protect_clock,
    "ProtectKernelLogs" => protect_kernel_logs,
    "ProtectKernelModules" => protect_kernel_modules,
    "ProtectKernelTunables" => protect_kernel_tunables,
    "RestrictRealtime" => restrict_realtime,
    "RestrictSUIDSGID" => restrict_suid_sgid,
    "LockPersonality" => lock_personality,
    "MemoryDenyWriteExecute" => memory_deny_write_execute,
    "RemoveIPC" => remove_ipc,
};

macro_rules! directories {
    ($($name:literal => $kind:ident,)*) => {
        &[$(
            row($name, "as", |it, _| {
                let list = &it.directories[DirectoryKind::$kind as usize].list;
                strings(list.iter().map(|it| it.path.as_str()))
            }),
            row(concat!($name, "Mode"), "u", |it, _| {
                U32(it.directories[DirectoryKind::$kind as usize].mode)
            }),
        )*]
    };
}

pub(super) const DIRECTORIES: Table<Exec> = directories! {
    "RuntimeDirectory" => Runtime,
    "StateDirectory" => State,
    "CacheDirectory" => Cache,
    "LogsDirectory" => Logs,
    "ConfigurationDirectory" => Configuration,
};

macro_rules! directory_links {
    ($($name:literal => $kind:ident,)*) => {
        &[$(
            row($name, "a(sst)", |it, _| {
                links(&it.directories[DirectoryKind::$kind as usize])
            }),
        )*]
    };
}

pub(super) const DIRECTORY_LINKS: Table<Exec> = directory_links! {
    "RuntimeDirectorySymlink" => Runtime,
    "StateDirectorySymlink" => State,
    "CacheDirectorySymlink" => Cache,
    "LogsDirectorySymlink" => Logs,
};

/// Next to the settings is the filter of processes without one.
pub(super) const CORE_DUMPS: Table<Exec, u64> = &[row("CoredumpFilter", "t", |it, own| {
    U64(it.coredump_filter.unwrap_or(*own))
})];

/// What a process of the unit gets of the soft or hard value of a limit.
fn limit(exec: &Exec, inherited: &InheritedLimits, resource: usize, hard: bool) -> Value {
    let set = exec
        .limits
        .iter()
        .find(|limit| limit.resource == resource as u32)
        .map(|limit| (limit.soft, limit.hard));
    // What `RestrictRealtime=` takes away if the unit does not say.
    let denied = (LIMITS[resource] == "RTPRIO" && exec.sandbox.restrict_realtime).then_some((0, 0));
    let (soft, most) = set.or(denied).unwrap_or(inherited[resource]);
    U64(if hard { most } else { soft })
}

macro_rules! limits {
    ($($resource:literal $name:literal),* $(,)?) => {
        &[$(
            row(concat!("Limit", $name), "t", |it, inherited| {
                limit(it, inherited, $resource, true)
            }),
            row(concat!("Limit", $name, "Soft"), "t", |it, inherited| {
                limit(it, inherited, $resource, false)
            }),
        )*]
    };
}

macro_rules! default_limits {
    ($($resource:literal $name:literal),* $(,)?) => {
        &[$(
            row(concat!("DefaultLimit", $name), "t", |limits, _| U64(limits[$resource].1)),
            row(concat!("DefaultLimit", $name, "Soft"), "t", |limits, _| U64(limits[$resource].0)),
        )*]
    };
}

/// The limits of a unit whose files say nothing of them.
pub(super) const DEFAULT_LIMITS: Table<InheritedLimits> = default_limits! {
    0 "CPU", 1 "FSIZE", 2 "DATA", 3 "STACK", 4 "CORE", 5 "RSS", 6 "NPROC", 7 "NOFILE",
    8 "MEMLOCK", 9 "AS", 10 "LOCKS", 11 "SIGPENDING", 12 "MSGQUEUE", 13 "NICE",
    14 "RTPRIO", 15 "RTTIME",
};

pub(super) const LIMIT_PROPERTIES: Table<Exec, InheritedLimits> = limits! {
    0 "CPU", 1 "FSIZE", 2 "DATA", 3 "STACK", 4 "CORE", 5 "RSS", 6 "NPROC", 7 "NOFILE",
    8 "MEMLOCK", 9 "AS", 10 "LOCKS", 11 "SIGPENDING", 12 "MSGQUEUE", 13 "NICE",
    14 "RTPRIO", 15 "RTTIME",
};

/// The name of the descriptor a stream is, if it is one of a socket unit.
fn descriptor_name(stream: &Stream) -> Value {
    match stream {
        Stream::Named(name) => string(name),
        _ => string(""),
    }
}

pub(super) fn stream_name(stream: &Stream) -> Value {
    string(match stream {
        Stream::Inherit => "inherit",
        Stream::Null => "null",
        Stream::Journal => "journal",
        Stream::Kmsg => "kmsg",
        Stream::Console => "journal+console",
        Stream::Tty => "tty",
        Stream::Socket => "socket",
        Stream::Named(_) => "fd",
        Stream::File(_) => "file",
        Stream::Append(_) => "append",
        Stream::Truncate(_) => "truncate",
        Stream::Data => "data",
    })
}

pub(super) const EXEC: Table<Exec> = &[
    row("StandardInput", "s", |it, _| stream_name(&it.stdin)),
    row("StandardInputData", "ay", |it, _| {
        Bytes(it.stdin_data.clone())
    }),
    row("StandardInputFileDescriptorName", "s", |it, _| {
        descriptor_name(&it.stdin)
    }),
    row("StandardOutput", "s", |it, _| stream_name(&it.stdout)),
    row("StandardOutputFileDescriptorName", "s", |it, _| {
        descriptor_name(&it.stdout)
    }),
    row("StandardError", "s", |it, _| stream_name(&it.stderr)),
    row("StandardErrorFileDescriptorName", "s", |it, _| {
        descriptor_name(&it.stderr)
    }),
    row("SyslogIdentifier", "s", |it, _| {
        optional(it.syslog_identifier.as_deref())
    }),
    row("SyslogPriority", "i", |it, _| {
        I32(i32::from(it.syslog_facility) * 8 + i32::from(it.syslog_level))
    }),
    row("SyslogLevel", "i", |it, _| I32(it.syslog_level.into())),
    row("SyslogLevelPrefix", "b", |it, _| Bool(it.syslog_prefix)),
    row("SyslogFacility", "i", |it, _| {
        I32(it.syslog_facility.into())
    }),
    row("Nice", "i", |it, _| I32(it.nice.unwrap_or(0))),
    row("Environment", "as", |it, _| environment(&it.environment)),
    row("EnvironmentFiles", "a(sb)", |it, _| {
        let files = it.environment_files.iter();
        let fields = files.map(|(path, optional)| Struct(vec![string(path), Bool(*optional)]));
        Value::Array("(sb)".into(), fields.collect())
    }),
    row("PassEnvironment", "as", |it, _| {
        strings(&it.pass_environment)
    }),
    row("UnsetEnvironment", "as", |it, _| {
        strings(&it.unset_environment)
    }),
    row("ExecSearchPath", "as", |it, _| strings(&it.search_path)),
    row("WorkingDirectory", "s", |it, _| {
        let Some(directory) = &it.working_directory else {
            return string("");
        };
        // systemd's setting has a `-` where its property has this.
        let optional = if directory.optional { "!" } else { "" };
        string(format!("{optional}{}", directory.path))
    }),
    row("UMask", "u", |it, _| U32(it.umask)),
    row("LogExtraFields", "aay", |it, _| {
        let fields = it.log_extra_fields.iter();
        let fields = fields.map(|field| Value::Bytes(field.clone().into_bytes()));
        Value::Array("ay".into(), fields.collect())
    }),
    row("User", "s", |it, _| optional(it.user.as_deref())),
    row("Group", "s", |it, _| optional(it.group.as_deref())),
    row("SupplementaryGroups", "as", |it, _| {
        strings(&it.supplementary_groups)
    }),
    row("DynamicUser", "b", |it, _| Bool(it.dynamic_user)),
    row("PAMName", "s", |it, _| optional(it.pam_name.as_deref())),
    row("CapabilityBoundingSet", "t", |it, _| {
        U64(it.bounding.unwrap_or(u64::MAX))
    }),
    row("AmbientCapabilities", "t", |it, _| U64(it.ambient)),
    row(
        "SecureBits",
        "i",
        |it, _| I32(it.sandbox.secure_bits as i32),
    ),
    row("NoNewPrivileges", "b", |it, _| Bool(it.no_new_privileges)),
    row("KeyringMode", "s", |it, _| {
        string(it.sandbox.keyring.as_str())
    }),
    row("RootDirectory", "s", |it, _| {
        optional(it.sandbox.root_directory.as_deref())
    }),
    row("MountAPIVFS", "b", |it, _| Bool(it.sandbox.mounts_api())),
    row("BindLogSockets", "b", |it, _| {
        Bool(it.sandbox.binds_log_sockets())
    }),
    row("MountFlags", "t", |it, _| {
        U64(it.sandbox.propagation.map_or(0, Propagation::flag))
    }),
    row("BindPaths", "a(ssbt)", |it, _| binds(it, false)),
    row("BindReadOnlyPaths", "a(ssbt)", |it, _| binds(it, true)),
    row("TemporaryFileSystem", "a(ss)", |it, _| {
        let mounts = it.sandbox.temporary.iter();
        let fields = mounts.map(|it| Struct(vec![string(&it.path), string(&it.options)]));
        Value::Array("(ss)".into(), fields.collect())
    }),
    row("ReadWritePaths", "as", |it, _| {
        places(&it.sandbox.read_write)
    }),
    row("ReadOnlyPaths", "as", |it, _| places(&it.sandbox.read_only)),
    row("InaccessiblePaths", "as", |it, _| {
        places(&it.sandbox.inaccessible)
    }),
    row("ExecPaths", "as", |it, _| places(&it.sandbox.exec)),
    row("NoExecPaths", "as", |it, _| places(&it.sandbox.no_exec)),
    row("PrivateMounts", "b", |it, _| {
        Bool(it.sandbox.private_mounts == Some(true))
    }),
    row("PrivateTmp", "b", |it, _| {
        Bool(it.sandbox.private_tmp != PrivateTmp::No)
    }),
    row("PrivateTmpEx", "s", |it, _| {
        string(it.sandbox.private_tmp.as_str())
    }),
    row("PrivateUsers", "b", |it, _| {
        Bool(it.sandbox.private_users != PrivateUsers::No)
    }),
    row("PrivateUsersEx", "s", |it, _| {
        string(it.sandbox.private_users.as_str())
    }),
    row("PrivatePIDs", "s", |it, _| {
        string(if it.sandbox.private_pids { "yes" } else { "no" })
    }),
    row("NetworkNamespacePath", "s", |it, _| {
        optional(it.sandbox.network_namespace.as_deref())
    }),
    row("IPCNamespacePath", "s", |it, _| {
        optional(it.sandbox.ipc_namespace.as_deref())
    }),
    row("UserNamespacePath", "s", |it, _| {
        optional(it.sandbox.user_namespace.as_deref())
    }),
    row("ProtectSystem", "s", |it, _| {
        string(it.sandbox.protect_system.as_str())
    }),
    row("ProtectHome", "s", |it, _| {
        string(it.sandbox.protect_home.as_str())
    }),
    row("ProtectProc", "s", |it, _| {
        string(it.sandbox.protect_proc.as_str())
    }),
    row("ProcSubset", "s", |it, _| {
        string(if it.sandbox.only_processes {
            "pid"
        } else {
            "all"
        })
    }),
    row("ProtectControlGroups", "b", |it, _| {
        Bool(it.sandbox.protect_control_groups != ProtectControlGroups::No)
    }),
    row("ProtectControlGroupsEx", "s", |it, _| {
        string(it.sandbox.protect_control_groups.as_str())
    }),
    row("ProtectHostname", "b", |it, _| {
        Bool(it.sandbox.protect_hostname != ProtectHostname::No)
    }),
    row("ProtectHostnameEx", "(ss)", |it, _| {
        Struct(vec![
            string(it.sandbox.protect_hostname.as_str()),
            optional(it.sandbox.hostname.as_deref()),
        ])
    }),
    row("RestrictNamespaces", "t", |it, _| {
        U64(it.sandbox.namespaces.map_or(u64::MAX, u64::from))
    }),
    row("RestrictAddressFamilies", "(bas)", |it, _| families(it)),
    row("SystemCallFilter", "(bas)", |it, _| match &it.call_filter {
        None => list(false, Vec::new()),
        Some(filter) => list(!filter.deny_list, seccomp::listed(filter)),
    }),
    row("SystemCallArchitectures", "as", |it, _| {
        strings(it.native_calls_only.then_some("native"))
    }),
    row("SystemCallErrorNumber", "i", |it, _| {
        let error = it.call_error.as_deref().and_then(seccomp::errno);
        I32(error.map_or(KILLS, |error| error as i32))
    }),
    row("TimeoutCleanUSec", "t", |it, _| U64(it.timeout_clean)),
    row("RuntimeDirectoryPreserve", "s", |it, _| {
        string(it.runtime_preserve.as_str())
    }),
];

/// What the kernel does for a unit's cgroup, without what it refused to.
pub(super) const FILTERS: Table<Unit, Vec<&'static str>> = &[
    row("IPAddressAllow", "a(iayu)", |unit, refused| {
        addresses(kept("IPAddressAllow", refused, &unit.resources.ip.allow))
    }),
    row("IPAddressDeny", "a(iayu)", |unit, refused| {
        addresses(kept("IPAddressDeny", refused, &unit.resources.ip.deny))
    }),
    row("SocketBindAllow", "a(iiqq)", |unit, refused| {
        bind_rules(kept(
            "SocketBindAllow",
            refused,
            &unit.resources.binds.allow,
        ))
    }),
    row("SocketBindDeny", "a(iiqq)", |unit, refused| {
        bind_rules(kept("SocketBindDeny", refused, &unit.resources.binds.deny))
    }),
    row("RestrictNetworkInterfaces", "(bas)", |unit, refused| {
        const NAME: &str = "RestrictNetworkInterfaces";
        let interfaces = &unit.resources.interfaces;
        match refused.contains(&NAME) {
            true => list(false, Vec::new()),
            false => list(interfaces.allow, interfaces.names.iter().cloned().collect()),
        }
    }),
    row("DevicePolicy", "s", |unit, refused| {
        let policy = match refused.contains(&"DevicePolicy") {
            true => DevicePolicy::Auto,
            false => unit.resources.devices.policy,
        };
        string(policy.as_str())
    }),
    row("DeviceAllow", "a(ss)", |unit, refused| {
        let rules = kept("DeviceAllow", refused, &unit.resources.devices.allow).iter();
        let fields = rules.map(|rule| {
            Struct(vec![
                string(rule.target.to_string()),
                string(rule.access.letters()),
            ])
        });
        Value::Array("(ss)".into(), fields.collect())
    }),
];

fn kept<'a, T>(name: &'static str, refused: &[&'static str], rules: &'a [T]) -> &'a [T] {
    match refused.contains(&name) {
        true => &[],
        false => rules,
    }
}

/// Each prefix once, without the bits behind it.
fn addresses(prefixes: &[(IpAddr, u8)]) -> Value {
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;
    let prefixes = prefixes.iter().map(|(address, length)| {
        let length = u32::from(*length);
        let masked = match address {
            IpAddr::V4(it) => {
                let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
                IpAddr::from((u32::from(*it) & mask).to_be_bytes())
            }
            IpAddr::V6(it) => {
                let mask = u128::MAX.checked_shl(128 - length).unwrap_or(0);
                IpAddr::from((u128::from(*it) & mask).to_be_bytes())
            }
        };
        (masked, length)
    });
    let fields = prefixes.collect::<BTreeSet<_>>().into_iter();
    let fields = fields.map(|(address, length)| {
        let (family, bytes) = match address {
            IpAddr::V4(address) => (AF_INET, address.octets().to_vec()),
            IpAddr::V6(address) => (AF_INET6, address.octets().to_vec()),
        };
        Struct(vec![I32(family), Bytes(bytes), U32(length)])
    });
    Value::Array("(iayu)".into(), fields.collect())
}
