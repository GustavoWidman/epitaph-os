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

use super::*;
use crate::config::sandbox::NAMESPACES;

pub(super) fn setting(key: &str, value: &Value) -> Result<String, Failure> {
    let setting = match key {
        "NoNewPrivileges"
        | "PrivateTmp"
        | "PrivateDevices"
        | "PrivateMounts"
        | "MountAPIVFS"
        | "BindLogSockets"
        | "ProtectClock"
        | "ProtectControlGroups"
        | "ProtectHostname"
        | "ProtectKernelLogs"
        | "ProtectKernelModules"
        | "ProtectKernelTunables"
        | "PrivateUsers"
        | "PrivateNetwork"
        | "PrivateIPC"
        | "RestrictRealtime"
        | "RestrictSUIDSGID"
        | "LockPersonality"
        | "MemoryDenyWriteExecute"
        | "RemoveIPC" => yes_no(value)?,
        "PrivateTmpEx" | "PrivateUsersEx" | "ProtectControlGroupsEx" => {
            let options: &[&str] = match key {
                "PrivateTmpEx" => &["connected", "disconnected", "no"],
                "PrivateUsersEx" => &["self", "identity", "full", "no"],
                _ => &["yes", "no", "private", "strict"],
            };
            let s = match crate::value::boolean(string(value)?) {
                Some(true) => options[0],
                Some(false) => "no",
                None => option(key, value, options)?,
            };
            return Ok(format!("{}={s}", key.trim_end_matches("Ex")));
        }
        "ProtectHostnameEx" => {
            let [s, Str(host)] = fields(value)? else {
                return Err(invalid());
            };
            let protect = option(key, s, &["yes", "no", "private"])?;
            return Ok(if host.is_empty() {
                format!("ProtectHostname={protect}")
            } else {
                format!("ProtectHostname={protect}:{}", plain(host)?)
            });
        }
        "PrivatePIDs" => match crate::value::boolean(string(value)?) {
            Some(true) => "yes",
            Some(false) => "no",
            None => return Err(bad(format!("Invalid {key} setting: {}", string(value)?))),
        },
        "ProtectSystem" => option(key, value, &["yes", "no", "full", "strict"])?,
        "ProtectHome" => option(key, value, &["yes", "no", "read-only", "tmpfs"])?,
        "ProtectProc" => option(
            key,
            value,
            &["default", "noaccess", "invisible", "ptraceable"],
        )?,
        "ProcSubset" => option(key, value, &["all", "pid"])?,
        "KeyringMode" => option(key, value, &["private", "shared", "inherit"])?,
        "MountFlags" => match value {
            U64(0) => "",
            U64(262144) => "private",
            U64(524288) => "slave",
            U64(1048576) => "shared",
            U64(n) => return Err(bad(format!("Invalid {key} setting: {n}"))),
            _ => return Err(invalid()),
        },
        "RootDirectory" | "NetworkNamespacePath" | "IPCNamespacePath" | "UserNamespacePath" => {
            return path_setting(key, value)
        }
        "ReadWritePaths"
        | "ReadOnlyPaths"
        | "InaccessiblePaths"
        | "ExecPaths"
        | "NoExecPaths"
        | "ReadWriteDirectories"
        | "ReadOnlyDirectories"
        | "InaccessibleDirectories" => {
            let paths = strings(value)?;
            for path in &paths {
                let rest = path.strip_prefix('-').unwrap_or(path);
                if !rest.strip_prefix('+').unwrap_or(rest).starts_with('/') {
                    return Err(bad(format!("Invalid {key}")));
                }
            }
            return Ok(format!("{key}={}", process::quoted(&paths, false, false)));
        }
        "BindPaths" | "BindReadOnlyPaths" => return binds(key, value),
        "TemporaryFileSystem" => {
            let mut lines = Vec::new();
            for (path, options) in pairs(value)? {
                if !path.starts_with('/') {
                    return Err(bad(format!("Mount point {path} is not absolute.")));
                }
                lines.push(format!(
                    "{key}={}",
                    mount_word(&format!("{path}:{options}"))?
                ));
            }
            return Ok(lines_or_reset(key, lines));
        }
        "SystemCallFilter" | "RestrictAddressFamilies" => {
            let [Bool(allow), list] = fields(value)? else {
                return Err(invalid());
            };
            let names = strings(list)?;
            if names.is_empty() {
                return Ok(format!(
                    "{key}={}",
                    if key == "RestrictAddressFamilies" && *allow {
                        "none"
                    } else {
                        ""
                    }
                ));
            }
            if names
                .iter()
                .any(|s| s.starts_with('~') || s.contains(char::is_whitespace))
            {
                return Err(invalid());
            }
            return Ok(format!(
                "{key}={}{}",
                if *allow { "" } else { "~" },
                plain(&names.join(" "))?
            ));
        }
        "SystemCallArchitectures" => match strings(value)?.as_slice() {
            [] => "",
            ["native"] => "native",
            _ => return Err(invalid()),
        },
        "SystemCallErrorNumber" => match value {
            I32(n @ 0..=4095) => return Ok(format!("{key}={n}")),
            I32(-1) => "kill",
            I32(n) => return Err(bad(format!("Invalid {key} setting: {n}"))),
            _ => return Err(invalid()),
        },
        "RestrictNamespaces" => {
            let U64(mask) = value else {
                return Err(invalid());
            };
            // Zero retained namespaces means all are forbidden. An empty
            // assignment would instead remove the restriction.
            let names: Vec<_> = NAMESPACES
                .iter()
                .filter_map(|(name, bit)| (mask & u64::from(*bit) != 0).then_some(*name))
                .collect();
            return Ok(format!(
                "{key}={}",
                if names.is_empty() {
                    "yes".into()
                } else {
                    names.join(" ")
                }
            ));
        }
        "SecureBits" => {
            let I32(mask) = value else {
                return Err(invalid());
            };
            if !(0..=63).contains(mask) {
                return Err(bad(format!("Invalid {key} setting: {mask}")));
            }
            return Ok(format!(
                "{key}={}",
                flags(
                    *mask as u64,
                    &[
                        "noroot",
                        "noroot-locked",
                        "no-setuid-fixup",
                        "no-setuid-fixup-locked",
                        "keep-caps",
                        "keep-caps-locked"
                    ]
                )
            ));
        }
        "CapabilityBoundingSet" | "AmbientCapabilities" => {
            let U64(mask) = value else {
                return Err(invalid());
            };
            return Ok(format!("{key}={}", flags(*mask, &CAPABILITIES)));
        }
        _ => return Err(read_only(key)),
    };
    Ok(format!("{key}={setting}"))
}

fn flags(mask: u64, names: &[&str]) -> String {
    names
        .iter()
        .enumerate()
        .filter_map(|(i, name)| (mask & (1 << i) != 0).then_some(*name))
        .collect::<Vec<_>>()
        .join(" ")
}

fn mount_word(word: &str) -> Result<String, Failure> {
    if word.contains(char::is_whitespace) || word.contains(['\\', '"', '\'']) {
        Ok(process::quoted(&[word], false, false))
    } else {
        literal(word)
    }
}

fn binds(key: &str, value: &Value) -> Result<String, Failure> {
    let mut lines = Vec::new();
    for item in array(value, "(ssbt)")? {
        let [Str(src), Str(dst), Bool(optional), U64(flags)] = fields(item)? else {
            return Err(invalid());
        };
        for (label, path) in [("Source", src), ("Destination", dst)] {
            if !path.starts_with('/') {
                return Err(bad(format!("{label} path {path} is not absolute.")));
            }
            if path.contains(':') {
                return Err(invalid());
            }
        }
        let bind = match *flags {
            0 => "norbind",
            16384 => "rbind",
            _ => return Err(bad("Unknown mount flags.")),
        };
        let prefix = if *optional { "-" } else { "" };
        lines.push(format!(
            "{key}={}",
            mount_word(&format!("{prefix}{src}:{dst}:{bind}"))?
        ));
    }
    Ok(lines_or_reset(key, lines))
}
