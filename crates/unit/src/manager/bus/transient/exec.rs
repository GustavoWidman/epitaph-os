//! Execution context shared by services, sockets and mounts.
use super::*;
use crate::config::exec::LIMITS;

#[derive(Default)]
pub(super) struct Context {
    limits: [Option<(u64, u64)>; LIMITS.len()],
    env_files_started: bool,
}

impl Context {
    pub(super) fn setting(&mut self, key: &str, value: &Value) -> Result<String, Failure> {
        let setting = match key {
            "DynamicUser"
            | "NonBlocking"
            | "IgnoreSIGPIPE"
            | "SyslogLevelPrefix"
            | "TTYReset"
            | "TTYVHangup"
            | "CPUSchedulingResetOnFork" => yes_no(value)?,
            "SyslogIdentifier" | "UtmpIdentifier" => {
                return Ok(format!("{key}={}", literal(string(value)?)?))
            }
            "TTYPath" => return path_setting(key, value),
            "LogRateLimitIntervalUSec" | "TimeoutCleanUSec" => return duration(key, value),
            "LogRateLimitBurst" => return unsigned(key, value),
            "UMask"
            | "RuntimeDirectoryMode"
            | "StateDirectoryMode"
            | "CacheDirectoryMode"
            | "LogsDirectoryMode"
            | "ConfigurationDirectoryMode" => return mode(key, value),
            "RuntimeDirectoryPreserve" => option(key, value, &["yes", "no", "restart"])?,
            "RuntimeDirectory"
            | "StateDirectory"
            | "CacheDirectory"
            | "LogsDirectory"
            | "ConfigurationDirectory" => {
                let paths = strings(value)?;
                for path in &paths {
                    if path.starts_with('/') {
                        return Err(bad(format!("{key}= path is absolute: {path}")));
                    }
                    if path.split('/').next() == Some("private") {
                        return Err(bad(format!("{key}= path can't be 'private': {path}")));
                    }
                    if !relative(path) {
                        return Err(bad(format!("{key}= path is not normalized: {path}")));
                    }
                }
                return Ok(format!("{key}={}", process::quoted(&paths, false, false)));
            }
            "RuntimeDirectorySymlink"
            | "StateDirectorySymlink"
            | "CacheDirectorySymlink"
            | "LogsDirectorySymlink" => return symlinks(key, value),
            "SupplementaryGroups" => {
                let groups = strings(value)?;
                if groups
                    .iter()
                    .any(|s| s.contains(['/', ':']) || s.contains(char::is_whitespace))
                {
                    return Err(bad("Invalid supplementary group names"));
                }
                return Ok(format!("{key}={}", literal(&groups.join(" "))?));
            }
            "EnvironmentFiles" => {
                let items = array(value, "(sb)")?;
                let mut lines = Vec::new();
                if !self.env_files_started || items.is_empty() {
                    lines.push("EnvironmentFile=".into());
                }
                self.env_files_started = true;
                for item in items {
                    let [Str(path), Bool(optional)] = fields(item)? else {
                        return Err(invalid());
                    };
                    if !path.starts_with('/') {
                        return Err(bad(format!("Path {path} is not absolute.")));
                    }
                    lines.push(format!(
                        "EnvironmentFile={}{}",
                        if *optional { "-" } else { "" },
                        literal(path)?
                    ));
                }
                return Ok(lines.join("\n"));
            }
            "PassEnvironment" | "UnsetEnvironment" => {
                let vars = strings(value)?;
                let unset = key == "UnsetEnvironment";
                if vars
                    .iter()
                    .any(|s| !(words::is_variable(s) || unset && words::variable(s).is_some()))
                {
                    return Err(bad(if unset {
                        "Invalid UnsetEnvironment= list."
                    } else {
                        "Invalid PassEnvironment= block."
                    }));
                }
                return Ok(format!("{key}={}", process::quoted(&vars, false, unset)));
            }
            "ExecSearchPath" => {
                let paths = strings(value)?;
                if paths
                    .iter()
                    .any(|path| path.contains(':') || absolute(path).is_err())
                {
                    return Err(bad("Invalid ExecSearchPath"));
                }
                return Ok(format!("{key}={}", literal(&paths.join(":"))?));
            }
            "LogExtraFields" => {
                let mut fields = Vec::new();
                for field in array(value, "ay")? {
                    let Bytes(field) = field else {
                        return Err(invalid());
                    };
                    let name = field.split(|byte| *byte == b'=').next();
                    if name.is_none_or(|name| name.len() == field.len()) {
                        return Err(bad("Journal field contains no '=' character"));
                    }
                    if field.contains(&0) || !name.is_some_and(crate::journal::is_field) {
                        return Err(bad("Journal field invalid"));
                    }
                    let field = std::str::from_utf8(field);
                    fields.push(field.map_err(|_| bad("Journal field is not valid UTF-8"))?);
                }
                let count = fields.len();
                let size: usize = fields.iter().map(|field| field.len()).sum();
                if count > crate::journal::EXTRA_FIELDS || size > crate::journal::EXTRA_BYTES {
                    return Err(bad("Too many extra log fields."));
                }
                return Ok(format!("{key}={}", process::quoted(&fields, false, false)));
            }
            "CoredumpFilter" => {
                let U64(mask) = value else {
                    return Err(invalid());
                };
                return Ok(format!("{key}={mask:#x}"));
            }
            "TimerSlackNSec" => {
                let U64(n) = value else { return Err(invalid()) };
                return Ok(format!("{key}={n}"));
            }
            "CPUAffinity" => {
                let Bytes(mask) = value else {
                    return Err(invalid());
                };
                // CPUAffinity lists individual CPUs. The cgroup masks use ranges.
                let mut cpus = Vec::new();
                for (i, &byte) in mask.iter().enumerate() {
                    if i >= 1024 && byte != 0 {
                        return Err(invalid());
                    }
                    for bit in 0..8 {
                        if byte & (1 << bit) != 0 {
                            cpus.push((i * 8 + bit).to_string())
                        }
                    }
                }
                return Ok(format!("{key}={}", cpus.join(" ")));
            }
            "Nice"
            | "OOMScoreAdjust"
            | "SyslogLevel"
            | "SyslogFacility"
            | "LogLevelMax"
            | "CPUSchedulingPolicy"
            | "CPUSchedulingPriority"
            | "IOSchedulingClass"
            | "IOSchedulingPriority" => return integer(key, value),
            "StandardInput" => option(
                key,
                value,
                &[
                    "null",
                    "tty",
                    "tty-force",
                    "tty-fail",
                    "socket",
                    "fd",
                    "data",
                ],
            )?,
            "StandardOutput" | "StandardError" => option(
                key,
                value,
                &[
                    "inherit",
                    "null",
                    "tty",
                    "journal",
                    "journal+console",
                    "kmsg",
                    "kmsg+console",
                    "socket",
                    "fd",
                ],
            )?,
            "StandardInputData" => {
                let Bytes(data) = value else {
                    return Err(invalid());
                };
                return Ok(format!("{key}={}", base64(data)));
            }
            _ if key.starts_with("Standard") => return stream(key, value),
            _ if key.starts_with("Limit") => return self.limit(key, value),
            _ => return super::sandbox::setting(key, value),
        };
        Ok(format!("{key}={setting}"))
    }

    fn limit(&mut self, key: &str, value: &Value) -> Result<String, Failure> {
        let directive = key.strip_suffix("Soft").unwrap_or(key);
        let i = LIMITS
            .iter()
            .position(|s| Some(*s) == directive.strip_prefix("Limit"))
            .ok_or_else(|| read_only(key))?;
        let U64(n) = value else { return Err(invalid()) };
        let (soft, hard) = self.limits[i].get_or_insert((*n, *n));
        if directive == key {
            *hard = *n
        } else {
            *soft = *n
        }
        let format_limit = |n: u64| {
            if n == INFINITY {
                "infinity".into()
            } else if directive == "LimitRTTIME" {
                format!("{n}us")
            } else {
                n.to_string()
            }
        };
        let mut line = format!("{directive}={}", format_limit(*soft));
        if soft != hard {
            line.push(':');
            line.push_str(&format_limit(*hard))
        }
        Ok(line)
    }
}

fn relative(path: &str) -> bool {
    !path.contains(':') && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn symlinks(key: &str, value: &Value) -> Result<String, Failure> {
    let mut lines = Vec::new();
    let directive = key.trim_end_matches("Symlink");
    for item in array(value, "(sst)")? {
        let [Str(path), Str(link), U64(flags)] = fields(item)? else {
            return Err(invalid());
        };
        if *flags > 1 {
            return Err(bad(format!("Invalid 'flags' parameter '{flags}'")));
        }
        for (label, name) in [("Source", path), ("Destination", link)] {
            if label == "Destination" && name.is_empty() {
                continue;
            }
            if name.starts_with('/') {
                return Err(bad(format!("{label} path {name} is absolute.")));
            }
            if !relative(name) || name.contains(char::is_whitespace) {
                return Err(bad(format!("{label} path {name} is not normalized.")));
            }
        }
        let colon = if !link.is_empty() || *flags == 1 {
            ":"
        } else {
            ""
        };
        let ro = if *flags == 1 { ":ro" } else { "" };
        lines.push(format!(
            "{directive}={}{}{}{ro}",
            literal(path)?,
            colon,
            literal(link)?
        ));
    }
    Ok(lines.join("\n"))
}

fn integer(key: &str, value: &Value) -> Result<String, Failure> {
    let I32(n) = *value else {
        return Err(invalid());
    };
    let text = match key {
        "Nice" if !(-20..=19).contains(&n) => return Err(bad(format!("Invalid Nice value: {n}"))),
        "OOMScoreAdjust" if !(-1000..=1000).contains(&n) => {
            return Err(bad("OOM score adjust value out of range"))
        }
        "SyslogLevel" if !(0..=7).contains(&n) => return Err(bad("Log level value out of range")),
        "LogLevelMax" if !(0..=7).contains(&n) => {
            return Err(bad(format!("Invalid {key} setting: {n}")))
        }
        "SyslogFacility" if !(0..=23).contains(&n) => {
            return Err(bad("Log facility value out of range"))
        }
        "CPUSchedulingPriority" if !(0..=99).contains(&n) => {
            return Err(bad(format!("Invalid CPU scheduling priority: {n}")))
        }
        "IOSchedulingPriority" if !(0..=7).contains(&n) => {
            return Err(bad(format!("Invalid IO scheduling priority: {n}")))
        }
        "CPUSchedulingPolicy" => match n {
            0 => "other",
            1 => "fifo",
            2 => "rr",
            3 => "batch",
            5 => "idle",
            7 => "ext",
            _ => return Err(bad(format!("Invalid CPU scheduling policy: {n}"))),
        },
        "IOSchedulingClass" => match n {
            0 => "none",
            1 => "realtime",
            2 => "best-effort",
            3 => "idle",
            _ => return Err(bad(format!("Invalid IO scheduling class: {n}"))),
        },
        _ => return Ok(format!("{key}={n}")),
    };
    Ok(format!("{key}={text}"))
}

fn stream(key: &str, value: &Value) -> Result<String, Failure> {
    for (directive, default) in [
        ("StandardInput", "stdin"),
        ("StandardOutput", "stdout"),
        ("StandardError", "stderr"),
    ] {
        let Some(suffix) = key.strip_prefix(directive) else {
            continue;
        };
        let kind = match suffix {
            "File" => "file",
            "FileToAppend" if default != "stdin" => "append",
            "FileToTruncate" if default != "stdin" => "truncate",
            "FileDescriptorName" => {
                let name = string(value)?;
                if !credentials::fd_name(name) {
                    return Err(bad("Invalid file descriptor name"));
                }
                return Ok(format!(
                    "{directive}=fd:{}",
                    if name.is_empty() {
                        default.to_owned()
                    } else {
                        literal(name)?
                    }
                ));
            }
            _ => return Err(read_only(key)),
        };
        return Ok(format!("{directive}={kind}:{}", absolute(string(value)?)?));
    }
    Err(read_only(key))
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut buf = [0; 4];
        buf[1..=chunk.len()].copy_from_slice(chunk);
        for i in 0..4 {
            let bits = u32::from_be_bytes(buf) >> (18 - 6 * i);
            out.push(if i > chunk.len() {
                '='
            } else {
                DIGITS[(bits & 63) as usize] as char
            });
        }
    }
    out
}
