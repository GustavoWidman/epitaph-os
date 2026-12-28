//! Settings specific to units that activate services and to mounts.
use super::*;
use crate::zone::Zones;

pub(super) fn setting(
    kind: Kind,
    key: &str,
    value: &Value,
    zones: &Zones,
) -> Result<Option<String>, Failure> {
    let line = match (kind, key) {
        (Kind::Timer, "AccuracyUSec" | "RandomizedDelayUSec")
        | (Kind::Path | Kind::Socket, "TriggerLimitIntervalUSec")
        | (Kind::Socket, "PollLimitIntervalUSec")
        | (Kind::Socket | Kind::Mount, "TimeoutUSec")
        | (Kind::Socket, "DeferTriggerMaxUSec") => duration(key, value)?,
        (Kind::Timer, "AccuracySec") => duration("AccuracyUSec", value)?,
        (Kind::Timer, "Persistent" | "RemainAfterElapse" | "FixedRandomDelay")
        | (Kind::Path, "MakeDirectory")
        | (
            Kind::Socket,
            "Accept" | "Writable" | "KeepAlive" | "NoDelay" | "FreeBind" | "PassCredentials"
            | "PassPacketInfo" | "ReusePort" | "RemoveOnStop" | "FlushPending",
        ) => format!("{key}={}", yes_no(value)?),
        (Kind::Path | Kind::Socket | Kind::Mount, "DirectoryMode")
        | (Kind::Socket, "SocketMode") => mode(key, value)?,
        (Kind::Path | Kind::Socket, "TriggerLimitBurst")
        | (Kind::Socket, "PollLimitBurst")
        | (Kind::Socket, "Backlog" | "MaxConnections" | "MaxConnectionsPerSource") => {
            unsigned(key, value)?
        }
        (Kind::Timer, "TimersMonotonic") => {
            let mut lines = Vec::new();
            for item in array(value, "(st)")? {
                let [Str(base), span] = fields(item)? else {
                    return Err(invalid());
                };
                if !monotonic(base) {
                    return Err(bad(format!("Invalid timer base: {base}")));
                }
                lines.push(timer(base, span)?);
            }
            lines_or_reset("OnActiveSec", lines)
        }
        (Kind::Timer, base) if monotonic(base) => timer(base, value)?,
        (Kind::Timer, "TimersCalendar") => {
            let mut lines = Vec::new();
            for (base, spec) in pairs(value)? {
                if base != "OnCalendar" {
                    return Err(bad(format!("Invalid timer base: {base}")));
                }
                lines.push(calendar(spec, zones)?)
            }
            lines_or_reset("OnCalendar", lines)
        }
        (Kind::Timer, "OnCalendar") => calendar(string(value)?, zones)?,
        (Kind::Path, "Paths") => {
            let mut lines = Vec::new();
            for (watch, path) in pairs(value)? {
                if !matches!(
                    watch,
                    "PathExists"
                        | "PathExistsGlob"
                        | "DirectoryNotEmpty"
                        | "PathChanged"
                        | "PathModified"
                ) {
                    return Err(bad(format!("Unknown path type: {watch}")));
                }
                if path.is_empty() {
                    return Err(bad(format!("Path in {watch} is empty")));
                }
                if !path.starts_with('/') {
                    return Err(bad(format!("Path in {watch} is not absolute: {path}")));
                }
                lines.push(format!("{watch}={}", literal(path)?));
            }
            lines_or_reset("PathExists", lines)
        }
        (Kind::Mount, "Where") => path_setting(key, value)?,
        (Kind::Mount, "What" | "Options" | "Type") => format!("{key}={}", literal(string(value)?)?),
        (Kind::Socket, "Listen") => listen(value)?,
        (Kind::Socket, "BindIPv6Only") => format!(
            "{key}={}",
            option(key, value, &["both", "ipv6-only", "default"])?
        ),
        (Kind::Socket, "DeferTrigger") => {
            format!("{key}={}", option(key, value, &["yes", "no", "patient"])?)
        }
        (Kind::Socket, "ReceiveBuffer" | "SendBuffer") => {
            let U64(n) = value else { return Err(invalid()) };
            format!("{key}={n}")
        }
        (Kind::Socket, "SocketUser" | "SocketGroup" | "FileDescriptorName" | "BindToDevice") => {
            let s = string(value)?;
            let valid = match key {
                "FileDescriptorName" => credentials::fd_name(s),
                "BindToDevice" => {
                    s.len() < 16
                        && !matches!(s, "." | "..")
                        && !s.contains(['%', '/', ':'])
                        && !s.contains(char::is_whitespace)
                }
                _ => !s.contains(['/', ':']) && !s.contains(char::is_whitespace),
            };
            if !valid {
                return Err(bad(format!("Invalid {key} setting: {s}")));
            }
            format!("{key}={}", literal(s)?)
        }
        (Kind::Socket, "Symlinks") => {
            let paths = strings(value)?;
            for path in &paths {
                if !path.starts_with('/') {
                    return Err(bad(format!("Symlink path is not absolute: {path}")));
                }
            }
            format!("{key}={}", literal(&paths.join(" "))?)
        }
        (Kind::Socket, "XAttrListen" | "XAttrAccept" | "XAttrEntryPoint") => {
            let mut lines = Vec::new();
            for (name, data) in pairs(value)? {
                if !name.starts_with("user.") {
                    return Err(bad(format!(
                        "Extended attribute name does not begin with 'user.': {name}"
                    )));
                }
                lines.push(format!("{key}={}={}", literal(name)?, literal(data)?));
            }
            lines_or_reset(key, lines)
        }
        _ => return Ok(None),
    };
    Ok(Some(line))
}

fn monotonic(base: &str) -> bool {
    matches!(
        base,
        "OnActiveSec" | "OnBootSec" | "OnStartupSec" | "OnUnitActiveSec" | "OnUnitInactiveSec"
    )
}

fn timer(key: &str, value: &Value) -> Result<String, Failure> {
    let U64(n) = value else { return Err(invalid()) };
    Ok(format!("{key}={}", precise_span(*n)))
}

fn calendar(spec: &str, zones: &Zones) -> Result<String, Failure> {
    crate::calendar::Calendar::parse(spec, zones).ok_or_else(|| bad("Invalid calendar spec"))?;
    Ok(format!("OnCalendar={}", literal(spec)?))
}

fn listen(value: &Value) -> Result<String, Failure> {
    let mut lines = Vec::new();
    for (kind, address) in pairs(value)? {
        match kind {
            "FIFO" | "Special" => {
                if !address.starts_with('/') {
                    return Err(bad(format!("Invalid socket path: {address}")));
                }
            }
            "Netlink" => {
                let mut parts = address.split_whitespace();
                if parts.next().is_none()
                    || parts
                        .next()
                        .is_some_and(|groups| groups.parse::<u32>().is_err())
                    || parts.next().is_some()
                {
                    return Err(bad(format!("Invalid netlink address: {address}")));
                }
            }
            "Stream" | "Datagram" | "SequentialPacket" => {
                if !address.starts_with(['/', '@']) {
                    if address.parse::<u16>().is_err()
                        && address.parse::<std::net::SocketAddr>().is_err()
                    {
                        return Err(bad(format!("Invalid address: {address}")));
                    }
                    if kind == "SequentialPacket" {
                        return Err(bad(format!("Address family not supported: {address}")));
                    }
                }
            }
            _ => return Err(bad(format!("Unknown Socket type: {kind}"))),
        }
        lines.push(format!("Listen{kind}={}", literal(address)?));
    }
    Ok(lines_or_reset("ListenStream", lines))
}
