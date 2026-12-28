use super::*;

pub(super) fn process_setting<'a>(
    kind: Kind,
    key: &'a str,
    value: &Value,
    exec_reset: &mut HashSet<&'a str>,
    context: &mut exec::Context,
) -> Result<String, Failure> {
    let directive = key.strip_suffix("Ex").unwrap_or(key);
    let setting = match key {
        "Slice" => {
            let name = string(value)?;
            if !slice(name) {
                return Err(invalid());
            }
            name
        }
        "KillMode" => choice(value, &["control-group", "mixed", "process", "none"])?,
        "KillSignal" | "FinalKillSignal" | "RestartKillSignal" | "WatchdogSignal"
        | "ReloadSignal"
            if key != "ReloadSignal" || kind == Kind::Service =>
        {
            let I32(n) = value else { return Err(invalid()) };
            if !(1..=SIGRTMAX).contains(n) {
                return Err(bad(format!("Invalid {key} setting: {n}")));
            }
            return Ok(format!(
                "{key}={}",
                signal_name(*n).trim_start_matches("SIG")
            ));
        }
        "SendSIGHUP" | "SendSIGKILL" => yes_no(value)?,
        "RuntimeMaxUSec" | "TimeoutStopUSec" if matches!(kind, Kind::Service | Kind::Scope) => {
            return duration(key, value)
        }
        "OOMPolicy" if matches!(kind, Kind::Service | Kind::Scope) => {
            option(key, value, &["continue", "stop", "kill"])?
        }
        _ if kind == Kind::Scope => return Err(read_only(key)),
        "RemainAfterExit" | "GuessMainPID" | "RootDirectoryStartOnly" if kind == Kind::Service => {
            yes_no(value)?
        }
        "RestartSteps" | "FileDescriptorStoreMax" if kind == Kind::Service => {
            return unsigned(key, value)
        }
        "RestartMaxDelayUSec" | "TimeoutStartUSec" | "TimeoutAbortUSec" | "WatchdogUSec"
            if kind == Kind::Service =>
        {
            return duration(key, value)
        }
        "NotifyAccess" if kind == Kind::Service => {
            option(key, value, &["none", "main", "exec", "all"])?
        }
        "FileDescriptorStorePreserve" if kind == Kind::Service => {
            option(key, value, &["no", "yes", "restart"])?
        }
        "PIDFile" if kind == Kind::Service => {
            let path = plain(string(value)?)?;
            if path.is_empty() {
                return Ok("PIDFile=".into());
            }
            let path = if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/run/{path}")
            };
            let normalized = normalize_path(&path)
                .ok_or_else(|| bad(format!("PIDFile= path '{path}' is not valid")))?;
            return Ok(format!("PIDFile={}", literal(&normalized)?));
        }
        "SuccessExitStatus" | "RestartForceExitStatus" | "RestartPreventExitStatus"
            if kind == Kind::Service =>
        {
            return exit_status(key, value)
        }
        "Restart" if kind == Kind::Service => choice(
            value,
            &[
                "no",
                "always",
                "on-success",
                "on-failure",
                "on-abnormal",
                "on-abort",
                "on-watchdog",
            ],
        )?,
        "RestartMode" if kind == Kind::Service => choice(value, &["normal", "direct", "debug"])?,
        "RestartUSec" if kind == Kind::Service => {
            let U64(delay) = value else {
                return Err(invalid());
            };
            return Ok(format!("RestartSec={}", precise_span(*delay)));
        }
        "Type" if kind == Kind::Service => choice(
            value,
            &[
                "simple",
                "exec",
                "forking",
                "oneshot",
                "dbus",
                "notify",
                "notify-reload",
                "idle",
            ],
        )?,
        "BusName" if kind == Kind::Service => {
            let name = string(value)?;
            if !dbus::valid_bus_name(name) {
                return Err(invalid());
            }
            name
        }
        "User" | "Group" => {
            let s = plain(string(value)?)?;
            if s.contains(['/', ':']) || s.contains(char::is_whitespace) {
                return Err(invalid());
            }
            return Ok(format!("{key}={}", s.replace('%', "%%")));
        }
        "PAMName" => {
            let s = plain(string(value)?)?;
            return Ok(format!("{key}={}", s.replace('%', "%%")));
        }
        "WorkingDirectory" => {
            let path = plain(string(value)?)?;
            let dir = path.strip_prefix('-').unwrap_or(path);
            if !matches!(dir, "" | "~") && normalize_path(dir).is_none() {
                return Err(invalid());
            }
            return Ok(format!("{key}={}", path.replace('%', "%%")));
        }
        "Environment" => {
            let vars = strings(value)?;
            if vars.iter().any(|s| words::variable(s).is_none()) {
                return Err(invalid());
            }
            return Ok(format!("{key}={}", quoted(&vars, false, true)));
        }
        _ if match kind {
            Kind::Service => matches!(
                directive,
                "ExecCondition"
                    | "ExecStartPre"
                    | "ExecStart"
                    | "ExecStartPost"
                    | "ExecReload"
                    | "ExecStop"
                    | "ExecStopPost"
            ),
            Kind::Socket => matches!(
                directive,
                "ExecStartPre" | "ExecStartPost" | "ExecStopPre" | "ExecStopPost"
            ),
            _ => false,
        } =>
        {
            let Array(sig, entries) = value else {
                return Err(invalid());
            };
            let extended = key != directive;
            if sig != if extended { "(sasas)" } else { "(sasb)" } {
                return Err(invalid());
            }
            let mut text = String::new();
            if exec_reset.insert(directive) || entries.is_empty() {
                text.push_str(&format!("{directive}=\n"));
            }
            for entry in entries {
                text.push_str(&command(directive, entry, extended)?);
            }
            return Ok(text);
        }
        _ => return context.setting(key, value),
    };
    Ok(format!("{key}={setting}"))
}

// The file parser expands specifiers even in quotes. Commands additionally
// expand dollars unless ':' was requested. Environment uses C escaping.
pub(super) fn escape(text: &str, dollars: bool, environment: bool) -> String {
    let mut result = String::new();
    for c in text.chars() {
        match c {
            '%' => result.push_str("%%"),
            '$' if dollars => result.push_str("$$"),
            '\\' => result.push_str("\\\\"),
            '"' => result.push_str("\\\""),
            '\'' if environment => result.push_str("\\'"),
            '\x07' => result.push_str("\\a"),
            '\x08' => result.push_str("\\b"),
            '\x0b' => result.push_str("\\v"),
            '\x0c' => result.push_str("\\f"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c.is_ascii_control() || environment && !c.is_ascii() => {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    result.push_str(&format!("\\{byte:03o}"));
                }
            }
            _ => result.push(c),
        }
    }
    result
}

pub(super) fn quoted(args: &[&str], dollars: bool, environment: bool) -> String {
    args.iter()
        .map(|s| format!("\"{}\"", escape(s, dollars, environment)))
        .collect::<Vec<_>>()
        .join(" ")
}

fn command(directive: &str, entry: &Value, extended: bool) -> Result<String, Failure> {
    let Struct(fields) = entry else {
        return Err(invalid());
    };
    let [Str(path), argv, options] = fields.as_slice() else {
        return Err(invalid());
    };
    let args = strings(argv)?;
    let flags = if extended {
        strings(options)?
    } else if boolean(options)? {
        vec!["ignore-failure"]
    } else {
        Vec::new()
    };
    let mut prefix = String::new();
    let mut known = 0;
    for (flag, c) in [
        ("ignore-failure", '-'),
        ("no-env-expand", ':'),
        ("privileged", '+'),
        ("no-setuid", '!'),
        ("via-shell", '|'),
    ] {
        if flags.contains(&flag) {
            prefix.push(c);
            known += 1;
        }
    }
    if known != flags.len() {
        return Err(invalid());
    }
    let dollars = !prefix.contains(':');
    let mut args = args.as_slice();
    if prefix.contains('|') {
        if let Some((first, rest)) = args.split_first() {
            if first.starts_with('-') {
                prefix.push('@');
            }
            args = rest;
        }
    } else {
        let Some(first) = args.first() else {
            return Err(invalid());
        };
        if matches!(path.as_str(), "" | "." | "..")
            || path.ends_with('/')
            || (!path.starts_with('/') && path.contains('/'))
            || path.starts_with(['-', '@', ':', '+', '!', '|'])
        {
            return Err(invalid());
        }
        if path != first {
            if path.contains(char::is_whitespace) || path.contains([';', '\'']) {
                return Err(invalid());
            }
            prefix.push_str(&format!("@{} ", escape(path, dollars, false)));
        }
    }
    Ok(format!(
        "{directive}={prefix}{}\n",
        quoted(args, dollars, false)
    ))
}

fn exit_status(key: &str, value: &Value) -> Result<String, Failure> {
    let [codes, signals] = fields(value)? else {
        return Err(invalid());
    };
    let mut lines = Vec::new();
    for status in array(codes, "i")? {
        let I32(n) = status else {
            return Err(invalid());
        };
        if !(0..=255).contains(n) {
            return Err(bad(format!("Invalid status code in {key}: {n}")));
        }
        lines.push(format!("{key}={n}"));
    }
    for signal in array(signals, "i")? {
        let I32(n) = signal else {
            return Err(invalid());
        };
        if !(1..=SIGRTMAX).contains(n) {
            return Err(bad(format!("Invalid signal in {key}: {n}")));
        }
        lines.push(format!(
            "{key}={}",
            signal_name(*n).trim_start_matches("SIG")
        ));
    }
    Ok(lines_or_reset(key, lines))
}
