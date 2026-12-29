use super::*;

pub(super) fn setting(key: &str, value: &Value) -> Result<Option<String>, Failure> {
    let line = match key {
        "Description" => format!("Description={}", literal(string(value)?)?),
        "SourcePath" => path_setting(key, value)?,
        "DefaultDependencies"
        | "StopWhenUnneeded"
        | "RefuseManualStart"
        | "RefuseManualStop"
        | "AllowIsolate"
        | "IgnoreOnIsolate"
        | "SurviveFinalKillSignal" => format!("{key}={}", yes_no(value)?),
        "CollectMode" => format!(
            "{key}={}",
            option(key, value, &["inactive", "inactive-or-failed"])?
        ),
        "JobTimeoutUSec" | "JobRunningTimeoutUSec" | "StartLimitIntervalUSec" => {
            duration(key, value)?
        }
        "StartLimitBurst" => unsigned(key, value)?,
        "OnFailureJobMode" | "OnSuccessJobMode" => {
            let s = string(value)?;
            crate::config::JobMode::parse(s)
                .ok_or_else(|| bad(format!("Invalid {key} setting: {s}")))?;
            format!("{key}={s}")
        }
        "JobTimeoutAction" | "StartLimitAction" | "FailureAction" | "SuccessAction" => {
            let s = option(
                key,
                value,
                &[
                    "none",
                    "reboot",
                    "reboot-force",
                    "reboot-immediate",
                    "poweroff",
                    "poweroff-force",
                    "poweroff-immediate",
                    "exit",
                    "exit-force",
                    "halt",
                    "halt-force",
                    "halt-immediate",
                    "kexec",
                    "kexec-force",
                    "soft-reboot",
                    "soft-reboot-force",
                ],
            )?;
            format!("{key}={s}")
        }
        "Documentation" => {
            let mut lines = Vec::new();
            for url in strings(value)? {
                if !["http://", "https://", "file:/", "man:", "info:"]
                    .iter()
                    .any(|prefix| url.strip_prefix(prefix).is_some_and(|s| !s.is_empty()))
                    || url.contains(char::is_whitespace)
                {
                    return Err(bad(format!("Invalid URL in {key}: {url}")));
                }
                lines.push(format!("{key}={}", literal(url)?));
            }
            lines_or_reset(key, lines)
        }
        "Conditions" | "Asserts" => conditions(key, value)?,
        "Requires"
        | "Requisite"
        | "Wants"
        | "BindsTo"
        | "PartOf"
        | "Upholds"
        | "Conflicts"
        | "Before"
        | "After"
        | "OnSuccess"
        | "OnFailure"
        | "PropagatesReloadTo"
        | "ReloadPropagatedFrom"
        | "PropagatesStopTo"
        | "StopPropagatedFrom"
        | "JoinsNamespaceOf"
        | "RequiresOverridable"
        | "RequisiteOverridable"
        | "RequiresMountsFor"
        | "WantsMountsFor" => {
            let key = key.trim_end_matches("Overridable");
            let mut lines = Vec::new();
            for item in strings(value)? {
                if key.ends_with("MountsFor") {
                    let path = absolute(item).map_err(|_| {
                        bad(format!(
                            "Path specified in {key} is not {}: {item}",
                            if item.starts_with('/') {
                                "normalized"
                            } else {
                                "absolute"
                            }
                        ))
                    })?;
                    let path =
                        if item.contains(char::is_whitespace) || item.contains(['\\', '\'', '"']) {
                            process::quoted(&[item], false, false)
                        } else {
                            path
                        };
                    lines.push(format!("{key}={path}"));
                } else {
                    let dep = Name::parse(item)
                        .ok_or_else(|| bad(format!("Invalid unit name {item}")))?;
                    lines.push(format!("{key}={dep}"));
                }
            }
            lines.join("\n")
        }
        _ => return Ok(None),
    };
    Ok(Some(line))
}

fn conditions(key: &str, value: &Value) -> Result<String, Failure> {
    let prefix = key.trim_end_matches('s');
    let mut lines = Vec::new();
    for entry in array(value, "(sbbs)")? {
        let [Str(name), Bool(trigger), Bool(negate), Str(param)] = fields(entry)? else {
            return Err(invalid());
        };
        let test = name
            .strip_prefix(prefix)
            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric()))
            .ok_or_else(|| bad(format!("Invalid condition type: {name}")))?;
        if param.is_empty() {
            return Err(bad(format!("Condition parameter in {name} is empty")));
        }
        if (test.starts_with("Path")
            || matches!(
                test,
                "FileIsExecutable" | "FileNotEmpty" | "DirectoryNotEmpty" | "NeedsUpdate"
            ))
            && !param.starts_with('/')
        {
            return Err(bad(format!(
                "Path in condition {name} is not absolute: {param}"
            )));
        }
        lines.push(format!(
            "{name}={}{}{}",
            if *trigger { "|" } else { "" },
            if *negate { "!" } else { "" },
            literal(param)?
        ));
    }
    // Any known condition with an empty argument clears the whole list.
    Ok(lines_or_reset(&format!("{prefix}PathExists"), lines))
}
