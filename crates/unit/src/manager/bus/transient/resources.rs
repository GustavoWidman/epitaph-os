use super::*;

// None means this isn't a resource property. Some deprecated accounting
// switches are accepted by systemd without writing a setting.
pub(super) fn resource(key: &str, value: &Value) -> Result<Option<String>, Failure> {
    let line = match key {
        "MemoryPressureWatch" | "CPUPressureWatch" | "IOPressureWatch" => {
            let watch = PressureWatch::parse(string(value)?).ok_or_else(invalid)?;
            format!("{key}={}", watch.as_str())
        }
        "MemoryPressureThresholdUSec" | "CPUPressureThresholdUSec" | "IOPressureThresholdUSec" => {
            let U64(threshold) = value else {
                return Err(invalid());
            };
            let resource = key.trim_end_matches("USec");
            format!("{resource}Sec={}", precise_span(*threshold))
        }
        "Delegate" | "MemoryAccounting" | "TasksAccounting" | "IOAccounting" | "IPAccounting" => {
            format!("{key}={}", yes_no(value)?)
        }
        "DelegateControllers" => {
            let names = strings(value)?;
            if !names
                .iter()
                .all(|name| Controller::ALL.iter().any(|c| c.as_str() == *name))
            {
                return Err(invalid());
            }
            format!("Delegate={}", names.join(" "))
        }
        "DelegateSubgroup" => {
            let name = plain(string(value)?)?;
            if !Resources::valid_subgroup(name) || name.trim() != name {
                return Err(invalid());
            }
            format!("DelegateSubgroup={name}")
        }
        "CPUAccounting" | "BlockIOAccounting" => {
            boolean(value)?;
            String::new()
        }
        "MemoryMax"
        | "MemoryHigh"
        | "MemoryLow"
        | "MemoryMin"
        | "MemorySwapMax"
        | "MemoryZSwapMax"
        | "TasksMax"
        | "StartupMemoryMax"
        | "StartupMemoryHigh"
        | "StartupMemoryLow"
        | "StartupMemorySwapMax"
        | "StartupMemoryZSwapMax" => {
            let U64(n) = value else { return Err(invalid()) };
            match *n {
                0 if matches!(
                    key,
                    "TasksMax"
                        | "MemoryMax"
                        | "MemoryHigh"
                        | "StartupMemoryMax"
                        | "StartupMemoryHigh"
                ) =>
                {
                    return Err(invalid())
                }
                INFINITY => format!("{key}=infinity"),
                n => format!("{key}={n}"),
            }
        }
        "CPUWeight" | "IOWeight" | "StartupCPUWeight" | "StartupIOWeight" => match value {
            U64(INFINITY) => format!("{key}="),
            U64(0) if key.ends_with("CPUWeight") => format!("{key}=idle"),
            U64(n @ 1..=10_000) => format!("{key}={n}"),
            _ => return Err(invalid()),
        },
        "CPUQuotaPerSecUSec" => match value {
            U64(INFINITY) => "CPUQuota=".into(),
            U64(n) if *n > 0 => format!("CPUQuota={}.{:02}%", n / 10000, n % 10000 / 100),
            _ => return Err(invalid()),
        },
        "CPUQuotaPeriodUSec" => match value {
            U64(INFINITY) => "CPUQuotaPeriodSec=".into(),
            U64(n) => format!("CPUQuotaPeriodSec={}", precise_span(*n)),
            _ => return Err(invalid()),
        },
        "AllowedCPUs"
        | "AllowedMemoryNodes"
        | "StartupAllowedCPUs"
        | "StartupAllowedMemoryNodes" => {
            let Bytes(mask) = value else {
                return Err(invalid());
            };
            format!("{key}=\n{key}={}", ranges(mask))
        }
        "DevicePolicy" => format!("{key}={}", choice(value, &["auto", "closed", "strict"])?),
        "ManagedOOMSwap" | "ManagedOOMMemoryPressure" => {
            format!("{key}={}", choice(value, &["auto", "kill"])?)
        }
        "ManagedOOMMemoryPressureLimit" => {
            let U32(v) = value else { return Err(invalid()) };
            let permyriad = scale_to_permyriad(*v);
            format!(
                "ManagedOOMMemoryPressureLimit={}.{:02}%",
                permyriad / 100,
                permyriad % 100
            )
        }
        "ManagedOOMMemoryPressureDurationUSec" => match value {
            U64(INFINITY) => "ManagedOOMMemoryPressureDurationSec=".into(),
            U64(n) if *n >= SEC => {
                format!("ManagedOOMMemoryPressureDurationSec={}", precise_span(*n))
            }
            _ => return Err(invalid()),
        },
        "ManagedOOMPreference" => format!("{key}={}", choice(value, &["none", "avoid", "omit"])?),
        "OOMRules" => {
            let names = strings(value)?;
            let mut deduped = Vec::with_capacity(names.len());
            for name in names {
                if !valid_oom_rule(name) {
                    return Err(invalid());
                }
                if !deduped.contains(&name) {
                    deduped.push(name);
                }
            }
            let joined = deduped
                .into_iter()
                .map(|name| {
                    if name.chars().any(char::is_whitespace) {
                        format!("\"{name}\"")
                    } else {
                        name.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            format!("OOMRules=\nOOMRules={joined}")
        }
        _ => return Ok(None),
    };
    Ok(Some(line))
}

pub(super) fn ranges(mask: &[u8]) -> String {
    let mut bits = (0..mask.len() * 8)
        .filter(|bit| mask[bit / 8] & (1 << (bit % 8)) != 0)
        .peekable();
    let mut ranges = Vec::new();
    while let Some(start) = bits.next() {
        let mut end = start;
        while bits.next_if_eq(&(end + 1)).is_some() {
            end += 1;
        }
        ranges.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
    }
    ranges.join(" ")
}

pub(super) fn update_device_allow(
    value: &Value,
    devices: &mut Vec<DeviceRule>,
) -> Result<(), Failure> {
    let Array(sig, entries) = value else {
        return Err(invalid());
    };
    if sig != "(ss)" {
        return Err(invalid());
    }
    if entries.is_empty() {
        devices.clear();
    }
    for entry in entries {
        let Struct(fields) = entry else {
            return Err(invalid());
        };
        let [Str(path), Str(rights)] = fields.as_slice() else {
            return Err(invalid());
        };
        let access = DeviceAccess::parse(rights).ok_or_else(invalid)?;
        let path = plain(path)?;
        if path.contains(char::is_whitespace) || path.contains(['%', '\\', '"', '\'']) {
            return Err(invalid());
        }
        let target = if let Some(pattern) = path.strip_prefix("char-") {
            DeviceTarget::Char(pattern.into())
        } else if let Some(pattern) = path.strip_prefix("block-") {
            DeviceTarget::Block(pattern.into())
        } else {
            DeviceTarget::Path(
                normalize_path(path)
                    .filter(|s| {
                        s.starts_with("/dev/") || s.starts_with("/run/systemd/inaccessible/")
                    })
                    .ok_or_else(invalid)?,
            )
        };
        if let Some(rule) = devices.iter_mut().find(|r| r.target == target) {
            rule.access = access;
        } else {
            devices.push(DeviceRule { target, access });
        }
    }
    Ok(())
}

pub(super) fn format_device_allow(devices: &[DeviceRule]) -> Result<String, Failure> {
    let mut text = String::from("DeviceAllow=\n");
    for rule in devices.iter().rev() {
        let path = match &rule.target {
            DeviceTarget::Char(pattern) => format!("char-{pattern}"),
            DeviceTarget::Block(pattern) => format!("block-{pattern}"),
            DeviceTarget::Path(path) => path.clone(),
        };
        text.push_str(&format!("DeviceAllow={} ", plain(&path)?));
        for (bit, c) in [
            (DeviceAccess::READ, 'r'),
            (DeviceAccess::WRITE, 'w'),
            (DeviceAccess::MKNOD, 'm'),
        ] {
            if rule.access.bits() & bit != 0 {
                text.push(c);
            }
        }
        text.push('\n');
    }
    Ok(text)
}
