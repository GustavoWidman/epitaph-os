//! The pressure service protocol. A service writes the decoded trigger to
//! the same file descriptor it will poll for pressure events.

use std::fs;
use std::io;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};

use unit::config::resources::{PressureWatch, Resources};
use unit::config::sandbox::ProtectControlGroups;
use unit::mounts::Plan;
use unit::value::{Usec, SEC};
use unit::words::Environment;

use super::cgroups::ROOT;

pub fn setup(
    group: &str,
    resources: &Resources,
    owner: (u32, u32),
    protect: ProtectControlGroups,
    mut plan: Option<&mut Plan>,
    environment: &mut Environment,
) {
    if !std::path::Path::new("/proc/pressure").exists() {
        return;
    }
    for (name, setting, automatic) in resources.pressure_watches() {
        let prefix = name.to_ascii_uppercase();
        let watch = format!("{prefix}_PRESSURE_WATCH");
        match setting.watch {
            PressureWatch::Skip => continue,
            PressureWatch::Auto if !automatic => continue,
            PressureWatch::Off => {
                environment.insert(watch, "/dev/null".into());
                continue;
            }
            _ => {}
        }
        let mut path = format!("{group}/{name}.pressure");
        // PSI may be unavailable in this cgroup. Never advertise a file
        // that we could not make accessible to the service.
        if give(&path, owner).is_err() {
            continue;
        }
        if protect.needs_namespace() {
            path = format!("{ROOT}/{name}.pressure");
        }
        if matches!(
            protect,
            ProtectControlGroups::Yes | ProtectControlGroups::Strict
        ) {
            if let Some(plan) = plan.as_deref_mut() {
                plan.allow_pressure(&path);
            }
        }
        environment.insert(watch, path);
        environment.insert(
            format!("{prefix}_PRESSURE_WRITE"),
            trigger(setting.threshold),
        );
    }
}

fn give(path: &str, (uid, gid): (u32, u32)) -> io::Result<()> {
    let info = fs::metadata(path)?;
    if info.mode() & 0o7777 != 0o644 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    if (info.uid(), info.gid()) != (uid, gid) {
        chown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

/// systemd encodes the terminating NUL too.
fn trigger(threshold: Usec) -> String {
    const WINDOW: Usec = 2 * SEC;
    const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let command = format!("some {} {WINDOW}\0", threshold.clamp(1, WINDOW));
    let mut encoded = String::new();
    for chunk in command.as_bytes().chunks(3) {
        let mut bytes = [0; 4];
        bytes[1..=chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(bytes);
        for i in 0..4 {
            encoded.push(if i > chunk.len() {
                '='
            } else {
                BASE64[((bits >> (18 - i * 6)) & 63) as usize] as char
            });
        }
    }
    encoded
}
