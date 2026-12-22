//! What the kernel's command line and e2fsck decide about the root
//! filesystem of an installed machine, for the program that mounts it.

use crate::mount::{self, READ_ONLY};

/// The device, the options and the system of a boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    /// The path of a device, under `/dev/disk` for one named by an identifier.
    pub device: String,
    pub options: mount::Options,
    /// The arguments of e2fsck before the device, unless it is not to run.
    pub check: Option<Vec<&'static str>>,
    /// The NixOS system to start.
    pub system: String,
}

impl Root {
    /// Reads `root=`, `rootflags=`, `ro`, `rw`, `fsck.mode=`, `fsck.repair=`
    /// and `epitaph.system=`, of each the last. What follows a lone `--` is
    /// not the kernel's. The root is read-write unless `ro` says otherwise.
    pub fn parse(line: &str) -> Result<Root, String> {
        let words = || line.split_whitespace().take_while(|&word| word != "--");
        let value = |key: &str| {
            words()
                .filter_map(|word| word.strip_prefix(key)?.strip_prefix('='))
                .last()
        };
        let device = device(value("root").ok_or("no root= on the command line")?)
            .ok_or("root= names no device")?;
        let mut options = mount::options(value("rootflags").unwrap_or_default())
            .ok_or("rootflags= has an option that needs a mount program")?;
        match words().filter(|word| matches!(*word, "ro" | "rw")).last() {
            Some("ro") => options.flags |= READ_ONLY,
            Some(_) => options.flags &= !READ_ONLY,
            None => {}
        }
        let repair = match value("fsck.repair") {
            Some("yes") => "-y",
            Some("no") => "-n",
            _ => "-p",
        };
        let check = match value("fsck.mode") {
            Some("skip") => None,
            Some("force") => Some(vec![repair, "-f"]),
            _ => Some(vec![repair]),
        };
        let system = value("epitaph.system")
            .filter(|path| path.starts_with('/'))
            .ok_or("no epitaph.system= on the command line")?;
        Ok(Root {
            device,
            options,
            check,
            system: system.to_string(),
        })
    }
}

/// The path that devtmpfs has for what `root=` names. GPT and filesystem
/// identifiers are in lower case there.
fn device(name: &str) -> Option<String> {
    let lower = |id: &str| id.to_ascii_lowercase();
    let (directory, id) = match name.split_once('=') {
        None => return name.starts_with("/dev/").then(|| name.to_string()),
        Some(("UUID", id)) => ("by-uuid", lower(id)),
        Some(("PARTUUID", id)) => ("by-partuuid", lower(id)),
        Some(("LABEL", id)) => ("by-label", id.to_string()),
        Some(("PARTLABEL", id)) => ("by-partlabel", id.to_string()),
        Some(_) => return None,
    };
    (!id.is_empty()).then(|| format!("/dev/disk/{directory}/{id}"))
}

/// What to do after e2fsck.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The filesystem is good, or good again.
    Mount,
    /// The kernel may hold what e2fsck changed.
    Restart,
    /// It left errors, or could not run.
    Fail,
}

/// The verdict on an exit status, or on none for a program that a signal
/// ended. The status is a sum of flags: 1 for corrected errors, 2 for a
/// restart that is due, and larger ones for failures.
pub fn verdict(status: Option<i32>) -> Verdict {
    match status {
        Some(0 | 1) => Verdict::Mount,
        Some(2 | 3) => Verdict::Restart,
        _ => Verdict::Fail,
    }
}
