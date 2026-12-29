//! How much of a machine's memory was ever written, as its host sees it: what
//! the guest's kernel says of its own use leaves out what it took before it
//! began to count.
//!
//! The guest asks with a line of its own on the console, [`PREFIX`] and a
//! name, at a time of its choosing.

use std::path::Path;

use super::memory;
use crate::monitor::Monitor;
use crate::platform::Target;
use crate::utils::cli::bytes_of;

const PREFIX: &str = "\x1eEPM ";
const PAGE: usize = 4096;

/// The name in `line`, if it asks for a look at the machine's memory.
pub(super) fn asked(line: &str) -> Option<&str> {
    let name = &line[line.find(PREFIX)? + PREFIX.len()..];
    Some(name.trim()).filter(|name| !name.is_empty())
}

/// Counts the pages of a machine that hold anything but zeros, and says so as
/// the result `<name>_touched`, beside the `memory` it has, `<name>_memory`. A
/// page that was written with zeros alone, or cleared, does not count.
pub(super) fn report(
    monitor: &Monitor,
    target: Target,
    memory: &str,
    name: &str,
    work_dir: &Path,
) -> Result<String, String> {
    let bytes = bytes_of(memory)?;
    let mut touched = 0;
    memory::look(monitor, target, memory, work_dir, |_, piece| {
        let pages = piece.chunks(PAGE);
        touched += pages.filter(|page| page.iter().any(|&b| b != 0)).count();
    })?;
    Ok(format!(
        "bench {name}_memory {} KiB\nbench {name}_touched {} KiB\n",
        bytes >> 10,
        touched * PAGE / 1024
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_asks_by_name() {
        assert_eq!(asked("~ # \x1eEPM idle_console\r"), Some("idle_console"));
        assert_eq!(asked("printf '\\036EPM idle_console'"), None);
        assert_eq!(asked("\x1eEPM "), None);
    }

    #[test]
    fn sizes_are_read_as_qemu_does() {
        assert_eq!(bytes_of("512M"), Ok(512 << 20));
        assert_eq!(bytes_of("2G"), Ok(2 << 30));
        assert!(bytes_of("2").is_err());
    }
}
