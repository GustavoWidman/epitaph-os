//! Check what programs can use on every CPU to which they may migrate.

use cases::cpu;
use std::fs;

#[cfg(target_arch = "aarch64")]
#[path = "cpu_features/aarch64.rs"]
mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "cpu_features/x86_64.rs"]
mod arch;

fn field<'a>(section: &'a str, name: &str) -> &'a str {
    section
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == name)
        .unwrap()
        .1
        .trim()
}

fn main() {
    let info = fs::read_to_string("/proc/cpuinfo").unwrap();
    let cpus = cpu::usable();
    assert!(!cpus.is_empty());
    #[cfg(target_arch = "aarch64")]
    let mut reference = None;
    for id in cpus {
        cpu::pin(id);
        let section = info
            .split("\n\n")
            .find(|s| field(s, "processor").parse::<usize>() == Ok(id))
            .unwrap();
        let flags: Vec<_> = field(section, arch::FIELD).split_whitespace().collect();
        assert!(!flags.is_empty());
        #[cfg(target_arch = "x86_64")]
        {
            arch::check(&flags);
            // A hypervisor keeps the updates to itself, and there are no files.
            let file = format!("/sys/devices/system/cpu/cpu{id}/microcode/version");
            let revision = field(section, "microcode");
            assert!(revision.starts_with("0x"), "{revision}");
            if let Ok(version) = fs::read_to_string(file) {
                assert_eq!(version.trim(), revision, "CPU {id}");
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let ids = arch::check(section, &flags);
            assert_eq!(*reference.get_or_insert(ids), ids, "CPU {id}");
        }
    }
}
