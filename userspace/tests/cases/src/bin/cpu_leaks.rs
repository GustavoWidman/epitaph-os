//! `/sys/devices/system/cpu/vulnerabilities`: a file for each way in which CPUs
//! let a program find out what it may not read, with Linux's words for how it
//! is with this CPU under this kernel. Tools such as `lscpu` read them.

use std::collections::BTreeMap;
use std::fs;

use cases::identity::{expect, must};
use cases::namespaces::with_sys;

const DIRECTORY: &str = "/sys/devices/system/cpu/vulnerabilities";
const NOT_AFFECTED: &str = "Not affected";
const NAMES: [&str; 18] = [
    "gather_data_sampling",
    "ghostwrite",
    "indirect_target_selection",
    "itlb_multihit",
    "l1tf",
    "mds",
    "meltdown",
    "mmio_stale_data",
    "reg_file_data_sampling",
    "retbleed",
    "spec_rstack_overflow",
    "spec_store_bypass",
    "spectre_v1",
    "spectre_v2",
    "srbds",
    "tsa",
    "tsx_async_abort",
    "vmscape",
];

fn read() -> BTreeMap<String, String> {
    must(fs::read_dir(DIRECTORY), DIRECTORY)
        .map(|entry| {
            let entry = must(entry, DIRECTORY);
            let name = entry.file_name().into_string().unwrap_or_default();
            let text = must(fs::read_to_string(entry.path()), &name);
            (name, text)
        })
        .collect()
}

fn main() {
    with_sys(|| check(&read()));
}

fn check(files: &BTreeMap<String, String>) {
    for (name, text) in files {
        let known = [
            NOT_AFFECTED,
            "Vulnerable",
            "Mitigation: ",
            "Unknown: ",
            "KVM: ",
            "Processor vulnerable",
        ];
        assert!(
            known.iter().any(|known| text.starts_with(known)),
            "{name} reads {text:?}"
        );
        assert_eq!(text.lines().count(), 1, "{name} reads {text:?}");
    }
    for name in NAMES {
        assert!(files.contains_key(name), "no file {name}");
    }
    let of = |name: &str| files[name].trim_end();
    expect(of("ghostwrite"), NOT_AFFECTED, "one of RISC-V CPUs");
    // Every CPU in use runs ahead of its branches, and both kernels bound what
    // it reads then.
    assert!(of("spectre_v1").starts_with("Mitigation: "));
    #[cfg(target_arch = "x86_64")]
    {
        let vendor = std::arch::x86_64::__cpuid(0);
        // "Auth" and "Genu".
        let is_amd = vendor.ebx == u32::from_le_bytes(*b"Auth");
        let is_intel = vendor.ebx == u32::from_le_bytes(*b"Genu");
        if is_amd {
            for name in [
                "meltdown",
                "l1tf",
                "mds",
                "mmio_stale_data",
                "itlb_multihit",
            ] {
                expect(of(name), NOT_AFFECTED, name);
            }
        }
        if is_intel {
            expect(of("tsa"), NOT_AFFECTED, "one of AMD CPUs");
            expect(of("spec_rstack_overflow"), NOT_AFFECTED, "another one");
        }
        assert!(of("spectre_v2").contains("; BHI: "), "{}", of("spectre_v2"));
    }
    #[cfg(target_arch = "aarch64")]
    {
        expect(
            of("spectre_v1"),
            "Mitigation: __user pointer sanitization",
            "spectre_v1",
        );
        // Those of x86_64.
        for name in ["l1tf", "mds", "retbleed", "srbds", "tsa", "vmscape"] {
            expect(of(name), NOT_AFFECTED, name);
        }
    }
}
