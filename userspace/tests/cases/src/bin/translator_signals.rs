//! Interrupted code must present the guest's registers, PC and signal ABI.
use cases::translator::{
    cache_counts, installed, installed_once, make_cache_dir, run, FOREIGN, NATIVE,
};
use std::{fs, os::unix::process::ExitStatusExt, process::Command};
epitaph::native!();

/// Loops whose flags only a handler sees, with code from a file. How to
/// calculate the flags at a fault is part of what the file has.
fn restored() {
    const DIR: &str = "/tmp/translated-loops";
    make_cache_dir(DIR, 0o700);
    let counts = || cache_counts(DIR, "/bin/loops-x86_64", &["translated"]);
    let (cold, warm) = (counts(), counts());
    assert!(
        cold.1 == 0 && warm.1 > cold.0 * 9 / 10 && warm.0 < cold.0 / 10,
        "{cold:?} {warm:?}"
    );
    fs::remove_dir_all(DIR).unwrap();
}

fn main() {
    installed(|| {
        for arch in [NATIVE, FOREIGN] {
            let args: &[&str] = if arch == FOREIGN {
                &["translated"]
            } else {
                &[]
            };
            run(&format!("/bin/signals-{arch}"), args);
            if arch == "x86_64" {
                run("/bin/loops-x86_64", args);
            }
            run(&format!("/bin/rounding-{arch}"), &[]);
        }
        let fault = |name: &str, signo: i32, message: &str| {
            let result = Command::new(format!("/bin/{name}-{FOREIGN}"))
                .env("EPITAPH_TRANSLATE_LOG", "1")
                .output()
                .unwrap();
            let log = String::from_utf8_lossy(&result.stderr);
            assert_eq!(result.status.signal(), Some(signo), "{name}: {log}");
            assert!(log.contains(message), "{name}: {log}");
        };
        let (offset, bytes) = if FOREIGN == "x86_64" {
            (1, "0f, 0b")
        } else {
            (4, "00, 00, 00, 00")
        };
        fault("fault", 11, &format!("fault at 0x000000000040000{offset}"));
        fault(
            "illegal",
            4,
            &format!("illegal instruction at 0x40000{offset}: [{bytes}"),
        );
        if FOREIGN == "x86_64" {
            fault("divide", 8, "divide error at 0x400001");
            fault("alignment", 11, "fault at 0x0000000000400001");
        }
    });
    if FOREIGN == "x86_64" {
        installed_once(restored);
    }
}
