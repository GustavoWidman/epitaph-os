//! Execute the same sources built for each architecture and compare stdout.
use cases::translator::{installed, run, FOREIGN, LOG, NATIVE};
use std::process::Command;

epitaph::native!();

fn main() {
    installed(|| {
        let sample = |program: &str, arch: &str| {
            run(&format!("/bin/{program}-{arch}"), &["123456789012345"])
        };
        for program in [
            "c", "rust", "atomic", "clock", "float", "simd", "std", "files",
        ] {
            assert_eq!(
                sample(program, NATIVE),
                sample(program, FOREIGN),
                "{program}"
            );
        }
        assert_eq!(sample("atomic", NATIVE), sample("lse", "aarch64"));
        misaligned();
    });
}

/// An Arm machine refuses an ordered access at a misaligned address. Each
/// one in the program may cost some signals, but not one for each time.
fn misaligned() {
    let expected = run(&format!("/bin/misaligned-{NATIVE}"), &[]);
    let output = Command::new(format!("/bin/misaligned-{FOREIGN}"))
        .env(LOG, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{} {log}", output.status);
    assert!(output.stdout == expected, "other results: {log}");
    let settled = log.matches("uses barriers").count();
    let wanted = if cfg!(target_arch = "aarch64") {
        2..10
    } else {
        0..1
    };
    assert!(wanted.contains(&settled), "{settled} accesses: {log}");
}
