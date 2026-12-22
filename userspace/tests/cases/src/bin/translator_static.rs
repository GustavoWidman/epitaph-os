//! Execute the same sources built for each architecture and compare stdout.
use cases::translator::{installed, run, FOREIGN, NATIVE};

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
    });
}
