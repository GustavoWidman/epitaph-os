//! Execute the same sources built for each architecture and compare stdout.
use std::{fs::File, os::fd::AsRawFd, process::Command};

epitaph::native!();
fn main() {
    if !cases::turns::is_epitaph() {
        cases::skip("requires Epitaph translation");
    }
    let translator = File::open("/bin/translator").unwrap();
    epitaph::translation::install(Some(translator.as_raw_fd())).unwrap();
    let native = std::env::consts::ARCH;
    let foreign = if native == "x86_64" {
        "aarch64"
    } else {
        "x86_64"
    };
    let run = |program: &str, arch: &str| {
        let path = format!("/bin/{program}-{arch}");
        let output = Command::new(&path)
            .arg("123456789012345")
            .env("EPITAPH_TRANSLATE_LOG", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{path}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    for program in ["c", "rust", "atomic", "float", "std", "files"] {
        assert_eq!(run(program, native), run(program, foreign), "{program}");
    }
    assert_eq!(run("atomic", native), run("lse", "aarch64"));
    epitaph::translation::install(None).unwrap();
}
