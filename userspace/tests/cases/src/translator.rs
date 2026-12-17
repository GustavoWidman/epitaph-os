//! Each test installs the translator for the lifetime of its commands.
use std::{fs::File, os::fd::AsRawFd, process::Command};

pub const NATIVE: &str = std::env::consts::ARCH;
pub const FOREIGN: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};

pub fn installed(test: impl FnOnce()) {
    if !crate::turns::is_epitaph() {
        crate::skip("requires Epitaph translation");
    }
    let translator = File::open("/bin/translator").unwrap();
    epitaph::translation::install(Some(translator.as_raw_fd())).unwrap();
    test();
    epitaph::translation::install(None).unwrap();
}

pub fn run(path: &str, args: &[&str]) -> Vec<u8> {
    let output = Command::new(path)
        .args(args)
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
}
