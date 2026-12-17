//! Each test installs the translator for the lifetime of its commands.
use std::{fs::File, os::fd::AsRawFd, process::Command};

pub const NATIVE: &str = std::env::consts::ARCH;
pub const FOREIGN: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};

pub fn installed(test: impl Fn()) {
    installed_once(|| {
        const CACHE: &str = "EPITAPH_TRANSLATOR_CACHE";
        const DIR: &str = "/tmp/translator-suite";
        // These test drivers are single-threaded. Each command inherits
        // the same environment, including its fork and exec descendants.
        std::env::remove_var(CACHE);
        test();
        std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
            .create(DIR)
            .unwrap();
        std::env::set_var(CACHE, DIR);
        test();
        test();
        std::fs::remove_dir_all(DIR).unwrap();
    });
}

pub fn installed_once(test: impl FnOnce()) {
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
