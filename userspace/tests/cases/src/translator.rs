//! Each test installs the translator for the lifetime of its commands.
use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, PermissionsExt},
    },
    process::Command,
};

pub const NATIVE: &str = std::env::consts::ARCH;
pub const FOREIGN: &str = if cfg!(target_arch = "aarch64") {
    "x86_64"
} else {
    "aarch64"
};
pub const CACHE: &str = "EPITAPH_TRANSLATOR_CACHE";
pub const LOG: &str = "EPITAPH_TRANSLATE_LOG";
pub const STEM: &str = if cfg!(target_arch = "aarch64") {
    "units-arm"
} else {
    "units-x86"
};

pub fn make_cache_dir(path: &str, mode: u32) {
    let _ = fs::remove_dir_all(path);
    fs::DirBuilder::new().mode(mode).create(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

pub fn cache_counts(dir: &str, path: &str, args: &[&str]) -> (usize, usize, usize) {
    let output = Command::new(path)
        .args(args)
        .env(CACHE, dir)
        .env(LOG, "1")
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{path} {} {log}", output.status);
    let field = |name: &str| {
        log.rsplit_once(name)
            .unwrap_or_else(|| panic!("{path} {log}"))
            .1
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap()
    };
    assert!(log.contains("dirty=false"), "{path} {args:?} {log:?}");
    (field("generated="), field("restored="), field("relocated="))
}

pub fn installed(test: impl Fn()) {
    installed_once(|| {
        const DIR: &str = "/tmp/translator-suite";
        // These test drivers are single-threaded. Each command inherits
        // the same environment, including its fork and exec descendants.
        std::env::remove_var(CACHE);
        test();
        make_cache_dir(DIR, 0o700);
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
