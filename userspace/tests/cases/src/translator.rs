//! Each test installs the translator for the lifetime of its commands.
use crate::raw::{self, Sys};
use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, PermissionsExt},
    },
    path::PathBuf,
    process::{Command, Output},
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

/// The files with translations for this machine in a directory. Their names
/// say which translator made them on which CPU, and of what.
pub fn snapshots(dir: &str) -> Vec<PathBuf> {
    let number = |text: &str| text.len() == 16 && text.bytes().all(|b| b.is_ascii_hexdigit());
    let named = |name: &str| {
        let (version, file) = name
            .strip_prefix(STEM)?
            .strip_prefix('.')?
            .split_once('.')?;
        (number(version) && number(file)).then_some(())
    };
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| named(path.file_name().unwrap().to_str().unwrap()).is_some())
        .collect()
}

/// The file that a program puts its translations into, wherever that is.
pub fn snapshot_name(path: &str, args: &[&str]) -> String {
    const DIR: &str = "/tmp/translations-name";
    make_cache_dir(DIR, 0o700);
    cache_counts(DIR, path, args);
    let [file]: [PathBuf; 1] = snapshots(DIR).try_into().unwrap();
    fs::remove_dir_all(DIR).unwrap();
    file.file_name().unwrap().to_str().unwrap().into()
}

/// Sets when a file, and not what it links to, was modified.
pub fn set_modified(path: &str, seconds: i64) {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    let path = raw::text(path);
    let times = [seconds, 0, seconds, 0];
    let args = [
        raw::CWD,
        raw::at(&path),
        times.as_ptr() as u64,
        AT_SYMLINK_NOFOLLOW,
    ];
    raw::call(Sys::utimensat, args).unwrap();
}

pub fn cache_counts(dir: &str, path: &str, args: &[&str]) -> (usize, usize, usize) {
    let output = Command::new(path)
        .args(args)
        .env(CACHE, dir)
        .env(LOG, "1")
        .output()
        .unwrap();
    logged_counts(&output, &format!("{path} {args:?}"))
}

/// The units that a program made, found and moved, as its log tells.
pub fn logged_counts(output: &Output, what: &str) -> (usize, usize, usize) {
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{what} {} {log}", output.status);
    let field = |name: &str| {
        log.rsplit_once(name)
            .unwrap_or_else(|| panic!("{what} {log}"))
            .1
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap()
    };
    assert!(log.contains("dirty=false"), "{what} {log:?}");
    (field("generated="), field("restored="), field("relocated="))
}

pub fn installed(test: impl Fn()) {
    installed_once(|| {
        uncached(&test);
        cached(&test);
    });
}

// These test drivers are single-threaded. Each command inherits the same
// environment, including its fork and exec descendants.
pub fn uncached(test: impl Fn()) {
    std::env::remove_var(CACHE);
    test();
}

/// Runs `test` with an empty cache, then with what that left in it.
pub fn cached(test: impl Fn()) {
    const DIR: &str = "/tmp/translator-suite";
    make_cache_dir(DIR, 0o700);
    std::env::set_var(CACHE, DIR);
    test();
    test();
    std::fs::remove_dir_all(DIR).unwrap();
}

/// Runs foreign coreutils and bash, with a program that takes the place of
/// the shell, and bash once more by naming its loader.
pub fn dynamic() {
    let command = |name: &str, args: &[&str]| run(&format!("/nix/profile/bin/{name}"), args);
    assert_eq!(command("printf", &["%08x", "42"]), b"0000002a");
    let script = "printf '%s ' \"$((6 * 7))\"; exec /nix/profile/bin/uname -m";
    let args = ["--norc", "-c", script];
    let answer = format!("42 {FOREIGN}\n").into_bytes();
    assert_eq!(command("bash", &args), answer);

    const BASH: &str = "/nix/profile/bin/bash";
    let named = [&[BASH], &args[..]].concat();
    assert_eq!(run(&loader(BASH), &named), answer, "by its loader");
}

/// The loader that a program asks for.
fn loader(path: &str) -> String {
    const PT_INTERP: u32 = 3;
    let file = fs::read(path).unwrap();
    let long = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap()) as usize;
    let table = (long(32)..).step_by(56);
    let entry = table
        .take(file[56].into())
        .find(|&at| file[at..at + 4] == PT_INTERP.to_le_bytes())
        .unwrap();
    let name = &file[long(entry + 8)..][..long(entry + 32) - 1];
    String::from_utf8(name.to_vec()).unwrap()
}

pub const TRANSLATOR: &str = "/bin/translator";

/// Has the kernel start foreign programs with the translator at `path`.
pub fn install(path: &str) {
    let translator = File::open(path).unwrap();
    epitaph::translation::install(Some(translator.as_raw_fd())).unwrap();
}

pub fn installed_once(test: impl FnOnce()) {
    if !crate::turns::is_epitaph() {
        crate::skip("requires Epitaph translation");
    }
    install(TRANSLATOR);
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
