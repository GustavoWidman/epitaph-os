// standalone: Executes a copy of itself.
//! `execveat`: a program named by a directory's descriptor, by its own, and
//! not at all, what it is told it was started as, and the scripts whose
//! interpreter could not open them.

use std::ffi::{c_char, c_ulong, CStr, CString};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, OpenOptionsExt};

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD, EACCES, EBADF, EINVAL, ELOOP, ENOENT, ENOTDIR};
use cases::{fail, sys};

const AT_EXECFN: c_ulong = 31;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_EXECVE_CHECK: u64 = 0x10000;

const F_SETFD: u64 = 2;
const DIR: &str = "/tmp/execveat";

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// Runs a program in a child: its exit status, or the error of the call as
/// a negative one.
fn run(dir: u64, path: &str, args: &[&str], flags: u64) -> i32 {
    let path = text(path);
    let args: Vec<CString> = args.iter().map(|arg| text(arg)).collect();
    let mut argv: Vec<u64> = args.iter().map(at).collect();
    argv.push(0);
    let envp = [0u64];
    let child = sys::spawn(|| {
        let args = [
            dir,
            at(&path),
            argv.as_ptr() as u64,
            envp.as_ptr() as u64,
            flags,
        ];
        match call(Sys::execveat, args) {
            Ok(_) => 99,
            Err(errno) => 100 + errno,
        }
    });
    match sys::exit_code(sys::wait(child)) {
        Some(code) if code > 100 => 100 - code,
        Some(code) => code,
        None => fail("the child was killed"),
    }
}

/// What the program run says of itself: it was started as `name` and its
/// thread is called after the file `path`.
fn report(name: &str, path: &str) -> i32 {
    let comm = path.rsplit('/').next().unwrap();
    // SAFETY: a string the kernel put on the stack.
    let execfn = unsafe { CStr::from_ptr(getauxval(AT_EXECFN) as *const c_char) };
    let found = fs::read_to_string("/proc/self/comm").unwrap_or_default();
    if execfn.to_bytes() != name.as_bytes() {
        eprintln!("started as {execfn:?}, not {name:?}");
        return 1;
    }
    if found.trim() != comm {
        eprintln!("called {found:?}, not {comm:?}");
        return 2;
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.is_empty() || args == [""] {
        assert_eq!(args, [""]);
        assert_eq!(must(fs::read("/proc/self/cmdline"), "cmdline"), [0]);
        return;
    }
    if let [_, name, path] = &args[..] {
        std::process::exit(report(name, path));
    }
    let _ = fs::remove_dir_all(DIR);
    must(fs::create_dir(DIR), "mkdir");
    must(fs::copy("/proc/self/exe", format!("{DIR}/program")), "copy");
    must(symlink("program", format!("{DIR}/link")), "symlink");
    let mut script = fs::OpenOptions::new();
    script.write(true).create(true).mode(0o755);
    let mut script = must(script.open(format!("{DIR}/script")), "create");
    must(
        std::io::Write::write_all(&mut script, b"#!/bin/sh\nexit 7\n"),
        "write",
    );
    drop(script);
    // The interpreter is started as the script, which is its last argument.
    let told = format!("{DIR}/told");
    let line = format!("#!{DIR}/program {told}\n");
    must(fs::write(&told, line), "write");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    must(fs::set_permissions(&told, mode), "chmod");
    must(fs::write(format!("{DIR}/plain"), "x"), "write");

    let dir = must(File::open(DIR), "open");
    let dir = dir.as_raw_fd() as u64;
    let program = must(File::open(format!("{DIR}/program")), "open");
    let program = program.as_raw_fd() as u64;

    expect(run(dir, "program", &[], 0), 0, "empty argument vector");
    let child = sys::spawn(|| {
        let path = c"/proc/self/exe".as_ptr() as u64;
        let env = [c"KEY=value".as_ptr() as u64, 0];
        let _ = call(Sys::execve, [path, 0, env.as_ptr() as u64]);
        1
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "null argv");
    let full = format!("{DIR}/program");
    expect(
        run(CWD, &full, &["x", &full, "program"], 0),
        0,
        "by its path",
    );
    expect(
        run(dir, &full, &["x", &full, "program"], 0),
        0,
        "a path that needs no directory",
    );
    let shown = format!("/dev/fd/{dir}/program");
    expect(
        run(dir, "program", &["x", &shown, "program"], 0),
        0,
        "in a directory",
    );
    let shown = format!("/dev/fd/{dir}/link");
    expect(
        run(dir, "link", &["x", &shown, "link"], 0),
        0,
        "through a link",
    );
    let shown = format!("/dev/fd/{program}");
    let empty = run(program, "", &["x", &shown, "program"], AT_EMPTY_PATH);
    expect(empty, 0, "by its descriptor");

    expect(run(program, "", &["x"], 0), -ENOENT, "an empty path");
    expect(
        run(dir, "link", &["x"], AT_SYMLINK_NOFOLLOW),
        -ELOOP,
        "a link it may not follow",
    );
    expect(run(dir, "program", &["x"], 1), -EINVAL, "an unknown flag");
    expect(
        run(program, "program", &["x"], 0),
        -ENOTDIR,
        "a file as the directory",
    );
    expect(run(77, "program", &["x"], 0), -EBADF, "no such descriptor");
    expect(run(dir, "plain", &["x"], 0), -EACCES, "no permission");
    expect(run(dir, "", &["x"], AT_EMPTY_PATH), -EACCES, "a directory");

    expect(run(dir, "program", &["x"], AT_EXECVE_CHECK), 99, "a check");
    expect(
        run(dir, "plain", &["x"], AT_EXECVE_CHECK),
        -EACCES,
        "a check that fails",
    );

    // Rust opens files to close on exec, so an interpreter has no
    // /dev/fd/<n> to read.
    expect(
        run(dir, "script", &["x"], 0),
        -ENOENT,
        "a script out of reach",
    );
    must(call(Sys::fcntl, [dir, F_SETFD, 0]), "F_SETFD");
    if std::path::Path::new("/dev/fd").exists() {
        expect(run(dir, "script", &["x"], 0), 7, "a script");
    }
    expect(
        run(CWD, &format!("{DIR}/script"), &["x"], 0),
        7,
        "a script by its path",
    );
    expect(run(CWD, &told, &["x"], 0), 0, "what an interpreter is told");
    let _ = fs::remove_dir_all(DIR);
}
