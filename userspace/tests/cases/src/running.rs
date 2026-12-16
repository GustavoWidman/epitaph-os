//! A program that runs takes no writes, and one that is open for writing
//! does not run. Tests on several filesystems share this.

use std::ffi::c_int;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};

use super::identity::{expect, must};
use super::raw::{at, call, text, Sys};
use super::{fail, sys};

const ETXTBSY: i32 = 26;

/// What a copy of the test does instead, as its first argument says: waits
/// until its standard input ends.
const WAIT: &str = "wait";
/// Leaves a child that does.
const FORK: &str = "fork";
/// Goes on as the program its second argument names, which does.
const REPLACE: &str = "replace";

/// The error of `result`.
fn error<T>(result: io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn start(program: &str, args: &[&str]) -> io::Result<Child> {
    Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
}

/// Starts `program` and waits until it is past everything before `WAIT`.
fn started(program: &str, args: &[&str]) -> Child {
    let mut child = start(program, args).unwrap_or_else(|err| fail(format!("{program}: {err}")));
    let mut ready = [0];
    let read = child.stdout.as_mut().unwrap().read_exact(&mut ready);
    read.unwrap_or_else(|err| fail(format!("{program} {args:?} did not start: {err}")));
    child
}

/// Ends what waits for the end of `child`'s standard input.
fn end(mut child: Child) {
    drop(child.stdin.take());
    let status = child.wait().unwrap();
    expect(status.success(), true, "the end of a program");
}

fn writing(path: &str) -> io::Result<File> {
    OpenOptions::new().write(true).open(path)
}

/// Each way to change the data of the program at `path` is refused, and
/// none that leaves it alone.
fn refuses(path: &str, when: &str) {
    let mut to_read = OpenOptions::new();
    to_read.read(true);
    let ways = [
        ("writing", writing(path)),
        ("both", to_read.clone().write(true).open(path)),
        ("O_TRUNC", File::create(path)),
    ];
    for (way, opened) in ways {
        expect(error(opened), Some(ETXTBSY), &format!("{way} {when}"));
    }
    let name = text(path);
    let cut = call(Sys::truncate, [at(&name), 0]);
    expect(cut, Err(ETXTBSY), &format!("truncate {when}"));
    expect(error(to_read.open(path)), None, "opening it to read");
    let executable = Permissions::from_mode(0o755);
    expect(error(fs::set_permissions(path, executable)), None, "chmod");
}

fn allows(path: &str, when: &str) {
    expect(error(writing(path)), None, when);
}

/// The copy of the test at `program` takes no writes while it runs, and
/// does afterwards.
pub fn refuses_while_running(program: &str) {
    let child = started(program, &[WAIT]);
    refuses(program, "while it runs");
    end(child);
    allows(program, "writing it after it ended");
}

/// Runs the test in `directory`, or what the arguments ask of a copy.
pub fn test(directory: &str) {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        None => {}
        Some(FORK) => {
            sys::spawn(|| {
                wait();
                0
            });
            return;
        }
        Some(REPLACE) => {
            use std::os::unix::process::CommandExt;
            let err = Command::new(&args[2]).arg(WAIT).exec();
            fail(format!("{}: {err}", args[2]));
        }
        // A script's interpreter gets the script's name after it.
        Some(_) => return wait(),
    }

    let _ = fs::remove_dir_all(directory);
    fs::create_dir(directory).unwrap();
    let place = |name: &str| format!("{directory}/{name}");
    let (program, other) = (place("program"), place("other"));
    for copy in [&program, &other] {
        fs::copy("/proc/self/exe", copy).unwrap();
        fs::set_permissions(copy, Permissions::from_mode(0o755)).unwrap();
    }

    let held = writing(&program).unwrap();
    expect(
        error(start(&program, &[WAIT])),
        Some(ETXTBSY),
        "running what is open for writing",
    );
    let again = held.try_clone().unwrap();
    drop(held);
    expect(
        error(start(&program, &[WAIT])),
        Some(ETXTBSY),
        "the same through a copy of the descriptor",
    );
    drop(again);
    let reads = File::open(&program).unwrap();

    let child = started(&program, &[WAIT]);
    refuses(&program, "while it runs");
    let second = started(&program, &[WAIT]);
    end(child);
    refuses(&program, "while another runs it");
    let name = place("name");
    fs::hard_link(&program, &name).unwrap();
    refuses(&name, "by another name");
    end(second);
    allows(&name, "writing it right after the last ended");
    drop(reads);

    let child = started(&program, &[FORK]);
    refuses(&program, "while the child of one that ended runs it");
    end(child);
    let left = || error(writing(&program)).is_none();
    super::ipc::until("the end of the last to run it", left);

    let child = started(&program, &[REPLACE, &other]);
    allows(&program, "writing what another program replaced");
    refuses(&other, "which runs now");
    end(child);

    script(&program, &place("script"));
    in_memory(&program);

    let child = started(&program, &[WAIT]);
    let new = place("new");
    fs::copy(&other, &new).unwrap();
    fs::rename(&new, &program).unwrap();
    allows(&program, "writing what took its name");
    refuses(&name, "by the name it has left");
    fs::remove_file(&name).unwrap();
    end(child);
    fs::remove_dir_all(directory).unwrap();
}

/// Says it is there, and waits for the end of the standard input.
fn wait() {
    println!("x");
    let _ = io::stdin().read(&mut [0]);
}

/// A script is read to the end by then: its interpreter is what runs.
fn script(program: &str, script: &str) {
    fs::write(script, format!("#!{program}\n")).unwrap();
    fs::set_permissions(script, Permissions::from_mode(0o755)).unwrap();
    let held = writing(script).unwrap();
    expect(
        error(start(script, &[])),
        Some(ETXTBSY),
        "running a script that is open for writing",
    );
    drop(held);
    let child = started(script, &[]);
    allows(script, "writing a script that runs");
    refuses(program, "while a script runs by it");
    end(child);
}

/// The descriptor `memfd_create` returns may write the file, and does not
/// keep it from running. One opened by its name in `/proc` does.
fn in_memory(program: &str) {
    let name = text("program");
    let fd = must(call(Sys::memfd_create, [at(&name), 0]), "memfd_create");
    // SAFETY: the descriptor is new, and this test's alone.
    let file = unsafe { File::from_raw_fd(fd as c_int) };
    let path = format!("/proc/self/fd/{fd}");
    fs::copy(program, &path).unwrap();
    let run = || {
        let mut command = Command::new(&path);
        command.arg(WAIT).stdin(Stdio::null()).stdout(Stdio::null());
        let status = command.status();
        status.map(|status| status.success())
    };
    expect(run().ok(), Some(true), "running a memfd open for writing");
    let opened = writing(&path).unwrap();
    expect(error(run()), Some(ETXTBSY), "running it open by name");
    drop(opened);
    expect(run().ok(), Some(true), "running it once that is closed");
    drop(file);
}
