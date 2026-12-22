// standalone: Executes itself.
//! The files of `/proc/<pid>` that are about its memory show that of when
//! they were opened, and nothing of a program that the process runs later.
//! They ask who opens them, not who reads them. What names users in them does
//! so as the opener's namespace has it.

use std::fs::{self, File};
use std::io::{self, Read};
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use cases::identity::{
    become_user, become_user_with, cap, expect, isolated, must, CAP_DAC_READ_SEARCH, CAP_PERFMON,
};
use cases::namespaces::{put, turns, unshare, CLONE_NEWUSER};
use cases::raw::{at, call, text, Sys, EACCES};
use cases::supervise::{end_with_parent, pause, put_down, until};
use cases::{fail, sys};

const ESRCH: i32 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const KEEP: u64 = u64::MAX;
const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;

fn errno(err: io::Error) -> i32 {
    err.raw_os_error().unwrap_or(0)
}

fn open(process: &str, name: &str) -> File {
    let path = format!("/proc/{process}/{name}");
    must(File::open(&path), &path)
}

fn try_open(pid: sys::Pid, name: &str) -> Result<File, i32> {
    File::open(format!("/proc/{pid}/{name}")).map_err(errno)
}

/// The start of what `file` says.
fn start(file: &File) -> Result<Vec<u8>, i32> {
    let mut text = vec![0; 256];
    let len = file.read_at(&mut text, 0).map_err(errno)?;
    text.truncate(len);
    Ok(text)
}

/// All that `file` says, which was not read yet.
fn whole(mut file: File) -> Result<String, i32> {
    let mut text = String::new();
    let read = file.read_to_string(&mut text).map_err(errno);
    read.map(|_| text)
}

/// `PROCMAP_QUERY` for the first mapping of the process whose `maps` these
/// are.
fn first_mapping(maps: &File) -> Result<u64, i32> {
    const QUERY: u64 = 0xc068_6611;
    const NEXT: u64 = 16;
    let mut words = [104, NEXT, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0u64];
    let args = [maps.as_raw_fd() as u64, QUERY, words.as_mut_ptr() as u64];
    call(Sys::ioctl, args).map(|_| words[3])
}

fn another_program() {
    let (mine, theirs) = turns();
    let pid = sys::spawn(|| {
        end_with_parent();
        theirs.take();
        let (program, argument) = (text("/proc/self/exe"), text("pause"));
        let variable = text("SECRET=of-the-next-program");
        let argv = [at(&program), at(&argument), 0];
        let envp = [at(&variable), 0];
        let args = [argv[0], argv.as_ptr() as u64, envp.as_ptr() as u64];
        let _ = call(Sys::execve, args);
        1
    });
    let process = pid.to_string();
    let [maps, smaps, environ, auxv, rollup] = ["maps", "smaps", "environ", "auxv", "smaps_rollup"]
        .map(|name| {
            let file = open(&process, name);
            let said = must(start(&file), name);
            expect(said.is_empty(), false, &format!("nothing in {name}"));
            file
        });
    must(first_mapping(&maps), "PROCMAP_QUERY");
    let vector = start(&auxv);
    mine.give();
    until("the child runs another program", || {
        let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        line.ends_with(b"pause\0")
    });
    until("the maps of a program that is gone are empty", || {
        start(&maps) == Ok(vec![])
    });
    expect(start(&smaps), Ok(vec![]), "smaps of a program that is gone");
    expect(start(&environ), Ok(vec![]), "its environment");
    expect(start(&rollup), Err(ESRCH), "its smaps_rollup");
    expect(first_mapping(&maps), Err(ESRCH), "PROCMAP_QUERY of it");
    expect(start(&auxv), vector, "its auxiliary vector");
    let new = whole(open(&process, "environ"));
    let secret = "SECRET=of-the-next-program\0".to_owned();
    expect(new, Ok(secret), "the environment of the new program");
    put_down(pid);
    expect(start(&environ), Ok(vec![]), "the environment of nobody");
    expect(start(&maps), Err(ESRCH), "the maps of nobody");
}

/// Of one that has ended nothing is left to open but empty tables.
fn no_memory() {
    let pid = sys::spawn(|| 0);
    let args = [P_PID, pid as u64, 0, WEXITED | WNOWAIT, 0];
    must(call(Sys::waitid, args), "waitid");
    for name in ["auxv", "environ", "mem", "pagemap", "smaps_rollup"] {
        expect(try_open(pid, name).err(), Some(ESRCH), name);
    }
    for name in ["maps", "smaps"] {
        let said = try_open(pid, name).and_then(whole);
        expect(said, Ok(String::new()), name);
    }
    sys::wait(pid);
}

/// What was open to root stays so for who goes on to read it, and what was
/// not does not become so.
fn who_opened() {
    let pid = sys::spawn(|| {
        end_with_parent();
        pause()
    });
    let process = pid.to_string();
    isolated(|| {
        let names = ["maps", "smaps", "environ", "auxv", "smaps_rollup"];
        let files = names.map(|name| (name, open(&process, name)));
        let stack = open("self", "stack");
        become_user(1000, 1000, &[]);
        for (name, file) in &files {
            let said = start(file).map(|said| said.is_empty());
            expect(said, Ok(false), &format!("{name} that root opened"));
        }
        expect(try_open(pid, "maps").err(), Some(EACCES), "maps for a user");
        expect(start(&stack).err(), None, "the stack that root opened");
    });
    isolated(|| {
        let effective = |uid: u64| {
            let changed = call(Sys::setresuid, [KEEP, uid, KEEP]);
            must(changed, "setresuid");
        };
        effective(1000);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
        let stack = open("self", "stack");
        effective(0);
        let said = start(&stack).err();
        expect(said, Some(EACCES), "the stack that a user opened");
    });
    // One that measures the system sees where things are, not what is there.
    isolated(|| {
        become_user_with(1000, 1000, &[], cap(CAP_PERFMON) | cap(CAP_DAC_READ_SEARCH));
        for name in ["auxv", "environ", "maps", "pagemap", "smaps_rollup"] {
            let what = format!("{name} with CAP_PERFMON");
            expect(try_open(pid, name).err(), None, &what);
        }
        let memory = try_open(pid, "mem").err();
        expect(memory, Some(EACCES), "mem with CAP_PERFMON");
    });
    put_down(pid);
}

/// The word `at` of the line of `text` that `is_wanted`.
fn word(text: &str, at: usize, is_wanted: impl Fn(&str) -> bool) -> String {
    let line = text.lines().find(|line| is_wanted(line));
    let line = line.unwrap_or_else(|| fail(format!("no such line in {text}")));
    line.split_whitespace().nth(at).unwrap_or_default().into()
}

/// Users have the names that they have where the file was opened.
fn names() {
    let (mine, theirs) = turns();
    let member = sys::spawn(|| {
        end_with_parent();
        must(unshare(CLONE_NEWUSER), "unshare");
        theirs.pass();
        pause()
    });
    mine.take();
    must(put(&member.to_string(), "uid_map", "0 1000 1"), "uid_map");
    isolated(|| {
        become_user(1000, 1000, &[]);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
        let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
        let port = must(listener.local_addr(), "its address").port();
        let files = || {
            [
                open("self", "status"),
                open("self", "net/tcp"),
                open(&member.to_string(), "uid_map"),
            ]
        };
        let named = |files: [File; 3]| {
            let [status, tcp, map] = files.map(|file| must(whole(file), "a text"));
            let port = format!(":{port:04X} ");
            [
                word(&status, 1, |line| line.starts_with("Uid:")),
                word(&tcp, 7, |line| line.contains(&port)),
                word(&map, 1, |_| true),
            ]
        };
        let before = files();
        must(unshare(CLONE_NEWUSER), "unshare");
        let own = ["1000"; 3].map(String::from);
        expect(named(before), own, "users in files opened outside");
        let other = ["65534", "65534", "4294967295"].map(String::from);
        expect(named(files()), other, "users in files opened inside");
    });
    put_down(member);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("pause") {
        pause();
    }
    another_program();
    no_memory();
    who_opened();
    names();
}
