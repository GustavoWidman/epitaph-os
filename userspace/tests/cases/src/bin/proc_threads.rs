//! `/proc/<pid>/task`: a directory for each thread, which shows what is the
//! thread's own and what it shares, and `/proc/thread-self`.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc;
use std::thread;

use cases::identity::{expect, isolated};
use cases::ipc::until;
use cases::namespaces::{get, must, unshare, CLONE_NEWUTS};
use cases::raw::{call, Sys};

const CLONE_FS: u64 = 0x200;

fn tid() -> u64 {
    must(call(Sys::gettid, []), "gettid")
}

fn read(path: &str) -> String {
    must(fs::read_to_string(path), path)
}

fn names(path: &str) -> BTreeSet<String> {
    must(fs::read_dir(path), path)
        .map(|entry| {
            let name = must(entry, "an entry").file_name();
            name.into_string().expect("a name in ASCII")
        })
        .collect()
}

/// The value of `field` in a `status` file.
fn field(status: &str, field: &str) -> String {
    let line = status.lines().find_map(|line| line.strip_prefix(field));
    line.unwrap_or_default().trim().to_string()
}

/// Runs `test` with the id of another thread, called `other`, that has a
/// UTS namespace and a working directory of its own.
fn with_other(test: impl FnOnce(u64)) {
    let (tell, told) = mpsc::channel();
    let (finish, finished) = mpsc::channel::<()>();
    let body = move || {
        must(unshare(CLONE_NEWUTS | CLONE_FS), "unshare");
        must(std::env::set_current_dir("/proc"), "chdir");
        let here = must(fs::read_link("/proc/thread-self"), "thread-self");
        must(tell.send((tid(), here)), "send");
        let _ = finished.recv();
    };
    let other = must(
        thread::Builder::new().name("other".into()).spawn(body),
        "a thread",
    );
    let (id, here) = must(told.recv(), "the other thread");
    let pid = std::process::id();
    expect(here, format!("{pid}/task/{id}").into(), "its thread-self");
    test(id);
    drop(finish);
    must(other.join().map_err(|_| "panic"), "the other thread");
    // Whoever joins a thread hears of it before the thread is gone.
    let directory = format!("/proc/self/task/{id}");
    until("the end of a thread's directory", || {
        fs::metadata(&directory).is_err()
    });
}

fn main() {
    isolated(|| {
        let pid = std::process::id();
        let task = format!("/proc/{pid}/task");
        let only = BTreeSet::from([pid.to_string()]);
        expect(names(&task), only.clone(), "a process of one thread");
        with_other(|other| {
            let both = BTreeSet::from([pid.to_string(), other.to_string()]);
            expect(names(&task), both, "the threads");
            let at = |file: &str| format!("{task}/{other}/{file}");

            expect(read(&at("comm")), "other\n".into(), "its name");
            let start = format!("{other} (other) S ");
            until("a stat of a thread that sleeps", || {
                read(&at("stat")).starts_with(&start)
            });
            let status = read(&at("status"));
            for (name, want) in [
                ("Name:", "other"),
                ("Tgid:", &pid.to_string()),
                ("Pid:", &other.to_string()),
                ("NStgid:", &pid.to_string()),
                ("NSpid:", &other.to_string()),
                ("Threads:", "2"),
            ] {
                expect(field(&status, name), want.into(), name);
            }

            let link = |path: &str| must(fs::read_link(path), path);
            expect(link(&at("cwd")), "/proc".into(), "its working directory");
            expect(link("/proc/self/cwd") != link(&at("cwd")), true, "ours");
            let own = link(&at("ns/uts")) != link("/proc/self/ns/uts");
            expect(own, true, "its UTS namespace");
            expect(
                link(&at("ns/mnt")),
                link("/proc/self/ns/mnt"),
                "the shared one",
            );
            let thread_names = names(&at(""));
            expect(
                thread_names.contains("task"),
                false,
                "no threads of a thread",
            );
            expect(thread_names.contains("fd"), true, "its descriptors");
            expect(names(&at("fd")), names("/proc/self/fd"), "which it shares");
            expect(
                read(&at("cmdline")),
                read("/proc/self/cmdline"),
                "its memory",
            );

            // Any thread may name another of its process.
            must(fs::write(at("comm"), "renamed"), "a new name");
            expect(read(&at("comm")), "renamed\n".into(), "its new name");
            expect(get("self", "comm") != "renamed", true, "the process's name");
        });
        let first = format!("{task}/{pid}");
        let inode = |path: &str| must(fs::metadata(path), path).ino();
        expect(
            inode(&first) != inode(&format!("/proc/{pid}")),
            true,
            "two inodes",
        );
        let missing = fs::metadata(format!("{task}/1"));
        expect(missing.is_err(), true, "a thread of another process");
        expect(names(&task), only, "the thread left");
    });
}
