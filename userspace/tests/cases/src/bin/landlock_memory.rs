//! Landlock: how many rules there may be, whose memory they take, and what they
//! keep.

use std::fs;
use std::mem;
use std::os::fd::AsRawFd;

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, must};
use cases::landlock::{add_port, errno, limited, path, read, tree, Rules, BIND_TCP, READ_FILE};
use cases::namespaces::{mount, umount};
use cases::raw::EACCES;
use cases::supervise::until;
use cases::sys;

const LIMIT: u64 = 32 << 20;
const RULESETS: usize = 64;

const SIZE: usize = 64 << 20;
/// What other memory may change by meanwhile.
const SLACK: u64 = 16 << 10;

/// Fills rulesets, which together take several times the limit.
fn fill() -> i32 {
    become_user(1000, 1000, &[]);
    for _ in 0..RULESETS {
        let rules = Rules::new(0, BIND_TCP, 0);
        for port in 0..=u16::MAX {
            if add_port(rules.0.as_raw_fd(), port.into(), BIND_TCP).is_err() {
                return 2;
            }
        }
        mem::forget(rules);
    }
    0
}

/// The rules of a process count as its memory, which its group limits.
fn limit() {
    let group = Group::new("landlock", "+memory");
    group.set("memory.max", LIMIT);
    let status = sys::wait(spawn_in(&group, fill));
    let ended = sys::term_signal(status);
    expect(ended, Some(sys::SIGKILL), "the end of who takes too much");
}

/// The free memory of the machine in kB.
fn free() -> u64 {
    let text = must(errno(fs::read_to_string("/proc/meminfo")), "meminfo");
    let line = text.lines().find_map(|line| line.strip_prefix("MemFree:"));
    let number = line.and_then(|rest| rest.split_whitespace().next()?.parse().ok());
    must(number.ok_or(0), "MemFree")
}

/// A rule does not keep the files of an unmounted filesystem.
fn unmounted() {
    tree(&["m/"]);
    let place = path("m");
    must(mount("tmpfs", &place, "tmpfs", 0), "mount");
    must(errno(fs::write(path("m/file"), vec![1; SIZE])), "a file");
    let rules = Rules::files(READ_FILE).beneath("m", READ_FILE);
    let before = free();
    expect(umount(&place, 0), Ok(0), "unmount");
    let back = before + (SIZE as u64 >> 10) - SLACK;
    until("the memory of the file is free", || free() > back);
    drop(rules);
}

/// A ruleset takes a rule on files beside one for every port.
fn many() {
    tree(&["seen", "unseen"]);
    limited("a rule for every port", || {
        let rules = Rules::new(READ_FILE, BIND_TCP, 0);
        for port in 0..=u16::MAX {
            let added = add_port(rules.0.as_raw_fd(), port.into(), BIND_TCP);
            expect(added, Ok(0), "a rule for a port");
        }
        rules.beneath("seen", READ_FILE).enforce();
        expect(read("seen"), Ok(9), "a file with a rule");
        expect(read("unseen"), Err(EACCES), "a file without");
    });
}

fn main() {
    many();
    limit();
    unmounted();
}
