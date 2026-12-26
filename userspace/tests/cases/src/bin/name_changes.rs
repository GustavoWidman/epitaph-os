//! `poll` tells when the host or the domain name has changed, and files of
//! procfs that are not about a process can be watched at all.

use std::ffi::c_int;
use std::fs::{self, File};
use std::os::fd::AsRawFd;

use cases::ev;
use cases::identity::{expect, must};
use cases::namespaces::unshare;
use cases::net::{poll_one, POLLERR, POLLIN};
use cases::raw::EPERM;
use cases::sys;

const CLONE_NEWUTS: u64 = 0x400_0000;
const POLLPRI: i16 = 2;
const CHANGED: i16 = POLLIN | POLLPRI | POLLERR;

extern "C" {
    fn sethostname(name: *const u8, length: usize) -> c_int;
}

fn open(path: &str) -> File {
    must(File::open(path), path)
}

fn names() {
    let files = ["hostname", "domainname"].map(|name| open(&format!("/proc/sys/kernel/{name}")));
    let [host, domain] = files;
    let ask = |file: &File| must(poll_one(file, POLLIN | POLLPRI, 0), "poll");
    expect(ask(&host), POLLIN, "a name that did not change");
    // SAFETY: the name has three bytes.
    let set = unsafe { sethostname(c"one".as_ptr().cast(), 3) };
    expect(set, 0, "sethostname");
    expect(ask(&host), CHANGED, "a name that changed");
    expect(ask(&host), POLLIN, "a change that was told");
    must(fs::write("/proc/sys/kernel/hostname", "two\n"), "a write");
    expect(ask(&host), CHANGED, "a name that was written");

    let elsewhere = sys::spawn(|| {
        must(unshare(CLONE_NEWUTS), "names of its own");
        c_int::from(fs::write("/proc/sys/kernel/hostname", "five\n").is_err())
    });
    expect(sys::exit_code(sys::wait(elsewhere)), Some(0), "the writer");
    expect(ask(&host), CHANGED, "a name of another namespace");
    expect(ask(&host), POLLIN, "a change there that was told");

    ask(&domain);
    must(
        fs::write("/proc/sys/kernel/domainname", "three\n"),
        "a write",
    );
    expect(ask(&domain), CHANGED, "another name");

    // Errors come to who asks for nothing, as soon as there are any.
    let epoll = ev::must(unsafe { ev::epoll_create1(0) } as isize, "epoll_create1") as i32;
    ask(&host);
    ev::epoll_add(epoll, host.as_raw_fd(), 0, 5);
    expect(ev::epoll_events(epoll, 0), vec![], "before a change");
    let child = sys::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(10));
        c_int::from(fs::write("/proc/sys/kernel/hostname", "four\n").is_err())
    });
    let told = ev::epoll_events(epoll, 5000);
    expect(told, vec![(POLLERR as u32, 5)], "the change");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the writer");
}

fn others() {
    let epoll = ev::must(unsafe { ev::epoll_create1(0) } as isize, "epoll_create1") as i32;
    for path in [
        "/proc/uptime",
        "/proc/sys/vm/overcommit_memory",
        "/proc/self/net/dev",
    ] {
        let file = open(path);
        ev::epoll_add(epoll, file.as_raw_fd(), ev::EPOLLIN, 1);
        let ready = vec![(ev::EPOLLIN, 1)];
        expect(ev::epoll_events(epoll, 0), ready, path);
    }
    let file = open("/proc/self/status");
    let mut event = ev::EpollEvent {
        events: ev::EPOLLIN,
        data: 1,
    };
    // SAFETY: the event outlives the call.
    let added = unsafe { ev::epoll_ctl(epoll, 1, file.as_raw_fd(), &mut event) };
    let error = (added, sys::errno());
    expect(error, (-1, EPERM), "a file about a process");
}

fn main() {
    must(unshare(CLONE_NEWUTS), "a namespace for the names");
    names();
    others();
}
