//! What AIO may have the kernel keep: contexts of the sizes that programs ask
//! for, whose rings count as memory of the group, and requests that wait,
//! which take no more than a share of the memory for each user.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};

use cases::aio::{Context, Iocb, POLL};
use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, must};
use cases::raw::EAGAIN;
use cases::supervise::until;
use cases::turns::is_epitaph;
use cases::{cpu, sys};

const MAX_REQUESTS: &str = "/proc/sys/fs/aio-max-nr";
const POLL_IN: u64 = 1;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn poll(file: &File, data: u64) -> Iocb {
    Iocb {
        buf: POLL_IN,
        ..Iocb::new(POLL, file.as_raw_fd(), data)
    }
}

/// Runs `body` as user `uid`, which has to succeed.
fn as_user(uid: u32, what: &str, body: impl FnOnce()) {
    let child = sys::spawn(|| {
        become_user(uid, uid, &[]);
        body();
        0
    });
    expect(sys::wait(child), 0, what);
}

/// A context for `requests` with one that has to wait.
fn works(requests: u32) {
    let context = Context::new(requests);
    let (reader, mut writer) = pipe();
    expect(context.submit(&mut [poll(&reader, 7)]), Ok(1), "io_submit");
    must(writer.write_all(b"x"), "write");
    // Linux also reports what comes with that and nobody asked for.
    let found = context.results(1)[0];
    expect(
        (found.0, found.1 & POLL_IN as i64),
        (7, POLL_IN as i64),
        "its event",
    );
    must(context.destroy(), "io_destroy");
}

/// An ordinary user gets as many requests as `aio-max-nr` allows.
fn sizes() {
    let usual = must(fs::read_to_string(MAX_REQUESTS), "read aio-max-nr");
    as_user(1000, "contexts of the usual sizes", || {
        for requests in [1, 32, 128, 256, 1024, 4096, 65_536] {
            works(requests);
        }
        let many: Vec<_> = (0..64).map(|_| Context::new(256)).collect();
        works(1024);
        for context in many {
            must(context.destroy(), "io_destroy");
        }
    });
    must(fs::write(MAX_REQUESTS, "1048576"), "allow more");
    as_user(1000, "a large context", || works(524_288));
    counted();
    must(
        fs::write(MAX_REQUESTS, usual.trim()),
        "allow as many as before",
    );
}

/// The pages of a ring are memory of the group of who made it.
fn counted() {
    // A ring of 16 MiB.
    const REQUESTS: u32 = 262_144;
    const BYTES: u64 = 16 << 20;
    let group = Group::new("aio", "+memory");
    let taken = || {
        must(
            group.read("memory.current").trim().parse::<u64>(),
            "a number",
        )
    };
    let (mut said, mut says) = pipe();
    let (mut waits, mut goes_on) = pipe();
    let child = spawn_in(&group, || {
        let context = Context::new(REQUESTS);
        must(says.write_all(b"x"), "say so");
        must(waits.read_exact(&mut [0; 1]), "wait");
        must(context.destroy(), "io_destroy");
        must(says.write_all(b"x"), "say so");
        must(waits.read_exact(&mut [0; 1]), "wait");
        0
    });
    must(said.read_exact(&mut [0; 1]), "wait for the context");
    let with = taken();
    expect(with >= BYTES, true, &format!("{with} bytes with the ring"));
    must(goes_on.write_all(b"x"), "go on");
    must(said.read_exact(&mut [0; 1]), "wait for its end");
    // Linux gives the pages back soon after the call.
    until("the group has the memory of the ring back", || {
        taken() + BYTES / 2 < with
    });
    must(goes_on.write_all(b"x"), "go on");
    expect(sys::wait(child), 0, "who had the ring");
    group.remove();
    // As it was, for the tests that come after this in the same boot.
    Group::root().set("cgroup.subtree_control", "-memory");
}

/// Has user 1000 make requests that wait until they get no more, or have
/// `most`. Small contexts have room for many times what they count as.
fn hoard(most: u64) -> bool {
    let (reader, _writer) = pipe();
    let mut contexts = Vec::new();
    let mut count = 0;
    while count < most {
        let context = Context::new(1);
        let mut polls = vec![poll(&reader, 1); context.ring().nr as usize - 1];
        let submitted = context.submit(&mut polls);
        contexts.push(context);
        match submitted {
            Ok(some) if some == polls.len() as u64 => count += some,
            Ok(_) | Err(EAGAIN) => return true,
            Err(error) => cases::fail(format!("io_submit: errno {error}")),
        }
    }
    false
}

/// Who has all the requests they get leaves room for others.
fn shares() {
    let info = must(fs::read_to_string("/proc/meminfo"), "meminfo");
    let total = info.lines().find_map(|line| line.strip_prefix("MemTotal:"));
    let total = total.and_then(|rest| rest.split_whitespace().next());
    let kibibytes: u64 = must(total.unwrap_or_default().parse(), "MemTotal");
    // A sixteenth of the memory, were each of 100 bytes.
    let most = kibibytes * 1024 / 16 / 100;
    for _ in 0..2 {
        let (mut said, mut says) = pipe();
        let (mut waits, mut goes_on) = pipe();
        let child = sys::spawn(|| {
            become_user(1000, 1000, &[]);
            // Linux gives each CPU some of a context's slots, and who moves to
            // another amid a call gets none of those.
            cpu::pin(0);
            let is_refused = hoard(most);
            must(says.write_all(&[is_refused.into()]), "say so");
            must(waits.read_exact(&mut [0; 1]), "wait");
            0
        });
        drop(says);
        let mut is_refused = [0; 1];
        must(said.read_exact(&mut is_refused), "wait for the requests");
        // Linux has no limit of its own for them.
        expect(is_refused[0] != 0, is_epitaph(), "whether there is an end");
        as_user(1001, "another user", || works(128));
        must(goes_on.write_all(b"x"), "go on");
        expect(sys::wait(child), 0, "who has the requests");
    }
}

fn main() {
    sizes();
    shares();
}
