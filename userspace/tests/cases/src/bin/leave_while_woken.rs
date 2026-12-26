//! Those that watch a file go away while others announce something on it:
//! threads that are killed in `poll`, and epolls that are closed. Each has its
//! place among the watchers of the file until then, and none may be left there.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINTR};
use cases::supervise::end_with_parent;
use cases::sys;

const POLLIN: u64 = 1;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLLIN: u32 = 1;
const EPOLLET: u32 = 1 << 31;
const O_NONBLOCK: u64 = 0o4000;
/// How often each thread watches the file in one call: more than one step of
/// the kernel takes.
const TIMES: usize = 1500;
const THREADS: usize = 4;
const LASTS: Duration = Duration::from_millis(700);

fn main() {
    allow_many();
    // Others stay, and hear of everything to the end.
    let file = event_fd();
    let epoll = epoll_of(file);
    killed_in_poll(file);
    closed_epolls(file);
    is_heard(file, epoll);
}

/// `poll` takes as many entries as the process may have descriptors.
fn allow_many() {
    const RLIMIT_NOFILE: u64 = 7;
    let mut limit = [0u64; 2];
    let old = [0, RLIMIT_NOFILE, 0, limit.as_mut_ptr() as u64];
    must(call(Sys::prlimit64, old), "the limit");
    limit[0] = limit[0].max(TIMES as u64);
    let new = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, new), "a higher limit");
}

fn event_fd() -> u64 {
    must(call(Sys::eventfd2, [0, O_NONBLOCK]), "eventfd2")
}

/// Announces that `file` can be read, and that it can be written.
fn announce(file: u64) {
    let mut count = 1u64;
    let place = &raw mut count as u64;
    must(call(Sys::write, [file, place, 8]), "write");
    must(call(Sys::read, [file, place, 8]), "read");
}

fn epoll_of(file: u64) -> u64 {
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
    let mut event = [0u8; 16];
    event[..4].copy_from_slice(&(EPOLLIN | EPOLLET).to_ne_bytes());
    let add = [epoll, EPOLL_CTL_ADD, file, event.as_ptr() as u64];
    must(call(Sys::epoll_ctl, add), "EPOLL_CTL_ADD");
    epoll
}

/// Processes whose threads wait for `file` are killed amid that, and new ones
/// come, while the parent announces something all the time.
fn killed_in_poll(file: u64) {
    let start = Instant::now();
    let mut lifetime = 0;
    while start.elapsed() < LASTS {
        let child = sys::spawn(|| {
            end_with_parent();
            thread::scope(|scope| {
                for _ in 0..THREADS {
                    scope.spawn(|| wait_for_ever(file));
                }
            });
            1
        });
        let killed_at = Instant::now() + Duration::from_micros(lifetime);
        while Instant::now() < killed_at {
            announce(file);
        }
        must(call(Sys::kill, [child as u64, 9]), "kill");
        // It goes on while the threads leave.
        (0..200).for_each(|_| announce(file));
        expect(
            sys::term_signal(sys::wait(child)),
            Some(9),
            "a killed child",
        );
        lifetime = (lifetime + 700) % 9000;
    }
}

/// Waits for the file as often as it is found ready and empty again.
fn wait_for_ever(file: u64) {
    let mut asked = vec![file | POLLIN << 32; TIMES];
    loop {
        let poll = [asked.as_mut_ptr() as u64, TIMES as u64, 0, 0, 0];
        let ready = call(Sys::ppoll, poll);
        assert!(ready == Err(EINTR) || ready.is_ok(), "ppoll: {ready:?}");
    }
}

/// Epolls that watch `file` are closed while it is announced, some of them amid
/// a look at them by another thread.
fn closed_epolls(file: u64) {
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Relaxed) {
                announce(file);
            }
        });
        for _ in 0..THREADS {
            scope.spawn(|| {
                let mut events = [0u8; 16];
                while !is_over.load(Relaxed) {
                    let epolls: [u64; 8] = std::array::from_fn(|_| epoll_of(file));
                    for epoll in epolls {
                        let wait = [epoll, events.as_mut_ptr() as u64, 1, 0, 0, 0];
                        must(call(Sys::epoll_pwait, wait), "epoll_pwait");
                        must(call(Sys::close, [epoll]), "close");
                    }
                }
            });
        }
        thread::sleep(LASTS);
        is_over.store(true, Relaxed);
    });
}

/// Who watched `file` all the time is still told of what happens to it.
fn is_heard(file: u64, epoll: u64) {
    let mut events = [0u8; 16];
    let wait = [epoll, events.as_mut_ptr() as u64, 1, 0, 0, 0];
    must(call(Sys::epoll_pwait, wait), "epoll_pwait");
    expect(call(Sys::epoll_pwait, wait), Ok(0), "nothing new");
    let one = 1u64;
    must(call(Sys::write, [file, &raw const one as u64, 8]), "write");
    expect(call(Sys::epoll_pwait, wait), Ok(1), "a new event");
    let mut asked = file | POLLIN << 32;
    let poll = [&raw mut asked as u64, 1, 0, 0, 0];
    expect(call(Sys::ppoll, poll), Ok(1), "a file that can be read");
}
