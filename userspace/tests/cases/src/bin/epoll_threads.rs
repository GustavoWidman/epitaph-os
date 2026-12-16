//! One epoll in the hands of several threads: what is ready is so for all
//! who look at once, a one-shot interest is reported once, one that was
//! deleted never, files end while somebody asks about them, and two epolls
//! never end up in each other.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::ev::{self, *};
use cases::fail;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 1;
/// How many milliseconds a wait that should end at once may take.
const PATIENCE: i32 = 4000;

extern "C" {
    fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
}

fn main() {
    ready_for_all();
    one_shot_once();
    gone_once_deleted();
    closed_meanwhile();
    never_in_a_circle();
}

fn epoll() -> i32 {
    // SAFETY: plain call.
    must(
        unsafe { epoll_create1(O_CLOEXEC) } as isize,
        "epoll_create1",
    ) as i32
}

fn event_fd(value: u32) -> i32 {
    // SAFETY: plain call.
    must(unsafe { eventfd(value, O_CLOEXEC) } as isize, "eventfd") as i32
}

fn signal(event_fd: i32) {
    write_bytes(event_fd, &1u64.to_ne_bytes());
}

fn close(fd: i32) {
    // SAFETY: closes a descriptor of this test's own.
    must(unsafe { ev::close(fd) } as isize, "close");
}

fn control(epfd: i32, op: i32, fd: i32, events: u32) -> i32 {
    let mut event = EpollEvent {
        events,
        data: fd as u64,
    };
    // SAFETY: `event` is a valid epoll_event.
    unsafe { epoll_ctl(epfd, op, fd, &mut event) }
}

fn is_readable(fd: i32, timeout: i32) -> bool {
    let mut asked = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    // SAFETY: `asked` is one valid pollfd.
    must(unsafe { poll(&mut asked, 1, timeout) } as isize, "poll");
    asked.revents == POLLIN
}

/// Calls `round` again and again for a while.
fn for_a_while(mut round: impl FnMut()) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(300) {
        for _ in 0..50 {
            round();
        }
    }
}

/// Runs `round` again and again on another thread for as long as `test`
/// takes.
fn meanwhile(round: impl Fn() + Sync, test: impl FnOnce()) {
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(SeqCst) {
                round();
            }
        });
        test();
        is_over.store(true, SeqCst);
    });
}

/// Who looks at an epoll while another does may have to wait for that, but
/// never for another event.
fn ready_for_all() {
    let ep = epoll();
    let file = event_fd(1);
    epoll_add(ep, file, EPOLLIN, 1);
    let in_time = |look: &dyn Fn() -> bool, what: &str| {
        let start = Instant::now();
        if !look() || start.elapsed() >= Duration::from_millis(PATIENCE as u64) {
            fail(format!(
                "{what} did not see a file that was ready all the time"
            ));
        }
    };
    let wait = || {
        in_time(
            &|| epoll_events(ep, PATIENCE) == [(EPOLLIN, 1)],
            "epoll_wait",
        )
    };
    let ask = || in_time(&|| is_readable(ep, PATIENCE), "poll");
    thread::scope(|scope| {
        scope.spawn(|| for_a_while(wait));
        scope.spawn(|| for_a_while(ask));
        for_a_while(wait);
    });
    close(file);
    close(ep);
}

fn one_shot_once() {
    let ep = epoll();
    let file = event_fd(1);
    epoll_add(ep, file, 0, 0);
    let reports = AtomicU32::new(0);
    let wait = || {
        reports.fetch_add(epoll_events(ep, 0).len() as u32, SeqCst);
    };
    let mut armed = 0;
    meanwhile(wait, || {
        meanwhile(wait, || {
            meanwhile(
                || signal(file),
                || {
                    for_a_while(|| {
                        must(
                            control(ep, EPOLL_CTL_MOD, file, EPOLLIN | EPOLLONESHOT) as isize,
                            "EPOLL_CTL_MOD",
                        );
                        armed += 1;
                        while reports.load(SeqCst) < armed {
                            std::hint::spin_loop();
                        }
                    })
                },
            )
        })
    });
    let reports = reports.load(SeqCst);
    if reports != armed {
        fail(format!(
            "a one-shot interest armed {armed} times was reported {reports} times"
        ));
    }
    close(file);
    close(ep);
}

fn gone_once_deleted() {
    let ep = epoll();
    let file = event_fd(0);
    meanwhile(
        || signal(file),
        || {
            for_a_while(|| {
                epoll_add(ep, file, EPOLLIN, 1);
                must(
                    control(ep, EPOLL_CTL_DEL, file, 0) as isize,
                    "EPOLL_CTL_DEL",
                );
                let events = epoll_events(ep, 0);
                if !events.is_empty() {
                    fail(format!("{events:x?} of an interest that was deleted"));
                }
            })
        },
    );
    close(file);
    close(ep);
}

/// The last to hold a file may be who asks whether it is ready.
fn closed_meanwhile() {
    let outer = epoll();
    let ep = epoll();
    epoll_add(outer, ep, EPOLLIN, 0);
    let look = || {
        is_readable(outer, 0);
        is_readable(ep, 0);
        epoll_events(ep, 0);
    };
    meanwhile(look, || {
        meanwhile(look, || {
            for_a_while(|| {
                let file = event_fd(1);
                epoll_add(ep, file, EPOLLIN, 0);
                epoll_add(outer, file, EPOLLIN, 0);
                close(file);
            })
        })
    });
    if is_readable(outer, 0) {
        fail("an epoll is ready though all its files are closed");
    }
    close(ep);
    close(outer);
}

fn never_in_a_circle() {
    let both = [epoll(), epoll()];
    let start = Barrier::new(2);
    let rounds = 500;
    let add = |which: usize| {
        let (outer, inner) = (both[which], both[1 - which]);
        let mut added = Vec::new();
        for _ in 0..rounds {
            start.wait();
            let is_in = control(outer, EPOLL_CTL_ADD, inner, EPOLLIN) == 0;
            start.wait();
            if is_in {
                must(
                    control(outer, EPOLL_CTL_DEL, inner, 0) as isize,
                    "EPOLL_CTL_DEL",
                );
            }
            added.push(is_in);
        }
        added
    };
    let (one, other) = thread::scope(|scope| {
        let other = scope.spawn(|| add(1));
        let one = add(0);
        (
            one,
            other.join().unwrap_or_else(|_| fail("a thread panicked")),
        )
    });
    for (one, other) in one.into_iter().zip(other) {
        if one == other {
            fail(format!(
                "of two epolls that go into each other: {one}, {other}"
            ));
        }
    }
    both.into_iter().for_each(close);
}
