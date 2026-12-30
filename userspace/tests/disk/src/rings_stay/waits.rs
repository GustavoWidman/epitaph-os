//! Those that wait for the results of a ring.

use std::os::fd::AsRawFd;

use cases::ev::epoll_events;
use cases::identity::{expect, must};
use cases::uring::{enter, set_up, setup, Arg, Params, Ring, Sqe, Time};
use disk::objects::{epoll, poll, watch, IN};
use disk::together::{now, timeout, Answer, Timed, Waiter, Words};

use super::shared;

const ETIME: i32 = 62;
const EPOLLIN: u32 = 1;

/// One that others may have too.
fn ring() -> &'static Ring {
    Box::leak(Box::new(Ring::new(4)))
}

/// The same in memory that its program shares with others.
fn ring_in_shared_memory() -> &'static Ring {
    let memory = shared(4);
    let entries = memory + 3 * 4096;
    let mut params = Params::flags(setup::NO_MMAP);
    params.cq_off.user_addr = memory;
    params.sq_off.user_addr = entries;
    let fd = must(set_up(16, &mut params), "a ring in shared memory");
    Box::leak(Box::new(Ring::at(fd, params, memory, entries)))
}

fn wait_for_one(ring: &Ring) -> Answer {
    ring.enter(0, 1, enter::GETEVENTS).map(u64::from)
}

/// Those that wait for what the first process submits under the last kernel.
pub fn for_the_last() -> Vec<Waiter> {
    let waiter = |name, ring: &'static Ring, wanted, wait: fn(&Ring) -> Answer| {
        let give = |_| ring.start(&[Sqe::nop(7)]);
        let look = || {
            let answer = wait(ring);
            let came = ring.peek().map(|cqe| cqe.user_data);
            expect(came, Some(7), "the result that came");
            answer
        };
        Waiter::new(name, wanted, look, give)
    };
    vec![
        waiter("a wait for a ring", ring(), Ok(0), wait_for_one),
        waiter(
            "a wait in shared memory",
            ring_in_shared_memory(),
            Ok(0),
            wait_for_one,
        ),
        waiter("a poll of a ring", ring(), Ok(IN), |ring| poll(ring, IN)),
        waiter("an epoll of a ring", ring(), Ok(9), |ring| {
            let epoll = epoll();
            watch(&epoll, ring, EPOLLIN, 9);
            Ok(epoll_events(epoll.as_raw_fd(), -1)[0].1)
        }),
    ]
}

/// Those whose time is over under the next kernel.
pub fn timed(words: &mut Words) -> Vec<Timed> {
    let time = timeout();
    let wait = |ring: &Ring, least, flags, arg| {
        let entered = ring.enter_arg(0, least, enter::GETEVENTS | flags, arg);
        entered.map(u64::from)
    };
    vec![
        Timed::new("a ring with a timeout", Err(ETIME), words, || {
            let time = Time::of(time);
            let ts = time.address();
            wait(
                &Ring::new(4),
                1,
                0,
                Arg {
                    ts,
                    ..Arg::default()
                },
            )
        }),
        Timed::new("a ring with a time", Err(ETIME), words, || {
            let time = Time::of(now() + time);
            let ts = time.address();
            let flags = enter::ABS_TIMER;
            wait(
                &Ring::new(4),
                1,
                flags,
                Arg {
                    ts,
                    ..Arg::default()
                },
            )
        }),
        Timed::new("a ring that has less for long", Ok(0), words, || {
            let ring = Ring::new(4);
            ring.start(&[Sqe::nop(1)]);
            let arg = Arg {
                min_wait_usec: time.as_micros() as u32,
                ..Arg::default()
            };
            wait(&ring, 2, 0, arg)
        }),
    ]
}
