//! A queue that goes away with much lent gives all of its memory back, however
//! it goes: closed, unmapped, with its process, by `execve`, or with a Unix
//! socket that carries it.

use std::{
    ffi::CString,
    io::Write,
    net::TcpStream,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::Duration,
};

use cases::{
    ev, fail,
    identity::{expect, must},
    memory::kib,
    net::SOCK_STREAM,
    networks::eventually,
    raw::{call, Sys},
    sys,
    turns::{noise, pair, Turns},
    unix,
};
use epitaph::*;

epitaph::native!();

const ROUNDS: usize = 12;

fn main() {
    if std::env::args().nth(1).is_some() {
        return;
    }
    drop(Turns::new(1 << 20));
    let data = noise(700_000, 1);
    let check = |what: &str, round: &dyn Fn()| {
        round();
        let before = free();
        (0..ROUNDS).for_each(|_| round());
        eventually(&format!("the memory of queues that are {what}"), || {
            before.saturating_sub(free()) < 8 << 10
        });
    };
    check("closed", &|| drop(full(data)));
    check("gone with their process", &|| {
        child(|| std::mem::forget(full(data)))
    });
    check("closed by execve", &|| {
        child(|| {
            let kept = full(data);
            let path = CString::new("/proc/self/exe").expect("no zero in it");
            let args = [path.as_ptr(), path.as_ptr(), std::ptr::null()];
            let none: [*const i8; 1] = [std::ptr::null()];
            let call = call(
                Sys::execve,
                [
                    path.as_ptr() as u64,
                    args.as_ptr() as u64,
                    none.as_ptr() as u64,
                ],
            );
            drop(kept);
            fail(format!("exec: {call:?}"));
        })
    });
    check("unmapped in a turn", &|| {
        let (turns, others) = full(data);
        let place = turns.queue.place();
        thread::scope(|scope| {
            let queue = &turns.queue;
            let waiter = scope.spawn(move || {
                let mut events = [Event::default(); 32];
                // SAFETY: there are no ops, and nobody looks at what is lent.
                unsafe { queue.turn(&[], &mut events, Some(Duration::from_millis(20))) }
            });
            must(call(Sys::munmap, [place.base, place.len]), "munmap");
            must(waiter.join().expect("the waiter"), "a turn");
        });
        drop(others);
    });
    check("closed in a turn", &|| {
        // The close has to find the waiter inside its turn. A waiter that
        // comes to the call after the close gets EBADF, and the round
        // starts over with a longer head start and a turn as much longer.
        let mut head_start = Duration::from_millis(5);
        loop {
            let (mut turns, others) = full(data);
            turns.flush();
            let (fd, place) = turns.queue.into_parts();
            let wait = 6 * head_start.as_nanos() as i64;
            let (count, errno) = thread::scope(|scope| {
                let waiter = scope.spawn(move || {
                    let mut events = [Event::default(); 32];
                    let args = (events.as_mut_ptr(), 32i64, wait);
                    extern "C" {
                        fn syscall(number: i64, ...) -> i64;
                    }
                    // SAFETY: the events are there to be written to.
                    let count = unsafe {
                        syscall(
                            TURN as i64,
                            i64::from(fd),
                            0i64,
                            0i64,
                            args.0,
                            args.1,
                            args.2,
                        )
                    };
                    (count, std::io::Error::last_os_error().raw_os_error())
                });
                thread::sleep(head_start);
                must(call(Sys::close, [fd as u64]), "close");
                waiter.join().expect("the waiter")
            });
            must(call(Sys::munmap, [place.base, place.len]), "munmap");
            drop(others);
            if count < 0 && errno == Some(ev::EBADF) && head_start < Duration::from_secs(1) {
                head_start *= 2;
                continue;
            }
            expect(count >= 0, true, "a turn of a queue that is closed");
            break;
        }
    });
    check("in two processes", &|| {
        let (mut turns, others) = full(data);
        child(|| {
            let mut events = [Event::default(); 32];
            // SAFETY: there are no ops.
            let turn = unsafe { turns.queue.turn(&[], &mut events, Some(Duration::ZERO)) };
            must(turn, "a turn of a child");
        });
        turns.flush();
        drop(others);
    });
    check("in a message", &|| {
        let (turns, others) = full(data);
        let (fd, place) = turns.queue.into_parts();
        // SAFETY: the parts are nobody else's.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        let [near, far] = unix::pair(SOCK_STREAM);
        unix::send_files(&near, b"queue", &[&queue]);
        unix::send_files(&near, b"again", &[&queue]);
        drop(queue);
        let (_, _, got) = unix::receive_files(&far, &mut [0; 5], 64, 0);
        expect(got.len(), 1, "the queues that arrived");
        must(call(Sys::munmap, [place.base, place.len]), "munmap");
        // The second never arrives.
        drop((near, far, got, others));
    });
}

fn child(body: impl FnOnce()) {
    let pid = sys::spawn(|| {
        body();
        0
    });
    expect(sys::wait(pid), 0, "a child");
}

/// A queue that has lent all that it may of some connections.
fn full(data: &[u8]) -> (Turns, Vec<(TcpStream, TcpStream)>) {
    let mut turns = Turns::new(8 << 20);
    let others: Vec<_> = (0..10).map(|_| pair("127.0.0.1")).collect();
    for (near, far) in &others {
        turns.attach(near);
        must((&mut &*far).write_all(data), "write");
    }
    let mut held = 0;
    while let Some(event) = turns.next_within(Duration::ZERO) {
        held += event.len;
    }
    expect(held > 4 << 20, true, "how much is lent");
    expect(turns.queue.fd().as_raw_fd() >= 0, true, "the queue");
    (turns, others)
}

fn free() -> u64 {
    kib("../meminfo", "MemFree")
}
