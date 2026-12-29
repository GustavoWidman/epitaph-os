//! Those who wait for one System V message queue: a message goes to the first
//! that wants it, and nobody else wakes, unless it is too long for them.

use cases::identity::{expect, must};
use cases::ipc::{catch, expect_success, interrupt, until, until_asleep, Waiting};
use cases::ipc::{IPC_PRIVATE, IPC_RMID, IPC_SET, IPC_STAT};
use cases::raw::{call, Sys, E2BIG, EIDRM, EINTR};
use cases::supervise::put_down;
use cases::{sys, trace};

const WAITERS: usize = 8;
const ROUNDS: usize = 300;
/// What fits in a queue with [`ROOM`] twice.
const LONG: usize = 100;
const ROOM: u64 = 2 * LONG as u64 + 10;

/// Where the bytes in a queue and its room are in [`Status`].
const BYTES: usize = 9;
const LIMIT: usize = 11;

/// `struct msqid64_ds`, in words.
type Status = [u64; 15];

/// `struct msgbuf`.
#[repr(C)]
struct Buffer {
    kind: i64,
    text: [u8; LONG],
}

struct Queue(i32);

impl Queue {
    fn new() -> Queue {
        let id = must(call(Sys::msgget, [IPC_PRIVATE as u64, 0o600]), "msgget");
        Queue(id as i32)
    }

    /// One that has room for [`ROOM`] bytes.
    fn small() -> Queue {
        let queue = Queue::new();
        queue.set_room(ROOM);
        queue
    }

    fn status(&self) -> Status {
        let mut status = [0u64; 15];
        self.control(IPC_STAT, &mut status);
        status
    }

    fn set_room(&self, room: u64) {
        let mut status = self.status();
        status[LIMIT] = room;
        self.control(IPC_SET, &mut status);
    }

    fn control(&self, command: u64, status: &mut Status) {
        let args = [self.0 as u64, command, status.as_mut_ptr() as u64];
        must(call(Sys::msgctl, args), "msgctl");
    }

    fn send(&self, kind: i64, len: usize) -> Result<u64, i32> {
        let text = [kind as u8; LONG];
        let buffer = Buffer { kind, text };
        let args = [self.0 as u64, &raw const buffer as u64, len as u64, 0];
        call(Sys::msgsnd, args)
    }

    /// The kind and the length of what comes.
    fn receive(&self, kind: i64, max: usize) -> Result<(i64, usize), i32> {
        let text = [0; LONG];
        let mut buffer = Buffer { kind: 0, text };
        let args = [
            self.0 as u64,
            &raw mut buffer as u64,
            max as u64,
            kind as u64,
            0,
        ];
        let len = call(Sys::msgrcv, args)? as usize;
        let is_whole = buffer.text[..len].iter().all(|it| *it == buffer.kind as u8);
        expect(is_whole, true, "what a message says");
        Ok((buffer.kind, len))
    }

    /// A child that waits until it can send.
    fn sender(&self, kind: i64, len: usize, want: Result<u64, i32>) -> sys::Pid {
        asleep(|| expect(self.send(kind, len), want, "msgsnd"))
    }

    /// A child that waits until it can receive.
    fn receiver(&self, kind: i64, max: usize, want: Result<(i64, usize), i32>) -> sys::Pid {
        asleep(|| expect(self.receive(kind, max), want, "msgrcv"))
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        let _ = call(Sys::msgctl, [self.0 as u64, IPC_RMID, 0]);
    }
}

fn asleep(child: impl FnOnce()) -> sys::Pid {
    let pid = sys::spawn(|| {
        child();
        0
    });
    until_asleep(pid);
    pid
}

fn receivers() {
    let queue = Queue::new();
    let children = (1..=WAITERS as i64).map(|kind| queue.receiver(kind, LONG, Ok((kind, 5))));
    let mut waiting = Waiting::new(children);
    for kind in [3, 1, 8] {
        must(queue.send(kind, 5), "msgsnd");
        waiting.expect_ends(1, "the receiver of a kind");
    }
    must(queue.send(100, 5), "msgsnd");
    waiting.expect_asleep("a message for nobody");
    expect(queue.receive(100, 5), Ok((100, 5)), "that message");
    // The one for the second kind.
    put_down(waiting.take_first());
    must(queue.send(2, 5), "msgsnd");
    must(queue.send(4, 5), "msgsnd");
    waiting.expect_ends(1, "the receiver of the fourth kind");
    expect(
        queue.receive(2, 5),
        Ok((2, 5)),
        "what one that was killed left",
    );
}

/// Equal receivers get the messages in the order they came.
fn in_order() {
    let queue = Queue::new();
    let mut waiting = Waiting::new((1..=4).map(|len| queue.receiver(0, LONG, Ok((9, len)))));
    for len in 1..=4 {
        must(queue.send(9, len), "msgsnd");
        waiting.expect_ends(1, "the first receiver");
    }
}

/// A message that is too long for the first receivers ends their wait, and
/// goes to the next.
fn too_long() {
    let queue = Queue::new();
    let mut waiting = Waiting::new([
        queue.receiver(7, 3, Err(E2BIG)),
        queue.receiver(6, 3, Err(EIDRM)),
        queue.receiver(-7, 9, Err(E2BIG)),
        queue.receiver(7, 10, Ok((7, 10))),
        queue.receiver(7, 3, Err(EIDRM)),
    ]);
    must(queue.send(7, 10), "msgsnd");
    waiting.expect_ends(3, "those that wanted a long message");
    drop(queue);
    waiting.expect_ends(2, "receivers of a queue that is removed");
}

fn senders() {
    let queue = Queue::small();
    must(queue.send(1, LONG), "msgsnd");
    must(queue.send(2, LONG), "msgsnd");
    let children = (0..WAITERS).map(|_| queue.sender(3, LONG, Ok(0)));
    let mut long = Waiting::new(children);
    let mut short = Waiting::new([queue.sender(4, 20, Ok(0))]);
    must(queue.send(5, 10), "msgsnd");
    long.expect_asleep("a message that fits");
    must(queue.receive(5, LONG), "msgrcv");
    long.expect_asleep("room for a shorter message");
    short.expect_asleep("too little room");
    queue.set_room(ROOM + 15);
    short.expect_ends(1, "the sender of the short message");
    long.expect_asleep("room for the short message");
    must(queue.receive(1, LONG), "msgrcv");
    queue.set_room(100 * ROOM);
    long.expect_ends(WAITERS, "senders with room for all of them");
}

fn removed() {
    let queue = Queue::small();
    must(queue.send(1, LONG), "msgsnd");
    must(queue.send(1, LONG), "msgsnd");
    let children = (0..WAITERS).map(|_| queue.sender(1, LONG, Err(EIDRM)));
    let mut waiting = Waiting::new(children);
    drop(queue);
    waiting.expect_ends(WAITERS, "senders to a queue that is removed");
}

/// A signal ends a wait, or a message does, and none is lost.
fn signals() {
    catch(sys::SIGUSR1, 0);
    let queue = Queue::new();
    let ended = queue.receiver(1, LONG, Err(EINTR));
    interrupt(ended, sys::SIGUSR1);
    // Until then it is one of those that a message goes to.
    expect_success(ended, "a receiver that a signal ended");
    for _ in 0..ROUNDS {
        let one = sys::spawn(|| match queue.receive(1, LONG) {
            Ok(_) => 0,
            Err(EINTR) => {
                // It is there for the next.
                must(queue.receive(1, LONG), "msgrcv");
                0
            }
            Err(err) => err,
        });
        until_asleep(one);
        must(call(Sys::kill, [one as u64, sys::SIGUSR1 as u64]), "kill");
        must(queue.send(1, 1), "msgsnd");
        expect_success(one, "a receiver that a signal met");
    }
    expect(queue.status()[BYTES], 0, "the bytes that are left");
}

/// One that is stopped waits on once it goes on.
fn stopped() {
    const SIGCONT: u64 = 18;
    const SIGSTOP: u64 = 19;
    let stop = |pid: sys::Pid| {
        must(call(Sys::kill, [pid as u64, SIGSTOP]), "kill");
        until("a stop", || trace::state_of(pid) == 'T');
        must(call(Sys::kill, [pid as u64, SIGCONT]), "kill");
        until("the wait again", || trace::state_of(pid) != 'T');
        pid
    };
    let queue = Queue::small();
    let receiver = stop(queue.receiver(1, LONG, Ok((1, LONG))));
    must(queue.send(1, LONG), "msgsnd");
    expect_success(receiver, "a receiver that was stopped");
    must(queue.send(2, LONG), "msgsnd");
    must(queue.send(2, LONG), "msgsnd");
    let sender = stop(queue.sender(3, LONG, Ok(0)));
    must(queue.receive(2, LONG), "msgrcv");
    expect_success(sender, "a sender that was stopped");
}

fn main() {
    receivers();
    in_order();
    too_long();
    senders();
    removed();
    signals();
    stopped();
}
