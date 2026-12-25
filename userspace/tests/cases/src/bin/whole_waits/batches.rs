//! Calls that move many messages or wait for many events, and count those and
//! not bytes.

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::ptr::null_mut;
use std::thread::sleep;
use std::time::Duration;

use cases::aio::{self, Context, Iocb};
use cases::identity::{expect, must};
use cases::net::{poll_one, send, Iovec, MMsgHdr, MsgHdr, MSG_NOSIGNAL, SOCK_DGRAM, SOL_SOCKET};
use cases::raw::{call, Sys};
use cases::unix::{pair, receive_files, send_files, SCM_RIGHTS, SOCK_SEQPACKET};
use cases::uring::{enter, Arg, Op, Ring, Sqe, Time};
use cases::{fail, sys};

use super::{
    at, at_time, bulk, drain, fill, give, given, out, pattern, read_into, socket_pair, tcp_pair,
    write_from, Case, BULK, MSG_WAITALL, PIECE, TIMEOUT,
};

const ETIME: i32 = 62;
const POLLIN: i16 = 1;
/// The messages on a stream, which have [`BULK`] together.
const MESSAGES: usize = 8;
const LENGTH: usize = BULK / MESSAGES;
const DATAGRAMS: usize = 40;
const BETWEEN_GIFTS: Duration = Duration::from_millis(10);
/// The bytes of a control message with one descriptor.
const RIGHTS: usize = 24;

pub fn all() -> Vec<Case> {
    let files = (1..=MESSAGES as u64).map(event_with).collect();
    let (one, other) = socket_pair();
    let (tcp_one, tcp_other) = tcp_pair();
    vec![
        send_messages("sendmmsg of messages with files", one, files, move || {
            take_messages(other);
        }),
        send_messages("sendmmsg on a TCP socket", tcp_one, Vec::new(), move || {
            drain(tcp_other);
        }),
        receive_messages("recvmmsg of whole messages", socket_pair()),
        receive_messages("recvmmsg on a TCP socket", tcp_pair()),
        receive_datagrams(),
        at_time("recvmmsg with a timeout", Ok(0), receive_in_time),
        wait_for_events(),
        enter_and_wait("io_uring_enter", true),
        enter_and_wait("io_uring_enter that submits nothing", false),
        at_time("io_uring_enter with a timeout", Ok(1), || {
            let (quiet, _other) = sys::pipe_pair();
            let ring = Ring::new(4);
            let poll = Sqe::new(Op::POLL_ADD, 1).on(&quiet);
            ring.push(poll.op_flags(POLLIN as u32));
            let time = Time::of(TIMEOUT);
            let arg = Arg {
                ts: time.address(),
                ..Arg::default()
            };
            let taken = ring.enter_arg(1, 1, enter::GETEVENTS, arg);
            taken.map(u64::from)
        }),
        at_time("io_uring_enter with two times", Err(ETIME), || {
            let time = Time::of(TIMEOUT);
            let arg = Arg {
                ts: time.address(),
                min_wait_usec: TIMEOUT.as_micros() as u32 / 2,
                ..Arg::default()
            };
            let ring = Ring::new(4);
            ring.enter_arg(0, 2, enter::GETEVENTS, arg).map(u64::from)
        }),
    ]
}

/// An eventfd that has `count`.
fn event_with(count: u64) -> i32 {
    must(call(Sys::eventfd2, [count, 0]), "eventfd2") as i32
}

/// Three vectors over `bytes`, each of another length.
pub fn vectors(bytes: &mut [u8]) -> [Iovec; 3] {
    let (first, rest) = bytes.split_at_mut(bytes.len() / 5);
    let (second, third) = rest.split_at_mut(rest.len() / 3);
    [first, second, third].map(|part| Iovec {
        base: part.as_mut_ptr().cast(),
        len: part.len(),
    })
}

/// The control message that passes `file`.
fn passes(file: i32) -> [u64; 3] {
    let head = u64::from(SCM_RIGHTS as u32) << 32 | u64::from(SOL_SOCKET as u32);
    [20, head, u64::from(file as u32)]
}

fn message(vectors: &mut [Iovec], control: Option<&mut [u64; 3]>) -> MMsgHdr {
    let mut hdr = MsgHdr::new(vectors.as_mut_ptr(), None);
    hdr.iovlen = vectors.len() as i32;
    hdr.controllen = control.as_ref().map_or(0, |_| RIGHTS as u32);
    hdr.control = control.map_or(null_mut(), |control| control.as_mut_ptr().cast());
    MMsgHdr { hdr, len: 0 }
}

/// Sends [`bulk`] in messages, with one of `files` each if there are any, while
/// the other end does `take`.
fn send_messages(
    name: &'static str,
    socket: i32,
    files: Vec<i32>,
    take: impl FnOnce() + Send + 'static,
) -> Case {
    let wait = move || {
        let mut bytes = bulk();
        let mut vectors: Vec<_> = bytes.chunks_mut(LENGTH).map(vectors).collect();
        let mut controls: Vec<_> = files.into_iter().map(passes).collect();
        let mut controls = controls.iter_mut();
        let mut messages: Vec<_> = vectors
            .iter_mut()
            .map(|vectors| message(vectors, controls.next()))
            .collect();
        let args = [socket as u64, out(&mut messages[..]), MESSAGES as u64, 0];
        let answer = call(Sys::sendmmsg, args);
        for (index, message) in messages.iter().enumerate() {
            let what = format!("how much of message {index} {name} sent");
            expect(message.len as usize, LENGTH, &what);
        }
        answer
    };
    given(name, Ok(MESSAGES as u64), wait, move |_| take())
}

/// Takes what [`send_messages`] sends with files, slowly. Each has to come with
/// the first byte of its message.
fn take_messages(socket: i32) {
    // SAFETY: nothing else has the descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    let (mut taken, mut files) = (Vec::new(), 0);
    let mut piece = [0; PIECE];
    while taken.len() < BULK {
        must(poll_one(&socket, POLLIN, -1), "poll of the other end");
        let (count, _, came) = receive_files(&socket, &mut piece, RIGHTS, 0);
        for file in came {
            expect(taken.len(), files * LENGTH, "where a file came");
            files += 1;
            let mut number = [0; 8];
            must(read_into(file.as_raw_fd(), &mut number), "read of a file");
            expect(u64::from_ne_bytes(number), files as u64, "the file");
        }
        taken.extend_from_slice(&piece[..count]);
        sleep(super::BETWEEN_PIECES);
    }
    expect(files, MESSAGES, "the files that came");
    if taken != bulk() {
        fail("the messages came out different");
    }
}

/// Receives [`bulk`] in messages, which wait until they are full.
fn receive_messages(name: &'static str, (one, other): (i32, i32)) -> Case {
    let wait = move || {
        let mut bytes = vec![0u8; BULK];
        let mut vectors: Vec<_> = bytes.chunks_mut(LENGTH).map(vectors).collect();
        let vectors = vectors.iter_mut();
        let mut messages: Vec<_> = vectors.map(|vectors| message(vectors, None)).collect();
        let count = MESSAGES as u64;
        let args = [one as u64, out(&mut messages[..]), count, MSG_WAITALL, 0];
        let answer = call(Sys::recvmmsg, args);
        for (index, message) in messages.iter().enumerate() {
            let what = format!("how much of message {index} {name} got");
            expect(message.len as usize, LENGTH, &what);
        }
        if bytes != bulk() {
            fail(format!("{name} has something else"));
        }
        answer
    };
    given(name, Ok(MESSAGES as u64), wait, move |_| fill(other))
}

/// The datagram `index`, each of which has another length.
fn datagram(index: usize) -> Vec<u8> {
    (0..500 * (index + 1))
        .map(|at| pattern(at + index))
        .collect()
}

/// Receives datagrams with a file each, which come one by one.
fn receive_datagrams() -> Case {
    const NAME: &str = "recvmmsg of datagrams with files";
    let [one, other] = pair(SOCK_DGRAM);
    let one = one.into_raw_fd();
    let wait = move || {
        let mut bytes = vec![0u8; DATAGRAMS * 2 * PIECE * 3];
        let room = bytes.len() / DATAGRAMS;
        let mut vectors: Vec<_> = bytes.chunks_mut(room).map(vectors).collect();
        let mut controls = [[0u64; 3]; DATAGRAMS];
        let each = vectors.iter_mut().zip(&mut controls);
        let mut messages: Vec<_> = each
            .map(|(vectors, control)| message(vectors, Some(control)))
            .collect();
        let args = [one as u64, out(&mut messages[..]), DATAGRAMS as u64, 0, 0];
        let answer = call(Sys::recvmmsg, args);
        for (index, message) in messages.iter().enumerate() {
            let what = format!("datagram {index}");
            let wanted = datagram(index);
            expect(message.len as usize, wanted.len(), &what);
            expect(message.hdr.controllen as usize, RIGHTS, &what);
            expect(controls[index][..2] == passes(0)[..2], true, &what);
            let got = &bytes[index * room..][..wanted.len()];
            if got != wanted {
                fail(format!("{what} has something else"));
            }
        }
        answer
    };
    given(NAME, Ok(DATAGRAMS as u64), wait, move |_| {
        for index in 0..DATAGRAMS {
            send_files(&other, &datagram(index), &[&other]);
            sleep(BETWEEN_GIFTS);
        }
    })
}

/// Looks at the time after each message. They come for much longer.
fn receive_in_time() -> super::Answer {
    const MOST: usize = 1024;
    let [one, other] = pair(SOCK_SEQPACKET);
    let own = one.as_raw_fd();
    let sender = sys::spawn(move || {
        // SAFETY: the end is its parent's, and the child has no use for it.
        unsafe { sys::close(own) };
        while send(&other, b"x", MSG_NOSIGNAL).is_ok() {
            sleep(BETWEEN_GIFTS);
        }
        0
    });
    let mut bytes = [0u8; MOST];
    let mut vectors: Vec<_> = bytes
        .iter_mut()
        .map(|byte| Iovec {
            base: (byte as *mut u8).cast(),
            len: 1,
        })
        .collect();
    let vectors = vectors.chunks_mut(1);
    let mut messages: Vec<_> = vectors.map(|vectors| message(vectors, None)).collect();
    let time = super::timespec(TIMEOUT);
    let room = out(&mut messages[..]);
    let args = [own as u64, room, MOST as u64, 0, at(&time)];
    let count = must(call(Sys::recvmmsg, args), "recvmmsg") as usize;
    drop(one);
    expect(sys::wait(sender), 0, "how the sender ended");
    let came = messages.iter().take_while(|message| message.len == 1);
    expect(came.count(), count, "how many messages came");
    expect((1..MOST).contains(&count), true, "that the time ended it");
    Ok(0)
}

/// Waits for as many events as there are pipes, which are ready one by one.
fn wait_for_events() -> Case {
    let pipes: Vec<_> = (0..MESSAGES).map(|_| sys::pipe_pair()).collect();
    let ends: Vec<_> = pipes.iter().map(|pipe| pipe.0).collect();
    let others: Vec<_> = pipes.iter().map(|pipe| pipe.1).collect();
    let wait = move || {
        let context = Context::new(MESSAGES as u32);
        let polls = ends.iter().zip(1..).map(|(&end, data)| Iocb {
            buf: POLLIN as u64,
            ..Iocb::new(aio::POLL, end, data)
        });
        let mut polls: Vec<_> = polls.collect();
        expect(context.submit(&mut polls), Ok(MESSAGES as u64), "io_submit");
        let events = context.events(MESSAGES as i64, MESSAGES, None)?;
        let came: Vec<_> = events.iter().map(|event| event.data).collect();
        let wanted: Vec<_> = (1..=MESSAGES as u64).collect();
        expect(came, wanted, "the events of io_getevents");
        Ok(events.len() as u64)
    };
    given("io_getevents", Ok(MESSAGES as u64), wait, move |_| {
        for other in others {
            give(write_from(other, b"x"));
            sleep(BETWEEN_GIFTS * 5);
        }
    })
}

/// Submits what cannot be done at once, and waits for all of it, in the same
/// call if it `submits`.
fn enter_and_wait(name: &'static str, submits: bool) -> Case {
    const SHORT: usize = 300;
    let (first, first_other) = sys::pipe_pair();
    let (socket, socket_other) = socket_pair();
    let (last, last_other) = sys::pipe_pair();
    let wait = move || {
        let mut short = [[0u8; SHORT]; 2];
        let mut long = vec![0u8; BULK];
        let [one, two] = &mut short;
        let (one, two) = (vectors(one), vectors(two));
        let mut whole = vectors(&mut long);
        let header = message(&mut whole, None).hdr;
        let ring = Ring::new(4);
        ring.push_all(&[
            Sqe::new(Op::READV, 1).on(&first).at(at(&one), 3),
            Sqe::new(Op::RECVMSG, 2)
                .on(&socket)
                .at(at(&header), 1)
                .op_flags(MSG_WAITALL as u32),
            Sqe::new(Op::READV, 3).on(&last).at(at(&two), 3),
        ]);
        let left = match submits {
            true => 3,
            false => 3 - must(ring.submit(), "io_uring_enter"),
        };
        let answer = ring.enter(left, 3, enter::GETEVENTS);
        let results = [(); 3].map(|()| ring.peek().map(|done| (done.user_data, done.res)));
        let wanted = [(1, SHORT), (2, BULK), (3, SHORT)];
        let wanted = wanted.map(|(data, length)| Some((data, length as i32)));
        expect(results, wanted, &format!("the results of {name}"));
        if short != [[1; SHORT], [2; SHORT]] || long != bulk() {
            fail(format!("{name} has something else"));
        }
        answer.map(u64::from)
    };
    given(name, Ok(3 * u64::from(submits)), wait, move |_| {
        sleep(BETWEEN_GIFTS * 5);
        give(write_from(first_other, &[1; SHORT]));
        fill(socket_other);
        give(write_from(last_other, &[2; SHORT]));
    })
}
