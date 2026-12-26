//! Message queues of POSIX under one kernel after another, with those who wait
//! for messages, for room and for news, also in IPC namespaces that only a file
//! keeps.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLIN, EPOLLOUT};
use cases::identity::{expect, must};
use cases::ipc::until_asleep;
use cases::mqueue::*;
use cases::namespaces::CLONE_NEWIPC;
use cases::net::poll_one;
use cases::pty::POLLIN;
use cases::raw::{call, Sys, EAGAIN, EBUSY, ENOENT};
use cases::signals::{self, SI_MESGQ};
use cases::sys::{self, Pid};

use crate::{make, mount, KERNELS, NODEV, NOEXEC, NOSUID, TOLD};

const DIRECTORY: &str = "/dev/mqueue";
const PR_SET_PDEATHSIG: u64 = 1;
const EPOLLET: u32 = 1 << 31;
/// Longer than one kernel takes to start the next.
const PATIENCE: i32 = 60_000;
const NOW: Option<[i64; 2]> = Some([0, 0]);

/// Mounts them, with another owner and mode for the directory.
pub fn mount_first() {
    make(DIRECTORY);
    mount("mqueue", DIRECTORY, "mqueue", NOSUID | NODEV | NOEXEC, "");
    must(chown(DIRECTORY, Some(5), Some(6)), DIRECTORY);
    let mode = fs::Permissions::from_mode(0o1770);
    must(fs::set_permissions(DIRECTORY, mode), DIRECTORY);
}

/// A child of the caller that goes with it.
fn spawn(body: impl FnOnce()) -> Pid {
    sys::spawn(|| {
        must(call(Sys::prctl, [PR_SET_PDEATHSIG, 9]), "PR_SET_PDEATHSIG");
        body();
        0
    })
}

fn create(name: &str, messages: i64, size: i64) -> i32 {
    let room = Some(attr(messages, size));
    must(open_with(name, RDWR | CREAT | EXCL, 0o640, room), name)
}

fn send(queue: i32, data: &str, priority: u64) {
    must(send_by(queue, data.as_bytes(), priority, None), "sending");
}

/// The next message, if there is one.
fn next(queue: i32) -> Result<(String, u32), i32> {
    let is_empty = must(change(queue, None), "mq_getattr").held == 0;
    match is_empty {
        true => Err(EAGAIN),
        false => receive_by(queue, NOW),
    }
}

fn take_all(queue: i32) -> Vec<(String, u32)> {
    std::iter::from_fn(|| next(queue).ok()).collect()
}

/// What the directory says of all that is in there.
pub fn listed() -> Vec<(String, String)> {
    let names = crate::names(DIRECTORY);
    let paths = names.iter().map(|name| {
        let name = name.to_string_lossy();
        format!("{DIRECTORY}/{name}")
    });
    let about = |path: String| {
        let of = must(fs::metadata(&path), &path);
        let what = [of.dev(), of.ino(), of.nlink(), of.size()];
        let who = [of.mode(), of.uid(), of.gid()];
        let times = [of.mtime_nsec(), of.ctime_nsec(), of.ctime()];
        (path, format!("{what:?} {who:?} {times:?}"))
    };
    let directory = std::iter::once(DIRECTORY.to_string());
    directory.chain(paths).map(about).collect()
}

/// One with a name and another owner, one that lost its name, and another one of
/// that name.
pub fn kept() -> impl FnMut() {
    let named = create("kept", 5, 3000);
    let path = format!("{DIRECTORY}/kept");
    must(chown(&path, Some(3), Some(4)), &path);
    let mode = fs::Permissions::from_mode(0o604);
    must(fs::set_permissions(&path, mode), &path);
    let gone = create("lost", 3, 10);
    must(unlink("lost"), "mq_unlink");
    let other = create("lost", 3, 10);
    let flags = Attr {
        flags: NONBLOCK as i64,
        ..Attr::default()
    };
    must(change(other, Some(flags)), "mq_setattr");
    let long: &str = "l".repeat(3000).leak();
    let all = [("low", 0), ("first", 9), (long, 9), ("", 9), ("mid", 4)];
    let fill = move || all.iter().for_each(|(data, at)| send(named, data, *at));
    let order = [1, 2, 3, 4, 0].map(|at| (all[at].0.to_string(), all[at].1 as u32));
    fill();
    let mut number = 0;
    move || {
        let room = must(change(named, None), "mq_getattr");
        expect(
            (room.messages, room.size, room.held),
            (5, 3000, 5),
            "a room",
        );
        let again = must(open_with("kept", RDONLY, 0, None), "mq_open");
        expect(take_all(again), order.to_vec(), "the messages by priority");
        // SAFETY: only this has the descriptor.
        unsafe { sys::close(again) };
        fill();
        for (queue, name) in [(gone, "gone"), (other, "other")] {
            if number > 0 {
                let wanted = (format!("{name} {number}"), 1);
                expect(take_all(queue), vec![wanted], "one of the same name");
            }
            send(queue, &format!("{name} {}", number + 1), 1);
        }
        expect(receive_by(other, None).is_ok(), true, "the message");
        expect(
            receive_by(other, None),
            Err(EAGAIN),
            "one that does not wait",
        );
        send(other, &format!("other {}", number + 1), 1);
        number += 1;
    }
}

/// Somebody waits for a message, somebody else for room, one with a time that
/// does not run out, and two for what a poll and an epoll tell.
pub fn waited_for() -> impl FnMut() {
    let [asked, answers, full, polled] =
        ["asked", "answers", "full", "polled"].map(|name| create(name, 2, 20));
    // SAFETY: a plain system call.
    let epoll = unsafe { epoll_create1(0) };
    epoll_add(epoll, polled, EPOLLIN | EPOLLOUT | EPOLLET, 5);
    expect(
        epoll_events(epoll, 0),
        vec![(EPOLLOUT, 5)],
        "an empty queue",
    );
    let far = || {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        Some([must(now, "the time").as_secs() as i64 + 100_000, 0])
    };
    let receiver = spawn(|| loop {
        let (data, priority) = must(receive_by(asked, None), "a message");
        send(answers, &data, u64::from(priority) + 1);
    });
    let sender = spawn(|| {
        for number in 0..=u32::MAX {
            let data = format!("{number}");
            must(send_by(full, data.as_bytes(), 0, far()), "room");
        }
    });
    let poller = spawn(|| loop {
        expect(poll_one(&polled, POLLIN, -1).ok(), Some(POLLIN), "poll");
        let (data, _) = must(receive_by(polled, None), "what a poll told of");
        send(answers, &data, 0);
    });
    let settle = move || [receiver, sender, poller].map(until_asleep);
    settle();
    let mut number = 0;
    move || {
        settle();
        send(asked, "a question", 6);
        let answer = receive_by(answers, None);
        expect(answer, Ok(("a question".to_string(), 7)), "an answer");
        // The next kernel tells of an edge once more.
        let again = Vec::from_iter((number > 0).then_some((EPOLLOUT, 5)));
        expect(epoll_events(epoll, 0), again, "nothing happened");
        expect(epoll_events(epoll, 0), vec![], "nor has it since");
        send(polled, "news", 0);
        let told = epoll_events(epoll, PATIENCE);
        expect(told.len(), 1, "an epoll that was asleep");
        let answer = receive_by(answers, None);
        expect(answer, Ok(("news".to_string(), 0)), "a poll");
        settle();
        epoll_events(epoll, 0);
        let first = receive_by(full, None);
        expect(first, Ok((format!("{number}"), 0)), "one that filled it");
        number += 1;
        settle();
    }
}

/// A process hears of the first message in a queue, and of the one in another
/// queue only until it closes a file of that.
pub fn told() -> impl FnMut() {
    let queue = create("told", 3, 10);
    let silent = create("silent", 3, 10);
    let event = event(SIGNAL, TOLD);
    let ask = move || {
        must(notify(queue, Some(event)), "mq_notify");
        must(notify(silent, Some(event)), "mq_notify");
    };
    ask();
    move || {
        for queue in [queue, silent] {
            expect(notify(queue, Some(event)), Err(EBUSY), "it has asked");
        }
        let own = format!("SIGNO:{TOLD:<5} NOTIFY_PID:{:<6}\n", std::process::id());
        // Whoever has asked does so no longer once it closes a file of the queue.
        let reader = spawn(|| {
            let path = format!("{DIRECTORY}/told");
            let text = must(fs::read_to_string(&path), &path);
            expect(text.ends_with(&own), true, "who hears of it");
        });
        expect(sys::exit_code(sys::wait(reader)), Some(0), "a reader");
        let sender = spawn(|| send(queue, "news", 0));
        let info = signals::take(TOLD);
        let found = (info.code, info.value, info.first);
        expect(found, (SI_MESGQ, event.value, sender), "what it hears");
        expect(sys::exit_code(sys::wait(sender)), Some(0), "the sender");
        expect(next(queue), Ok(("news".to_string(), 0)), "the news");

        let again = must(open_with("silent", RDONLY, 0, None), "mq_open");
        // SAFETY: only this has the descriptor.
        unsafe { sys::close(again) };
        send(silent, "x", 0);
        expect(signals::pending(TOLD), false, "nobody asks any more");
        must(next(silent), "the message");
        ask();
    }
}

fn enter(namespace: &File) {
    let args = [namespace.as_raw_fd() as u64, CLONE_NEWIPC];
    must(call(Sys::setns, args), "setns");
}

/// Two namespaces with other queues of the same name, in one of which this is. A
/// mount shows those of one of them.
pub fn apart() -> impl FnMut() {
    const PLACE: &str = "/run/queues";
    let kept = [1, 2].map(|number| {
        must(call(Sys::unshare, [CLONE_NEWIPC]), "unshare");
        let queue = create("apart", number, 10);
        send(queue, &format!("of {number}"), 0);
        let path = "/proc/self/ns/ipc";
        (must(File::open(path), path), queue)
    });
    make(PLACE);
    mount("mqueue", PLACE, "mqueue", 0, "");
    let path = format!("{PLACE}/apart");
    let device = must(fs::metadata(&path), &path).dev();
    enter(&kept[0].0);
    let mut round = 0;
    move || {
        for (number, (file, queue)) in (1i64..).zip(&kept) {
            enter(file);
            expect(unlink("kept"), Err(ENOENT), "one of the first namespace");
            let named = must(open_with("apart", RDWR, 0, None), "mq_open");
            let room = must(change(named, None), "mq_getattr");
            expect(room.messages, number, "the room of a queue");
            let wanted = (format!("of {number}"), 0);
            expect(take_all(named), vec![wanted.clone()], "its messages");
            send(*queue, &wanted.0, 0);
            // SAFETY: only this has the descriptor.
            unsafe { sys::close(named) };
        }
        let about = must(fs::metadata(&path), &path);
        expect(about.dev(), device, "the device of a mount");
        let text = must(fs::read_to_string(&path), &path);
        expect(text.starts_with("QSIZE:4 "), true, "a queue as a file");
        round += 1;
        if round > KERNELS {
            must(crate::unmount(PLACE, 0), "unmounting the queues");
        }
        // The next kernel has it in the other one.
        enter(&kept[round as usize % 2].0);
    }
}
