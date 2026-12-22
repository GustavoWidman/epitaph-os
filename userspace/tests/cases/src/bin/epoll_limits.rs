//! What a user can make epolls hold has a bound.

use std::fs;
use std::io::{pipe, PipeReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::thread;
use std::time::{Duration, Instant};

use cases::ev::{EpollEvent, EPOLLIN, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};
use cases::identity::{become_user, expect, must};
use cases::ipc::with_limit;
use cases::memory::available;
use cases::raw::{call, Sys, EEXIST, EINVAL, ENOSPC};
use cases::{cpu, fail, sys};

const LIMIT: &str = "fs/epoll/max_user_watches";
const RLIMIT_NOFILE: u64 = 7;
/// Both limits of [`RLIMIT_NOFILE`].
static FILES: [u64; 2] = [4096; 2];
const USER: u32 = 4321;
const OTHER: u32 = 4322;

struct Epoll(OwnedFd);

impl Epoll {
    fn new() -> Epoll {
        let fd = must(call(Sys::epoll_create1, [0]), "an epoll");
        // SAFETY: nothing else has the new descriptor.
        Epoll(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    fn control(&self, operation: i32, fd: RawFd) -> Result<(), i32> {
        let event = EpollEvent {
            events: EPOLLIN,
            data: fd as u64,
        };
        let epoll = self.0.as_raw_fd() as u64;
        let event = &raw const event as u64;
        call(Sys::epoll_ctl, [epoll, operation as u64, fd as u64, event]).map(drop)
    }

    fn add(&self, fd: RawFd) -> Result<(), i32> {
        self.control(EPOLL_CTL_ADD, fd)
    }

    /// The descriptors that are ready.
    fn ready(&self) -> Vec<u64> {
        let mut events = [EpollEvent::default(); 64];
        let epoll = self.0.as_raw_fd() as u64;
        let args = [epoll, events.as_mut_ptr() as u64, 64, 0, 0, 0];
        let count = must(call(Sys::epoll_pwait, args), "epoll_pwait") as usize;
        events[..count].iter().map(|event| event.data).collect()
    }
}

/// Runs `body` in a process of the user `uid`.
fn as_user(uid: u32, body: impl FnOnce()) -> sys::Pid {
    sys::spawn(|| {
        become_user(uid, uid, &[]);
        body();
        0
    })
}

fn ends_well(child: sys::Pid) {
    expect(sys::exit_code(sys::wait(child)), Some(0), "a user's part");
}

/// Processes of one user that add on one CPU and delete on the next never see
/// more interests than there are, and leave none behind.
fn several_at_once() {
    const PROCESSES: usize = 4;
    const EACH: usize = 40;
    const MOST: usize = 200;
    let pipes = |count: usize| (0..count).map(|_| must(pipe(), "pipe").0);
    with_limit(LIMIT, &MOST.to_string(), || {
        let busy = [(); PROCESSES].map(|()| {
            as_user(USER, || {
                let (cpus, epoll) = (cpu::usable(), Epoll::new());
                let files: Vec<PipeReader> = pipes(EACH).collect();
                for round in 0..200 {
                    cpu::pin(cpus[round % cpus.len()]);
                    for file in &files {
                        expect(epoll.add(file.as_raw_fd()), Ok(()), "one of few");
                    }
                    cpu::pin(cpus[(round + 1) % cpus.len()]);
                    for file in &files {
                        let gone = epoll.control(EPOLL_CTL_DEL, file.as_raw_fd());
                        expect(gone, Ok(()), "a delete");
                    }
                }
            })
        });
        busy.into_iter().for_each(ends_well);
        let last = as_user(USER, || {
            let epoll = Epoll::new();
            let files: Vec<PipeReader> = pipes(MOST + 1).collect();
            for (at, file) in files.iter().enumerate() {
                let wanted = if at < MOST { Ok(()) } else { Err(ENOSPC) };
                expect(epoll.add(file.as_raw_fd()), wanted, &format!("number {at}"));
            }
        });
        ends_well(last);
    });
}

/// A user has so many interests in all epolls together, and gets each back
/// when it, its file or its epoll goes.
fn interests() {
    let files: Vec<PipeReader> = (0..12).map(|_| must(pipe(), "pipe").0).collect();
    let fd = |at: usize| files[at].as_raw_fd();
    let (heard, tell) = must(pipe(), "pipe");
    let (go, let_go) = must(pipe(), "pipe");
    with_limit(LIMIT, "10", || {
        let first = as_user(USER, || {
            let (one, other) = (Epoll::new(), Epoll::new());
            for at in 0..5 {
                expect(one.add(fd(at)), Ok(()), "an interest");
                expect(other.add(fd(at)), Ok(()), "one in the other epoll");
            }
            expect(one.add(fd(5)), Err(ENOSPC), "one too many");
            expect(one.add(fd(0)), Err(EEXIST), "one that is there");
            expect(one.control(EPOLL_CTL_MOD, fd(0)), Ok(()), "a change");

            expect(one.control(EPOLL_CTL_DEL, fd(0)), Ok(()), "a delete");
            expect(one.add(fd(5)), Ok(()), "one after a delete");
            expect(one.add(fd(6)), Err(ENOSPC), "one too many again");

            drop(other);
            let (own, _writer) = must(pipe(), "pipe");
            expect(one.add(own.as_raw_fd()), Ok(()), "one after an epoll went");
            for at in 6..10 {
                expect(one.add(fd(at)), Ok(()), "as many as that had");
            }
            expect(one.add(fd(10)), Err(ENOSPC), "one more than that");
            drop(own);
            expect(one.add(fd(10)), Ok(()), "one after a file went");
            expect(one.add(fd(11)), Err(ENOSPC), "one more than that");
            must((&tell).write_all(b"."), "tell");
            must((&go).read_exact(&mut [0]), "go");
        });
        must((&heard).read_exact(&mut [0]), "what the first user tells");
        let second = as_user(OTHER, || {
            let epoll = Epoll::new();
            for at in 0..10 {
                expect(epoll.add(fd(at)), Ok(()), "one of another user");
            }
            expect(epoll.add(fd(10)), Err(ENOSPC), "one too many of theirs");
        });
        ends_well(second);
        must((&let_go).write_all(b"."), "let go");
        ends_well(first);
    });
    for value in ["-1", "many"] {
        let written = fs::write(format!("/proc/sys/{LIMIT}"), value);
        let written = written.map_err(|err| err.raw_os_error());
        expect(written, Err(Some(EINVAL)), "a limit that is no number");
    }
}

/// Many that are ready at once are told of once each, in the order that they
/// became so, whichever of them go in between.
fn many_ready() {
    const MANY: usize = 300;
    let epoll = Epoll::new();
    let pipes: Vec<_> = (0..MANY).map(|_| must(pipe(), "pipe")).collect();
    for (reader, _) in &pipes {
        must(epoll.add(reader.as_raw_fd()), "add");
    }
    let order = || (0..MANY).map(|at| at * 7 % MANY);
    for at in order() {
        must((&pipes[at].1).write_all(b"."), "write");
    }
    let is_gone = |at: usize| at.is_multiple_of(3);
    for at in (0..MANY).filter(|&at| is_gone(at)) {
        must(
            epoll.control(EPOLL_CTL_DEL, pipes[at].0.as_raw_fd()),
            "delete",
        );
    }
    let want = order().filter(|&at| !is_gone(at));
    let want: Vec<u64> = want.map(|at| pipes[at].0.as_raw_fd() as u64).collect();
    let mut got = Vec::new();
    while got.len() < want.len() {
        got.extend(epoll.ready());
    }
    // They are ready still, so the last call goes on with the first ones.
    got.truncate(want.len());
    expect(got, want, "the ready ones");
}

/// An epoll that many others were around, one after another, keeps nothing
/// of them.
fn gone_ones() {
    const ROUNDS: usize = 50_000;
    const LITTLE: u64 = 5 << 10;
    let inner = Epoll::new();
    let round = || must(Epoll::new().add(inner.0.as_raw_fd()), "nest");
    (0..1000).for_each(|_| round());
    let before = available();
    (0..ROUNDS).for_each(|_| round());
    // Linux frees them once no CPU can still read them, which takes a while.
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        let taken = before.saturating_sub(available());
        if taken <= LITTLE {
            return;
        }
        if Instant::now() > end {
            fail(format!("{ROUNDS} epolls that are gone keep {taken} kB"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// So many ways may lead up from a file through two epolls, through three and
/// so on.
const MAX_PATHS: [usize; 4] = [500, 100, 50, 10];

/// Epolls in one another, the innermost first.
fn chain(len: usize) -> Vec<Epoll> {
    let chain: Vec<Epoll> = (0..len).map(|_| Epoll::new()).collect();
    for pair in chain.windows(2) {
        must(pair[1].add(pair[0].0.as_raw_fd()), "nest");
    }
    chain
}

fn paths() {
    let (reader, _writer) = must(pipe(), "pipe");
    let file = reader.as_raw_fd();
    for (at, most) in MAX_PATHS.into_iter().enumerate() {
        let what = format!("ways through {} epolls", at + 2);
        let chain = chain(at + 1);
        let top = chain[at].0.as_raw_fd();
        must(chain[0].add(file), "the file");
        let around: Vec<Epoll> = (0..=most).map(|_| Epoll::new()).collect();
        for epoll in &around[..most] {
            expect(epoll.add(top), Ok(()), &what);
        }
        expect(around[most].add(top), Err(EINVAL), &format!("more {what}"));
        // Without the file there are no ways from it.
        expect(chain[0].control(EPOLL_CTL_DEL, file), Ok(()), "delete");
        expect(around[most].add(top), Ok(()), "an epoll with no file in it");
        let again = chain[0].add(file);
        expect(again, Err(EINVAL), &format!("the file with more {what}"));
        expect(around[0].control(EPOLL_CTL_DEL, top), Ok(()), "delete");
        expect(chain[0].add(file), Ok(()), &format!("again {most} {what}"));
        drop(chain);
    }
    // Any number may have the file itself.
    let many: Vec<Epoll> = (0..1100).map(|_| Epoll::new()).collect();
    for epoll in &many {
        expect(epoll.add(file), Ok(()), "one of many epolls with a file");
    }
}

fn main() {
    must(
        call(
            Sys::prlimit64,
            [0, RLIMIT_NOFILE, &raw const FILES as u64, 0],
        ),
        "prlimit",
    );
    interests();
    several_at_once();
    many_ready();
    gone_ones();
    paths();
}
