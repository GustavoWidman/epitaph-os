//! Pidfds go on under one kernel after another: those of a process and of a
//! thread that runs, that has ended, and that is gone. Each has to name the
//! same, to say the same of it, and to tell whoever waits at it of the end that
//! comes only after the last kernel.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::AtomicU64;
use std::thread;
use std::time::Duration;

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLIN};
use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN, ESRCH};
use cases::supervise::{
    clone3, pause, pidfd_kill, pidfd_open, poll, put_down, ready, CloneArgs, CLONE_PIDFD, PATIENCE,
    PIDFD_NONBLOCK, PIDFD_THREAD, POLLHUP, POLLIN, POLLRDNORM, P_PIDFD, WEXITED,
};
use cases::sys::{self, Pid};
use disk::next::{self, say, with_proc, Next, INIT};
use disk::together::{out, wait_for, wake, Answer, Waiter, Words};

/// How many kernels they go on under.
const KERNELS: u32 = 4;
const ENDED: u32 = POLLIN | POLLRDNORM;
const GONE: u32 = ENDED | POLLHUP;
const SIGABRT: u64 = 6;
/// Has this program take a core dump. A pidfd is only told of one if the program
/// that takes it gets a pidfd as well.
const TAKES_DUMPS: &str = "takes-dumps";
/// `struct rlimit64` with `RLIM_INFINITY`.
static NO_LIMIT: [u64; 2] = [u64::MAX; 2];
const WNOHANG: u64 = 1;
const WNOWAIT: u64 = 0x100_0000;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [INIT, TAKES_DUMPS, _] => drop(io::copy(&mut io::stdin(), &mut io::sink())),
        [INIT, ..] => go_on(),
        _ => next::start_again(),
    }
}

fn open(pid: Pid, flags: u64) -> File {
    let descriptor = must(pidfd_open(pid, flags), "pidfd_open");
    // SAFETY: the call made it for the caller alone.
    unsafe { OwnedFd::from_raw_fd(descriptor) }.into()
}

/// A child that ends with `status` once `word` is given.
fn child(word: &'static AtomicU64, status: i32) -> Pid {
    sys::spawn(|| {
        let _ = wait_for(word, 0);
        status
    })
}

/// A child of whoever has it as a value, who waits for it at last.
struct Child(Pid);

impl Drop for Child {
    fn drop(&mut self) {
        expect(sys::wait(self.0), 0, "how a child ended");
    }
}

/// `waitid` by a pidfd: the pid and the status that it tells of.
fn wait_at(pidfd: &File, options: u64) -> Result<(i32, i32), i32> {
    let mut info = [0i32; 32];
    let args = [
        P_PIDFD,
        pidfd.as_raw_fd() as u64,
        out(&mut info),
        options,
        0,
    ];
    call(Sys::waitid, args)?;
    Ok((info[4], info[6]))
}

/// What `PIDFD_GET_INFO` says, if there is something left to say.
fn information(pidfd: &File) -> Result<[u64; 11], i32> {
    const GET_INFO: u64 = 0xc058_ff0b;
    const EXIT: u64 = 8;
    const CORE: u64 = 16;
    let mut info = [0; 11];
    info[0] = EXIT | CORE;
    let args = [pidfd.as_raw_fd() as u64, GET_INFO, out(&mut info)];
    call(Sys::ioctl, args)?;
    Ok(info)
}

/// All that a pidfd tells of itself and of what it names.
#[derive(Clone, Debug, PartialEq)]
struct Told {
    file: [u64; 4],
    flags: u64,
    text: String,
    information: Result<[u64; 11], i32>,
    events: u32,
    signal: Answer,
}

impl Told {
    fn by(pidfd: &File) -> Self {
        const F_GETFL: u64 = 3;
        let of_file = must(pidfd.metadata(), "fstat of a pidfd");
        let number = pidfd.as_raw_fd();
        let path = format!("/proc/self/fdinfo/{number}");
        Self {
            file: [
                of_file.dev(),
                of_file.ino(),
                of_file.mode().into(),
                of_file.nlink(),
            ],
            flags: must(call(Sys::fcntl, [number as u64, F_GETFL]), "F_GETFL"),
            text: must(fs::read_to_string(path), "a pidfd under /proc"),
            information: information(pidfd),
            events: ready(number, POLLIN | POLLRDNORM),
            signal: pidfd_kill(number, 0),
        }
    }
}

/// A pidfd that has to tell the same under each kernel.
struct Kept {
    name: &'static str,
    pidfd: File,
    told: Told,
}

impl Kept {
    fn new(name: &'static str, pidfd: File, events: u32) -> Self {
        let told = with_proc(|| Told::by(&pidfd));
        expect(told.events, events, name);
        Self { name, pidfd, told }
    }

    fn look(&self) {
        expect(Told::by(&self.pidfd), self.told.clone(), self.name);
    }

    /// The status with which what it names has ended.
    fn status(&self) -> u64 {
        match self.told.information {
            Ok(info) => info[7] >> 32,
            Err(errno) => fail(format!("{} has no information: {errno}", self.name)),
        }
    }
}

/// A thread of this process that does `last` once `word` is given and ends, by
/// its id.
fn start_thread(word: &'static AtomicU64, last: fn()) -> (thread::JoinHandle<()>, Pid) {
    let (tell, told) = std::sync::mpsc::channel();
    let thread = thread::spawn(move || {
        let own = must(call(Sys::gettid, []), "gettid");
        must(tell.send(own as Pid), "telling a thread's number");
        let _ = wait_for(word, 0);
        last();
    });
    (thread, must(told.recv(), "a thread's number"))
}

/// Processes that wait at the pidfd of one that ends only after the last kernel.
fn waiters(words: &mut Words) -> Vec<Waiter> {
    let mut all = Vec::new();

    let word = words.take();
    let target = child(word, 0);
    let pidfd = open(target, 0);
    let at_it = || Ok(poll(pidfd.as_raw_fd(), POLLIN, Duration::from_secs(3600)).into());
    all.push(Waiter::new(
        "poll at a pidfd",
        Ok(POLLIN.into()),
        at_it,
        move |_| {
            wake(word);
            Child(target)
        },
    ));

    let word = words.take();
    let target = child(word, 0);
    let pidfd = open(target, 0);
    let at_it = || {
        // SAFETY: plain libc call.
        let epoll = unsafe { epoll_create1(0) };
        epoll_add(epoll, pidfd.as_raw_fd(), EPOLLIN, 7);
        Ok(epoll_events(epoll, -1)[0].1)
    };
    all.push(Waiter::new(
        "epoll_wait at a pidfd",
        Ok(7),
        at_it,
        move |_| {
            wake(word);
            Child(target)
        },
    ));

    let word = words.take();
    let own_child = || {
        let target = child(word, 23);
        let told = wait_at(&open(target, 0), WEXITED)?;
        expect(told, (target, 23), "waitid by a pidfd");
        Ok(0)
    };
    all.push(Waiter::new(
        "waitid by a pidfd",
        Ok(0),
        own_child,
        move |_| wake(word),
    ));
    all
}

/// Processes and threads that go on, and what names them.
struct Living {
    word: &'static AtomicU64,
    child: Pid,
    of_child: Kept,
    thread: Option<thread::JoinHandle<()>>,
    tid: Pid,
    of_thread: Kept,
    of_self: Kept,
    /// Of a child that is killed once this is closed.
    holder: Kept,
    of_held: Kept,
}

impl Living {
    fn new(words: &mut Words) -> Self {
        let word = words.take();
        let child = child(word, 3);
        let (thread, tid) = start_thread(word, || {});
        let own = std::process::id() as Pid;
        let (held, holder) = held();
        Self {
            word,
            child,
            of_child: Kept::new("a living child", open(child, PIDFD_NONBLOCK), 0),
            thread: Some(thread),
            tid,
            of_thread: Kept::new("a thread", open(tid, PIDFD_THREAD), 0),
            of_self: Kept::new("the process itself", open(own, 0), 0),
            holder: Kept::new("one that holds a child", holder, 0),
            of_held: Kept::new("a child that is held", open(held, 0), 0),
        }
    }

    fn look(&self) {
        let own = std::process::id() as Pid;
        let kept = [
            (&self.of_child, open(self.child, 0)),
            (&self.of_thread, open(self.tid, PIDFD_THREAD)),
            (&self.of_self, open(own, 0)),
        ];
        for (kept, again) in kept {
            kept.look();
            let again = must(again.metadata(), "fstat of a pidfd").ino();
            expect(again, kept.told.file[1], "the inode of a second pidfd");
        }
        self.holder.look();
        self.of_held.look();
        let none = wait_at(&self.of_child.pidfd, WEXITED);
        expect(none, Err(EAGAIN), "waitid of one that lives");
    }

    /// They end, which their pidfds tell.
    fn end(mut self) {
        wake(self.word);
        let pidfd = self.of_child.pidfd.as_raw_fd();
        expect(poll(pidfd, ENDED, PATIENCE), ENDED, "the end of a child");
        let told = wait_at(&self.of_child.pidfd, WEXITED);
        expect(told, Ok((self.child, 3)), "waitid of one that ended");
        expect(ready(pidfd, ENDED), GONE, "a child that is gone");

        let thread = self.thread.take().map(thread::JoinHandle::join);
        expect(thread.is_some_and(|end| end.is_ok()), true, "a thread");
        let pidfd = self.of_thread.pidfd.as_raw_fd();
        expect(poll(pidfd, 0, PATIENCE), POLLHUP, "the end of a thread");

        let held = self.of_held.pidfd;
        drop(self.holder);
        let events = poll(held.as_raw_fd(), 0, PATIENCE);
        expect(events, POLLHUP, "one whose holder is closed");
        let status = information(&held).map(|info| info[7] >> 32);
        expect(status, Ok(sys::SIGKILL as u64), "how it ended");
    }
}

/// A child that nobody waits for, and the pidfd whose last close kills it.
fn held() -> (Pid, File) {
    const AUTOREAP: u64 = 1 << 34;
    const NO_NEW_PRIVILEGES: u64 = 1 << 35;
    const AUTOKILL: u64 = 1 << 36;
    let mut pidfd = -1i32;
    let args = CloneArgs {
        flags: AUTOREAP | NO_NEW_PRIVILEGES | AUTOKILL | CLONE_PIDFD,
        pidfd: out(&mut pidfd),
        ..CloneArgs::default()
    };
    let child = must(clone3(&args, pause), "clone3");
    // SAFETY: the call made it for the caller alone.
    (child, unsafe { OwnedFd::from_raw_fd(pidfd) }.into())
}

/// What has ended under the first kernel.
struct Ended {
    zombie: Pid,
    reaped: Pid,
    of_zombie: Kept,
    gone: Vec<Kept>,
}

impl Ended {
    fn new(words: &mut Words) -> Self {
        let word = words.take();
        let all: [Pid; 4] = std::array::from_fn(|at| child(word, 40 + at as i32));
        let killed = child(words.take(), 0);
        let [zombie, reaped, ..] = all;
        with_proc(|| {
            let pattern = format!("|{INIT} {TAKES_DUMPS} %F");
            let path = "/proc/sys/kernel/core_pattern";
            must(fs::write(path, pattern), "who takes core dumps");
        });
        let aborted = sys::spawn(|| {
            const CORE: u64 = 4;
            let args = [0, CORE, &raw const NO_LIMIT as u64, 0];
            must(call(Sys::prlimit64, args), "RLIMIT_CORE");
            let own = std::process::id().into();
            let _ = call(Sys::kill, [own, SIGABRT]);
            0
        });
        let [of_zombie, of_reaped, of_killed, of_aborted] =
            [zombie, reaped, killed, aborted].map(|pid| open(pid, 0));
        // Two that name the same.
        let again = open(reaped, PIDFD_NONBLOCK);
        // It ends too early for somebody to join it.
        let (_, tid) = start_thread(word, || {
            let _ = call(Sys::exit, [44]);
        });
        let of_thread = open(tid, PIDFD_THREAD);

        wake(word);
        must(pidfd_kill(of_killed.as_raw_fd(), sys::SIGKILL), "a signal");
        let events = poll(of_thread.as_raw_fd(), 0, PATIENCE);
        expect(events, POLLHUP, "a thread that is gone");
        expect(sys::wait(reaped), 41 << 8, "how a child ended");
        expect(sys::wait(killed), sys::SIGKILL, "how a killed one ended");
        sys::wait(aborted);
        for pid in &all[2..] {
            sys::wait(*pid);
        }
        let events = poll(of_zombie.as_raw_fd(), POLLIN, PATIENCE);
        expect(events, POLLIN, "a zombie");

        let gone = vec![
            Kept::new("a child that is gone", of_reaped, GONE),
            Kept::new("another of the same", again, GONE),
            Kept::new("one that was killed", of_killed, GONE),
            Kept::new("one with a core dump", of_aborted, GONE),
            Kept::new("a thread that is gone", of_thread, GONE),
        ];
        expect(gone[0].status(), 41 << 8, "the status of a child");
        expect(gone[2].status(), 9, "the status of a killed one");
        expect(gone[4].status(), 44 << 8, "the status of a thread");
        let dumped = gone[3].told.information.map(|info| info[8] >> 32);
        expect(dumped, Ok(SIGABRT), "the signal of a core dump");
        let same = |at: usize| gone[at].told.file;
        expect(same(0), same(1), "two pidfds of one process");
        let of_zombie = Kept::new("a zombie", of_zombie, ENDED);
        Self {
            zombie,
            reaped,
            of_zombie,
            gone,
        }
    }

    fn look(&self) {
        self.of_zombie.look();
        self.gone.iter().for_each(Kept::look);
        let options = WEXITED | WNOWAIT | WNOHANG;
        let told = wait_at(&self.of_zombie.pidfd, options);
        expect(told, Ok((self.zombie, 40)), "waitid of a zombie");
        // Its number may be another's, which the pidfd does not come to name.
        let args = CloneArgs {
            set_tid: &raw const self.reaped as u64,
            set_tid_size: 1,
            ..CloneArgs::fork()
        };
        let another = must(clone3(&args, pause), "clone3");
        expect(another, self.reaped, "the number of one that is gone");
        self.gone[0].look();
        let own = must(open(another, 0).metadata(), "fstat of a pidfd").ino();
        expect(own > self.gone[0].told.file[1], true, "a new inode number");
        put_down(another);
    }

    /// The zombie goes as well, after which its pidfd says how it ended.
    fn end(self) {
        expect(sys::wait(self.zombie), 40 << 8, "how the zombie ended");
        let events = ready(self.of_zombie.pidfd.as_raw_fd(), ENDED);
        expect(events, GONE, "a zombie that is gone");
        let status = information(&self.of_zombie.pidfd).map(|info| info[7] >> 32);
        expect(status, Ok(40 << 8), "the status of what was a zombie");
        let signal = pidfd_kill(self.of_zombie.pidfd.as_raw_fd(), 0);
        expect(signal, Err(ESRCH), "a signal to what was a zombie");
    }
}

fn go_on() -> ! {
    let next = Next::found();
    let mut words = Words::shared();
    let mut waiters = waiters(&mut words);
    let ended = Ended::new(&mut words);
    // The last, as whoever starts later has its files open as well.
    let living = Living::new(&mut words);
    for number in 1..=KERNELS {
        next.load(number);
        // They wait by the time that the next kernel starts.
        thread::sleep(Duration::from_millis(100));
        with_proc(|| waiters.iter_mut().for_each(|it| it.looks[0].take_asleep()));
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        with_proc(|| {
            waiters.iter_mut().for_each(|it| it.looks[1].take_asleep());
            living.look();
            ended.look();
        });
        for waiter in &waiters {
            let [before, after] = &waiter.looks;
            before.compare(after);
        }
        say(&format!("pidfds go on under kernel {number}"));
    }
    waiters.into_iter().for_each(Waiter::end);
    living.end();
    ended.end();
    say(&format!("pidfds went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
