//! A call that waits ends with what it waits for or at its time, and has then
//! moved all that it was to move. Nothing that a program did not ask for ends
//! it before, so a program without signals never sees `EINTR`, a short count
//! or a `restart_syscall`.

#[path = "whole_waits/batches.rs"]
mod batches;
#[path = "whole_waits/parts.rs"]
mod parts;

use std::hint::black_box;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::filter::{add_filter, no_new_privs, only, KILL_PROCESS};
use cases::identity::{expect, must};
use cases::ipc::{until, IPC_CREAT, IPC_PRIVATE, IPC_RMID};
use cases::memory::{Region, MAP_ANONYMOUS, MAP_SHARED, PROT_RW};
use cases::raw::{call, Sys, EAGAIN, EINTR, ETIMEDOUT};
use cases::{ev, fail, pty, sys};

type Answer = Result<u64, i32>;

/// A call in a process of its own.
struct Case {
    name: &'static str,
    wait: Box<dyn FnOnce() -> Answer>,
    wanted: Answer,
    /// Gives the process what it waits for. One that gets nothing waits until
    /// its [`TIMEOUT`].
    give: Option<Box<dyn FnOnce(sys::Pid) + Send>>,
}

const TIMEOUT: Duration = Duration::from_millis(1500);
/// When the parent gives each what it waits for.
const GIFT: Duration = Duration::from_millis(1000);
/// One whose time starts over once does not end before this.
const TOO_LATE: Duration = Duration::from_millis(2900);

/// For how many nanoseconds the machine stood still, which a virtual one does
/// whenever its host has no CPU for it. All processes share it.
static STILL: OnceLock<&AtomicU64> = OnceLock::new();

/// Counts for how long the machine stands still from now on.
fn watch_machine() {
    const NAP: Duration = Duration::from_millis(5);
    /// Nothing that happens on a machine that runs takes as long.
    const GAP: Duration = Duration::from_millis(50);
    let shared = Region::map(1, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1);
    let shared = Box::leak(Box::new(must(shared, "shared memory")));
    // SAFETY: the page stays mapped, and is only used as this word.
    let still = unsafe { AtomicU64::from_ptr(shared.page(0) as *mut u64) };
    let still = *STILL.get_or_init(|| still);
    std::thread::spawn(move || loop {
        let start = Instant::now();
        sleep(NAP);
        let gap = start.elapsed() - NAP;
        if gap >= GAP {
            still.fetch_add(gap.as_nanos() as u64, Ordering::SeqCst);
        }
    });
}

/// Whether a call that took `took` ended at `latest` or after that, but for the
/// time that the machine stood still.
fn is_late(took: Duration, latest: Duration) -> bool {
    if took < latest {
        return false;
    }
    // Who counts may come later than who asks.
    sleep(Duration::from_millis(100));
    let still = STILL.get().map_or(0, |still| still.load(Ordering::SeqCst));
    took >= latest + Duration::from_nanos(still)
}

/// What a call moves that has to wait for the other end in between, and how
/// much the other end takes or gives at a time.
const BULK: usize = 1 << 19;
const PIECE: usize = 1 << 12;
const BETWEEN_PIECES: Duration = Duration::from_millis(2);

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX2_U32: u64 = 2;
const ANY: u64 = u32::MAX as u64;
const REALTIME: u64 = 0;
const MONOTONIC: u64 = 1;
const ABSOLUTE: u64 = 1;
const STICKY_TIMEOUTS: u64 = 0x0400_0000;
const CLONE_VFORK: u64 = 0x4000;
const LOCK_EX: u64 = 2;
const LOCK_UN: u64 = 8;
const UNIX: u64 = 1;
const STREAM: u64 = 1;
const SOL_SOCKET: u64 = 1;
const SO_RCVTIMEO: u64 = 20;
const MSG_WAITALL: u64 = 0x100;
const WEXITED: u64 = 4;
const P_PIDFD: u64 = 3;

fn timespec(time: Duration) -> [u64; 2] {
    [time.as_secs(), time.subsec_nanos().into()]
}

/// `TIMEOUT` from now on the clock `id`.
fn end_on(id: u64) -> [u64; 2] {
    let mut now = [0u64; 2];
    let at = now.as_mut_ptr() as u64;
    must(call(Sys::clock_gettime, [id, at]), "the time");
    timespec(Duration::new(now[0], now[1] as u32) + TIMEOUT)
}

fn at<T: ?Sized>(what: &T) -> u64 {
    (what as *const T).cast::<u8>() as u64
}

/// The place of what a call writes.
fn out<T: ?Sized>(what: &mut T) -> u64 {
    (what as *mut T).cast::<u8>() as u64
}

/// A word that all processes share.
fn shared_word() -> &'static AtomicU32 {
    const READ_WRITE: u64 = 3;
    const SHARED_ANONYMOUS: u64 = 0x21;
    let args = [0, 4096, READ_WRITE, SHARED_ANONYMOUS, u64::MAX, 0];
    let address = must(call(Sys::mmap, args), "mmap");
    // SAFETY: the pages are zero, stay mapped, and hold nothing else.
    unsafe { &*(address as *const AtomicU32) }
}

fn wake(word: &AtomicU32) {
    word.store(1, Ordering::SeqCst);
    must(call(Sys::futex, [at(word), FUTEX_WAKE, ANY]), "futex wake");
}

fn send_signal(pid: sys::Pid) {
    must(call(Sys::kill, [pid as u64, sys::SIGUSR1 as u64]), "kill");
}

/// The set of the signal that [`send_signal`] sends.
fn set() -> [u64; 1] {
    [1 << (sys::SIGUSR1 - 1)]
}

fn block_signal() {
    let set = set();
    must(call(Sys::rt_sigprocmask, [0, at(&set), 0, 8]), "the mask");
}

extern "C" fn nothing(_: i32) {}

fn take_signal() {
    let handler = nothing as extern "C" fn(i32) as usize;
    sys::set_handler(sys::SIGUSR1, handler, sys::SA_RESTART);
}

fn socket_pair() -> (i32, i32) {
    let mut ends = [0i32; 2];
    must(
        call(Sys::socketpair, [UNIX, STREAM, 0, out(&mut ends)]),
        "socketpair",
    );
    (ends[0], ends[1])
}

/// The two ends of a TCP connection over the loopback interface.
fn tcp_pair() -> (i32, i32) {
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::IntoRawFd;
    let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
    let address = must(listener.local_addr(), "its address");
    let one = must(TcpStream::connect(address), "a connection");
    let (other, _) = must(listener.accept(), "the other end");
    (one.into_raw_fd(), other.into_raw_fd())
}

fn read_into(fd: i32, bytes: &mut [u8]) -> Answer {
    let length = bytes.len() as u64;
    call(Sys::read, [fd as u64, out(bytes), length])
}

fn write_from(fd: i32, bytes: &[u8]) -> Answer {
    call(Sys::write, [fd as u64, at(bytes), bytes.len() as u64])
}

/// What a write of a gift says.
fn give(written: Answer) {
    must(written, "a write of the other end");
}

/// The byte at `place` of what the calls move.
fn pattern(place: usize) -> u8 {
    (place * 31 + place / 251) as u8
}

fn bulk() -> Vec<u8> {
    (0..BULK).map(pattern).collect()
}

/// A file in memory that has [`bulk`].
fn memfd() -> u64 {
    let file = must(
        call(Sys::memfd_create, [at(c"bulk".to_bytes_with_nul()), 0]),
        "memfd_create",
    );
    must(sys::write_all(file as i32, &bulk()), "write of a memfd");
    file
}

/// Takes all of [`bulk`] from `fd`, slowly.
fn drain(fd: i32) {
    drain_slowly(fd, BETWEEN_PIECES);
}

fn drain_slowly(fd: i32, between: Duration) {
    let mut taken = Vec::new();
    let mut piece = [0; PIECE];
    while taken.len() < BULK {
        let count = must(read_into(fd, &mut piece), "read of the other end");
        taken.extend_from_slice(&piece[..count as usize]);
        sleep(between);
    }
    if taken != bulk() {
        fail("a long write came out different");
    }
}

/// Gives all of [`bulk`] to `fd`, slowly.
fn fill(fd: i32) {
    for piece in bulk().chunks(PIECE) {
        must(sys::write_all(fd, piece), "write of the other end");
        sleep(BETWEEN_PIECES);
    }
}

fn at_time(name: &'static str, wanted: Answer, wait: impl FnOnce() -> Answer + 'static) -> Case {
    Case {
        name,
        wait: Box::new(wait),
        wanted,
        give: None,
    }
}

fn given(
    name: &'static str,
    wanted: Answer,
    wait: impl FnOnce() -> Answer + 'static,
    give: impl FnOnce(sys::Pid) + Send + 'static,
) -> Case {
    Case {
        give: Some(Box::new(give)),
        ..at_time(name, wanted, wait)
    }
}

/// A process that ends `after` a while.
fn short_child(after: Duration) -> sys::Pid {
    sys::spawn(move || {
        sleep(after);
        7
    })
}

fn timed(semaphores: u64) -> Vec<Case> {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    extern "C" {
        fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
    }
    let ppoll = || {
        let timeout = timespec(TIMEOUT);
        call(Sys::ppoll, [0, 0, at(&timeout), 0, 0])
    };
    let pselect = || {
        let timeout = timespec(TIMEOUT);
        call(Sys::pselect6, [0, 0, 0, 0, at(&timeout), 0])
    };
    let sticky = || must(call(Sys::personality, [STICKY_TIMEOUTS]), "personality");
    let sleep_until = |clock| {
        let end = end_on(clock);
        call(Sys::clock_nanosleep, [clock, ABSOLUTE, at(&end), 0])
    };
    let (quiet, _) = socket_pair();
    vec![
        at_time("nanosleep", Ok(0), || {
            let time = timespec(TIMEOUT);
            call(Sys::nanosleep, [at(&time), 0])
        }),
        at_time("clock_nanosleep", Ok(0), move || sleep_until(MONOTONIC)),
        at_time("clock_nanosleep, wall clock", Ok(0), move || {
            sleep_until(REALTIME)
        }),
        at_time("futex with a timeout", Err(ETIMEDOUT), || {
            let (word, timeout) = (0u32, timespec(TIMEOUT));
            call(Sys::futex, [at(&word), FUTEX_WAIT, 0, at(&timeout)])
        }),
        at_time("futex_wait with a timeout", Err(ETIMEDOUT), || {
            let (word, end) = (0u32, end_on(MONOTONIC));
            let args = [at(&word), 0, ANY, FUTEX2_U32, at(&end), MONOTONIC];
            call(Sys::futex_wait, args)
        }),
        at_time("poll with a timeout", Ok(0), || {
            // SAFETY: there is nothing to read.
            let ready = unsafe { poll(null_mut(), 0, TIMEOUT.as_millis() as i32) };
            u64::try_from(ready).map_err(|_| sys::errno())
        }),
        at_time("ppoll with a timeout", Ok(0), ppoll),
        at_time("ppoll, sticky", Ok(0), move || {
            sticky();
            ppoll()
        }),
        at_time("pselect6 with a timeout", Ok(0), pselect),
        at_time("pselect6, sticky", Ok(0), move || {
            sticky();
            pselect()
        }),
        at_time("epoll_pwait with a timeout", Ok(0), || {
            let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
            let mut event = ev::EpollEvent::default();
            let timeout = TIMEOUT.as_millis() as u64;
            call(Sys::epoll_pwait, [epoll, out(&mut event), 1, timeout, 0, 0])
        }),
        at_time("rt_sigtimedwait", Err(EAGAIN), || {
            block_signal();
            let (set, timeout) = (set(), timespec(TIMEOUT));
            call(Sys::rt_sigtimedwait, [at(&set), 0, at(&timeout), 8])
        }),
        at_time("recvfrom with SO_RCVTIMEO", Err(EAGAIN), move || {
            let timeout = [TIMEOUT.as_secs(), TIMEOUT.subsec_micros().into()];
            let option = [quiet as u64, SOL_SOCKET, SO_RCVTIMEO, at(&timeout), 16];
            must(call(Sys::setsockopt, option), "SO_RCVTIMEO");
            let mut byte = [0u8];
            call(Sys::recvfrom, [quiet as u64, out(&mut byte), 1, 0, 0, 0])
        }),
        at_time("semtimedop", Err(EAGAIN), move || {
            // `struct sembuf`: one less of the first semaphore, which has none.
            let (less, timeout) = ([0i16, -1, 0], timespec(TIMEOUT));
            call(Sys::semtimedop, [semaphores, at(&less), 1, at(&timeout)])
        }),
        at_time("a child that shares until it ends", Ok(1), || {
            let flags = CLONE_VFORK | sys::SIGCHLD as u64;
            match must(call(Sys::clone, [flags, 0, 0, 0, 0]), "clone") {
                0 => {
                    sleep(TIMEOUT);
                    // SAFETY: it ends the child and nothing else.
                    unsafe { sys::_exit(0) }
                }
                _ => Ok(1),
            }
        }),
        at_time("wait4", Ok(7 << 8), || {
            let child = short_child(TIMEOUT);
            let mut status = 0i32;
            let args = [child as u64, out(&mut status), 0, 0];
            call(Sys::wait4, args).map(|_| status as u64)
        }),
        at_time("waitid of a pidfd", Ok(0), || {
            let child = short_child(TIMEOUT);
            let pidfd = must(call(Sys::pidfd_open, [child as u64, 0]), "pidfd_open");
            call(Sys::waitid, [P_PIDFD, pidfd, 0, WEXITED, 0])
        }),
    ]
}

fn untimed(queue: u64) -> Vec<Case> {
    let [word, busy] = [shared_word(), shared_word()];
    let (pipe_end, pipe_other) = sys::pipe_pair();
    let (terminal_other, terminal_end) = pty::pair();
    pty::make_raw(terminal_end);
    let event = must(call(Sys::eventfd2, [0, 0]), "eventfd2");
    let watched = must(call(Sys::eventfd2, [0, 0]), "eventfd2");
    let message = |text: u64| [1, text];
    let file = c"/tmp/whole_waits";
    let open = move || {
        const CREATE: i32 = 0o102;
        // SAFETY: the path is a literal.
        let fd = unsafe { ev::open(file.as_ptr(), CREATE, 0o600) };
        must(u64::try_from(fd), "the file with the lock")
    };
    let locked = open();
    must(call(Sys::flock, [locked, LOCK_EX]), "flock");
    vec![
        given(
            "futex",
            Ok(0),
            move || call(Sys::futex, [at(word), FUTEX_WAIT, 0, 0]),
            move |_| wake(word),
        ),
        given(
            "read of a pipe",
            Ok(3),
            move || read_into(pipe_end, &mut [0; 8]),
            move |_| give(write_from(pipe_other, b"abc")),
        ),
        given(
            "read of a terminal",
            Ok(3),
            move || read_into(terminal_end, &mut [0; 8]),
            move |_| give(write_from(terminal_other, b"abc")),
        ),
        given(
            "read of an eventfd",
            Ok(8),
            move || read_into(event as i32, &mut [0; 8]),
            move |_| give(write_from(event as i32, &1u64.to_ne_bytes())),
        ),
        given(
            "epoll_pwait",
            Ok(1),
            move || {
                let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1");
                let mut event = ev::EpollEvent {
                    events: ev::EPOLLIN | ev::EPOLLET,
                    data: 5,
                };
                let add = [epoll, ev::EPOLL_CTL_ADD as u64, watched, at(&event)];
                must(call(Sys::epoll_ctl, add), "epoll_ctl");
                let args = [epoll, out(&mut event), 1, ANY, 0, 0];
                call(Sys::epoll_pwait, args)
            },
            move |_| give(write_from(watched as i32, &1u64.to_ne_bytes())),
        ),
        given(
            "pause",
            Err(EINTR),
            || {
                take_signal();
                // SAFETY: it takes no pointer.
                unsafe { sys::pause() };
                Err(sys::errno())
            },
            send_signal,
        ),
        given(
            "rt_sigsuspend",
            Err(EINTR),
            || {
                take_signal();
                block_signal();
                call(Sys::rt_sigsuspend, [at(&[0u64]), 8])
            },
            send_signal,
        ),
        given(
            "rt_sigtimedwait without a timeout",
            Ok(sys::SIGUSR1 as u64),
            || {
                block_signal();
                call(Sys::rt_sigtimedwait, [at(&set()), 0, 0, 8])
            },
            send_signal,
        ),
        given(
            "msgrcv",
            Ok(8),
            move || {
                let mut got = message(0);
                call(Sys::msgrcv, [queue, out(&mut got), 8, 0, 0])
            },
            move |_| {
                must(call(Sys::msgsnd, [queue, at(&message(9)), 8, 0]), "msgsnd");
            },
        ),
        given(
            "flock",
            Ok(0),
            move || call(Sys::flock, [open(), LOCK_EX]),
            move |_| {
                must(call(Sys::flock, [locked, LOCK_UN]), "flock");
            },
        ),
        given(
            "nothing but its own work",
            Ok(0),
            move || {
                let (mut one, mut other) = (1u64, 3u64);
                let (mut half, mut quarter) = (1f64, 0.5f64);
                while busy.load(Ordering::Relaxed) == 0 {
                    one = black_box(one.wrapping_mul(0x5851_f42d_4c95_7f2d));
                    other = black_box(other.wrapping_mul(0x5851_f42d_4c95_7f2d));
                    half = black_box(half * 1.000_1) % 1e9;
                    quarter = black_box(quarter * 1.000_1) % 5e8;
                    if other != one.wrapping_mul(3) || half != quarter * 2.0 {
                        fail("a register changed");
                    }
                }
                Ok(0)
            },
            move |_| busy.store(1, Ordering::Relaxed),
        ),
        lock_of_another(),
    ]
}

/// A lock with priority inheritance, whose owner is another process.
fn lock_of_another() -> Case {
    let [lock, over] = [shared_word(), shared_word()];
    let owner = sys::spawn(|| {
        let own = [at(lock), FUTEX_LOCK_PI, 0, 0];
        must(call(Sys::futex, own), "the lock");
        while over.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(1));
        }
        let give = [at(lock), FUTEX_UNLOCK_PI, 0, 0];
        must(call(Sys::futex, give), "the unlock");
        0
    });
    until("the lock", || lock.load(Ordering::SeqCst) != 0);
    given(
        "a lock with priority inheritance",
        Ok(0),
        move || {
            let answer = call(Sys::futex, [at(lock), FUTEX_LOCK_PI, 0, 0]);
            must(
                call(Sys::futex, [at(lock), FUTEX_UNLOCK_PI, 0, 0]),
                "the unlock",
            );
            answer
        },
        move |_| {
            over.store(1, Ordering::SeqCst);
            expect(sys::wait(owner), 0, "how the owner of the lock ended");
        },
    )
}

/// Calls that move more than fits between the two ends.
fn moving() -> Vec<Case> {
    let whole = Ok(BULK as u64);
    let sends = |name, (one, other): (i32, i32)| {
        given(
            name,
            whole,
            move || write_from(one, &bulk()),
            move |_| drain(other),
        )
    };
    let receives = |name, (one, other): (i32, i32)| {
        let receive = move || {
            let mut got = vec![0u8; BULK];
            let at = out(&mut got[..]);
            let args = [one as u64, at, BULK as u64, MSG_WAITALL, 0, 0];
            let answer = call(Sys::recvfrom, args);
            if answer == whole && got != bulk() {
                fail("a long recvfrom has something else");
            }
            answer
        };
        given(name, whole, receive, move |_| fill(other))
    };
    let (master, slave) = pty::pair();
    pty::make_raw(slave);
    let (read_end, write_end) = sys::pipe_pair();
    let file = memfd();
    let (from, to) = socket_pair();
    let send_file = move || {
        let mut start = 0u64;
        call(
            Sys::sendfile,
            [from as u64, file, out(&mut start), BULK as u64],
        )
    };
    vec![
        sends("a long write to a pipe", (write_end, read_end)),
        sends("a long write to a terminal", (slave, master)),
        sends("a long write to a UNIX socket", socket_pair()),
        sends("a long write to a TCP socket", tcp_pair()),
        given("a long sendfile", whole, send_file, move |_| drain(to)),
        receives("a long recvfrom of a UNIX socket", socket_pair()),
        receives("a long recvfrom of a TCP socket", tcp_pair()),
        cut_write(),
        cut_receive(),
    ]
}

/// A signal that comes once a part has moved ends the call with the length of
/// that.
fn cut_write() -> Case {
    const F_GETPIPE_SZ: u64 = 1032;
    let (_, write_end) = sys::pipe_pair();
    let room = must(call(Sys::fcntl, [write_end as u64, F_GETPIPE_SZ]), "a pipe");
    let write = move || {
        take_signal();
        write_from(write_end, &bulk())
    };
    given("a write that a signal ends", Ok(room), write, send_signal)
}

fn cut_receive() -> Case {
    let (one, other) = socket_pair();
    must(sys::write_all(other, &bulk()[..PIECE]), "a part");
    let receive = move || {
        take_signal();
        let mut got = vec![0u8; BULK];
        let args = [
            one as u64,
            out(&mut got[..]),
            BULK as u64,
            MSG_WAITALL,
            0,
            0,
        ];
        let answer = call(Sys::recvfrom, args);
        expect(
            &got[..PIECE],
            &bulk()[..PIECE],
            "what came before the signal",
        );
        answer
    };
    let wanted = Ok(PIECE as u64);
    given(
        "a recvfrom that a signal ends",
        wanted,
        receive,
        send_signal,
    )
}

fn main() {
    watch_machine();
    no_new_privs();
    let filter = only(Sys::restart_syscall, KILL_PROCESS);
    let private = IPC_PRIVATE as u64;
    let semaphores = call(Sys::semget, [private, 1, IPC_CREAT | 0o600]);
    let semaphores = must(semaphores, "semget");
    let queue = must(call(Sys::msgget, [private, IPC_CREAT | 0o600]), "msgget");
    let mut cases = timed(semaphores);
    cases.extend(untimed(queue));
    cases.extend(moving());
    cases.extend(batches::all());
    cases.extend(parts::all());

    let start = Instant::now();
    let mut running = Vec::new();
    for case in cases {
        let Case {
            name,
            wait,
            wanted,
            give,
        } = case;
        let is_timed = give.is_none();
        let child = sys::spawn(move || {
            let start = Instant::now();
            // It does not wait for its parent, which others wait for.
            must(add_filter(0, &filter), "seccomp");
            expect(wait(), wanted, name);
            let took = start.elapsed();
            if is_timed && (took < TIMEOUT || is_late(took, TOO_LATE)) {
                fail(format!("{name} took {took:?}"));
            }
            0
        });
        running.push((name, child, give));
    }
    sleep(GIFT.saturating_sub(start.elapsed()));
    let mut giving = Vec::new();
    let mut children = Vec::new();
    for (name, child, give) in running {
        children.push((name, child));
        if let Some(give) = give {
            giving.push(std::thread::spawn(move || give(child)));
        }
    }
    for (name, child) in children {
        expect(
            sys::wait(child),
            0,
            &format!("how the one with {name} ended"),
        );
    }
    for giver in giving {
        if giver.join().is_err() {
            fail("a gift failed");
        }
    }
    must(call(Sys::semctl, [semaphores, 0, IPC_RMID]), "IPC_RMID");
    must(call(Sys::msgctl, [queue, IPC_RMID]), "IPC_RMID");
    must(std::fs::remove_file("/tmp/whole_waits"), "the file");
}
