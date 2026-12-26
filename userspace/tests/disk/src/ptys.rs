//! Pseudo-terminals that stay under one kernel after another, with what was
//! typed and written before, who waits for them, and the jobs that they control.

use std::ffi::c_int;
use std::fs;
use std::os::unix::fs::MetadataExt;

use cases::ev::{epoll_add, epoll_events, EPOLLIN};
use cases::identity::{expect, must};
use cases::net::poll_one;
use cases::pty::{self, *};
use cases::raw::{call, Sys, EIO, ENOSPC};
use cases::signals;
use cases::sys::{self, Pid};

use crate::{make, mount, names, sleeps, unmount, DETACH, KERNELS, NOEXEC, NOSUID};

const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGCONT: c_int = 18;
const SIGTTIN: c_int = 21;
const SIGTTOU: c_int = 22;
const SIGWINCH: c_int = 28;

const TIOCGPKT: u64 = 0x8004_5438;
const EPOLLET: u32 = 1 << 31;
/// Longer than one kernel takes to start the next.
const PATIENCE: c_int = 60_000;

pub fn mount_first() {
    mount_at("/dev/pts", "ptmxmode=666,mode=620,gid=5");
}

fn mount_at(place: &str, options: &str) {
    make(place);
    mount("devpts", place, "devpts", NOSUID | NOEXEC, options);
}

/// A process that sleeps in `run`.
fn asleep(run: impl FnOnce()) -> Pid {
    let pid = sys::spawn(|| {
        run();
        0
    });
    sleeps(pid);
    pid
}

fn ends_well(pid: Pid, what: &str) {
    expect(sys::exit_code(sys::wait(pid)), Some(0), what);
}

/// Has somebody read a line, of which only the first letters are typed. One of
/// them is taken back once the next kernel runs.
pub fn line() -> impl FnMut() {
    const VERASE: usize = 2;
    let (master, terminal) = pty::pair();
    let mut settings = pty::termios(terminal);
    settings.cc[VERASE] = b'#';
    must(pty::set_termios(terminal, settings), "TCSETS");
    let look = move || {
        let files = [master, terminal].map(|fd| {
            let path = format!("/proc/self/fd/{fd}");
            let file = must(fs::metadata(&path), &path);
            (file.dev(), file.ino(), file.rdev(), file.mode(), file.gid())
        });
        (files, pty::size(master), pty::termios(terminal))
    };
    let mut seen = look();
    let mut waiting: Option<Pid> = None;
    let mut number = 0;
    move || {
        number += 1;
        expect(&look(), &seen, "a terminal and its settings");
        if let Some(pid) = waiting.take() {
            must(pty::write(master, b"#lf\n"), "typing");
            let shown = b"hax\x08 \x08lf\r\ngot half\r\n";
            pty::expect_data(master, shown, "what a terminal shows");
            ends_well(pid, "who reads a line");
        }
        if number > KERNELS {
            return;
        }
        pty::set_size(master, 20 + number as u16, 80);
        seen = look();
        must(pty::write(master, b"hax"), "typing");
        waiting = Some(asleep(|| {
            expect(pty::read(terminal), Ok(b"half\n".to_vec()), "a line");
            must(pty::write(terminal, b"got half\n"), "an answer");
        }));
    }
}

/// Has somebody wait at each end until the other one says something.
pub fn polled() -> impl FnMut() {
    let (master, terminal) = pty::pair();
    pty::make_raw(terminal);
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1") as c_int;
    epoll_add(epoll, master, EPOLLIN | EPOLLET, 1);
    epoll_add(epoll, terminal, EPOLLIN | EPOLLET, 2);
    let mut waiting: Option<[Pid; 2]> = None;
    let mut number = 0;
    move || {
        number += 1;
        expect(epoll_events(epoll, 0), vec![], "nothing happened");
        for (at, (from, to)) in [(terminal, master), (master, terminal)]
            .into_iter()
            .enumerate()
        {
            must(pty::write(from, b"news"), "write");
            let event = vec![(EPOLLIN, at as u64 + 1)];
            expect(epoll_events(epoll, PATIENCE), event, "what an epoll tells");
            if let Some(pids) = waiting {
                ends_well(pids[at], "who polls a terminal");
            }
            pty::expect_data(to, b"news", "what came through");
        }
        waiting = (number <= KERNELS).then(|| {
            [master, terminal].map(|fd| {
                asleep(|| expect(poll_one(&fd, POLLIN, PATIENCE).ok(), Some(POLLIN), "poll"))
            })
        });
    }
}

/// Has somebody write more than there is room for, and somebody else read more
/// than was typed.
pub fn full() -> impl FnMut() {
    const LEN: usize = 100_000;
    const VMIN: usize = 6;
    let (master, terminal) = pty::pair();
    pty::make_raw(terminal);
    let mut settings = pty::termios(terminal);
    settings.cc[VMIN] = 4;
    must(pty::set_termios(terminal, settings), "TCSETS");
    let mut waiting: Option<[Pid; 2]> = None;
    let mut number = 0;
    move || {
        number += 1;
        if let Some([writer, reader]) = waiting.take() {
            must(pty::write(master, b"78"), "typing");
            ends_well(reader, "who reads four letters");
            let got = pty::read_exactly(master, LEN);
            let is_same = got == cases::net::pattern(number - 1, LEN);
            expect(is_same, true, "all that was written");
            ends_well(writer, "who writes much");
        }
        if number > u64::from(KERNELS) {
            return;
        }
        let writer = asleep(|| {
            let all = cases::net::pattern(number, LEN);
            must(sys::write_all(terminal, &all), "writing much");
        });
        must(pty::write(master, b"56"), "typing");
        let reader = asleep(|| {
            expect(pty::read(terminal), Ok(b"5678".to_vec()), "four letters");
        });
        waiting = Some([writer, reader]);
    }
}

/// Has output held back, which the next kernel lets go.
pub fn stopped() -> impl FnMut() {
    const TCOOFF: u64 = 0;
    const TCOON: u64 = 1;
    let (master, terminal) = pty::pair();
    let mut waiting: Option<Pid> = None;
    let mut number = 0;
    move || {
        number += 1;
        if let Some(pid) = waiting.take() {
            pty::expect_nothing(master, "what is held back");
            must(control(terminal, TCXONC, TCOON), "TCOON");
            pty::expect_data(master, b"held", "what was held back");
            ends_well(pid, "who writes to a stopped terminal");
        }
        if number <= KERNELS {
            must(control(terminal, TCXONC, TCOOFF), "TCOOFF");
            waiting = Some(asleep(|| {
                must(pty::write(terminal, b"held"), "write");
            }));
        }
    }
}

/// Has a master in packet mode hear of what happened before.
pub fn packets() -> impl FnMut() {
    const TCIFLUSH: u64 = 0;
    const FLUSHREAD: u8 = 1;
    let (master, terminal) = pty::pair();
    must(pty::set(master, TIOCPKT, 1), "TIOCPKT");
    let flush = move || must(control(terminal, TCFLSH, TCIFLUSH), "TCIFLUSH");
    flush();
    move || {
        expect(pty::get(master, TIOCGPKT), Ok(1), "packet mode");
        expect(pty::poll(master, 0) & POLLPRI, POLLPRI, "news for a master");
        expect(pty::read(master), Ok(vec![FLUSHREAD]), "the news");
        must(pty::write(terminal, b"data"), "write");
        pty::expect_data(master, b"\0data", "a packet");
        flush();
    }
}

/// Has terminals whose other end is gone, or never was there.
pub fn left() -> impl FnMut() {
    let (master, hung_up) = pty::pair();
    pty::close(master);
    let (without, terminal) = pty::pair();
    pty::close(terminal);
    let (fresh, _) = pty::master();
    // One that lives on, though not for those who had it open.
    let (master, path) = pty::master();
    let old = must(pty::open(&path, O_RDWR | O_NOCTTY), &path);
    must(control(old, TIOCVHANGUP, 0), "TIOCVHANGUP");
    let new = must(pty::open(&path, O_RDWR | O_NOCTTY), &path);
    move || {
        for fd in [hung_up, old] {
            expect(pty::read(fd), Ok(vec![]), "reading after a hangup");
            expect(pty::write(fd, b"x"), Err(EIO), "writing after a hangup");
            expect(pty::poll(fd, 0) & POLLHUP, POLLHUP, "a hangup");
        }
        expect(pty::read(without), Err(EIO), "a terminal that all left");
        pty::expect_nothing(fresh, "a terminal that nobody opened");
        must(pty::write(new, b"new"), "write");
        pty::expect_data(master, b"new", "who came after a hangup");
    }
}

/// Leads a session with a group in the background, which wants to read.
pub fn jobs() -> impl FnMut() {
    must(call(Sys::setsid, [0; 1]), "setsid");
    signals::block(&[SIGHUP, SIGINT, SIGCONT, SIGWINCH]);
    // It takes its terminal back from the background.
    sys::set_handler(SIGTTOU, sys::SIG_IGN, 0);
    let (master, path) = pty::master();
    let terminal = must(pty::open(&path, O_RDWR), &path);
    let own = std::process::id() as c_int;
    let foreground = move |group: Pid| {
        must(pty::set(terminal, TIOCSPGRP, group), "TIOCSPGRP");
    };
    let mut waiting: Option<Pid> = None;
    let mut number = 0;
    move || {
        number += 1;
        for fd in [master, terminal] {
            expect(pty::get(fd, TIOCGSID), Ok(own), "the session");
        }
        expect(pty::get(terminal, TIOCGPGRP), Ok(own), "the foreground");
        let alias = must(pty::open("/dev/tty", O_RDWR), "/dev/tty");
        must(pty::write(alias, b"here"), "write");
        pty::close(alias);
        pty::expect_data(master, b"here", "the session's terminal");
        must(pty::write(master, b"\x03"), "^C");
        signals::take(SIGINT);
        pty::expect_data(master, b"^C", "what a terminal shows");
        pty::set_size(master, 30 + number as u16, 90);
        signals::take(SIGWINCH);

        if let Some(pid) = waiting.take() {
            let args = [pid as u64, 0, sys::WNOHANG as u64, 0];
            expect(call(Sys::wait4, args), Ok(0), "one that is stopped");
            foreground(pid);
            must(call(Sys::kill, [pid as u64, SIGCONT as u64]), "SIGCONT");
            must(pty::write(master, b"in\n"), "typing");
            ends_well(pid, "who read in the background");
            pty::expect_data(master, b"in\r\n", "what a terminal shows");
            foreground(own);
        }
        if number > KERNELS {
            pty::close(master);
            signals::take(SIGHUP);
            expect(pty::read(terminal), Ok(vec![]), "after the hangup");
            return;
        }
        let pid = sys::spawn(|| {
            must(call(Sys::setpgid, [0, 0]), "setpgid");
            expect(pty::read(terminal), Ok(b"in\n".to_vec()), "a line");
            0
        });
        const WUNTRACED: u64 = 2;
        let mut status = 0;
        let args = [pid as u64, &raw mut status as u64, WUNTRACED, 0];
        must(call(Sys::wait4, args), "wait4");
        let status = std::hint::black_box(status);
        expect(status, SIGTTIN << 8 | 0x7f, "a reader in the background");
        waiting = Some(pid);
    }
}

/// Has terminals of an instance of its own, in which some numbers are free.
pub fn named() -> impl FnMut() {
    const PLACE: &str = "/run/terminals";
    mount_at(PLACE, "ptmxmode=640,mode=602,gid=7,max=5");
    let new = || pty::open(&format!("{PLACE}/ptmx"), O_RDWR | O_NOCTTY);
    let number = |master: c_int| must(pty::get(master, TIOCGPTN), "TIOCGPTN");
    let masters = [(); 4].map(|()| must(new(), "a master"));
    expect(masters.map(number), [0, 1, 2, 3], "the first numbers");
    let [_locked, free, unlocked, closed] = masters;
    let path = |number: c_int| format!("{PLACE}/{number}");
    for master in [unlocked, closed] {
        must(pty::set(master, TIOCSPTLCK, 0), "TIOCSPTLCK");
    }
    must(pty::open(&path(3), O_RDWR | O_NOCTTY), "a terminal");
    pty::close(closed);
    pty::close(free);
    must(
        std::os::unix::fs::chown(path(0), Some(1000), Some(5)),
        "chown",
    );
    let look = move || {
        let all = names(PLACE).into_iter().map(|name| {
            let file = must(fs::metadata(format!("{PLACE}/{}", name.display())), "it");
            let owner = (file.uid(), file.gid(), file.mode());
            let changed = (file.mtime(), file.mtime_nsec(), file.ctime());
            (name, file.dev(), file.ino(), file.rdev(), owner, changed)
        });
        all.collect::<Vec<_>>()
    };
    let mut seen: Option<Vec<_>> = None;
    move || {
        if let Some(seen) = &seen {
            expect(&look(), seen, "the files of terminals");
        }
        let there: Vec<_> = names(PLACE).into_iter().collect();
        expect(there, ["0", "2", "ptmx"].map(Into::into).to_vec(), "names");
        let open = |number| pty::open(&path(number), O_RDWR | O_NOCTTY);
        expect(open(0), Err(EIO), "a locked terminal");
        pty::close(must(open(2), "one that is not"));
        let more = [new(), new()].map(|master| must(master, "a master"));
        expect(more.map(number), [1, 4], "the numbers that are free");
        expect(new(), Err(ENOSPC), "one too many");
        more.into_iter().for_each(pty::close);
        seen = Some(look());
    }
}

/// Has a terminal of an instance that is mounted nowhere any more.
pub fn unmounted() -> impl FnMut() {
    const PLACE: &str = "/run/no-terminals";
    mount_at(PLACE, "");
    let master = pty::open(&format!("{PLACE}/ptmx"), O_RDWR | O_NOCTTY);
    let master = must(master, "a master");
    must(pty::set(master, TIOCSPTLCK, 0), "TIOCSPTLCK");
    let path = format!("{PLACE}/0");
    let terminal = must(pty::open(&path, O_RDWR | O_NOCTTY), &path);
    must(unmount(PLACE, DETACH), "unmounting terminals");
    move || {
        must(pty::write(terminal, b"out"), "write");
        pty::expect_data(master, b"out", "a terminal without a name");
        must(pty::write(master, b"in\n"), "typing");
        pty::expect_data(terminal, b"in\n", "a terminal without a name");
        pty::expect_data(master, b"in\r\n", "what a terminal shows");
        expect(pty::get(master, TIOCGPTN), Ok(0), "its number");
    }
}
