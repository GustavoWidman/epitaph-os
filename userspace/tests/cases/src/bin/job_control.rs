//! Job control on a pseudo-terminal: who gets it as controlling terminal,
//! which process group its keys and its window reach, what stops a
//! background group, and who hears a hangup.

use std::ffi::c_int;
use std::fs;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::identity::*;
use cases::pty::{self, *};
use cases::raw::*;
use cases::{fail, sys};

const SIGHUP: c_int = 1;
const SIGINT: c_int = 2;
const SIGQUIT: c_int = 3;
const SIGTERM: c_int = 15;
const SIGCONT: c_int = 18;
const SIGSTOP: c_int = 19;
const SIGTSTP: c_int = 20;
const SIGTTIN: c_int = 21;
const SIGTTOU: c_int = 22;
const SIGWINCH: c_int = 28;

static SEEN: AtomicU32 = AtomicU32::new(0);

extern "C" fn note(signal: c_int) {
    SEEN.fetch_or(1 << signal, Ordering::SeqCst);
}

fn watch(signals: &[c_int]) {
    for &signal in signals {
        sys::set_handler(signal, note as *const () as usize, sys::SA_RESTART);
    }
}

/// Waits for exactly `signals` to have come, and forgets them.
fn expect_signals(signals: &[c_int], what: &str) {
    let want = signals.iter().fold(0, |set, signal| set | 1 << signal);
    let deadline = Instant::now() + Duration::from_secs(3);
    while SEEN.load(Ordering::SeqCst) != want && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    expect(SEEN.swap(0, Ordering::SeqCst), want, what);
}

fn own_pid() -> c_int {
    // SAFETY: plain call.
    unsafe { sys::getpid() }
}

/// Runs `test` as the leader of a session that `terminal` controls, with
/// the master it gets still open here.
fn session(test: impl FnOnce(c_int, c_int, &str)) {
    isolated(|| {
        let (master, path) = pty::master();
        must(call(Sys::setsid, [0; 1]), "setsid");
        let terminal = must(pty::open(&path, O_RDWR), "open the terminal");
        test(master, terminal, &path);
    });
}

/// `tty_nr` and `tpgid` in `/proc/self/stat`.
fn in_stat() -> (i32, i32) {
    let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<i32> = stat
        .rsplit(") ")
        .next()
        .unwrap_or_default()
        .split(' ')
        .skip(4)
        .take(2)
        .map(|field| field.parse().unwrap_or(i32::MIN))
        .collect();
    match fields[..] {
        [terminal, group] => (terminal, group),
        _ => fail(format!("/proc/self/stat reads {stat:?}")),
    }
}

/// A stopped child, or one that ended: what `waitpid` reports.
fn wait_stopped(child: sys::Pid) -> c_int {
    const WUNTRACED: c_int = 2;
    let mut status = 0;
    // SAFETY: `status` outlives the call.
    unsafe { sys::waitpid(child, &mut status, WUNTRACED) };
    status
}

const fn stopped_by(signal: c_int) -> c_int {
    signal << 8 | 0x7f
}

/// A child in a process group of its own.
fn background(child: impl FnOnce() -> c_int) -> sys::Pid {
    let pid = sys::spawn(|| {
        must(call(Sys::setpgid, [0, 0]), "setpgid");
        child()
    });
    // Whichever of the two comes first.
    let _ = call(Sys::setpgid, [pid as u64, 0]);
    pid
}

/// The foreground group ends and another session gets its number. Nothing
/// that the terminal does reaches that one.
fn number_again() {
    session(|master, terminal, _| {
        let ended = background(|| 0);
        must(pty::set(terminal, TIOCSPGRP, ended), "TIOCSPGRP");
        expect(sys::wait(ended), 0, "the foreground group");
        let mut stranger = 0;
        for _ in 0..100 {
            let last = (ended - 1).to_string();
            must(fs::write("/proc/sys/kernel/ns_last_pid", last), "last pid");
            stranger = sys::spawn(|| {
                must(call(Sys::setsid, [0; 1]), "setsid");
                loop {
                    // SAFETY: plain call.
                    unsafe { sys::pause() };
                }
            });
            if stranger == ended {
                break;
            }
            end(stranger, SIGTERM);
        }
        expect(stranger, ended, "the number again");
        let session = || call(Sys::getsid, [stranger as u64]).ok();
        pty::expect_soon(session, Some(stranger as u64), "its session");

        must(pty::write(master, b"\x03"), "^C");
        must(control(master, TIOCSIG, SIGQUIT as u64), "TIOCSIG");
        must(control(terminal, TIOCNOTTY, 0), "TIOCNOTTY");
        expect(end(stranger, SIGTERM), Some(SIGTERM), "what ended it");
    });
}

/// Sends `signal` to `child` and returns the one that ended it.
fn end(child: sys::Pid, signal: c_int) -> Option<c_int> {
    // SAFETY: plain call.
    unsafe { sys::kill(child, signal) };
    sys::term_signal(sys::wait(child))
}

/// How a process gets and loses its controlling terminal.
fn controlling() {
    isolated(|| {
        let (master, path) = pty::master();
        must(call(Sys::setsid, [0; 1]), "setsid");
        expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "/dev/tty");
        expect(in_stat(), (0, -1), "no terminal in /proc");
        let terminal = must(pty::open(&path, O_RDWR | O_NOCTTY), "O_NOCTTY");
        expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "/dev/tty");
        expect(pty::get(terminal, TIOCGPGRP), Err(ENOTTY), "TIOCGPGRP");
        let write_only = must(pty::open(&path, O_WRONLY), "write only");
        expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "/dev/tty");
        pty::close(write_only);

        let pid = own_pid();
        must(control(terminal, TIOCSCTTY, 0), "TIOCSCTTY");
        must(control(terminal, TIOCSCTTY, 0), "TIOCSCTTY again");
        expect(pty::get(terminal, TIOCGPGRP), Ok(pid), "the foreground");
        expect(pty::get(terminal, TIOCGSID), Ok(pid), "the session");
        expect(pty::get(master, TIOCGSID), Ok(pid), "from the master");
        let number = must(pty::get(master, TIOCGPTN), "TIOCGPTN");
        expect(in_stat(), (136 << 8 | number, pid), "in /proc");
        let alias = must(pty::open("/dev/tty", O_RDWR), "/dev/tty");
        must(pty::write(alias, b"via tty"), "write");
        pty::expect_data(master, b"via tty", "the same one");

        // Someone else's session cannot have it, short of stealing it.
        let child = sys::spawn(|| {
            let take = |how| control(terminal, TIOCSCTTY, how);
            expect(take(0), Err(EPERM), "TIOCSCTTY without a session");
            must(call(Sys::setsid, [0; 1]), "setsid");
            expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "a new session");
            expect(take(0), Err(EPERM), "another session's terminal");
            isolated(|| {
                must(call(Sys::setsid, [0; 1]), "setsid");
                become_user(1000, 1000, &[]);
                expect(take(1), Err(EPERM), "a user stealing it");
            });
            must(take(1), "root stealing it");
            0
        });
        // The thief ends, and with it the terminal's session.
        expect(sys::wait(child), 0, "the thief");
        expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "once stolen");
        expect(pty::get(terminal, TIOCGSID), Err(ENOTTY), "once stolen");
        pty::close(alias);

        must(control(terminal, TIOCSCTTY, 0), "TIOCSCTTY");
        // A child gives it up for itself, the leader for all.
        let child = sys::spawn(|| {
            must(control(terminal, TIOCNOTTY, 0), "TIOCNOTTY");
            expect(control(terminal, TIOCNOTTY, 0), Err(ENOTTY), "twice");
            0
        });
        expect(sys::wait(child), 0, "the child");
        expect(pty::get(terminal, TIOCGSID), Ok(pid), "still the leader's");
        watch(&[SIGHUP, SIGCONT]);
        must(control(terminal, TIOCNOTTY, 0), "TIOCNOTTY");
        expect_signals(&[SIGHUP, SIGCONT], "TIOCNOTTY");
        expect(in_stat(), (0, -1), "given up");
    });
}

/// The keys and the window reach the foreground group and no other.
fn signals() {
    session(|master, terminal, _| {
        watch(&[SIGINT, SIGQUIT, SIGTSTP, SIGWINCH]);
        for (key, signal) in [(3, SIGINT), (28, SIGQUIT), (26, SIGTSTP)] {
            must(pty::write(master, &[key]), "type");
            expect_signals(&[signal], "a key");
        }
        must(control(master, TIOCSIG, SIGINT as u64), "TIOCSIG");
        expect_signals(&[SIGINT], "TIOCSIG");
        pty::set_size(master, 33, 99);
        expect_signals(&[SIGWINCH], "a new size");
        expect(pty::size(terminal), (33, 99), "the size");
        pty::set_size(terminal, 33, 99);
        expect_signals(&[], "the same size");
        pty::set_size(terminal, 24, 80);
        expect_signals(&[SIGWINCH], "a size set by the terminal");
        expect(pty::size(master), (24, 80), "the size");

        let (reader, writer) = sys::pipe_pair();
        let child = background(|| {
            watch(&[SIGINT]);
            let _ = sys::write_all(writer, b"!");
            expect_signals(&[SIGINT], "the child's key");
            0
        });
        let mut byte = [0u8];
        // SAFETY: `byte` is one byte.
        unsafe { sys::read(reader, byte.as_mut_ptr().cast(), 1) };
        let group = |group| pty::set(terminal, TIOCSPGRP, group);
        must(group(child), "TIOCSPGRP");
        expect(pty::get(terminal, TIOCGPGRP), Ok(child), "the child's turn");
        must(pty::write(master, &[3]), "type");
        expect(sys::wait(child), 0, "the child");
        expect(SEEN.load(Ordering::SeqCst), 0, "a signal to the shell");
        // The leader is in the background now, and ignores that.
        sys::set_handler(SIGTTOU, sys::SIG_IGN, 0);
        must(group(own_pid()), "TIOCSPGRP");
        expect(group(i32::MAX), Err(ESRCH), "no such group");
        expect(group(-5), Err(EINVAL), "a negative group");
        expect(group(1), Err(EPERM), "another session's group");
    });
}

/// What a background group may not do.
fn background_groups() {
    session(|master, terminal, _| {
        let cont = |child: sys::Pid| must(call(Sys::kill, [child as u64, 18]), "SIGCONT");
        let foreground = |group: sys::Pid| {
            sys::set_handler(SIGTTOU, sys::SIG_IGN, 0);
            must(pty::set(terminal, TIOCSPGRP, group), "TIOCSPGRP");
            sys::set_handler(SIGTTOU, sys::SIG_DFL, 0);
        };
        let shell = own_pid();

        // Reading stops it; once in the foreground it goes on.
        let child = background(|| (pty::read(terminal) != Ok(b"in\n".to_vec())) as c_int);
        expect(wait_stopped(child), stopped_by(SIGTTIN), "a reader");
        foreground(child);
        cont(child);
        must(pty::write(master, b"in\n"), "type");
        expect(wait_stopped(child), 0, "the reader");
        foreground(shell);

        // Writing does only with TOSTOP, and changing settings always.
        let child = background(|| (pty::write(terminal, b"x") != Ok(1)) as c_int);
        expect(wait_stopped(child), 0, "a writer");
        let mut settings = pty::termios(terminal);
        settings.lflag |= TOSTOP;
        must(pty::set_termios(terminal, settings), "TCSETS");
        let child = background(|| (pty::write(terminal, b"x") != Ok(1)) as c_int);
        expect(wait_stopped(child), stopped_by(SIGTTOU), "with TOSTOP");
        foreground(child);
        cont(child);
        expect(wait_stopped(child), 0, "the writer");
        foreground(shell);
        let child = background(|| {
            must(pty::set_termios(terminal, settings), "TCSETS");
            0
        });
        expect(wait_stopped(child), stopped_by(SIGTTOU), "TCSETS");
        must(call(Sys::kill, [child as u64, 9]), "kill");
        sys::wait(child);

        // Ignored, the signal does not stop: the read fails instead.
        let child = background(|| {
            sys::set_handler(SIGTTIN, sys::SIG_IGN, 0);
            sys::set_handler(SIGTTOU, sys::SIG_IGN, 0);
            expect(pty::read(terminal), Err(EIO), "a background read");
            must(pty::set_termios(terminal, settings), "TCSETS");
            0
        });
        expect(wait_stopped(child), 0, "one that ignores");

        // Nobody is left to continue an orphaned group.
        let child = sys::spawn(|| {
            let (reader, writer) = sys::pipe_pair();
            let orphan = background(|| {
                let parent = must(call(Sys::getppid, [0; 1]), "getppid");
                let deadline = Instant::now() + Duration::from_secs(3);
                while call(Sys::getppid, [0; 1]) == Ok(parent) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
                expect(pty::read(terminal), Err(EIO), "an orphan's read");
                let _ = sys::write_all(writer, b"+");
                0
            });
            let _ = (orphan, reader);
            0
        });
        expect(sys::wait(child), 0, "the parent of the orphan");
    });
}

/// Who hears that the terminal, or the session, is gone.
fn hangups() {
    // The master closes: the leader hears it.
    session(|master, terminal, path| {
        watch(&[SIGHUP, SIGCONT]);
        pty::close(master);
        expect_signals(&[SIGHUP, SIGCONT], "the leader");
        expect(pty::read(terminal), Ok(Vec::new()), "read");
        expect(pty::open(path, O_RDWR), Err(ENOENT), "its name");
        expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "/dev/tty");
    });

    // The leader ends: the foreground group hears it.
    isolated(|| {
        let (master, path) = pty::master();
        let (reader, writer) = sys::pipe_pair();
        let leader = sys::spawn(|| {
            must(call(Sys::setsid, [0; 1]), "setsid");
            let terminal = must(pty::open(&path, O_RDWR), "open the terminal");
            let (ready, set) = sys::pipe_pair();
            let child = background(|| {
                watch(&[SIGHUP]);
                let _ = sys::write_all(set, b"!");
                expect_signals(&[SIGHUP], "the foreground group");
                // Linux tells the group before it takes the terminal away.
                let deadline = Instant::now() + Duration::from_secs(3);
                while let Ok(alias) = pty::open("/dev/tty", O_RDWR) {
                    pty::close(alias);
                    if Instant::now() > deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                expect(pty::open("/dev/tty", O_RDWR), Err(ENXIO), "/dev/tty");
                // The terminal itself still works.
                must(pty::write(terminal, b"here"), "write");
                let _ = sys::write_all(writer, b"+");
                0
            });
            let mut byte = [0u8];
            // SAFETY: `byte` is one byte.
            unsafe { sys::read(ready, byte.as_mut_ptr().cast(), 1) };
            must(pty::set(terminal, TIOCSPGRP, child), "TIOCSPGRP");
            0
        });
        expect(sys::wait(leader), 0, "the leader");
        pty::close(writer);
        let said = sys::read_to_end(reader).unwrap_or_default();
        expect(said, b"+".to_vec(), "the foreground group");
        pty::expect_data(master, b"here", "its output");
    });

    // Stopped processes that nobody is left to continue are told.
    isolated(|| {
        let (reader, writer) = sys::pipe_pair();
        let parent = sys::spawn(|| {
            must(call(Sys::setsid, [0; 1]), "setsid");
            let child = background(|| {
                watch(&[SIGHUP, SIGCONT]);
                must(call(Sys::kill, [0, 19]), "SIGSTOP");
                expect_signals(&[SIGHUP, SIGCONT], "the orphan");
                let _ = sys::write_all(writer, b"+");
                0
            });
            expect(wait_stopped(child), stopped_by(19), "the child");
            0
        });
        expect(sys::wait(parent), 0, "the parent");
        pty::close(writer);
        let said = sys::read_to_end(reader).unwrap_or_default();
        expect(said, b"+".to_vec(), "the orphan");
    });

    // vhangup, which `login` makes to be alone on a terminal.
    session(|master, terminal, path| {
        isolated(|| {
            become_user(1000, 1000, &[]);
            expect(call(Sys::vhangup, [0; 1]), Err(EPERM), "a user's vhangup");
        });
        watch(&[SIGHUP, SIGCONT]);
        must(call(Sys::vhangup, [0; 1]), "vhangup");
        expect_signals(&[SIGHUP, SIGCONT], "the leader");
        expect(pty::read(terminal), Ok(Vec::new()), "an old file");
        expect(pty::write(terminal, b"x"), Err(EIO), "an old file");
        let fresh = must(pty::open(path, O_RDWR), "open it again");
        must(pty::write(fresh, b"fresh"), "write");
        pty::expect_data(master, b"fresh", "a new file");
        expect(
            pty::get(fresh, TIOCGSID),
            Ok(own_pid()),
            "the session again",
        );
    });
}

fn after_exec() {
    let set = |pid, group| call(Sys::setpgid, [pid as u64, group as u64]);
    expect(
        set(1 << 22, -1),
        Err(EINVAL),
        "a negative group before lookup",
    );
    expect(set(-1, 0), Err(EINVAL), "the implied group is negative");
    expect(set(-1, 1), Err(ESRCH), "a negative pid");
    std::thread::spawn(move || {
        let tid = must(call(Sys::gettid, []), "gettid");
        expect(set(tid as i32, 0), Err(EINVAL), "a nonleader");
    })
    .join()
    .unwrap();
    for session in [false, true] {
        let child = sys::spawn(|| {
            if session {
                must(call(Sys::setsid, []), "setsid");
            }
            let path = c"/bin/true".as_ptr() as u64;
            let args = [path, 0];
            let _ = call(Sys::execve, [path, args.as_ptr() as u64, 0]);
            1
        });
        let fd = must(cases::supervise::pidfd_open(child, 0), "pidfd_open");
        use cases::supervise::{poll, PATIENCE, POLLIN};
        assert_ne!(poll(fd, POLLIN, PATIENCE), 0);
        for group in [0, 1 << 22] {
            expect(
                set(child, group),
                Err(if session { EPERM } else { EACCES }),
                "a child after exec",
            );
        }
        close(fd);
        expect(sys::exit_code(sys::wait(child)), Some(0), "true");
    }
}

fn main() {
    after_exec();
    controlling();
    signals();
    number_again();
    background_groups();
    hangups();
    long_orphaned();
}

/// A group that no shell looked after hears nothing when one of its
/// processes ends: that leaves nobody who was not left before.
fn long_orphaned() {
    isolated(|| {
        must(call(Sys::setsid, [0; 1]), "setsid");
        watch(&[SIGHUP, SIGCONT]);
        let stopped = sys::spawn(|| loop {
            // SAFETY: plain call.
            unsafe { sys::pause() };
        });
        must(call(Sys::kill, [stopped as u64, SIGSTOP as u64]), "stop");
        expect(wait_stopped(stopped), stopped_by(SIGSTOP), "the stop");
        expect(sys::wait(sys::spawn(|| 0)), 0, "another member");
        expect(SEEN.load(Ordering::SeqCst), 0, "signals to the group");
        must(
            call(Sys::kill, [stopped as u64, sys::SIGKILL as u64]),
            "kill",
        );
        expect(sys::wait(stopped), sys::SIGKILL, "the stopped one");
    });
}
