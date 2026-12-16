//! Pid namespaces: the numbers processes have on either side, what the
//! first process of one is spared and what ends with it, and what `/proc`
//! shows of one.

use std::ffi::{c_int, c_void};
use std::fs;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use cases::identity::{expect, isolated};
use cases::namespaces::*;
use cases::raw::*;
use cases::supervise::{self, clone3, pause, sleeper, CloneArgs};
use cases::sys::{self, SigInfo};
use cases::ucred::{self, Ucred};

const SIGHUP: i32 = 1;
const SIGSTOP: i32 = 19;
const NS_GET_PARENT: u64 = 0xb702;
const NS_GET_PID_FROM_PIDNS: u64 = 0x8004_b706;
const NS_GET_PID_IN_PIDNS: u64 = 0x8004_b708;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const PROC: &str = "/tmp/pid_namespaces";

fn own(sys: Sys) -> i32 {
    must(call(sys, [0; 0]), "an id") as i32
}

fn kill(pid: i32, signal: i32) -> Result<u64, i32> {
    call(Sys::kill, [pid as u64, signal as u64])
}

/// The numbers on line `name` of the status of `process`.
fn line(process: &str, name: &str) -> Vec<i32> {
    let status = get(process, "status");
    let numbers = status.lines().find_map(|line| line.strip_prefix(name));
    let numbers = numbers.unwrap_or_else(|| cases::fail(format!("no {name} in\n{status}")));
    let parse = |number: &str| number.parse().unwrap_or(-1);
    numbers.split_whitespace().map(parse).collect()
}

/// Runs `first` as the first process of a new pid namespace, and `outside`
/// with its pid in the one that made it. Both must end with success.
fn pair(first: impl FnOnce(), outside: impl FnOnce(i32)) {
    isolated(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        let child = spawn(first);
        outside(child);
        expect(sys::wait(child), 0, "how the first one ended");
    });
}

fn pidfd_open(pid: i32) -> Result<i32, i32> {
    supervise::pidfd_open(pid, 0)
}

fn spawn(body: impl FnOnce()) -> i32 {
    sys::spawn(|| {
        body();
        0
    })
}

fn numbers() {
    isolated(|| {
        let before = own(Sys::getpid);
        let namespaces = namespace("self", "pid");
        must(unshare(CLONE_NEWPID), "unshare");
        expect(own(Sys::getpid), before, "the pid of who made one");
        expect(&namespace("self", "pid"), &namespaces, "its namespace");
        let none = fs::read_link("/proc/self/ns/pid_for_children");
        let none = none.err().and_then(|err| err.raw_os_error());
        expect(none, Some(ENOENT), "the next one without a process");
        expect(unshare(CLONE_NEWPID), Err(EINVAL), "a second one");
        let thread = [0x1_0000 | 0x800 | CLONE_VM, 0, 0, 0, 0];
        expect(call(Sys::clone, thread), Err(EINVAL), "a thread");

        let first = spawn(|| {
            expect(own(Sys::getpid), 1, "the first pid");
            expect(own(Sys::gettid), 1, "the first tid");
            expect(own(Sys::getppid), 0, "a parent outside");
            expect(call(Sys::getpgid, [0]), Ok(0), "a group outside");
            expect(call(Sys::getsid, [0]), Ok(0), "a session outside");
        });
        expect(sys::wait(first), 0, "how the first one ended");
    });
    pair(
        || {
            expect(own(Sys::setsid), 1, "a session");
            let second = spawn(|| {
                expect(own(Sys::getpid), 2, "the second pid");
                expect(own(Sys::getppid), 1, "its parent");
            });
            expect(second, 2, "what fork returns");
            expect(sys::wait(second), 0, "how the second ended");
            let mut info = [0i32; 32];
            let third = spawn(|| {});
            let args = [0, 0, info.as_mut_ptr() as u64, 4, 0];
            must(call(Sys::waitid, args), "waitid");
            expect((info[4], third), (3, 3), "who ended");
        },
        |first| {
            expect(first > 1, true, "its number outside");
            expect(
                namespace("self", "pid_for_children").starts_with("pid:["),
                true,
                "a link",
            );
            let (a, b) = (
                namespace("self", "pid_for_children"),
                namespace(&first.to_string(), "pid"),
            );
            expect(a, b, "the namespace of the first one");
        },
    );
}

/// What a file under `/proc` says about a process in two namespaces, and
/// what the procfs of either shows.
fn files() {
    let (here, there) = turns();
    isolated(|| {
        must(unshare(CLONE_NEWPID | CLONE_NEWNS), "unshare");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        let outer = own(Sys::getpid);
        let first = spawn(|| {
            let group = must(call(Sys::setsid, []), "setsid") as i32;
            let outside = fs::read_link("/proc/self").expect("a link");
            expect(outside.to_str() == Some("1"), false, "the outer procfs");
            let seen = line("self", "NSpid:");
            expect(seen.len(), 2, "its numbers");
            expect(seen[1], 1, "its number in here");
            expect(line("self", "NSsid:"), vec![seen[0], group], "its session");

            must(mount("proc", PROC, "proc", 0), "a procfs");
            let me = fs::read_link(format!("{PROC}/self")).expect("a link");
            expect(me.to_str(), Some("1"), "itself");
            let second = spawn(|| {
                there.pass();
            });
            let shown = fs::read_dir(PROC).expect("a directory");
            let shown = shown.filter_map(|entry| entry.ok()?.file_name().into_string().ok());
            let mut shown: Vec<i32> = shown.filter_map(|name| name.parse().ok()).collect();
            shown.sort_unstable();
            expect(shown, vec![1, second], "the processes");
            let status = fs::read_to_string(format!("{PROC}/2/status")).expect("a status");
            for want in [
                "Tgid:\t2\n",
                "Pid:\t2\n",
                "PPid:\t1\n",
                "NSpid:\t2\n",
                "NSpgid:\t1\n",
            ] {
                expect(status.contains(want), true, want);
            }
            let stat = fs::read_to_string(format!("{PROC}/2/stat")).expect("a stat");
            expect(stat.starts_with("2 (pid_namespaces) "), true, "stat");
            // After its state, whatever that is for the moment.
            let family = stat.split_whitespace().skip(3).take(3);
            expect(family.collect(), vec!["1"; 3], "the family in stat");
            let _ = sys::wait(second);
        });
        here.take();
        // From outside there are more numbers, and the inner procfs knows
        // nobody out here.
        let inner = format!("/proc/{first}/root{PROC}");
        expect(
            fs::read_link(format!("{inner}/self")).is_err(),
            true,
            "nobody",
        );
        expect(
            fs::metadata(format!("{inner}/{outer}")).is_err(),
            true,
            "no one outside",
        );
        expect(
            line(&first.to_string(), "PPid:"),
            vec![outer],
            "the parent outside",
        );
        here.give();
        expect(sys::wait(first), 0, "how the first one ended");
    });
}

static CAUGHT: AtomicU32 = AtomicU32::new(0);
static SENDER: AtomicI32 = AtomicI32::new(-1);

extern "C" fn caught(_signal: c_int, info: *const SigInfo, _context: *const c_void) {
    // SAFETY: the kernel passes a siginfo_t.
    SENDER.store(unsafe { (*info).pid }, Ordering::Relaxed);
    CAUGHT.fetch_add(1, Ordering::Relaxed);
}

fn catch(signal: i32) {
    let handler: extern "C" fn(c_int, *const SigInfo, *const c_void) = caught;
    sys::set_handler(signal, handler as usize, sys::SA_SIGINFO | sys::SA_RESTART);
}

/// The first process takes only the signals it asked for, except from
/// outside.
fn spared() {
    let (here, there) = turns();
    pair(
        || {
            catch(sys::SIGUSR1);
            let own = own(Sys::getpid);
            for signal in [sys::SIGTERM, sys::SIGKILL, SIGSTOP] {
                expect(kill(own, signal), Ok(0), "a signal to itself");
            }
            let child = spawn(|| {
                for signal in [sys::SIGTERM, sys::SIGKILL, SIGSTOP, sys::SIGUSR1] {
                    expect(kill(1, signal), Ok(0), "a signal to the first one");
                }
            });
            expect(sys::wait(child), 0, "how the sender ended");
            expect(CAUGHT.load(Ordering::Relaxed), 1, "signals with a handler");
            expect(SENDER.load(Ordering::Relaxed), child, "who sent it");
            there.pass();
            expect(CAUGHT.load(Ordering::Relaxed), 2, "with one from outside");
            expect(SENDER.load(Ordering::Relaxed), 0, "a sender outside");
        },
        |first| {
            here.take();
            expect(kill(first, sys::SIGTERM), Ok(0), "a signal from outside");
            expect(kill(first, sys::SIGUSR1), Ok(0), "one with a handler");
            here.give();
        },
    );
    isolated(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        let first = sleeper();
        must(kill(first, sys::SIGKILL), "kill");
        expect(sys::wait(first), sys::SIGKILL, "how a killed one ended");
        expect(
            call(Sys::clone, [17]),
            Err(ENOMEM),
            "a process after its end",
        );
    });
}

/// Everybody goes with the first process, before its parent hears of it.
fn together() {
    isolated(|| {
        let (read, write) = sys::pipe_pair();
        must(unshare(CLONE_NEWPID), "unshare");
        let first = sys::spawn(|| {
            let (here, there) = turns();
            sys::spawn(|| {
                // A grandchild outlives its parent and goes to the first.
                let parent = own(Sys::getpid);
                spawn(|| {
                    while own(Sys::getppid) == parent {
                        std::thread::yield_now();
                    }
                    expect(own(Sys::getppid), 1, "who takes an orphan");
                    there.give();
                    pause();
                });
                0
            });
            here.take();
            7
        });
        expect(sys::exit_code(sys::wait(first)), Some(7), "how it ended");
        // SAFETY: the descriptor is this process's.
        unsafe { sys::close(write) };
        // Nobody in the namespace has the pipe open any more.
        let mut byte = 0u8;
        // SAFETY: `byte` has room for one.
        let left = unsafe { sys::read(read, (&raw mut byte).cast(), 1) };
        expect(left, 0, "the end of the pipe");
    });
}

/// `kill(-1)` reaches those the caller can name, but the first one.
fn everybody() {
    let (here, there) = turns();
    pair(
        || {
            expect(kill(-1, sys::SIGTERM), Err(ESRCH), "with nobody else");
            let other = sleeper();
            let sender = spawn(|| expect(kill(-1, sys::SIGTERM), Ok(0), "kill"));
            expect(sys::wait(sender), 0, "how the sender ended");
            expect(sys::wait(other), sys::SIGTERM, "how the other ended");
            there.give();
        },
        |_| here.take(),
    );
}

/// Entering one, and the namespaces above and below it.
fn entering() {
    let (here, there) = turns();
    pair(
        || {
            there.pass();
            there.pass();
        },
        |first| {
            here.take();
            // Children go into the namespace it made until it takes this back.
            must(enter("/proc/self/ns/pid", CLONE_NEWPID), "its own");
            let path = format!("/proc/{first}/ns/pid");
            let file = fs::File::open(&path).expect("the namespace");
            let fd = file.as_raw_fd() as u64;
            let mut up = must(call(Sys::ioctl, [fd, NS_GET_PARENT, 0]), "its parent");
            let parent = fs::read_link(format!("/proc/self/fd/{up}")).expect("a link");
            expect(
                parent.to_string_lossy().into_owned(),
                namespace("self", "pid"),
                "it",
            );
            // SAFETY: the descriptor is this process's.
            unsafe { sys::close(up as i32) };
            up = own(Sys::getpid) as u64;
            expect(
                call(Sys::ioctl, [fd, NS_GET_PID_FROM_PIDNS, 1]),
                Ok(first as u64),
                "1",
            );
            expect(
                call(Sys::ioctl, [fd, NS_GET_PID_IN_PIDNS, first as u64]),
                Ok(1),
                "its 1",
            );
            expect(
                call(Sys::ioctl, [fd, NS_GET_PID_IN_PIDNS, up]),
                Err(ESRCH),
                "one outside",
            );
            isolated(|| {
                must(call(Sys::setns, [fd, CLONE_NEWPID]), "setns");
                let child = spawn(|| {
                    expect(own(Sys::getpid), 2, "a pid in there");
                    expect(own(Sys::getppid), 0, "a parent outside");
                    let host = fs::File::open("/proc/1/ns/pid").expect("the host's");
                    let host = host.as_raw_fd() as u64;
                    expect(call(Sys::setns, [host, 0]), Err(EINVAL), "the way out");
                    must(enter("/proc/self/ns/pid", CLONE_NEWPID), "its own");
                });
                expect(child > 2, true, "its number out here");
                expect(sys::wait(child), 0, "how it ended");
                must(enter("/proc/self/ns/pid", CLONE_NEWPID), "the own one");
                expect(spawn(|| {}) > 2, true, "a child out here");
            });
            let pidfd = must(pidfd_open(first), "pidfd_open") as u64;
            isolated(|| {
                must(
                    call(Sys::setns, [pidfd, CLONE_NEWPID]),
                    "setns with a pidfd",
                );
                let child = spawn(|| expect(own(Sys::getpid), 3, "a pid in there"));
                expect(sys::wait(child), 0, "how it ended");
            });
            here.pass();
            here.give();
        },
    );
}

/// `clone3` with the numbers the child is to have.
fn chosen() {
    pair(
        || {
            let numbers = [40i32, 0];
            let args = |count: u64, flags: u64| CloneArgs {
                flags,
                exit_signal: 17,
                set_tid: numbers.as_ptr() as u64,
                set_tid_size: count,
                ..CloneArgs::default()
            };
            let body = || {
                expect(own(Sys::getpid), 40, "the number asked for");
                0
            };
            let child = must(clone3(&args(1, 0), body), "clone3");
            expect(child, 40, "what clone3 returns");
            expect(clone3(&args(1, 0), || 0), Err(EEXIST), "a taken one");
            expect(sys::wait(child), 0, "how it ended");
            expect(clone3(&args(3, 0), || 0), Err(EINVAL), "too many levels");
            expect(
                clone3(&args(1, CLONE_NEWPID), || 0),
                Err(EINVAL),
                "not the first",
            );
            let next = spawn(|| {});
            expect(next, 2, "the next number");
            expect(sys::wait(next), 0, "how it ended");
        },
        |_| {},
    );
}

/// The numbers that travel with messages, files and signals.
fn elsewhere() {
    let (here, there) = turns();
    let (inner, outer) = ucred::pair();
    let maker = own(Sys::getpid);
    isolated(|| {
        let outside = own(Sys::getpid);
        let parent = must(pidfd_open(outside), "parent pidfd");
        must(unshare(CLONE_NEWPID), "unshare");
        let first = spawn(|| {
            let mut info = [0u64; 10];
            info[0] = 8;
            let args = [parent as u64, 0xc050_ff0b, info.as_mut_ptr() as u64];
            expect(
                call(Sys::ioctl, args),
                Err(66),
                "pidfd outside the namespace",
            );
            expect(ucred::peer(&inner).pid, 0, "a peer outside");
            must(ucred::send(&inner, None), "send");
            let child = spawn(|| must(ucred::send(&inner, None), "send"));
            expect(sys::wait(child), 0, "how the sender ended");
            let claimed = |pid| {
                Some(Ucred {
                    pid,
                    uid: 0,
                    gid: 0,
                })
            };
            must(ucred::send(&inner, claimed(1)), "its own number");
            expect(ucred::send(&inner, claimed(99)), Err(ESRCH), "nobody's");
            expect(ucred::receive(&inner).pid, 0, "a sender outside");
            let file = fs::File::open("/proc/self/status").expect("a file");
            let fd = file.as_raw_fd() as u64;
            must(call(Sys::fcntl, [fd, F_SETOWN, 1]), "F_SETOWN");
            expect(call(Sys::fcntl, [fd, F_GETOWN]), Ok(1), "F_GETOWN");
            expect(call(Sys::fcntl, [fd, F_SETOWN, 99]), Err(ESRCH), "nobody's");
            expect(
                pidfd_open(outside).err(),
                Some(ESRCH),
                "a pidfd of one outside",
            );
            there.pass();
        });
        expect(ucred::peer(&outer).pid, maker, "who made the pair");
        expect(ucred::receive(&outer).pid, first, "the first one's number");
        let second = ucred::receive(&outer).pid;
        expect(second > first, true, "the number of one that ended");
        expect(ucred::receive(&outer).pid, first, "a claimed number");
        must(ucred::send(&outer, None), "send");
        here.take();
        let pidfd = must(pidfd_open(first), "pidfd_open");
        expect(
            get("self", &format!("fdinfo/{pidfd}")).contains(&format!("NSpid: {first} 1\n")),
            true,
            "the numbers of a pidfd",
        );
        here.give();
        expect(sys::wait(first), 0, "how the first one ended");
    });
}

/// `reboot` in a namespace ends it with a signal that says how.
fn reboots() {
    for (command, signal) in [(0x0123_4567u64, SIGHUP), (0x4321_fedc, 2)] {
        isolated(|| {
            must(unshare(CLONE_NEWPID), "unshare");
            let first = spawn(|| {
                let magic = [0xfee1_dead, 672_274_793, command, 0];
                let _ = call(Sys::reboot, magic);
                cases::fail("the namespace goes on");
            });
            expect(
                sys::wait(first),
                signal,
                "how a namespace that reboots ends",
            );
        });
    }
}

/// A pid namespace of a user namespace, and the procfs of that.
fn unprivileged() {
    isolated(|| {
        cases::identity::become_user(1000, 100, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        expect(
            unshare(CLONE_NEWPID),
            Err(EPERM),
            "one without a user namespace",
        );
        must(
            unshare(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS),
            "unshare",
        );
        map_to_root(1000, 100);
        let refused = mount("proc", PROC, "proc", 0);
        expect(refused, Err(EPERM), "the procfs of the host");
        let first = spawn(|| {
            must(mount("proc", PROC, "proc", 0), "its procfs");
            expect(
                fs::read_link(format!("{PROC}/self"))
                    .expect("a link")
                    .to_str(),
                Some("1"),
                "itself",
            );
        });
        expect(sys::wait(first), 0, "how the first one ended");
    });
}

fn last_pid() {
    pair(
        || {
            let path = "/proc/sys/kernel/ns_last_pid";
            let last = || must(fs::read_to_string(path), "ns_last_pid");
            assert_eq!(last().trim(), "1");
            for bad in ["-1", "4194305"] {
                assert_eq!(
                    fs::write(path, bad).unwrap_err().raw_os_error(),
                    Some(EINVAL)
                );
            }
            for (number, next) in [(41, 42), (0, 2)] {
                must(fs::write(path, number.to_string()), "set last pid");
                assert_eq!(last().trim(), number.to_string());
                let child = spawn(|| {});
                expect(child, next, "next free pid");
                expect(sys::wait(child), 0, "reap");
                assert_eq!(last().trim(), next.to_string());
            }
        },
        |_| {},
    );
}

fn main() {
    last_pid();
    must(fs::create_dir_all(PROC), "mkdir");
    numbers();
    files();
    spared();
    together();
    everybody();
    entering();
    chosen();
    elsewhere();
    reboots();
    unprivileged();
    let _ = fs::remove_dir(PROC);
}
