//! Programs that Landlock confines, under one kernel after another: to files on
//! a disk, in memory, of an overlay and in `/proc`, to ports, and to the
//! processes and sockets of their own domain.

use std::fs::{self, File, OpenOptions};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::process;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use cases::identity::{expect, must};
use cases::landlock::{
    add_beneath, errno, open_path, Rules, ABSTRACT_SOCKET, BIND_TCP, IOCTL_DEV, READ_DIR,
    READ_FILE, SIGNAL, TRUNCATE, WRITE_FILE,
};
use cases::pty;
use cases::raw::{call, Sys, EACCES, EPERM};

use crate::make;

const TIOCGWINSZ: u64 = 0x5413;
const PORT: u16 = 4711;

/// Allows `rights` at `path`.
fn allow(rules: &Rules, path: &str, rights: u64) {
    let place = open_path(path);
    let added = add_beneath(rules.0.as_raw_fd(), place.as_raw_fd(), rights);
    expect(added, Ok(0), path);
}

fn reads(path: &str) -> Result<(), i32> {
    errno(File::open(path)).map(drop)
}

fn writes(path: &str) -> Result<(), i32> {
    errno(OpenOptions::new().write(true).open(path)).map(drop)
}

/// Has files and directories at `place` with and without rules, some of which
/// have other names than when the rules were made, or none. It limits itself
/// further under the third kernel.
pub fn files(place: &str) -> impl FnMut() {
    let place = format!("{place}/confined");
    let at = move |name: &str| format!("{place}/{name}");
    for directory in ["before/inner", "other"] {
        make(&at(directory));
    }
    let files = ["before/file", "before/inner/file", "before/gone", "written"];
    for name in files
        .into_iter()
        .chain(["gone", "other/gone", "other/file"])
    {
        must(fs::write(at(name), "some text"), name);
    }
    let removed = ["removed", "other/removed"];
    for name in removed {
        make(&at(name));
    }
    let (master, terminal) = pty::master();
    let rules = Rules::new(
        READ_FILE | READ_DIR | WRITE_FILE | TRUNCATE | IOCTL_DEV,
        BIND_TCP,
        0,
    )
    .port(PORT, BIND_TCP);
    allow(&rules, &at("before"), READ_FILE | READ_DIR);
    allow(&rules, &at("written"), WRITE_FILE);
    allow(&rules, &at("gone"), READ_FILE);
    allow(&rules, &at("removed"), READ_DIR);
    allow(&rules, "/proc/sys/kernel", READ_FILE);
    allow(&rules, "/dev/pts", READ_FILE | WRITE_FILE);
    let open = |name: &str| must(File::open(at(name)), name);
    let nameless = ["gone", "before/gone", "other/gone"].map(open);
    for name in ["gone", "before/gone", "other/gone"] {
        must(fs::remove_file(at(name)), name);
    }
    let removed = removed.map(|name| {
        let directory = open(name);
        must(fs::remove_dir(at(name)), name);
        directory
    });
    must(fs::rename(at("before"), at("after")), "renaming");
    must(fs::hard_link(at("written"), at("other/written")), "a link");
    let nameless = nameless.map(|file| (format!("/proc/self/fd/{}", file.as_raw_fd()), file));
    let opens = || {
        let writer = OpenOptions::new().write(true).open(at("written"));
        must(writer, "a file that it may write to")
    };
    let unlimited = opens();

    rules.enforce();
    drop(rules);
    let writer = opens();
    // SAFETY: the descriptor is nobody else's.
    let terminal = unsafe { OwnedFd::from_raw_fd(must(pty::open(&terminal, 2), "the terminal")) };
    let mut round = 0;
    move || {
        round += 1;
        if round == 3 {
            let inner = Rules::files(READ_FILE);
            for path in [&at("after/inner"), "/proc", "/dev/pts", &nameless[0].0] {
                allow(&inner, path, READ_FILE);
            }
            inner.enforce();
        }
        let is_inner = round >= 3;
        let denied = Err(EACCES);
        let unless_inner = if is_inner { denied } else { Ok(()) };
        expect(reads(&at("after/file")), unless_inner, "a file in reach");
        expect(reads(&at("after/inner/file")), Ok(()), "one within both");
        expect(errno(fs::read_dir(at("after"))).map(drop), Ok(()), "a list");
        expect(writes(&at("after/file")), denied, "writing there");
        expect(reads(&at("other/file")), denied, "a file out of reach");
        expect(
            errno(fs::read_dir(at("other"))).map(drop),
            denied,
            "its list",
        );
        expect(writes(&at("written")), Ok(()), "one to write to");
        expect(writes(&at("other/written")), Ok(()), "its other name");
        expect(reads(&at("written")), denied, "reading that");
        let [own, of_directory, other] = nameless.each_ref().map(|(path, _)| reads(path));
        expect(own, Ok(()), "one without a name that has a rule");
        expect(of_directory, unless_inner, "one that was in a directory");
        expect(other, denied, "one that never was in reach");
        let lists = |directory: &File| {
            let path = format!("/proc/self/fd/{}", directory.as_raw_fd());
            errno(fs::read_dir(path)).map(drop)
        };
        let lists = removed.each_ref().map(lists);
        expect(lists, [Ok(()), denied], "directories without a name");
        expect(reads("/proc/sys/kernel/ostype"), Ok(()), "of the kernel");
        expect(
            reads("/proc/version"),
            denied,
            "of the kernel without a rule",
        );

        expect(errno(writer.set_len(1)), denied, "cutting an open file");
        let cut = errno(unlimited.set_len(9));
        expect(cut, Ok(()), "cutting one from before the limits");
        let mut size = [0u16; 4];
        let ask = |fd| pty::control(fd, TIOCGWINSZ, size.as_mut_ptr() as u64).map(drop);
        let sizes = [terminal.as_raw_fd(), master].map(ask);
        expect(sizes, [denied, Ok(())], "the size of a terminal");

        let bind = |port| errno(TcpListener::bind(("0.0.0.0", port))).map(drop);
        expect(bind(PORT), Ok(()), "a port");
        expect(bind(PORT + 1), denied, "a port without a rule");
    }
}

/// A thread that only reaches processes and sockets of its own domain, one
/// within that which reaches less, and one that no rule confines.
pub fn scoped() -> impl FnMut() {
    let outer = Listener::new("outer");
    let (ask, asked) = mpsc::channel();
    let (answer, answered) = mpsc::channel();
    thread::spawn(move || confined(&asked, &answer));
    move || {
        must(ask.send(()), "a question");
        must(answered.recv(), "an answer");
        expect(connects("within"), Ok(()), "from outside");
        expect(connects("further within"), Ok(()), "from outside");
        expect(outer.accept(), 0, "who came out of a domain");
    }
}

fn confined(asked: &Receiver<()>, answer: &Sender<()>) {
    let limits = Rules::new(0, 0, SIGNAL | ABSTRACT_SOCKET);
    limits.enforce();
    let own = Listener::new("within");
    let (ask, asked_within) = mpsc::channel();
    let (answer_within, answered) = mpsc::channel();
    let within = thread::spawn(move || {
        limits.enforce();
        // No kernel leaves a ruleset that is still open.
        drop(limits);
        let own = Listener::new("further within");
        while asked_within.recv().is_ok() {
            expect(connects("within"), Err(EPERM), "to the domain around");
            expect(connects("outer"), Err(EPERM), "out of two domains");
            expect(connects("further within"), Ok(()), "to its own");
            expect(own.accept() > 0, true, "nobody came");
            must(answer_within.send(()), "an answer");
        }
    });
    while asked.recv().is_ok() {
        must(ask.send(()), "a question");
        must(answered.recv(), "an answer");
        expect(connects("outer"), Err(EPERM), "out of a domain");
        expect(connects("within"), Ok(()), "to its own");
        expect(connects("further within"), Ok(()), "to one within");
        expect(own.accept() > 0, true, "nobody came");
        let signal = |pid: u64| call(Sys::kill, [pid, 0]).map(drop);
        expect(signal(1), Err(EPERM), "a signal for the parent");
        must(answer.send(()), "an answer");
    }
    drop(ask);
    let _ = within.join();
}

/// A socket whose name no file has.
struct Listener(UnixListener);

impl Listener {
    fn new(name: &str) -> Self {
        let listener = must(UnixListener::bind_addr(&address(name)), name);
        must(listener.set_nonblocking(true), name);
        Self(listener)
    }

    /// Lets go of all who connected, and says how many those were.
    fn accept(&self) -> usize {
        std::iter::from_fn(|| self.0.accept().ok()).count()
    }
}

fn address(name: &str) -> SocketAddr {
    let name = format!("{} {name}", process::id());
    must(SocketAddr::from_abstract_name(name), "a name")
}

fn connects(name: &str) -> Result<(), i32> {
    errno(UnixStream::connect_addr(&address(name))).map(drop)
}
