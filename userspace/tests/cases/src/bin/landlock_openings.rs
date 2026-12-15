//! Landlock: a message queue and the terminal of a master are files, which a
//! program whose limits cover files opens only where a rule allows it, though
//! it names no path.

use std::fs;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::landlock::{
    add_beneath, limited, open_path, Rules, EVERY, IOCTL_DEV, READ_FILE, WRITE_FILE,
};
use cases::namespaces::{mount, umount};
use cases::pty::{self, close, control, termios, Termios, O_NOCTTY, O_RDWR, TCGETS, TIOCGPTPEER};
use cases::raw::{at, call, text, Sys, EACCES, EBADFD};

const O_RDONLY: u64 = 0;
const O_CREAT: u64 = 0o100;
const QUEUES: &str = "/tmp/landlock_queues";
const KEPT: &str = "landlock-kept";
const MADE: &str = "landlock-made";
const BOTH: u64 = READ_FILE | WRITE_FILE;

fn queue(name: &str, flags: u64) -> Result<i32, i32> {
    call(Sys::mq_open, [at(&text(name)), flags, 0o600, 0]).map(|fd| fd as i32)
}

fn unlink(name: &str) -> Result<u64, i32> {
    call(Sys::mq_unlink, [at(&text(name))])
}

/// Without a rule no queue opens, whatever it is reached by.
fn refused() {
    let kept = must(queue(KEPT, O_RDWR), "a queue from before");
    let rules = Rules::files(EVERY);
    let ruleset = rules.0.as_raw_fd();
    expect(
        add_beneath(ruleset, kept, EVERY),
        Err(EBADFD),
        "a rule on a queue",
    );
    rules.enforce();
    expect(queue(KEPT, O_RDWR), Err(EACCES), "open to read and write");
    expect(queue(KEPT, O_RDONLY), Err(EACCES), "open to read");
    expect(queue(MADE, O_RDWR | O_CREAT), Err(EACCES), "make a queue");
    let again = format!("/proc/self/fd/{kept}");
    expect(pty::open(&again, O_RDONLY), Err(EACCES), "open it again");
    expect(unlink(KEPT), Ok(0), "remove a queue");
}

/// The queues have one directory, wherever it is mounted.
fn allowed() {
    let rules = Rules::files(EVERY);
    let queues = open_path(QUEUES);
    let added = add_beneath(rules.0.as_raw_fd(), queues.as_raw_fd(), EVERY);
    expect(added, Ok(0), "a rule on the queues");
    rules.enforce();
    close(must(queue(KEPT, O_RDWR), "open a queue by its name"));
    let path = format!("{QUEUES}/{KEPT}");
    close(must(pty::open(&path, O_RDWR), "open a queue by its path"));
}

fn queues() {
    let _ = (unlink(KEPT), unlink(MADE));
    close(must(queue(KEPT, O_RDWR | O_CREAT), "a queue"));
    must(fs::create_dir_all(QUEUES).map_err(|_| 0), QUEUES);
    must(mount("mqueue", QUEUES, "mqueue", 0), "mount the queues");
    limited("queues with a rule", allowed);
    must(umount(QUEUES, 0), "unmount the queues");
    limited("queues without a rule", refused);
}

/// The terminal that `TIOCGPTPEER` opens is held to the limits of the caller,
/// as the one opened by its name is.
fn terminals() {
    let (master, name) = pty::master();
    let peer = || control(master, TIOCGPTPEER, O_RDWR | O_NOCTTY).map(|fd| fd as i32);
    limited("a rule on the terminals", || {
        let rules = Rules::files(BOTH);
        let terminals = open_path("/dev/pts");
        let added = add_beneath(rules.0.as_raw_fd(), terminals.as_raw_fd(), BOTH);
        expect(added, Ok(0), "a rule on the terminals");
        rules.enforce();
        close(must(peer(), "the terminal"));
    });
    limited("no rule", || {
        Rules::files(BOTH).enforce();
        let by_name = pty::open(&name, O_RDWR | O_NOCTTY);
        expect(by_name, Err(EACCES), "the terminal by its name");
        expect(peer().err(), Some(EACCES), "the terminal of the master");
    });
    limited("requests to devices", || {
        Rules::files(IOCTL_DEV).enforce();
        termios(master);
        let peer = must(peer(), "the terminal of the master");
        let mut room = Termios::default();
        let asked = control(peer, TCGETS, &raw mut room as u64);
        expect(asked, Err(EACCES), "a request to that terminal");
    });
}

fn main() {
    queues();
    terminals();
}
