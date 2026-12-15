//! Landlock: the terminal that `TIOCGPTPEER` opens is held to the limits of
//! the caller, as the one opened by its name is.

use cases::identity::{expect, must};
use cases::landlock::{add_beneath, limited, open_path, Rules, IOCTL_DEV, READ_FILE, WRITE_FILE};
use cases::pty::{self, close, control, termios, Termios, O_NOCTTY, O_RDWR, TCGETS, TIOCGPTPEER};
use cases::raw::EACCES;
use std::os::fd::AsRawFd;

const BOTH: u64 = READ_FILE | WRITE_FILE;

fn main() {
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
