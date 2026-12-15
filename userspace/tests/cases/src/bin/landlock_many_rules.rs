//! Landlock: a ruleset takes a rule on files beside one for every port.

use std::os::fd::AsRawFd;

use cases::identity::expect;
use cases::landlock::{add_port, limited, read, tree, Rules, BIND_TCP, READ_FILE};
use cases::raw::EACCES;

fn main() {
    tree(&["seen", "unseen"]);
    limited("a rule for every port", || {
        let rules = Rules::new(READ_FILE, BIND_TCP, 0);
        for port in 0..=u16::MAX {
            let added = add_port(rules.0.as_raw_fd(), port.into(), BIND_TCP);
            expect(added, Ok(0), "a rule for a port");
        }
        rules.beneath("seen", READ_FILE).enforce();
        expect(read("seen"), Ok(9), "a file with a rule");
        expect(read("unseen"), Err(EACCES), "a file without");
    });
}
