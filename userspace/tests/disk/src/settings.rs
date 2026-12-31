//! Values under `/proc/sys` that go on under the next kernel.

use std::fs;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::EBUSY;
#[cfg(target_arch = "x86_64")]
use cases::raw::{call, Sys};

use crate::next::{self, with_proc};

/// One of each sort: a number, several, a name with a space, one in a file whose
/// writes go on where the last ended, a limit of the user namespace, one of the
/// network, and one that takes another to zero.
const VALUES: [(&str, &str); 7] = [
    ("fs/pipe-max-size", "524288"),
    ("kernel/core_pattern", "/tmp/core of %e"),
    ("kernel/modprobe", "/bin/another"),
    ("kernel/sem", "250\t32000\t100\t200"),
    ("net/ipv4/tcp_keepalive_time", "100"),
    ("user/max_net_namespaces", "77"),
    ("vm/dirty_bytes", "8388608"),
];

/// 0 once somebody called `reboot` with [`CAD_OFF`], as systemd does: then
/// Ctrl+Alt+Delete is for the first process and does not reset the machine.
const CTRL_ALT_DEL: &str = "kernel/ctrl-alt-del";
const CAD_OFF: u64 = 0;

/// Seconds that run down, more than any test takes.
const WATCHDOG: &str = "kernel/epitaph_watchdog";
const LONG: u64 = 100_000;

/// The build with the feature `handover` does not say that it knows this one.
const UNKNOWN: &str = "net/ipv4/tcp_rfc1337";

fn read(path: &str) -> String {
    let text = must(fs::read_to_string(format!("/proc/sys/{path}")), path);
    text.trim_end().to_string()
}

fn write(path: &str, value: &str) {
    must(fs::write(format!("/proc/sys/{path}"), value), path);
}

pub fn change() {
    with_proc(|| {
        for (path, value) in VALUES {
            expect(read(path) != value, true, "a value of the test's own");
            write(path, value);
        }
        write(WATCHDOG, &LONG.to_string());
        expect(read(CTRL_ALT_DEL), "1".to_string(), CTRL_ALT_DEL);
        must(next::ask(CAD_OFF), "leaving Ctrl+Alt+Delete to a program");
    });
}

pub fn check() {
    with_proc(|| {
        for (path, value) in VALUES {
            expect(read(path), value.to_string(), path);
        }
        expect(read("vm/dirty_ratio"), "0".to_string(), "vm/dirty_ratio");
        expect(read(CTRL_ALT_DEL), "0".to_string(), CTRL_ALT_DEL);
        let left = must(read(WATCHDOG).parse::<u64>(), WATCHDOG);
        if !(LONG / 2..=LONG).contains(&left) {
            fail(format!("the watchdog has {left} s"));
        }
    });
    #[cfg(target_arch = "x86_64")]
    finds_timer_running();
}

/// The timer of the machine's chipset ran while no kernel looked at the watchdog,
/// and this one took it over.
#[cfg(target_arch = "x86_64")]
fn finds_timer_running() {
    const READ_ALL: u64 = 3;
    let mut log = vec![0; 1 << 20];
    let args = [READ_ALL, log.as_mut_ptr() as u64, log.len() as u64];
    let len = must(call(Sys::syslog, args), "reading the log");
    let log = String::from_utf8_lossy(&log[..len as usize]);
    let mut found = log
        .lines()
        .filter(|line| line.contains(" as a hardware watchdog"));
    let last = found.next_back().unwrap_or_default();
    expect(last.ends_with(", and it runs"), true, last);
}

/// A changed setting that the next kernel does not know stands in the way.
pub fn refuse() {
    with_proc(|| write(UNKNOWN, "1"));
    expect(next::reboot(), Err(EBUSY), "leaving an unknown setting");
    with_proc(|| write(UNKNOWN, "0"));
}
