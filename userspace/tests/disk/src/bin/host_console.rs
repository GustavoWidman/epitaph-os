//! The virtio console `/dev/hvc0`, whose other end xtask has and does with
//! what this asks for on the serial port: it sends back all it gets, pastes a
//! long text, goes away, and comes back.

use std::ffi::c_int;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::namespaces::mount;
use cases::pty::{self, O_NOCTTY, O_RDWR, POLLIN};

const PATH: &str = "/dev/hvc0";
/// Longer than the terminal and the device's queues together.
const PASTE: usize = 64 << 10;
/// What the host has room for at once: QEMU drops what it has none for.
const PIECE: usize = 4 << 10;

/// The byte at `position` of what goes either way.
fn pattern(position: usize) -> u8 {
    (position ^ position >> 8 ^ position >> 16) as u8
}

fn bytes(start: usize, count: usize) -> Vec<u8> {
    (start..start + count).map(pattern).collect()
}

/// Has the host do `step`.
fn ask(step: &str) {
    let line = format!("\nhost-console {step}\n");
    must(fs::write("/dev/console", line), "/dev/console");
}

fn write_all(console: c_int, mut data: &[u8]) {
    while !data.is_empty() {
        let count = must(pty::write(console, data), "write");
        data = &data[count..];
    }
}

/// Expects the `count` bytes of the pattern from `start` on.
fn expect_back(console: c_int, start: usize, count: usize, what: &str) {
    let got = pty::read_exactly(console, count);
    expect(got.len(), count, what);
    let wrong = (start..).zip(&got).find(|&(at, &byte)| byte != pattern(at));
    expect(wrong, None, what);
}

fn connect(console: c_int) {
    ask("connect");
    pty::expect_data(console, b"ready", "the greeting of the host");
}

/// How often this thread has slept.
fn sleeps() -> u64 {
    let status = must(fs::read_to_string("/proc/thread-self/status"), "status");
    let mut lines = status.lines();
    let count = lines.find_map(|line| line.strip_prefix("voluntary_ctxt_switches:"));
    must(count.unwrap_or_default().trim().parse(), "context switches")
}

fn main() {
    let node = must(fs::metadata(PATH), PATH);
    expect(node.rdev(), 229 << 8, "the number of the node");
    if !Path::new("/sys/class").exists() {
        must(mount("none", "/sys", "sysfs", 0), "mounting /sys");
    }
    let number = must(fs::read_to_string("/sys/class/tty/hvc0/dev"), "dev");
    expect(number.as_str(), "229:0\n", "the number in /sys");

    let console = must(pty::open(PATH, O_RDWR | O_NOCTTY), PATH);
    expect(
        pty::size(console),
        (0, 0),
        "a size that the host does not tell",
    );
    pty::set_size(console, 40, 100);
    expect(pty::size(console), (40, 100), "the size that was set");
    pty::make_raw(console);
    connect(console);

    // All of it is on its way before anyone reads.
    ask("paste");
    thread::sleep(Duration::from_millis(300));
    expect_back(console, 0, PASTE, "a paste");
    for start in (0..PASTE).step_by(PIECE) {
        write_all(console, &bytes(start, PIECE));
        expect_back(console, start, PIECE, "what was sent there and back");
    }
    expect(pty::poll(console, 100) & POLLIN, 0, "after the paste");

    ask("leave");
    thread::sleep(Duration::from_millis(500));
    let before = sleeps();
    expect(pty::poll(console, 0) & POLLIN, 0, "a host that is gone");
    thread::sleep(Duration::from_secs(1));
    expect(pty::poll(console, 0) & POLLIN, 0, "a second later");
    let slept = sleeps() - before;
    expect(slept < 10, true, "a thread sleeps on");
    let start = Instant::now();
    write_all(console, &bytes(0, PASTE));
    // Linux writes until the host has the bytes. Epitaph may return with four
    // pages queued, which a host that comes back would get.
    must(pty::drain(console), "tcdrain");
    let is_soon = start.elapsed() < Duration::from_secs(5);
    expect(is_soon, true, "output for nobody");
    connect(console);
    write_all(console, b"again");
    pty::expect_data(console, b"again", "a host that is back");
}
