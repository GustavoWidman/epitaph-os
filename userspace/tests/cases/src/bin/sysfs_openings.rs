//! A change to a sysfs setting is visible from the start of the next
//! reading, even when the first reading takes several calls.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::FileExt;

use cases::identity::{expect, must};
use cases::namespaces::with_sys;

fn main() {
    with_sys(|| {
        let path = "/sys/class/net/lo/tx_queue_len";
        let old = must(fs::read(path), path);
        let new: &[u8] = if old.len() == 2 { b"1234\n" } else { b"7\n" };
        let mut file = must(File::open(path), path);
        let mut text = vec![0];
        must(file.read_exact(&mut text), "first byte");

        must(fs::write(path, new), "change queue length");
        let rest = file.read_to_end(&mut text);
        let mut fresh = [0; 32];
        let reread = file.read_at(&mut fresh, 0);
        must(fs::write(path, &old), "restore queue length");

        must(rest, "remaining bytes");
        expect(text, old, "queue length across reads");
        let len = must(reread, "pread at zero");
        expect(&fresh[..len], new, "queue length from the start");
    });
}
