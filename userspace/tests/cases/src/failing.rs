//! Requests for memory that fail on purpose: `/proc/thread-self/fail-nth`,
//! which Linux has with `CONFIG_FAULT_INJECTION` and Epitaph with
//! `cargo xtask test --faults`.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;

use super::{fail, skip};

/// More requests than any call here makes.
const MOST: u32 = 4000;

/// What says which request of the calling thread is to fail.
pub struct Countdown(File);

impl Countdown {
    /// Ends the test as skipped if the kernel has none.
    pub fn open() -> Countdown {
        let path = "/proc/thread-self/fail-nth";
        match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) => Countdown(file),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                skip("no request for memory fails on purpose here")
            }
            Err(err) => fail(format!("{path}: {err}")),
        }
    }

    /// Writes `text`, which is what the kernel takes at any offset.
    pub fn put(&self, text: &str) -> Result<(), i32> {
        let written = self.0.write_at(text.as_bytes(), 0);
        written
            .map(drop)
            .map_err(|err| err.raw_os_error().unwrap_or(0))
    }

    /// Has the request number `nth` from here fail.
    pub fn set(&self, nth: u32) {
        // No allocation of the test's own comes between this and the call.
        self.put(&nth.to_string())
            .unwrap_or_else(|errno| fail(format!("{nth} to fail-nth failed with {errno}")));
    }

    /// How many requests are left until one fails; 0 if it did.
    pub fn left(&self) -> u32 {
        let mut text = [0; 16];
        let read = self.0.read_at(&mut text, 0);
        let read = read.unwrap_or_else(|err| fail(format!("a read of fail-nth: {err}")));
        std::str::from_utf8(&text[..read])
            .ok()
            .and_then(|text| text.strip_suffix('\n')?.parse().ok())
            .unwrap_or_else(|| fail(format!("fail-nth reads {:?}", &text[..read])))
    }

    /// What `call` returns when its request number `nth` fails, and whether
    /// it made that many.
    pub fn failing<T>(&self, nth: u32, call: impl FnOnce() -> T) -> (T, bool) {
        self.set(nth);
        let result = call();
        let failed = self.left() == 0;
        self.set(0);
        (result, failed)
    }

    /// Runs `call` with its first request failing, then with its second, and
    /// so on until none of its requests does, and has `check` look at each
    /// result. Returns how many times one failed.
    pub fn each<T>(&self, mut call: impl FnMut() -> T, mut check: impl FnMut(T)) -> u32 {
        for nth in 1..MOST {
            let (result, failed) = self.failing(nth, &mut call);
            check(result);
            if !failed {
                return nth - 1;
            }
        }
        fail(format!("a call makes more than {MOST} requests"))
    }
}
