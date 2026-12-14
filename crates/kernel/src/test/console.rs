use alloc::vec::Vec;

use super::{Test, TestResult};
use crate::{console, kprintln};

pub(super) const TESTS: &[Test] = &[("echo", echo)];

/// Reads one line from the console and echoes it back for xtask to match.
fn echo() -> TestResult {
    kprintln!("Epitaph ktest console ready");
    let mut line = Vec::new();
    loop {
        let mut buffer = [0u8; 16];
        let count = console::read(&mut buffer);
        for &byte in &buffer[..count] {
            if byte == b'\n' || byte == b'\r' {
                let text = core::str::from_utf8(&line).map_err(|_| "input is not UTF-8")?;
                kprintln!("Epitaph console echo: {text}");
                return Ok(());
            }
            line.push(byte);
        }
    }
}
