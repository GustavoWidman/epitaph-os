//! What the text of a file counts for while it waits to be read.

use alloc::{vec, vec::Vec};

use cred::Cred;

use super::{check, Test, TestResult};
use crate::{fs::text::Text, mm::PAGE_SIZE, process::TEXT_BYTES};

pub(super) const TESTS: &[Test] = &[("counts_whole_blocks", counts_whole_blocks)];

/// A text counts for the block that the heap gave for it, of a power of two
/// pages, and for nothing once it was read or its opening is gone.
fn counts_whole_blocks() -> TestResult {
    const USER: u32 = 4321;
    let user = Cred {
        uid: USER,
        ..Cred::root()
    };
    let write = || {
        let mut text = Vec::with_capacity(5 * PAGE_SIZE);
        text.resize(2 * PAGE_SIZE, b'x');
        Ok(text)
    };
    let held = || TEXT_BYTES.of(USER);
    let text = Text::new(&user);
    check(
        text.read_at(0, &mut [0], write) == Ok(1),
        "a byte was not read",
    )?;
    check(
        held() == 8 * PAGE_SIZE as u64,
        "a text did not count for its block",
    )?;
    let mut rest = vec![0; 2 * PAGE_SIZE];
    check(
        text.read_at(1, &mut rest, write) == Ok(2 * PAGE_SIZE - 1),
        "the rest was not read",
    )?;
    check(held() == 0, "a text that was read still counts")?;
    check(
        text.read_at(0, &mut [0], write) == Ok(1),
        "a byte was not read again",
    )?;
    drop(text);
    check(held() == 0, "a text that is gone still counts")
}
