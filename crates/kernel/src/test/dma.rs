//! Memory that devices share with the kernel.

use super::{check, Test, TestResult};
use crate::{
    dma::Shared,
    mm::{frame, PAGE_SIZE},
};

pub(super) const TESTS: &[Test] = &[("shared_words", shared_words)];

/// Words of each size where they were put, in memory that is zero at first,
/// aligned to its length and given back in the end.
fn shared_words() -> TestResult {
    const LEN: usize = 3 * PAGE_SIZE;
    let free = || frame::stats().free_bytes;
    let before = free();
    {
        let memory = Shared::new(LEN)?;
        check(
            memory.address(0).is_multiple_of(4 * PAGE_SIZE as u64),
            "memory that is not aligned to its length",
        )?;
        check(
            memory.address(LEN) - memory.address(0) == LEN as u64,
            "addresses that are not in a row",
        )?;
        let mut bytes = [1; 24];
        memory.read(LEN - 24, &mut bytes);
        check(bytes == [0; 24], "memory that is not zero at first")?;
        memory.store(LEN - 24, 0x0102_0304_0506_0708u64);
        memory.store(LEN - 16, 0x090a_0b0cu32);
        memory.store(LEN - 12, 0x0d0eu16);
        memory.store(LEN - 10, 0x0fu8);
        memory.write(LEN - 8, &[1, 2, 3, 4, 5, 6, 7, 8]);
        memory.read(LEN - 24, &mut bytes);
        let want = [
            8, 7, 6, 5, 4, 3, 2, 1, 12, 11, 10, 9, 14, 13, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        check(bytes == want, "words in the wrong place")?;
        check(
            memory.load::<u64>(LEN - 8) == 0x0807_0605_0403_0201,
            "a word that does not read back",
        )?;
        memory.clear(LEN - 24..LEN);
        check(
            memory.load::<u64>(LEN - 24) == 0,
            "what was cleared is not zero",
        )?;
    }
    check(free() >= before, "memory that does not come back")
}
