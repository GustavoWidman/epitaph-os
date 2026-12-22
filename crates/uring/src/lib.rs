//! The arithmetic and the rules of the rings that programs share with the
//! kernel to do I/O without waiting for it. Nothing here touches the memory
//! of a ring: the caller reads an index or an entry out of it once, and this
//! crate says what it means and where the next one goes, whatever a program
//! wrote there.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod aio;
pub mod buffers;
pub mod cancel;
pub mod entry;
pub mod jobs;
pub mod restrict;
pub mod setup;
pub mod slots;
pub mod stock;

use abi::Errno;

/// Checks the I/O priority a request asks for, which changes nothing about
/// it. `may_hurry` is whether the caller may ask for the real-time class.
pub fn check_priority(priority: u16, may_hurry: impl FnOnce() -> bool) -> Result<(), Errno> {
    const NONE: u16 = 0;
    const REALTIME: u16 = 1;
    const BEST_EFFORT: u16 = 2;
    const IDLE: u16 = 3;
    let level = priority & 7;
    match priority >> 13 {
        NONE if level == 0 => Ok(()),
        REALTIME if !may_hurry() => Err(Errno::EPERM),
        REALTIME | BEST_EFFORT | IDLE => Ok(()),
        _ => Err(Errno::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorities() {
        let check = |priority| check_priority(priority, || false);
        assert_eq!(check(0), Ok(()));
        assert_eq!(check(3), Err(Errno::EINVAL));
        assert_eq!(check(1 << 13), Err(Errno::EPERM));
        assert_eq!(check_priority(1 << 13, || true), Ok(()));
        assert_eq!(check(2 << 13 | 7), Ok(()));
        assert_eq!(check(3 << 13), Ok(()));
        assert_eq!(check(4 << 13), Err(Errno::EINVAL));
    }
}
