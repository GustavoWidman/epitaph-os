//! The protocol between the kernel and a program that serves a filesystem
//! through `/dev/fuse`, version 7.45 and the older ones that servers still
//! ask for.
//!
//! Nothing here waits, takes a lock or touches the memory of a program. The
//! caller hands in the bytes that a server wrote, and gets back what they
//! say or the error they earn. A server is not trusted: whatever it writes,
//! nothing here panics or reads past the end.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod answer;
pub mod dirents;
pub mod init;
pub mod notify;
pub mod options;
pub mod proto;
pub mod queue;
pub mod request;
pub mod spans;

#[cfg(test)]
mod noise;

/// The longest name of a file that a server hears of or lists, if it takes
/// requests of more than one page.
pub const NAME_MAX: usize = 4095;
/// The longest name otherwise.
pub const NAME_LOW_MAX: usize = 1024;
/// The page that sizes in the protocol count in.
pub const PAGE_SIZE: usize = 4096;
/// What `statfs` reports as the type of the filesystem.
pub const MAGIC: i64 = 0x6573_5546;
/// `f_type` of the filesystem that controls connections.
pub const CONTROL_MAGIC: i64 = 0x6573_5543;

/// What stands for the owner of a lock, whose number in the kernel is an
/// address that no server may know: `owner` in 32 rounds of a cipher with a
/// `key` that is the connection's own.
pub fn scramble(key: [u32; 4], owner: u64) -> u64 {
    let (mut low, mut high) = (owner as u32, (owner >> 32) as u32);
    let mut sum = 0u32;
    let mix = |half: u32| ((half << 4) ^ (half >> 5)).wrapping_add(half);
    let part = |sum: u32, at: u32| sum.wrapping_add(key[at as usize & 3]);
    for _ in 0..32 {
        low = low.wrapping_add(mix(high) ^ part(sum, sum));
        sum = sum.wrapping_add(0x9e37_79b9);
        high = high.wrapping_add(mix(low) ^ part(sum, sum >> 11));
    }
    u64::from(low) | u64::from(high) << 32
}

#[cfg(test)]
mod tests {
    use super::scramble;

    /// The vectors of XTEA, with the words of the block in order.
    #[test]
    fn owners_are_scrambled() {
        let key = [0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f];
        let words = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
        assert_eq!(
            scramble(key, words(0x4142_4344, 0x4546_4748)),
            words(0x497d_f3d0, 0x7261_2cb5)
        );
        assert_ne!(scramble([0; 4], 1), scramble([1, 0, 0, 0], 1));
    }
}
