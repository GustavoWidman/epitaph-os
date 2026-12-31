// Each test is a crate of its own, and none uses all of this.
#![allow(dead_code, unused_imports)]

mod noise;

use nfsd::address::Address;
pub use noise::Noise;

pub const SECOND: u64 = 1_000_000_000;

pub fn address(last: u8) -> Address {
    Address::v4([192, 0, 2, last])
}
