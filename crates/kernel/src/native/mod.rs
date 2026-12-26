//! The calls of Epitaph's own, for programs that are made for them.

pub mod pool;
pub mod queue;
pub mod served;

use abi::{
    native::{translation, ATTACH, DESCRIPTOR, QUEUE, TURN},
    Errno,
};

/// The revision of these calls that this kernel has.
pub const REVISION: u16 = abi::native::REVISION as u16;

pub fn call(number: u64, args: [u64; 6]) -> Result<u64, Errno> {
    let [a0, a1, a2, a3, a4, a5] = args;
    match number {
        QUEUE => queue::make(a0, a1),
        ATTACH => queue::attach(a0 as i32, a1 as i32, a2 as u32),
        TURN => queue::turn(a0 as i32, (a1, a2), (a3, a4), a5 as i64),
        DESCRIPTOR => queue::descriptor(a0 as i32, a1 as u32),
        translation::INSTALL => crate::syscall::translation::install(a0 as i32),
        _ => Err(Errno::ENOSYS),
    }
}
