//! What a program does to run those of the other architecture. The calls are
//! described in [`abi::native::translation`].

pub use abi::native::translation::*;
use abi::{Pod, SigaltStack, Siginfo};

use super::{call::call, Result};

/// Has programs of the other architecture run under the program in the file
/// `fd` from their next `execve` on, or under none.
pub fn install(fd: Option<i32>) -> Result<()> {
    // SAFETY: the call takes no memory.
    unsafe { call(INSTALL, [fd.unwrap_or(-1) as u64, 0, 0, 0, 0, 0]) }?;
    Ok(())
}

/// Gives the calling thread its area, or takes it away for null.
///
/// # Safety
///
/// The area is there until the thread lets go of it or ends.
pub unsafe fn set_area(area: *const Area) -> Result<()> {
    // SAFETY: the caller's promise.
    unsafe { call(THREAD, [area as u64, 0, 0, 0, 0, 0]) }?;
    Ok(())
}

/// Makes the call that the program has `number` for. The error is
/// [`INTERRUPTED`] if [`signal`] is to say what the call returns.
///
/// # Safety
///
/// What the call does to the memory of the process is sound.
#[inline]
pub unsafe fn program_call(number: u64, args: [u64; 6]) -> Result<u64> {
    // SAFETY: the caller's promise.
    unsafe { call(PROGRAM | number, args) }
}

/// Takes the next signal of the program, whose stack pointer is `sp`, and
/// first the one in `raised`. Returns whether there is a handler to run, and
/// how.
pub fn signal(raised: Option<&Siginfo>, sp: u64) -> Result<(bool, Delivery)> {
    let mut delivery = Delivery::zeroed();
    let raised = raised.map_or(0, |info| &raw const *info as u64);
    let args = [&raw mut delivery as u64, raised, sp, 0, 0, 0];
    // SAFETY: the call reads a `Siginfo` and writes a `Delivery`.
    let has_handler = unsafe { call(SIGNAL, args) }? != 0;
    Ok((has_handler, delivery))
}

/// Puts back the signal mask and the alternate stack that the program had
/// before a handler, from which it returns to the stack pointer `sp`.
pub fn restore(mask: u64, altstack: &SigaltStack, sp: u64) -> Result<()> {
    let args = [mask, &raw const *altstack as u64, sp, 0, 0, 0];
    // SAFETY: the call reads a `SigaltStack`.
    unsafe { call(RESTORE, args) }?;
    Ok(())
}
