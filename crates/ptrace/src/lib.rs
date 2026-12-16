//! The parts of process tracing that need no kernel: how a stop reads in a
//! wait status and a `siginfo_t`, what a system call stop says about the
//! call, the register sets a debugger asks for, and which hardware
//! breakpoints a program may set on itself.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod aarch64;
mod restart;
mod stop;
mod syscall;
pub mod x86_64;
pub mod xsave;

pub use self::restart::RestartCode;
pub use self::stop::{event_of_clone, CallSide, Stop};
pub use self::syscall::{Call, CallInfo, Outcome};
