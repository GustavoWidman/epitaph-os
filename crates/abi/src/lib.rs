//! The Linux user ABI as personalities.
//!
//! A [`Personality`] decodes a raw system call into a canonical [`Syscall`]
//! and translates flags whose encoding differs between architectures. The
//! kernel implements each call once, on canonical types.
//!
//! The syscall tables and [`Errno`] are generated from the Linux uapi headers
//! by `cargo xtask gen-abi`.

#![no_std]

mod consts;
mod generated;
mod personality;
mod syscall;

pub use self::consts::{
    AtFlags, CloneFlags, FcntlCmd, Ioctl, MapFlags, OpenFlags, ProtFlags, SigactionFlags, Signal,
    AT_FDCWD,
};
pub use self::generated::{Errno, Sysno};
pub use self::personality::{Personality, EM_AARCH64, EM_X86_64};
pub use self::syscall::{syscall_return, Syscall};
