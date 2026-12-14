//! The Linux user ABI as personalities.
//!
//! A [`Personality`] decodes a raw system call into a canonical [`Syscall`],
//! translates flags whose encoding differs between architectures, and encodes
//! the structures a handler writes back. The kernel implements each call once,
//! on canonical types.
//!
//! The syscall tables and [`Errno`] are generated from the Linux uapi headers
//! by `cargo xtask gen-abi`. The tests check every other value and layout
//! against the same headers for both architectures.

#![no_std]

pub mod aarch64;
mod consts;
mod generated;
mod personality;
mod pod;
mod syscall;
mod types;
pub mod x86_64;

pub use self::consts::{
    AtFlags, AuxType, CloneFlags, ControlChar, ControlFlags, FcntlCmd, FlushQueue, InputFlags,
    Ioctl, LocalFlags, MapFlags, OpenFlags, OutputFlags, ProtFlags, SigactionFlags, Signal,
    AT_FDCWD,
};
pub use self::generated::{Errno, Sysno};
pub use self::personality::{Personality, EM_AARCH64, EM_X86_64};
pub use self::pod::Pod;
pub use self::syscall::{syscall_return, Syscall};
pub use self::types::{
    CloneArgs, Dirent64, EpollEvent, Iovec, KernelSigaction, Pollfd, Rlimit, Rusage, SigaltStack,
    Siginfo, Stat, Statfs, Statx, StatxTimestamp, Sysinfo, Termios, Timespec, Timeval, Utsname,
    Winsize,
};
