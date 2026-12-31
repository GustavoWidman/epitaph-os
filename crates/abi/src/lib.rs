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
pub mod aio;
mod consts;
pub mod coredump;
mod crossing;
pub mod device_mapper;
pub mod futex;
mod generated;
pub mod ipc;
pub mod kvm;
pub mod loop_device;
pub mod native;
pub mod nvme;
mod personality;
mod pod;
pub mod ptrace;
pub mod rseq;
pub mod rtc;
pub mod sched;
pub mod seccomp;
pub mod sg;
mod syscall;
pub mod timex;
mod types;
pub mod uring;
pub mod x86_64;

pub use self::consts::{
    resolve, rw, socket, AtFlags, AuxType, CloneFlags, ControlChar, ControlFlags, EpollCtl,
    EpollFlags, EventFlags, FallocFlags, FanFlags, FanInfo, FanMarkFlags, FanMask, FcntlCmd,
    FlockOp, Flow, FlushQueue, InputFlags, Ioctl, LandlockCreate, LandlockFs, LandlockNet,
    LandlockRestrict, LandlockRule, LandlockScope, LocalFlags, LockType, Madvise, MapFlags,
    MemfdFlags, OpenFlags, OutputFlags, PacketStatus, ProtFlags, Seals, SigactionFlags, Signal,
    SocketOption, WatchFlags, WatchMask, AT_FDCWD,
};
pub use self::crossing::NO_ADDRESS;
pub use self::generated::{Errno, Sysno};
pub use self::personality::{i386_number, Personality, EM_AARCH64, EM_X86_64};
pub use self::pod::Pod;
pub use self::syscall::{syscall_return, Syscall};
pub use self::types::{
    BlkpgArg, BlkpgPartition, Cachestat, CachestatRange, CloneArgs, Cmsghdr, Dirent64, EpollEvent,
    FanotifyEventMetadata, FanotifyInfoFid, FanotifyInfoHeader, FanotifyInfoPidfd, FileHandle,
    Flock, InotifyEvent, Iovec, Itimerspec, KernelSigaction, LandlockNetPortAttr,
    LandlockPathBeneathAttr, LandlockRulesetAttr, Mmsghdr, MqAttr, Msghdr, NsIdReq, OpenHow,
    PidfdInfo, Pollfd, ProcmapQuery, Rlimit, Rusage, SigaltStack, Sigevent, Siginfo,
    SignalfdSiginfo, SockaddrUn, Stat, Statfs, Statx, StatxTimestamp, Sysinfo, Taskstats, Termio,
    Termios, Termios2, Timespec, Timeval, Ucred, Utsname, Winsize, XattrArgs,
};
