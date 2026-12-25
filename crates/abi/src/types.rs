//! Structures both personalities lay out the same way, and the canonical forms
//! of those they do not.
//!
//! Field names follow the C headers. User pointers are `u64`.

use core::mem::size_of;

use crate::pod::{offsets, pod};
use crate::{aarch64, x86_64, Personality, Pod};

pod! {
    /// A BLKPG command and the address of its partition.
    pub struct BlkpgArg {
        pub op: i32,
        pub flags: i32,
        pub datalen: i32,
        pub pad: u32,
        pub data: u64,
    }
    size = 24;
}

pod! {
    /// A partition extent in bytes. The two names are unused on Linux.
    pub struct BlkpgPartition {
        pub start: i64,
        pub length: i64,
        pub pno: i32,
        pub devname: [u8;64],
        pub volname: [u8;64],
        pub pad: u32,
    }
    size = 152;
}

pod! {
    /// `struct __kernel_timespec`.
    #[derive(PartialOrd, Ord)]
    pub struct Timespec {
        pub tv_sec: i64,
        pub tv_nsec: i64,
    }
    size = 16;
}

pod! {
    /// `struct __kernel_old_timeval`.
    pub struct Timeval {
        pub tv_sec: i64,
        pub tv_usec: i64,
    }
    size = 16;
}

pod! {
    /// `struct statx_timestamp`.
    pub struct StatxTimestamp {
        pub tv_sec: i64,
        pub tv_nsec: u32,
        pub __reserved: i32,
    }
    size = 16;
}

pod! {
    /// `struct statx`.
    pub struct Statx {
        pub stx_mask: u32,
        pub stx_blksize: u32,
        pub stx_attributes: u64,
        pub stx_nlink: u32,
        pub stx_uid: u32,
        pub stx_gid: u32,
        pub stx_mode: u16,
        pub __spare0: [u16; 1],
        pub stx_ino: u64,
        pub stx_size: u64,
        pub stx_blocks: u64,
        pub stx_attributes_mask: u64,
        pub stx_atime: StatxTimestamp,
        pub stx_btime: StatxTimestamp,
        pub stx_ctime: StatxTimestamp,
        pub stx_mtime: StatxTimestamp,
        pub stx_rdev_major: u32,
        pub stx_rdev_minor: u32,
        pub stx_dev_major: u32,
        pub stx_dev_minor: u32,
        pub stx_mnt_id: u64,
        pub stx_dio_mem_align: u32,
        pub stx_dio_offset_align: u32,
        pub stx_subvol: u64,
        pub stx_atomic_write_unit_min: u32,
        pub stx_atomic_write_unit_max: u32,
        pub stx_atomic_write_segments_max: u32,
        pub stx_dio_read_offset_align: u32,
        pub stx_atomic_write_unit_max_opt: u32,
        pub __spare2: [u32; 1],
        pub __spare3: [u64; 8],
    }
    size = 256;
}
offsets!(Statx {
    stx_atime: 0x40,
    stx_rdev_major: 0x80,
    stx_mnt_id: 0x90
});

pod! {
    /// `struct new_utsname`, the `uname` result.
    pub struct Utsname {
        pub sysname: [u8; 65],
        pub nodename: [u8; 65],
        pub release: [u8; 65],
        pub version: [u8; 65],
        pub machine: [u8; 65],
        pub domainname: [u8; 65],
    }
    size = 390;
}

pod! {
    /// `struct landlock_ruleset_attr`.
    #[derive(Default)]
    pub struct LandlockRulesetAttr {
        pub handled_access_fs: u64,
        pub handled_access_net: u64,
        pub scoped: u64,
        /// Accesses of each kind whose denial is not to be logged.
        pub quiet_access_fs: u64,
        pub quiet_access_net: u64,
        pub quiet_scoped: u64,
    }
    size = 48;
}

pod! {
    /// `struct landlock_path_beneath_attr`.
    #[repr(packed)]
    pub struct LandlockPathBeneathAttr {
        pub allowed_access: u64,
        pub parent_fd: i32,
    }
    size = 12;
}

pod! {
    /// `struct landlock_net_port_attr`.
    pub struct LandlockNetPortAttr {
        pub allowed_access: u64,
        pub port: u64,
    }
    size = 16;
}

pod! {
    /// The fixed head of a `struct linux_dirent64` record. The NUL-terminated
    /// name follows at [`Dirent64::NAME_OFFSET`], and `d_reclen` covers the
    /// head, the name, and padding to 8 bytes.
    #[repr(packed)]
    pub struct Dirent64 {
        pub d_ino: u64,
        pub d_off: i64,
        pub d_reclen: u16,
        pub d_type: u8,
    }
    size = 19;
}

impl Dirent64 {
    pub const NAME_OFFSET: usize = size_of::<Dirent64>();

    /// The record length for a name of `name_len` bytes, not counting its NUL.
    pub const fn record_len(name_len: usize) -> usize {
        (Self::NAME_OFFSET + name_len + 1).next_multiple_of(8)
    }

    /// Turns `records` into those of `getdents`, `struct linux_dirent`: the
    /// name begins where `d_type` was, and the type is the last byte of the
    /// record. Each stays as long as it was.
    pub fn make_old(mut records: &mut [u8]) {
        const LENGTH: usize = core::mem::offset_of!(Dirent64, d_reclen);
        const TYPE: usize = core::mem::offset_of!(Dirent64, d_type);
        while let Some(length) = records.get(LENGTH..TYPE) {
            let length = usize::from(u16::from_ne_bytes([length[0], length[1]]));
            let Some((record, rest)) = records.split_at_mut_checked(length) else {
                return;
            };
            let Some(name_on) = record.get_mut(TYPE..) else {
                return;
            };
            name_on.rotate_left(1);
            records = rest;
        }
    }
}

pod! {
    /// `struct iovec`.
    pub struct Iovec {
        pub iov_base: u64,
        pub iov_len: u64,
    }
    size = 16;
}

pod! {
    /// `struct open_how`, the argument of `openat2`.
    pub struct OpenHow {
        pub flags: u64,
        pub mode: u64,
        pub resolve: u64,
    }
    size = 24;
}

pod! {
    /// `struct xattr_args`, the argument of `getxattrat` and `setxattrat`.
    pub struct XattrArgs {
        pub value: u64,
        pub size: u32,
        pub flags: u32,
    }
    size = 16;
}

pod! {
    /// `struct file_handle` of `name_to_handle_at`, before the handle's
    /// bytes.
    pub struct FileHandle {
        pub handle_bytes: u32,
        pub handle_type: i32,
    }
    size = 8;
}

pod! {
    /// `struct cachestat_range`
    pub struct CachestatRange {
        pub off: u64,
        pub len: u64,
    }
    size = 16;
}

pod! {
    /// `struct cachestat`, in pages.
    pub struct Cachestat {
        pub nr_cache: u64,
        pub nr_dirty: u64,
        pub nr_writeback: u64,
        pub nr_evicted: u64,
        pub nr_recently_evicted: u64,
    }
    size = 40;
}

pod! {
    /// The request of listns.
    pub struct NsIdReq {
        pub size: u32,
        pub spare: u32,
        pub ns_id: u64,
        pub ns_type: u32,
        pub spare2: u32,
        pub user_ns_id: u64,
    }
    size = 32;
}

pod! {
    /// The version of `struct pidfd_info` with a supported mask.
    pub struct PidfdInfo {
        pub mask: u64,
        pub cgroupid: u64,
        pub pid: u32,
        pub tgid: u32,
        pub ppid: u32,
        pub ruid: u32,
        pub rgid: u32,
        pub euid: u32,
        pub egid: u32,
        pub suid: u32,
        pub sgid: u32,
        pub fsuid: u32,
        pub fsgid: u32,
        pub exit_code: u32,
        pub coredump_mask: u32,
        pub coredump_signal: u32,
        pub coredump_code: u32,
        pub coredump_pad: u32,
        pub supported_mask: u64,
    }
    size = 88;
}

pod! {
    /// The argument and result of `PROCMAP_QUERY`.
    pub struct ProcmapQuery {
        pub size: u64,
        pub query_flags: u64,
        pub query_addr: u64,
        pub vma_start: u64,
        pub vma_end: u64,
        pub vma_flags: u64,
        pub vma_page_size: u64,
        pub vma_offset: u64,
        pub inode: u64,
        pub dev_major: u32,
        pub dev_minor: u32,
        pub vma_name_size: u32,
        pub build_id_size: u32,
        pub vma_name_addr: u64,
        pub build_id_addr: u64,
    }
    size = 104;
}

pod! {
    /// The older terminal settings passed to `TCGETA`.
    pub struct Termio {
        pub flags: [u16; 4],
        pub line: u8,
        pub cc: [u8; 8],
        pub pad: u8,
    }
    size = 18;
}

pod! {
    /// `struct termios`, the kernel layout `TCGETS` uses.
    pub struct Termios {
        pub c_iflag: u32,
        pub c_oflag: u32,
        pub c_cflag: u32,
        pub c_lflag: u32,
        pub c_line: u8,
        pub c_cc: [u8; 19],
    }
    size = 36;
}

pod! {
    /// `struct termios2`, which `TCGETS2` uses: the speeds as numbers.
    pub struct Termios2 {
        pub termios: Termios,
        pub c_ispeed: u32,
        pub c_ospeed: u32,
    }
    size = 44;
}

pod! {
    /// `struct winsize`.
    pub struct Winsize {
        pub ws_row: u16,
        pub ws_col: u16,
        pub ws_xpixel: u16,
        pub ws_ypixel: u16,
    }
    size = 8;
}

pod! {
    /// `struct rlimit`.
    pub struct Rlimit {
        pub rlim_cur: u64,
        pub rlim_max: u64,
    }
    size = 16;
}

pod! {
    /// `struct statfs`, the same on both personalities.
    pub struct Statfs {
        pub f_type: i64,
        pub f_bsize: i64,
        pub f_blocks: u64,
        pub f_bfree: u64,
        pub f_bavail: u64,
        pub f_files: u64,
        pub f_ffree: u64,
        pub f_fsid: [i32; 2],
        pub f_namelen: i64,
        pub f_frsize: i64,
        pub f_flags: i64,
        pub f_spare: [i64; 4],
    }
    size = 120;
}

pod! {
    /// `struct sysinfo`.
    pub struct Sysinfo {
        pub uptime: i64,
        pub loads: [u64; 3],
        pub totalram: u64,
        pub freeram: u64,
        pub sharedram: u64,
        pub bufferram: u64,
        pub totalswap: u64,
        pub freeswap: u64,
        pub procs: u16,
        pub pad: u16,
        pub _pad1: u32,
        pub totalhigh: u64,
        pub freehigh: u64,
        pub mem_unit: u32,
        pub _pad2: u32,
    }
    size = 112;
}

pod! {
    /// `struct rusage`.
    pub struct Rusage {
        pub ru_utime: Timeval,
        pub ru_stime: Timeval,
        pub ru_maxrss: i64,
        pub ru_ixrss: i64,
        pub ru_idrss: i64,
        pub ru_isrss: i64,
        pub ru_minflt: i64,
        pub ru_majflt: i64,
        pub ru_nswap: i64,
        pub ru_inblock: i64,
        pub ru_oublock: i64,
        pub ru_msgsnd: i64,
        pub ru_msgrcv: i64,
        pub ru_nsignals: i64,
        pub ru_nvcsw: i64,
        pub ru_nivcsw: i64,
    }
    size = 144;
}

pod! {
    /// `struct taskstats` as its version 5 has it. Later versions added
    /// fields behind these.
    pub struct Taskstats {
        pub version: u16,
        pub _pad0: u16,
        pub ac_exitcode: u32,
        pub ac_flag: u8,
        pub ac_nice: i8,
        pub _pad1: [u8; 6],
        pub cpu_count: u64,
        pub cpu_delay_total: u64,
        pub blkio_count: u64,
        pub blkio_delay_total: u64,
        pub swapin_count: u64,
        pub swapin_delay_total: u64,
        pub cpu_run_real_total: u64,
        pub cpu_run_virtual_total: u64,
        pub ac_comm: [u8; 32],
        pub ac_sched: u8,
        pub _pad2: [u8; 7],
        pub ac_uid: u32,
        pub ac_gid: u32,
        pub ac_pid: u32,
        pub ac_ppid: u32,
        pub ac_btime: u32,
        pub _pad3: u32,
        pub ac_etime: u64,
        pub ac_utime: u64,
        pub ac_stime: u64,
        pub ac_minflt: u64,
        pub ac_majflt: u64,
        pub coremem: u64,
        pub virtmem: u64,
        pub hiwater_rss: u64,
        pub hiwater_vm: u64,
        pub read_char: u64,
        pub write_char: u64,
        pub read_syscalls: u64,
        pub write_syscalls: u64,
        pub read_bytes: u64,
        pub write_bytes: u64,
        pub cancelled_write_bytes: u64,
        pub nvcsw: u64,
        pub nivcsw: u64,
    }
    size = 288;
}

impl Taskstats {
    pub const VERSION: u16 = 5;
}

pod! {
    /// `struct pollfd`.
    pub struct Pollfd {
        pub fd: i32,
        pub events: i16,
        pub revents: i16,
    }
    size = 8;
}

pod! {
    /// The kernel's `struct sigaction`, as `rt_sigaction` reads and writes it.
    /// Both personalities use this layout; the `x86_64` uapi header shows the
    /// C library's layout instead.
    pub struct KernelSigaction {
        pub sa_handler: u64,
        pub sa_flags: u64,
        pub sa_restorer: u64,
        pub sa_mask: u64,
    }
    size = 32;
}

pod! {
    /// `stack_t`, the `sigaltstack` description.
    pub struct SigaltStack {
        pub ss_sp: u64,
        pub ss_flags: i32,
        pub _pad: i32,
        pub ss_size: u64,
    }
    size = 24;
}

pod! {
    /// `struct clone_args` of `clone3`. The first version ends before
    /// `set_tid`, the second before `cgroup`.
    pub struct CloneArgs {
        pub flags: u64,
        pub pidfd: u64,
        pub child_tid: u64,
        pub parent_tid: u64,
        pub exit_signal: u64,
        pub stack: u64,
        pub stack_size: u64,
        pub tls: u64,
        pub set_tid: u64,
        pub set_tid_size: u64,
        pub cgroup: u64,
    }
    size = 88;
}

pod! {
    /// `siginfo_t`. The union that follows the three header words depends on
    /// `si_signo` and `si_code`; it starts at offset 16.
    pub struct Siginfo {
        pub si_signo: i32,
        pub si_errno: i32,
        pub si_code: i32,
        pub _pad: i32,
        pub _sifields: [u64; 14],
    }
    size = 128;
}

pod! {
    /// `struct __kernel_itimerspec`, as `timerfd_settime` takes it.
    pub struct Itimerspec {
        pub it_interval: Timespec,
        pub it_value: Timespec,
    }
    size = 32;
}

pod! {
    /// `struct sigevent`: how `timer_create` and `mq_notify` tell of
    /// something. The union after the kind holds the thread id of
    /// `SIGEV_THREAD_ID`.
    pub struct Sigevent {
        pub sigev_value: u64,
        pub sigev_signo: i32,
        pub sigev_notify: i32,
        pub sigev_notify_thread_id: i32,
        pub _pad: [i32; 11],
    }
    size = 64;
}

pod! {
    /// `struct mq_attr`: the room in a POSIX message queue and what is in
    /// it. The flags are those of the description.
    pub struct MqAttr {
        pub mq_flags: i64,
        pub mq_maxmsg: i64,
        pub mq_msgsize: i64,
        pub mq_curmsgs: i64,
        pub __reserved: [i64; 4],
    }
    size = 64;
}

pod! {
    /// `struct flock`, a record lock as `fcntl` takes and returns it.
    pub struct Flock {
        pub l_type: i16,
        pub l_whence: i16,
        pub _pad: u32,
        pub l_start: i64,
        pub l_len: i64,
        pub l_pid: i32,
        pub _pad2: u32,
    }
    size = 32;
}

pod! {
    /// `struct signalfd_siginfo`, what a `read` of a signalfd returns per
    /// signal.
    pub struct SignalfdSiginfo {
        pub ssi_signo: u32,
        pub ssi_errno: i32,
        pub ssi_code: i32,
        pub ssi_pid: u32,
        pub ssi_uid: u32,
        pub ssi_fd: i32,
        pub ssi_tid: u32,
        pub ssi_band: u32,
        pub ssi_overrun: u32,
        pub ssi_trapno: u32,
        pub ssi_status: i32,
        pub ssi_int: i32,
        pub ssi_ptr: u64,
        pub ssi_utime: u64,
        pub ssi_stime: u64,
        pub ssi_addr: u64,
        pub ssi_addr_lsb: u16,
        pub __pad2: u16,
        pub ssi_syscall: i32,
        pub ssi_call_addr: u64,
        pub ssi_arch: u32,
        pub __pad: [u8; 28],
    }
    size = 128;
}

pod! {
    /// The head of `struct inotify_event`. `len` bytes follow it: the name,
    /// a NUL, and more NULs up to a multiple of the head's size, or none
    /// for an event without a name.
    pub struct InotifyEvent {
        pub wd: i32,
        pub mask: u32,
        pub cookie: u32,
        pub len: u32,
    }
    size = 16;
}

impl InotifyEvent {
    /// The [`InotifyEvent::len`] of an event whose name has `name_len`
    /// bytes, not counting its NUL.
    pub const fn padded_len(name_len: usize) -> usize {
        match name_len {
            0 => 0,
            _ => (name_len + 1).next_multiple_of(size_of::<InotifyEvent>()),
        }
    }
}

pod! {
    /// `struct fanotify_event_metadata`, the head of an event. `event_len`
    /// counts it and the records that follow, each with a
    /// [`FanotifyInfoHeader`] of its own.
    pub struct FanotifyEventMetadata {
        pub event_len: u32,
        pub vers: u8,
        pub reserved: u8,
        pub metadata_len: u16,
        pub mask: u64,
        pub fd: i32,
        pub pid: i32,
    }
    size = 24;
}

impl FanotifyEventMetadata {
    /// `FANOTIFY_METADATA_VERSION`.
    pub const VERSION: u8 = 3;
}

pod! {
    /// `struct fanotify_event_info_header`.
    pub struct FanotifyInfoHeader {
        pub info_type: u8,
        pub pad: u8,
        pub len: u16,
    }
    size = 4;
}

pod! {
    /// `struct fanotify_event_info_fid` without the `struct file_handle` that
    /// follows it, and the name after that.
    pub struct FanotifyInfoFid {
        pub hdr: FanotifyInfoHeader,
        pub fsid: [i32; 2],
    }
    size = 12;
}

pod! {
    /// `struct fanotify_event_info_pidfd`.
    pub struct FanotifyInfoPidfd {
        pub hdr: FanotifyInfoHeader,
        pub pidfd: i32,
    }
    size = 8;
}

pod! {
    /// `struct sockaddr_un`.
    pub struct SockaddrUn {
        pub sun_family: u16,
        pub sun_path: [u8; 108],
    }
    size = 110;
}

pod! {
    /// `struct ucred`: the credentials of `SO_PEERCRED` and
    /// `SCM_CREDENTIALS`.
    pub struct Ucred {
        pub pid: i32,
        pub uid: u32,
        pub gid: u32,
    }
    size = 12;
}

pod! {
    /// `struct user_msghdr`, the message of `sendmsg` and `recvmsg`.
    pub struct Msghdr {
        pub msg_name: u64,
        pub msg_namelen: u32,
        pub _pad0: u32,
        pub msg_iov: u64,
        pub msg_iovlen: u64,
        pub msg_control: u64,
        pub msg_controllen: u64,
        pub msg_flags: u32,
        pub _pad1: u32,
    }
    size = 56;
}

pod! {
    /// `struct mmsghdr` of `sendmmsg` and `recvmmsg`.
    pub struct Mmsghdr {
        pub msg_hdr: Msghdr,
        pub msg_len: u32,
        pub _pad: u32,
    }
    size = 64;
}

pod! {
    /// `struct cmsghdr`, the header of one control message. Its data
    /// follows at the next 8-byte boundary.
    pub struct Cmsghdr {
        pub cmsg_len: u64,
        pub cmsg_level: i32,
        pub cmsg_type: i32,
    }
    size = 16;
}

/// File metadata in canonical form. Each personality encodes it into its own
/// `struct stat` with [`Stat::encode`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: i64,
    pub blksize: u32,
    pub blocks: i64,
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
}

impl Stat {
    /// The size of the personality's `struct stat`.
    pub const fn size(personality: Personality) -> usize {
        match personality {
            Personality::LinuxX86_64 => size_of::<x86_64::Stat>(),
            Personality::LinuxAarch64 => size_of::<aarch64::Stat>(),
        }
    }

    /// Writes the personality's `struct stat` to the start of `out` and returns
    /// its size.
    ///
    /// # Panics
    ///
    /// If `out` is shorter than [`Stat::size`].
    pub fn encode(&self, personality: Personality, out: &mut [u8]) -> usize {
        match personality {
            Personality::LinuxX86_64 => write(out, &self.to_x86_64()),
            Personality::LinuxAarch64 => write(out, &self.to_aarch64()),
        }
    }

    fn to_x86_64(self) -> x86_64::Stat {
        x86_64::Stat {
            st_dev: self.dev,
            st_ino: self.ino,
            st_nlink: self.nlink.into(),
            st_mode: self.mode,
            st_uid: self.uid,
            st_gid: self.gid,
            __pad0: 0,
            st_rdev: self.rdev,
            st_size: self.size,
            st_blksize: self.blksize.into(),
            st_blocks: self.blocks,
            st_atime: self.atime.tv_sec as u64,
            st_atime_nsec: self.atime.tv_nsec as u64,
            st_mtime: self.mtime.tv_sec as u64,
            st_mtime_nsec: self.mtime.tv_nsec as u64,
            st_ctime: self.ctime.tv_sec as u64,
            st_ctime_nsec: self.ctime.tv_nsec as u64,
            __unused: [0; 3],
        }
    }

    fn to_aarch64(self) -> aarch64::Stat {
        aarch64::Stat {
            st_dev: self.dev,
            st_ino: self.ino,
            st_mode: self.mode,
            st_nlink: self.nlink,
            st_uid: self.uid,
            st_gid: self.gid,
            st_rdev: self.rdev,
            __pad1: 0,
            st_size: self.size,
            st_blksize: self.blksize as i32,
            __pad2: 0,
            st_blocks: self.blocks,
            st_atime: self.atime.tv_sec,
            st_atime_nsec: self.atime.tv_nsec as u64,
            st_mtime: self.mtime.tv_sec,
            st_mtime_nsec: self.mtime.tv_nsec as u64,
            st_ctime: self.ctime.tv_sec,
            st_ctime_nsec: self.ctime.tv_nsec as u64,
            __unused4: 0,
            __unused5: 0,
        }
    }
}

impl Default for Timespec {
    fn default() -> Timespec {
        Timespec::zeroed()
    }
}

/// An `epoll` event in canonical form. `x86_64` packs `struct epoll_event` to
/// 12 bytes; `aarch64` aligns `data` to 8 for 16 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

impl EpollEvent {
    /// The size of the personality's `struct epoll_event`, and so the stride
    /// of an `epoll_wait` array.
    pub const fn size(personality: Personality) -> usize {
        match personality {
            Personality::LinuxX86_64 => size_of::<x86_64::EpollEvent>(),
            Personality::LinuxAarch64 => size_of::<aarch64::EpollEvent>(),
        }
    }

    /// Reads the personality's `struct epoll_event` from the start of `bytes`,
    /// or `None` if `bytes` is too short.
    pub fn decode(personality: Personality, bytes: &[u8]) -> Option<EpollEvent> {
        match personality {
            Personality::LinuxX86_64 => {
                let event = x86_64::EpollEvent::read_from(bytes)?;
                Some(EpollEvent {
                    events: event.events,
                    data: event.data,
                })
            }
            Personality::LinuxAarch64 => {
                let event = aarch64::EpollEvent::read_from(bytes)?;
                Some(EpollEvent {
                    events: event.events,
                    data: event.data,
                })
            }
        }
    }

    /// Writes the personality's `struct epoll_event` to the start of `out` and
    /// returns its size.
    ///
    /// # Panics
    ///
    /// If `out` is shorter than [`EpollEvent::size`].
    pub fn encode(&self, personality: Personality, out: &mut [u8]) -> usize {
        let EpollEvent { events, data } = *self;
        match personality {
            Personality::LinuxX86_64 => write(out, &x86_64::EpollEvent { events, data }),
            Personality::LinuxAarch64 => write(
                out,
                &aarch64::EpollEvent {
                    events,
                    _pad: 0,
                    data,
                },
            ),
        }
    }
}

fn write<T: Pod>(out: &mut [u8], value: &T) -> usize {
    let bytes = value.as_bytes();
    out[..bytes.len()].copy_from_slice(bytes);
    bytes.len()
}
