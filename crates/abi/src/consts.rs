//! Flag and command values that the personalities share or translate.
//!
//! Each type lists its named values, under their C names, in `ALL`.

use crate::Personality;

macro_rules! constants {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($repr:ty);
        $($(#[$const_meta:meta])* $constant:ident = $value:expr;)*
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        pub struct $name(pub $repr);

        impl $name {
            $($(#[$const_meta])* pub const $constant: $name = $name($value);)*

            pub const ALL: &'static [(&'static str, $name)] =
                &[$((stringify!($constant), $name::$constant)),*];
        }
    };
}

/// Constants that keep their C names, each with its type, and the list of
/// them for the tests.
macro_rules! values {
    ($($(#[$meta:meta])* $name:ident: $type:ty = $value:expr;)*) => {
        $($(#[$meta])* pub const $name: $type = $value;)*

        /// Every constant here, under its C name.
        pub const ALL: &[(&str, i64)] = &[$((stringify!($name), $name as i64)),*];
    };
}

pub(crate) use values;

macro_rules! bitflags {
    ($name:ident) => {
        impl $name {
            pub const fn empty() -> $name {
                $name(0)
            }

            pub const fn contains(self, other: $name) -> bool {
                self.0 & other.0 == other.0
            }

            pub const fn intersects(self, other: $name) -> bool {
                self.0 & other.0 != 0
            }
        }

        impl core::ops::BitOr for $name {
            type Output = $name;
            fn bitor(self, other: $name) -> $name {
                $name(self.0 | other.0)
            }
        }

        impl core::ops::BitOrAssign for $name {
            fn bitor_assign(&mut self, other: $name) {
                self.0 |= other.0;
            }
        }

        impl core::ops::BitAnd for $name {
            type Output = $name;
            fn bitand(self, other: $name) -> $name {
                $name(self.0 & other.0)
            }
        }

        impl core::ops::Not for $name {
            type Output = $name;
            fn not(self) -> $name {
                $name(!self.0)
            }
        }
    };
}

pub(crate) use {bitflags, constants};

/// `AT_FDCWD`: the directory file descriptor that means the working directory.
pub const AT_FDCWD: i32 = -100;

constants! {
    /// `open` flags in canonical form.
    ///
    /// The canonical values are the asm-generic ones, which `x86_64` uses as is.
    /// `aarch64` permutes `O_DIRECTORY`, `O_NOFOLLOW`, `O_DIRECT`, and `O_LARGEFILE`;
    /// use [`OpenFlags::decode`] and [`OpenFlags::encode`] at the user boundary.
    pub struct OpenFlags(u32);
    O_ACCMODE = 0o3;
    O_RDONLY = 0o0;
    O_WRONLY = 0o1;
    O_RDWR = 0o2;
    O_CREAT = 0o100;
    O_EXCL = 0o200;
    O_NOCTTY = 0o400;
    O_TRUNC = 0o1000;
    O_APPEND = 0o2000;
    O_NONBLOCK = 0o4000;
    O_NDELAY = 0o4000;
    O_DSYNC = 0o10000;
    FASYNC = 0o20000;
    O_DIRECT = 0o40000;
    O_LARGEFILE = 0o100000;
    O_DIRECTORY = 0o200000;
    O_NOFOLLOW = 0o400000;
    O_NOATIME = 0o1000000;
    O_CLOEXEC = 0o2000000;
    __O_SYNC = 0o4000000;
    O_SYNC = 0o4000000 | 0o10000;
    O_PATH = 0o10000000;
    __O_TMPFILE = 0o20000000;
    O_TMPFILE = 0o20000000 | 0o200000;
    O_EMPTYPATH = 0o400000000;
}
bitflags!(OpenFlags);

/// `(canonical, aarch64)` bit pairs. The canonical bits and the `aarch64` bits
/// are the same set, so the mapping is a permutation of four bits.
const AARCH64_OPEN_BITS: [(u32, u32); 4] = [
    (OpenFlags::O_DIRECT.0, 0o200000),
    (OpenFlags::O_LARGEFILE.0, 0o400000),
    (OpenFlags::O_DIRECTORY.0, 0o40000),
    (OpenFlags::O_NOFOLLOW.0, 0o100000),
];

impl OpenFlags {
    /// Converts flags as the personality passes them into canonical flags.
    /// Unknown bits pass through unchanged.
    pub const fn decode(personality: Personality, raw: u32) -> OpenFlags {
        match personality {
            Personality::LinuxX86_64 => OpenFlags(raw),
            Personality::LinuxAarch64 => OpenFlags(permute(raw, false)),
        }
    }

    /// Converts canonical flags into the personality's encoding.
    pub const fn encode(self, personality: Personality) -> u32 {
        match personality {
            Personality::LinuxX86_64 => self.0,
            Personality::LinuxAarch64 => permute(self.0, true),
        }
    }
}

const fn permute(raw: u32, to_aarch64: bool) -> u32 {
    let mut out = raw;
    let mut i = 0;
    while i < AARCH64_OPEN_BITS.len() {
        out &= !AARCH64_OPEN_BITS[i].0;
        i += 1;
    }
    let mut i = 0;
    while i < AARCH64_OPEN_BITS.len() {
        let (canonical, aarch64) = AARCH64_OPEN_BITS[i];
        let (from, to) = if to_aarch64 {
            (canonical, aarch64)
        } else {
            (aarch64, canonical)
        };
        if raw & from != 0 {
            out |= to;
        }
        i += 1;
    }
    out
}

constants! {
    /// `*at` call flags.
    pub struct AtFlags(u32);
    /// `name_to_handle_at` only, as are the two after it.
    AT_HANDLE_MNT_ID_UNIQUE = 0x001;
    AT_HANDLE_CONNECTABLE = 0x002;
    AT_HANDLE_FID = 0x200;
    AT_SYMLINK_NOFOLLOW = 0x100;
    AT_REMOVEDIR = 0x200;
    AT_EACCESS = 0x200;
    AT_SYMLINK_FOLLOW = 0x400;
    AT_NO_AUTOMOUNT = 0x800;
    AT_EMPTY_PATH = 0x1000;
    AT_STATX_SYNC_TYPE = 0x6000;
    AT_STATX_SYNC_AS_STAT = 0x0000;
    AT_STATX_FORCE_SYNC = 0x2000;
    AT_STATX_DONT_SYNC = 0x4000;
    AT_RECURSIVE = 0x8000;
    AT_EXECVE_CHECK = 0x10000;
}
bitflags!(AtFlags);

constants! {
    /// `mmap` and `mprotect` protection flags.
    pub struct ProtFlags(u32);
    PROT_NONE = 0x0;
    PROT_READ = 0x1;
    PROT_WRITE = 0x2;
    PROT_EXEC = 0x4;
    PROT_SEM = 0x8;
    /// `aarch64` only.
    PROT_BTI = 0x10;
    /// `aarch64` only.
    PROT_MTE = 0x20;
    PROT_GROWSDOWN = 0x0100_0000;
    PROT_GROWSUP = 0x0200_0000;
}
bitflags!(ProtFlags);

constants! {
    /// `mmap` flags.
    pub struct MapFlags(u32);
    MAP_SHARED = 0x01;
    MAP_PRIVATE = 0x02;
    MAP_SHARED_VALIDATE = 0x03;
    MAP_TYPE = 0x0f;
    MAP_DROPPABLE = 0x08;
    MAP_FIXED = 0x10;
    MAP_ANONYMOUS = 0x20;
    /// `x86_64` only.
    MAP_32BIT = 0x40;
    /// `x86_64` only.
    MAP_ABOVE4G = 0x80;
    MAP_GROWSDOWN = 0x0100;
    MAP_DENYWRITE = 0x0800;
    MAP_EXECUTABLE = 0x1000;
    MAP_LOCKED = 0x2000;
    MAP_NORESERVE = 0x4000;
    MAP_POPULATE = 0x8000;
    MAP_NONBLOCK = 0x1_0000;
    MAP_STACK = 0x2_0000;
    MAP_HUGETLB = 0x4_0000;
    MAP_SYNC = 0x8_0000;
    MAP_FIXED_NOREPLACE = 0x10_0000;
    MAP_UNINITIALIZED = 0x400_0000;
}
bitflags!(MapFlags);

constants! {
    /// What `madvise` advises.
    pub struct Madvise(u32);
    MADV_NORMAL = 0;
    MADV_RANDOM = 1;
    MADV_SEQUENTIAL = 2;
    MADV_WILLNEED = 3;
    MADV_DONTNEED = 4;
    MADV_FREE = 8;
    MADV_REMOVE = 9;
    MADV_DONTFORK = 10;
    MADV_DOFORK = 11;
    MADV_MERGEABLE = 12;
    MADV_UNMERGEABLE = 13;
    MADV_HUGEPAGE = 14;
    MADV_NOHUGEPAGE = 15;
    MADV_DONTDUMP = 16;
    MADV_DODUMP = 17;
    MADV_WIPEONFORK = 18;
    MADV_KEEPONFORK = 19;
    MADV_COLD = 20;
    MADV_PAGEOUT = 21;
    MADV_POPULATE_READ = 22;
    MADV_POPULATE_WRITE = 23;
    MADV_DONTNEED_LOCKED = 24;
    MADV_GUARD_INSTALL = 102;
    MADV_GUARD_REMOVE = 103;
}

constants! {
    /// `clone`, `clone3`, and `unshare` flags. The low byte of a `clone` flags
    /// word (`CSIGNAL`) is the exit signal, not a flag.
    pub struct CloneFlags(u64);
    CSIGNAL = 0xff;
    CLONE_NEWTIME = 0x80;
    CLONE_VM = 0x100;
    CLONE_FS = 0x200;
    CLONE_FILES = 0x400;
    CLONE_SIGHAND = 0x800;
    CLONE_PIDFD = 0x1000;
    CLONE_PTRACE = 0x2000;
    CLONE_VFORK = 0x4000;
    CLONE_PARENT = 0x8000;
    CLONE_THREAD = 0x1_0000;
    CLONE_NEWNS = 0x2_0000;
    CLONE_SYSVSEM = 0x4_0000;
    CLONE_SETTLS = 0x8_0000;
    CLONE_PARENT_SETTID = 0x10_0000;
    CLONE_CHILD_CLEARTID = 0x20_0000;
    CLONE_DETACHED = 0x40_0000;
    CLONE_UNTRACED = 0x80_0000;
    CLONE_CHILD_SETTID = 0x100_0000;
    CLONE_NEWCGROUP = 0x200_0000;
    CLONE_NEWUTS = 0x400_0000;
    CLONE_NEWIPC = 0x800_0000;
    CLONE_NEWUSER = 0x1000_0000;
    CLONE_NEWPID = 0x2000_0000;
    CLONE_NEWNET = 0x4000_0000;
    CLONE_IO = 0x8000_0000;
    CLONE_CLEAR_SIGHAND = 0x1_0000_0000;
    CLONE_INTO_CGROUP = 0x2_0000_0000;
    CLONE_AUTOREAP = 1 << 34;
    CLONE_NNP = 1 << 35;
    CLONE_PIDFD_AUTOKILL = 1 << 36;
    CLONE_EMPTY_MNTNS = 1 << 37;
}
bitflags!(CloneFlags);

constants! {
    /// Signal numbers.
    pub struct Signal(u32);
    SIGHUP = 1;
    SIGINT = 2;
    SIGQUIT = 3;
    SIGILL = 4;
    SIGTRAP = 5;
    SIGABRT = 6;
    SIGIOT = 6;
    SIGBUS = 7;
    SIGFPE = 8;
    SIGKILL = 9;
    SIGUSR1 = 10;
    SIGSEGV = 11;
    SIGUSR2 = 12;
    SIGPIPE = 13;
    SIGALRM = 14;
    SIGTERM = 15;
    SIGSTKFLT = 16;
    SIGCHLD = 17;
    SIGCONT = 18;
    SIGSTOP = 19;
    SIGTSTP = 20;
    SIGTTIN = 21;
    SIGTTOU = 22;
    SIGURG = 23;
    SIGXCPU = 24;
    SIGXFSZ = 25;
    SIGVTALRM = 26;
    SIGPROF = 27;
    SIGWINCH = 28;
    SIGIO = 29;
    SIGPOLL = 29;
    SIGPWR = 30;
    SIGSYS = 31;
    SIGRTMIN = 32;
    SIGRTMAX = 64;
}

constants! {
    /// `sigaction` flags.
    pub struct SigactionFlags(u64);
    SA_NOCLDSTOP = 0x1;
    SA_NOCLDWAIT = 0x2;
    SA_SIGINFO = 0x4;
    SA_UNSUPPORTED = 0x400;
    SA_EXPOSE_TAGBITS = 0x800;
    SA_RESTORER = 0x0400_0000;
    SA_ONSTACK = 0x0800_0000;
    SA_RESTART = 0x1000_0000;
    SA_NODEFER = 0x4000_0000;
    SA_NOMASK = 0x4000_0000;
    SA_RESETHAND = 0x8000_0000;
    SA_ONESHOT = 0x8000_0000;
}
bitflags!(SigactionFlags);

constants! {
    /// `fcntl` commands, plus the `FD_CLOEXEC` descriptor flag.
    pub struct FcntlCmd(u32);
    F_DUPFD = 0;
    F_GETFD = 1;
    F_SETFD = 2;
    F_GETFL = 3;
    F_SETFL = 4;
    F_GETLK = 5;
    F_SETLK = 6;
    F_SETLKW = 7;
    F_SETOWN = 8;
    F_GETOWN = 9;
    F_SETSIG = 10;
    F_GETSIG = 11;
    F_SETOWN_EX = 15;
    F_GETOWN_EX = 16;
    F_GETOWNER_UIDS = 17;
    F_OFD_GETLK = 36;
    F_OFD_SETLK = 37;
    F_OFD_SETLKW = 38;
    F_SETLEASE = 1024;
    F_GETLEASE = 1025;
    F_NOTIFY = 1026;
    F_DUPFD_QUERY = 1027;
    F_CREATED_QUERY = 1028;
    F_CANCELLK = 1029;
    F_DUPFD_CLOEXEC = 1030;
    F_SETPIPE_SZ = 1031;
    F_GETPIPE_SZ = 1032;
    F_ADD_SEALS = 1033;
    F_GET_SEALS = 1034;
    F_GET_RW_HINT = 1035;
    F_SET_RW_HINT = 1036;
    F_GET_FILE_RW_HINT = 1037;
    F_SET_FILE_RW_HINT = 1038;
    FD_CLOEXEC = 1;
}

constants! {
    /// `ioctl` request numbers: of terminals, of files in general, of
    /// sockets and of `/dev/random`.
    pub struct Ioctl(u32);
    FIBMAP = 1;
    FIGETBSZ = 2;
    TCGETS = 0x5401;
    TCSETS = 0x5402;
    TCSETSW = 0x5403;
    TCSETSF = 0x5404;
    TCGETA = 0x5405;
    TCSETA = 0x5406;
    TCSETAW = 0x5407;
    TCSETAF = 0x5408;
    TCSBRK = 0x5409;
    TCXONC = 0x540a;
    TCFLSH = 0x540b;
    TIOCEXCL = 0x540c;
    TIOCNXCL = 0x540d;
    TIOCSCTTY = 0x540e;
    TIOCGPGRP = 0x540f;
    TIOCSPGRP = 0x5410;
    TIOCOUTQ = 0x5411;
    TIOCSTI = 0x5412;
    TIOCGWINSZ = 0x5413;
    TIOCSWINSZ = 0x5414;
    TIOCMGET = 0x5415;
    TIOCMBIS = 0x5416;
    TIOCMBIC = 0x5417;
    TIOCMSET = 0x5418;
    FIONREAD = 0x541b;
    TIOCINQ = 0x541b;
    TIOCPKT = 0x5420;
    FIONBIO = 0x5421;
    TIOCNOTTY = 0x5422;
    TIOCSETD = 0x5423;
    TIOCGETD = 0x5424;
    TCSBRKP = 0x5425;
    TIOCSBRK = 0x5427;
    TIOCCBRK = 0x5428;
    TIOCGSID = 0x5429;
    TCGETS2 = 0x802c_542a;
    TCSETS2 = 0x402c_542b;
    TCSETSW2 = 0x402c_542c;
    TCSETSF2 = 0x402c_542d;
    TIOCGPTN = 0x8004_5430;
    TIOCSPTLCK = 0x4004_5431;
    TIOCGDEV = 0x8004_5432;
    TIOCSIG = 0x4004_5436;
    TIOCVHANGUP = 0x5437;
    TIOCGPKT = 0x8004_5438;
    TIOCGPTLCK = 0x8004_5439;
    TIOCGEXCL = 0x8004_5440;
    TIOCGPTPEER = 0x5441;
    FIONCLEX = 0x5450;
    FIOCLEX = 0x5451;
    FIOASYNC = 0x5452;
    TIOCGLCKTRMIOS = 0x5456;
    TIOCSLCKTRMIOS = 0x5457;
    FIOQSIZE = 0x5460;
    FIOSETOWN = 0x8901;
    SIOCSPGRP = 0x8902;
    FIOGETOWN = 0x8903;
    SIOCGPGRP = 0x8904;
    SIOCATMARK = 0x8905;
    SIOCGSTAMP_OLD = 0x8906;
    SIOCGSTAMPNS_OLD = 0x8907;
    SIOCOUTQNSD = 0x894b;
    SIOCGSTAMP_NEW = 0x8010_8906;
    SIOCGSTAMPNS_NEW = 0x8010_8907;
    FIFREEZE = 0xc004_5877;
    FITHAW = 0xc004_5878;
    FITRIM = 0xc018_5879;
    FS_IOC_FSGETXATTR = 0x801c_581f;
    FS_IOC_FSSETXATTR = 0x401c_5820;
    EXT4_IOC_SHUTDOWN = 0x8004_587d;
    EXT4_IOC_RESIZE_FS = 0x4008_6610;
    EXT4_IOC_GETFSUUID = 0x8008_662c;
    EXT4_IOC_SETFSUUID = 0x4008_662c;
    FS_IOC_GETFSLABEL = 0x8100_9431;
    FS_IOC_SETFSLABEL = 0x4100_9432;
    FICLONE = 0x4004_9409;
    FICLONERANGE = 0x4020_940d;
    FIDEDUPERANGE = 0xc018_9436;
    FS_IOC_GETFLAGS = 0x8008_6601;
    FS_IOC_SETFLAGS = 0x4008_6602;
    FS_IOC_FIEMAP = 0xc020_660b;
    FS_IOC_GETFSUUID = 0x8011_1500;
    FS_IOC_GETFSSYSFSPATH = 0x8081_1501;
    RNDGETENTCNT = 0x8004_5200;
    RNDADDTOENTCNT = 0x4004_5201;
    RNDADDENTROPY = 0x4008_5203;
    RNDZAPENTCNT = 0x5204;
    RNDCLEARPOOL = 0x5206;
    RNDRESEEDCRNG = 0x5207;
}

constants! {
    /// Auxiliary vector entry types: the `a_type` of each `(a_type, a_val)`
    /// pair the kernel puts on a new program's stack after `envp`.
    pub struct AuxType(u64);
    AT_NULL = 0;
    AT_IGNORE = 1;
    AT_EXECFD = 2;
    AT_PHDR = 3;
    AT_PHENT = 4;
    AT_PHNUM = 5;
    AT_PAGESZ = 6;
    AT_BASE = 7;
    AT_FLAGS = 8;
    AT_ENTRY = 9;
    AT_NOTELF = 10;
    AT_UID = 11;
    AT_EUID = 12;
    AT_GID = 13;
    AT_EGID = 14;
    AT_PLATFORM = 15;
    AT_HWCAP = 16;
    AT_CLKTCK = 17;
    AT_SECURE = 23;
    AT_BASE_PLATFORM = 24;
    AT_RANDOM = 25;
    AT_HWCAP2 = 26;
    AT_RSEQ_FEATURE_SIZE = 27;
    AT_RSEQ_ALIGN = 28;
    AT_HWCAP3 = 29;
    AT_EXECFN = 31;
    AT_SYSINFO_EHDR = 33;
    AT_MINSIGSTKSZ = 51;
}

constants! {
    /// `termios.c_iflag` input modes.
    pub struct InputFlags(u32);
    IGNBRK = 0o1;
    BRKINT = 0o2;
    IGNPAR = 0o4;
    PARMRK = 0o10;
    INPCK = 0o20;
    ISTRIP = 0o40;
    INLCR = 0o100;
    IGNCR = 0o200;
    ICRNL = 0o400;
    IUCLC = 0o1000;
    IXON = 0o2000;
    IXANY = 0o4000;
    IXOFF = 0o10000;
    IMAXBEL = 0o20000;
    IUTF8 = 0o40000;
}
bitflags!(InputFlags);

constants! {
    /// `termios.c_oflag` output modes.
    pub struct OutputFlags(u32);
    OPOST = 0o1;
    OLCUC = 0o2;
    ONLCR = 0o4;
    OCRNL = 0o10;
    ONOCR = 0o20;
    ONLRET = 0o40;
    OFILL = 0o100;
    OFDEL = 0o200;
}
bitflags!(OutputFlags);

constants! {
    /// `termios.c_cflag` control modes.
    pub struct ControlFlags(u32);
    CBAUD = 0o10017;
    BOTHER = 0o10000;
    B38400 = 0o17;
    CSIZE = 0o60;
    CS5 = 0o0;
    CS6 = 0o20;
    CS7 = 0o40;
    CS8 = 0o60;
    CSTOPB = 0o100;
    CREAD = 0o200;
    PARENB = 0o400;
    PARODD = 0o1000;
    HUPCL = 0o2000;
    CLOCAL = 0o4000;
}
bitflags!(ControlFlags);

constants! {
    /// `termios.c_lflag` local modes.
    pub struct LocalFlags(u32);
    ISIG = 0o1;
    ICANON = 0o2;
    XCASE = 0o4;
    ECHO = 0o10;
    ECHOE = 0o20;
    ECHOK = 0o40;
    ECHONL = 0o100;
    NOFLSH = 0o200;
    TOSTOP = 0o400;
    ECHOCTL = 0o1000;
    ECHOPRT = 0o2000;
    ECHOKE = 0o4000;
    FLUSHO = 0o10000;
    PENDIN = 0o40000;
    IEXTEN = 0o100000;
    EXTPROC = 0o200000;
}
bitflags!(LocalFlags);

constants! {
    /// Indices into `termios.c_cc`, and `NCCS`, its length.
    pub struct ControlChar(usize);
    VINTR = 0;
    VQUIT = 1;
    VERASE = 2;
    VKILL = 3;
    VEOF = 4;
    VTIME = 5;
    VMIN = 6;
    VSWTC = 7;
    VSTART = 8;
    VSTOP = 9;
    VSUSP = 10;
    VEOL = 11;
    VREPRINT = 12;
    VDISCARD = 13;
    VWERASE = 14;
    VLNEXT = 15;
    VEOL2 = 16;
    NCCS = 19;
}

constants! {
    /// `TCFLSH` and `tcflush` queue selectors.
    pub struct FlushQueue(u32);
    TCIFLUSH = 0;
    TCOFLUSH = 1;
    TCIOFLUSH = 2;
}

constants! {
    /// `TCXONC` and `tcflow` actions.
    pub struct Flow(u32);
    TCOOFF = 0;
    TCOON = 1;
    TCIOFF = 2;
    TCION = 3;
}

constants! {
    /// What the status byte a pseudo-terminal master reads in packet mode
    /// says happened.
    pub struct PacketStatus(u8);
    TIOCPKT_DATA = 0;
    TIOCPKT_FLUSHREAD = 1;
    TIOCPKT_FLUSHWRITE = 2;
    TIOCPKT_STOP = 4;
    TIOCPKT_START = 8;
    TIOCPKT_NOSTOP = 16;
    TIOCPKT_DOSTOP = 32;
    TIOCPKT_IOCTL = 64;
}

constants! {
    /// `epoll` event bits and input flags.
    pub struct EpollFlags(u32);
    EPOLLIN = 0x1;
    EPOLLPRI = 0x2;
    EPOLLOUT = 0x4;
    EPOLLERR = 0x8;
    EPOLLHUP = 0x10;
    EPOLLNVAL = 0x20;
    EPOLLRDNORM = 0x40;
    EPOLLRDBAND = 0x80;
    EPOLLWRNORM = 0x100;
    EPOLLWRBAND = 0x200;
    EPOLLMSG = 0x400;
    EPOLLRDHUP = 0x2000;
    EPOLL_URING_WAKE = 1 << 27;
    EPOLLEXCLUSIVE = 1 << 28;
    EPOLLWAKEUP = 1 << 29;
    EPOLLONESHOT = 1 << 30;
    EPOLLET = 1 << 31;
}
bitflags!(EpollFlags);

constants! {
    /// `epoll_ctl` operations.
    pub struct EpollCtl(u32);
    EPOLL_CTL_ADD = 1;
    EPOLL_CTL_DEL = 2;
    EPOLL_CTL_MOD = 3;
}

constants! {
    /// Flags of `epoll_create1`, `eventfd2`, `timerfd_create`, `timerfd_settime`
    /// and `signalfd4`. The descriptor flags are `O_CLOEXEC` and `O_NONBLOCK`.
    pub struct EventFlags(u32);
    EPOLL_CLOEXEC = 0o2000000;
    EFD_SEMAPHORE = 1;
    EFD_CLOEXEC = 0o2000000;
    EFD_NONBLOCK = 0o4000;
    TFD_TIMER_ABSTIME = 1;
    TFD_TIMER_CANCEL_ON_SET = 2;
    TFD_CLOEXEC = 0o2000000;
    TFD_NONBLOCK = 0o4000;
    SFD_CLOEXEC = 0o2000000;
    SFD_NONBLOCK = 0o4000;
}
bitflags!(EventFlags);

constants! {
    /// The `l_type` of a [`crate::Flock`].
    pub struct LockType(i16);
    F_RDLCK = 0;
    F_WRLCK = 1;
    F_UNLCK = 2;
}

constants! {
    /// `flock` operations.
    pub struct FlockOp(u32);
    LOCK_SH = 1;
    LOCK_EX = 2;
    LOCK_NB = 4;
    LOCK_UN = 8;
    LOCK_MAND = 32;
}

constants! {
    /// What an inotify watch asks for and what an event says happened.
    pub struct WatchMask(u32);
    IN_ACCESS = 0x1;
    IN_MODIFY = 0x2;
    IN_ATTRIB = 0x4;
    IN_CLOSE_WRITE = 0x8;
    IN_CLOSE_NOWRITE = 0x10;
    IN_OPEN = 0x20;
    IN_MOVED_FROM = 0x40;
    IN_MOVED_TO = 0x80;
    IN_CREATE = 0x100;
    IN_DELETE = 0x200;
    IN_DELETE_SELF = 0x400;
    IN_MOVE_SELF = 0x800;
    /// Every event a watch can ask for.
    IN_ALL_EVENTS = 0xfff;
    IN_UNMOUNT = 0x2000;
    IN_Q_OVERFLOW = 0x4000;
    IN_IGNORED = 0x8000;
    IN_ONLYDIR = 1 << 24;
    IN_DONT_FOLLOW = 1 << 25;
    IN_EXCL_UNLINK = 1 << 26;
    IN_MASK_CREATE = 1 << 28;
    IN_MASK_ADD = 1 << 29;
    IN_ISDIR = 1 << 30;
    IN_ONESHOT = 1 << 31;
}
bitflags!(WatchMask);

constants! {
    /// `inotify_init1` flags: `O_CLOEXEC` and `O_NONBLOCK`.
    pub struct WatchFlags(u32);
    IN_CLOEXEC = 0o2000000;
    IN_NONBLOCK = 0o4000;
}
bitflags!(WatchFlags);

constants! {
    /// What a mark of a fanotify group asks for and what an event says
    /// happened. The names that inotify has too have the same values there.
    pub struct FanMask(u64);
    FAN_ACCESS = 0x1;
    FAN_MODIFY = 0x2;
    FAN_ATTRIB = 0x4;
    FAN_CLOSE_WRITE = 0x8;
    FAN_CLOSE_NOWRITE = 0x10;
    FAN_OPEN = 0x20;
    FAN_MOVED_FROM = 0x40;
    FAN_MOVED_TO = 0x80;
    FAN_CREATE = 0x100;
    FAN_DELETE = 0x200;
    FAN_DELETE_SELF = 0x400;
    FAN_MOVE_SELF = 0x800;
    FAN_OPEN_EXEC = 0x1000;
    FAN_Q_OVERFLOW = 0x4000;
    FAN_FS_ERROR = 0x8000;
    FAN_OPEN_PERM = 0x1_0000;
    FAN_ACCESS_PERM = 0x2_0000;
    FAN_OPEN_EXEC_PERM = 0x4_0000;
    FAN_PRE_ACCESS = 0x10_0000;
    FAN_MNT_ATTACH = 0x100_0000;
    FAN_MNT_DETACH = 0x200_0000;
    FAN_EVENT_ON_CHILD = 0x800_0000;
    FAN_RENAME = 0x1000_0000;
    FAN_ONDIR = 0x4000_0000;
}
bitflags!(FanMask);

constants! {
    /// `fanotify_init` flags. The two classes are a number and not bits.
    pub struct FanFlags(u32);
    FAN_CLOEXEC = 0x1;
    FAN_NONBLOCK = 0x2;
    FAN_CLASS_CONTENT = 0x4;
    FAN_CLASS_PRE_CONTENT = 0x8;
    FAN_UNLIMITED_QUEUE = 0x10;
    FAN_UNLIMITED_MARKS = 0x20;
    FAN_ENABLE_AUDIT = 0x40;
    FAN_REPORT_PIDFD = 0x80;
    FAN_REPORT_TID = 0x100;
    FAN_REPORT_FID = 0x200;
    FAN_REPORT_DIR_FID = 0x400;
    FAN_REPORT_NAME = 0x800;
    FAN_REPORT_TARGET_FID = 0x1000;
    FAN_REPORT_FD_ERROR = 0x2000;
    FAN_REPORT_MNT = 0x4000;
}
bitflags!(FanFlags);

constants! {
    /// `fanotify_mark` flags. What is marked, a file, a mount or a
    /// filesystem, is a number and not bits.
    pub struct FanMarkFlags(u32);
    FAN_MARK_ADD = 0x1;
    FAN_MARK_REMOVE = 0x2;
    FAN_MARK_DONT_FOLLOW = 0x4;
    FAN_MARK_ONLYDIR = 0x8;
    FAN_MARK_MOUNT = 0x10;
    FAN_MARK_IGNORED_MASK = 0x20;
    FAN_MARK_IGNORED_SURV_MODIFY = 0x40;
    FAN_MARK_FLUSH = 0x80;
    FAN_MARK_FILESYSTEM = 0x100;
    FAN_MARK_MNTNS = 0x110;
    FAN_MARK_EVICTABLE = 0x200;
    FAN_MARK_IGNORE = 0x400;
}
bitflags!(FanMarkFlags);

constants! {
    /// `FAN_EVENT_INFO_TYPE_*`: what a record of a fanotify event holds.
    pub struct FanInfo(u8);
    FAN_EVENT_INFO_TYPE_FID = 1;
    FAN_EVENT_INFO_TYPE_DFID_NAME = 2;
    FAN_EVENT_INFO_TYPE_DFID = 3;
    FAN_EVENT_INFO_TYPE_PIDFD = 4;
    FAN_EVENT_INFO_TYPE_OLD_DFID_NAME = 10;
    FAN_EVENT_INFO_TYPE_NEW_DFID_NAME = 12;
}

constants! {
    /// `memfd_create` flags.
    pub struct MemfdFlags(u32);
    MFD_CLOEXEC = 1;
    MFD_ALLOW_SEALING = 2;
    MFD_HUGETLB = 4;
    MFD_NOEXEC_SEAL = 8;
    MFD_EXEC = 0x10;
}
bitflags!(MemfdFlags);

constants! {
    /// File seals of `F_ADD_SEALS` and `F_GET_SEALS`.
    pub struct Seals(u32);
    F_SEAL_SEAL = 1;
    F_SEAL_SHRINK = 2;
    F_SEAL_GROW = 4;
    F_SEAL_WRITE = 8;
    F_SEAL_FUTURE_WRITE = 0x10;
    F_SEAL_EXEC = 0x20;
}
bitflags!(Seals);

constants! {
    /// What `fallocate` does with its range besides giving it room.
    pub struct FallocFlags(u32);
    FALLOC_FL_KEEP_SIZE = 1;
    FALLOC_FL_PUNCH_HOLE = 2;
    FALLOC_FL_NO_HIDE_STALE = 4;
    FALLOC_FL_COLLAPSE_RANGE = 8;
    FALLOC_FL_ZERO_RANGE = 0x10;
    FALLOC_FL_INSERT_RANGE = 0x20;
    FALLOC_FL_UNSHARE_RANGE = 0x40;
}
bitflags!(FallocFlags);

constants! {
    /// `SOL_SOCKET` and its options, which both personalities take from
    /// `asm-generic/socket.h`.
    pub struct SocketOption(u32);
    SOL_SOCKET = 1;
    SO_DEBUG = 1;
    SO_REUSEADDR = 2;
    SO_TYPE = 3;
    SO_ERROR = 4;
    SO_DONTROUTE = 5;
    SO_BROADCAST = 6;
    SO_SNDBUF = 7;
    SO_RCVBUF = 8;
    SO_KEEPALIVE = 9;
    SO_OOBINLINE = 10;
    SO_NO_CHECK = 11;
    SO_PRIORITY = 12;
    SO_LINGER = 13;
    SO_BSDCOMPAT = 14;
    SO_REUSEPORT = 15;
    SO_PASSCRED = 16;
    SO_PEERCRED = 17;
    SO_RCVLOWAT = 18;
    SO_SNDLOWAT = 19;
    /// With the `timeval` of 64-bit programs.
    SO_RCVTIMEO = 20;
    SO_SNDTIMEO = 21;
    SO_PEERNAME = 28;
    SO_ACCEPTCONN = 30;
    SO_PEERSEC = 31;
    SO_SNDBUFFORCE = 32;
    SO_RCVBUFFORCE = 33;
    SO_PASSSEC = 34;
    SO_MARK = 36;
    SO_PROTOCOL = 38;
    SO_DOMAIN = 39;
    SO_RXQ_OVFL = 40;
    SO_WIFI_STATUS = 41;
    SO_PEEK_OFF = 42;
    SO_NOFCS = 43;
    SO_SELECT_ERR_QUEUE = 45;
    SO_BUSY_POLL = 46;
    SO_MAX_PACING_RATE = 47;
    SO_BPF_EXTENSIONS = 48;
    SO_INCOMING_CPU = 49;
    SO_CNX_ADVICE = 53;
    SO_MEMINFO = 55;
    SO_INCOMING_NAPI_ID = 56;
    SO_COOKIE = 57;
    SO_PEERGROUPS = 59;
    SO_ZEROCOPY = 60;
    SO_TXTIME = 61;
    /// With times of 64 bits on every architecture.
    SO_RCVTIMEO_NEW = 66;
    SO_SNDTIMEO_NEW = 67;
    SO_PREFER_BUSY_POLL = 69;
    SO_BUSY_POLL_BUDGET = 70;
    SO_NETNS_COOKIE = 71;
    SO_BUF_LOCK = 72;
    SO_RESERVE_MEM = 73;
    SO_TXREHASH = 74;
    SO_RCVMARK = 75;
    SO_PASSPIDFD = 76;
    SO_PEERPIDFD = 77;
    SO_RCVPRIORITY = 82;
    SO_PASSRIGHTS = 83;
    SO_INQ = 84;
    SO_RIGHTS_NOTRUNC = 85;
}

constants! {
    /// `LANDLOCK_ACCESS_FS_*`: what a Landlock rule lets programs do with
    /// files.
    #[derive(Default)]
    pub struct LandlockFs(u64);
    LANDLOCK_ACCESS_FS_EXECUTE = 1 << 0;
    LANDLOCK_ACCESS_FS_WRITE_FILE = 1 << 1;
    LANDLOCK_ACCESS_FS_READ_FILE = 1 << 2;
    LANDLOCK_ACCESS_FS_READ_DIR = 1 << 3;
    LANDLOCK_ACCESS_FS_REMOVE_DIR = 1 << 4;
    LANDLOCK_ACCESS_FS_REMOVE_FILE = 1 << 5;
    LANDLOCK_ACCESS_FS_MAKE_CHAR = 1 << 6;
    LANDLOCK_ACCESS_FS_MAKE_DIR = 1 << 7;
    LANDLOCK_ACCESS_FS_MAKE_REG = 1 << 8;
    LANDLOCK_ACCESS_FS_MAKE_SOCK = 1 << 9;
    LANDLOCK_ACCESS_FS_MAKE_FIFO = 1 << 10;
    LANDLOCK_ACCESS_FS_MAKE_BLOCK = 1 << 11;
    LANDLOCK_ACCESS_FS_MAKE_SYM = 1 << 12;
    LANDLOCK_ACCESS_FS_REFER = 1 << 13;
    LANDLOCK_ACCESS_FS_TRUNCATE = 1 << 14;
    LANDLOCK_ACCESS_FS_IOCTL_DEV = 1 << 15;
    LANDLOCK_ACCESS_FS_RESOLVE_UNIX = 1 << 16;
}
bitflags!(LandlockFs);

impl LandlockFs {
    /// Filesystem rights through ABI 3 that this kernel understands.
    pub fn v3_mask(version: u32) -> Self {
        if version == 0 {
            return Self::empty();
        }
        // ABI 1 uses all bits below REFER.
        let mut mask = Self(Self::LANDLOCK_ACCESS_FS_REFER.0 - 1);
        if version >= 2 {
            mask |= Self::LANDLOCK_ACCESS_FS_REFER;
        }
        if version >= 3 {
            mask |= Self::LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        mask
    }
}

constants! {
    /// `LANDLOCK_ACCESS_NET_*`: what a Landlock rule lets programs do with
    /// ports.
    #[derive(Default)]
    pub struct LandlockNet(u64);
    LANDLOCK_ACCESS_NET_BIND_TCP = 1 << 0;
    LANDLOCK_ACCESS_NET_CONNECT_TCP = 1 << 1;
    LANDLOCK_ACCESS_NET_BIND_UDP = 1 << 2;
    LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP = 1 << 3;
}
bitflags!(LandlockNet);

constants! {
    /// `LANDLOCK_SCOPE_*`: what a Landlock domain keeps its programs from
    /// doing to those outside.
    #[derive(Default)]
    pub struct LandlockScope(u64);
    LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0;
    LANDLOCK_SCOPE_SIGNAL = 1 << 1;
}
bitflags!(LandlockScope);

constants! {
    /// `LANDLOCK_CREATE_RULESET_*` flags of `landlock_create_ruleset`.
    pub struct LandlockCreate(u32);
    LANDLOCK_CREATE_RULESET_VERSION = 1 << 0;
    LANDLOCK_CREATE_RULESET_ERRATA = 1 << 1;
}

constants! {
    /// `LANDLOCK_RESTRICT_SELF_*` flags of `landlock_restrict_self`.
    pub struct LandlockRestrict(u32);
    LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF = 1 << 0;
    LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON = 1 << 1;
    LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF = 1 << 2;
    LANDLOCK_RESTRICT_SELF_TSYNC = 1 << 3;
    LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS = 1 << 4;
}
bitflags!(LandlockRestrict);

constants! {
    /// `enum landlock_rule_type`.
    pub struct LandlockRule(u32);
    LANDLOCK_RULE_PATH_BENEATH = 1;
    LANDLOCK_RULE_NET_PORT = 2;
}

/// Socket families, types and message flags. The uapi headers do not carry
/// them; the values are those of Linux's `include/linux/socket.h` and
/// `include/linux/net.h`, the same on both personalities.
pub mod socket {
    pub const AF_UNSPEC: u32 = 0;
    pub const AF_UNIX: u32 = 1;
    pub const AF_INET: u32 = 2;
    pub const AF_BRIDGE: u32 = 7;
    pub const AF_INET6: u32 = 10;
    pub const AF_NETLINK: u32 = 16;
    pub const AF_PACKET: u32 = 17;

    pub const SOCK_STREAM: u32 = 1;
    pub const SOCK_DGRAM: u32 = 2;
    pub const SOCK_RAW: u32 = 3;
    pub const SOCK_SEQPACKET: u32 = 5;
    /// The bits of `socket`'s type argument that name the type.
    pub const SOCK_TYPE_MASK: u32 = 0xf;
    pub const SOCK_NONBLOCK: u32 = 0o4000;
    pub const SOCK_CLOEXEC: u32 = 0o2000000;

    pub const MSG_OOB: u32 = 0x1;
    pub const MSG_PEEK: u32 = 0x2;
    pub const MSG_CTRUNC: u32 = 0x8;
    pub const MSG_TRUNC: u32 = 0x20;
    pub const MSG_DONTWAIT: u32 = 0x40;
    pub const MSG_EOR: u32 = 0x80;
    pub const MSG_WAITALL: u32 = 0x100;
    pub const MSG_ERRQUEUE: u32 = 0x2000;
    pub const MSG_NOSIGNAL: u32 = 0x4000;
    pub const MSG_WAITFORONE: u32 = 0x10000;
    pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;

    pub const SCM_RIGHTS: i32 = 1;
    pub const SCM_CREDENTIALS: i32 = 2;
    pub const SCM_PIDFD: i32 = 4;
    /// The most descriptors one `SCM_RIGHTS` message carries.
    pub const SCM_MAX_FD: usize = 253;

    pub const SHUT_RD: u32 = 0;
    pub const SHUT_WR: u32 = 1;
    pub const SHUT_RDWR: u32 = 2;
}

/// The flags of one read or write.
pub mod rw {
    values! {
        RWF_HIPRI: u32 = 0x1;
        RWF_DSYNC: u32 = 0x2;
        RWF_SYNC: u32 = 0x4;
        RWF_NOWAIT: u32 = 0x8;
        RWF_APPEND: u32 = 0x10;
        RWF_NOAPPEND: u32 = 0x20;
        RWF_ATOMIC: u32 = 0x40;
        RWF_DONTCACHE: u32 = 0x80;
        RWF_NOSIGNAL: u32 = 0x100;
    }
}

/// The `resolve` of `openat2`.
pub mod resolve {
    values! {
        RESOLVE_NO_XDEV: u64 = 0x1;
        RESOLVE_NO_MAGICLINKS: u64 = 0x2;
        RESOLVE_NO_SYMLINKS: u64 = 0x4;
        RESOLVE_BENEATH: u64 = 0x8;
        RESOLVE_IN_ROOT: u64 = 0x10;
        RESOLVE_CACHED: u64 = 0x20;
    }
}
