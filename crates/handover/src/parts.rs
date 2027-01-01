//! The objects of a record. Each has a number that others name it by, which
//! is not 0; a thread's and a process's is its id.
//!
//! A change to any of these structures changes the bytes of a section, so it
//! needs a new [`Section::VERSION`] and an example of that in `tests/records`.
//! So does a value that a kernel before would refuse or take for something else.
//! The example of the version before stays if [`Section::older`] reads that.
//!
//! Times are in nanoseconds of the monotonic clock, unless they say
//! otherwise. Pages and frames are numbers and not addresses.

mod consoles;
mod disks;
mod filters;
mod interfaces;
mod links;
mod made;
mod multicast;
mod native;
mod net;
mod netfilter;
mod pci;
mod queues;
mod raw;
mod rings;
mod routes;
mod tcp;
mod tun;
mod udp;
mod wireguard;

use alloc::vec::Vec;

pub use consoles::*;
pub use disks::*;
pub use filters::*;
pub use interfaces::*;
pub use links::*;
pub use made::*;
pub use multicast::*;
pub use native::*;
pub use net::*;
pub use netfilter::*;
pub use pci::*;
pub use queues::*;
pub use raw::*;
pub use rings::*;
pub use routes::*;
pub use tcp::*;
pub use tun::*;
pub use udp::*;
pub use wireguard::*;

use crate::{
    section::{self, Section},
    wire::{bits, choices, fields, Bytes, Field, Input},
    Why,
};

mod autofs;
mod bpf;
mod cairn;
mod files;
mod fuse;
mod groups;
mod ipc;
mod keys;
mod landlock;
mod log;
mod mounts;
mod namespaces;
mod nfs;
mod nfsd;
mod overlay;
mod requests;
mod screens;
mod seccomp;
mod swap;
mod terminals;
mod tmpfs;

pub use autofs::*;
pub use bpf::*;
pub use cairn::*;
pub use files::*;
pub use fuse::*;
pub use groups::*;
pub use ipc::*;
pub use keys::*;
pub use landlock::*;
pub use log::*;
pub use mounts::*;
pub use namespaces::*;
pub use nfs::*;
pub use nfsd::*;
pub use overlay::*;
pub use requests::*;
pub use screens::*;
pub use seccomp::*;
pub use swap::*;
pub use terminals::*;
pub use tmpfs::*;

macro_rules! sections {
    ($(
        $kind:literal $section:ident $name:literal version $version:literal
            $(with the bytes of $oldest:literal $(and often written as $written:literal)?)?,
    )*) => {
        $(impl Section for $section {
            const KIND: u32 = $kind;
            const NAME: &'static str = $name;
            const VERSION: u16 = $version;
            $(
                const OLDEST: u16 = $oldest;
                $(
                    const WRITTEN: u16 = $written;

                    fn version(&self) -> u16 {
                        self.needs_version()
                    }
                )?

                fn older(_version: u16, input: &mut Input<'_>) -> Result<Self, Why> {
                    Self::get(input)
                }
            )?
        })*

        /// What this kernel reads, in the order that a record has: a section
        /// names only objects of those before it, and of its own kind. The
        /// numbers of the kinds say nothing about that.
        pub const READS: &[crate::section::Reads] = &[$($section::READS),*];
    };
}

sections! {
    1 Machine "machine" version 6,
    2 Clock "clock" version 2,
    16 Setting "setting" version 1,
    50 Log "log" version 1,
    55 Consoles "virtual consoles" version 1,
    56 VirtualConsole "virtual console" version 1,
    96 Groups "control groups" version 1,
    97 Group "control group" version 2 with the bytes of 1 and often written as 1,
    98 GroupFile "file of a control group" version 1,
    178 GroupDisks "disks of a control group" version 1,
    105 BpfNumbers "numbers of BPF" version 1,
    100 BpfMap "BPF map" version 1,
    101 BpfProgram "BPF program" version 1,
    102 GroupPrograms "BPF programs of a control group" version 1,
    104 UserNamespace "user namespace" version 1,
    116 Namespace "namespace" version 6 with the bytes of 5,
    117 View "view" version 5,
    137 ViewTime "time of a view" version 1,
    156 ApartTree "tree of mounts apart" version 1,
    166 PciFunction "PCI function" version 1,
    54 DiskSettings "settings of a disk" version 1,
    151 LowerDisk "disk below others" version 1,
    149 MappedDisk "mapped disk" version 1,
    150 MappedTarget "target of a mapped disk" version 1,
    32 DiskFilesystem "disk filesystem" version 3,
    163 CairnVolume "cairn volume" version 1,
    33 MemoryFilesystem "memory filesystem" version 2,
    37 KernelFilesystem "kernel filesystem" version 3,
    38 MountedFilesystem "mounted filesystem" version 3,
    39 NamedFile "named file" version 3,
    40 Mount "mount" version 4,
    138 SwapArea "swap area" version 1,
    41 NextNumbers "next numbers" version 2,
    112 Ipc "IPC tables" version 1,
    113 Segment "shared memory segment" version 1,
    114 SemaphoreSet "semaphore set" version 1,
    115 MessageQueue "message queue" version 1,
    120 QueueDirectory "directory of message queues" version 1,
    118 PosixQueue "POSIX message queue" version 1,
    64 Network "network" version 2,
    94 NetNamespace "network namespace" version 1,
    71 Interfaces "interfaces" version 2,
    65 Interface "interface" version 3 with the bytes of 2,
    90 TunDevice "tun device" version 2,
    92 MadeInterface "made interface" version 2 with the bytes of 1,
    93 BridgePort "port of a bridge" version 1,
    106 BridgeStations "stations of a bridge" version 1,
    128 WireguardDevice "WireGuard device" version 1,
    130 WireguardPeer "WireGuard peer" version 1,
    131 WireguardPrefixes "WireGuard prefixes" version 1,
    95 TransmitQueue "transmit queue" version 1,
    135 MulticastRouters "multicast routers" version 1,
    136 GroupReports "reports of a group" version 1,
    66 InterfaceAddress "interface address" version 2,
    75 Routing "routing" version 2,
    70 Nexthop "nexthop" version 2,
    67 Route "route" version 3,
    76 TimedRoute "timed route" version 3,
    68 RouteRule "rule for routes" version 2,
    69 Neighbor "neighbor" version 2,
    3 Object "object" version 6 with the bytes of 4,
    4 Space "address space" version 7 with the bytes of 5,
    5 Runs "pages" version 2,
    99 Payers "who pays for pages" version 1,
    139 SwappedPages "pages in swap" version 1,
    6 Terminal "terminal" version 2,
    22 PseudoTerminal "pseudo-terminal" version 1,
    141 Screen "screen" version 1,
    143 ScreenText "text on a screen" version 1,
    17 Pipe "pipe" version 1,
    18 EventFd "eventfd" version 1,
    19 TimerFd "timerfd" version 1,
    72 TcpSocket "tcp socket" version 4,
    73 TcpConnection "tcp connection" version 1,
    74 TcpClosed "closed tcp connection" version 2,
    77 UdpSocket "udp socket" version 2,
    85 RawSocket "raw socket" version 2,
    86 PacketSocket "packet socket" version 2,
    91 TunQueue "tun queue" version 2,
    20 Epoll "epoll" version 1,
    152 NativeQueue "queue of connections" version 1,
    158 IoRing "ring of io_uring" version 1,
    167 PacketRing "ring of a packet socket" version 1,
    121 Ruleset "Landlock ruleset" version 1,
    122 Rules "Landlock rules" version 1,
    123 Layer "Landlock layer" version 1,
    21 UnixSocket "UNIX socket" version 4,
    8 Credentials "credentials" version 3,
    87 NetlinkSocket "netlink socket" version 2,
    81 PacketFilter "packet filter" version 2,
    179 LegacyTables "tables of iptables-legacy" version 1,
    82 TrackedConnections "tracked connections" version 2,
    7 File "file" version 25 with the bytes of 22,
    148 LoopDisk "loop disk" version 1,
    168 MemoryDisk "disk in memory" version 2 with the bytes of 1 and often written as 1,
    171 MemoryFrames "frames of a disk in memory" version 1,
    157 TreeHolder "holder of a tree of mounts" version 1,
    13 Handlers "signal handlers" version 1,
    14 Places "places" version 2,
    15 Descriptors "descriptors" version 1,
    42 Locks "locks" version 2 with the bytes of 1,
    43 Lease "lease" version 1,
    44 Watches "watches" version 2 with the bytes of 1,
    45 Heard "events of watches" version 1,
    46 Unread "unread text" version 1,
    47 MappedFile "mapped file" version 1,
    48 Autofs "autofs" version 1,
    49 AutofsFiles "files of an autofs" version 1,
    53 Requests "requests of io_setup" version 1,
    51 LogReader "reader of the log" version 1,
    52 VariableFile "file of a firmware variable" version 1,
    103 GroupOpening "opening of a control group" version 2,
    31 Devpts "devpts" version 1,
    24 Overlay "overlay" version 2 with the bytes of 1,
    25 OverlayFiles "files of an overlay" version 1,
    144 NfsMount "mount of NFS" version 1,
    145 NfsFiles "files of NFS" version 1,
    146 NfsOpens "opens of NFS" version 1,
    147 NfsLocks "locks of NFS" version 1,
    170 NfsServer "NFS server" version 1,
    173 NfsServerClients "clients of an NFS server" version 1,
    175 NfsServerSession "session at an NFS server" version 1,
    176 NfsServerOpens "opens at an NFS server" version 1,
    177 NfsServerConnection "connection of an NFS server" version 1,
    159 FuseConnection "connection of FUSE" version 2 with the bytes of 1,
    160 FuseFiles "files of FUSE" version 1,
    161 FuseOpens "opens of FUSE" version 1,
    162 FuseLockOwners "lock owners of FUSE" version 1,
    9 Process "process" version 7,
    142 ConsoleControl "control of virtual consoles" version 1,
    107 CallFilter "seccomp filter" version 1,
    111 CallLimits "limits of calls" version 1,
    10 Thread "thread" version 6,
    108 Key "key" version 2,
    109 Keyrings "keyrings" version 2,
    119 SemaphoreUndo "semaphore undo" version 1,
    124 SemaphoreWait "wait for semaphores" version 1,
    23 ProcessTimer "timer" version 1,
    28 Gone "something that is gone" version 5,
    29 Interests "interests" version 1,
    153 Handles "handles of a queue" version 2 with the bytes of 1 and often written as 1,
    154 QueueEvents "events of a queue" version 2 with the bytes of 1 and often written as 1,
    30 Messages "messages" version 1,
    78 Datagrams "datagrams" version 1,
    80 SentDatagram "sent datagram" version 1,
    88 Frames "frames" version 1,
    89 Notices "netlink messages" version 1,
    84 SocketFilter "socket filter" version 1,
    169 SocketProgram "BPF program of a socket" version 1,
    132 SocketAttributes "socket attributes" version 1,
    133 FurtherOptions "further socket options" version 1,
    134 FrameMarks "marks of frames" version 1,
    11 X86Registers "x86_64 registers" version 2,
    12 Aarch64Registers "aarch64 registers" version 2,
    165 DiskInodes "disk inodes" version 1,
    34 MemoryInodes "memory inodes" version 1,
    35 MemoryNames "memory names" version 1,
    36 MemoryAttributes "memory attributes" version 1,
    79 Waiting "waiting bytes" version 1,
}

fields! {
    /// What belongs to no program.
    pub struct Machine {
        /// The id that the next process gets.
        pub next_pid: i32,
        /// The random bytes of `/proc/sys/kernel/random/boot_id`.
        pub boot_id: [u8; 16],
        pub host_name: Bytes,
        pub domain_name: Bytes,
        /// How often the random generator started anew. The vDSO's data page
        /// shows it to programs, so it only ever goes up.
        pub random_generation: u64,
        /// The inode number of the next pipe or socket without a name.
        pub next_inode: u64,
        /// The number of the next eventfd under `/proc/<pid>/fdinfo`.
        pub next_eventfd: u64,
        /// The next number that tells processes and threads apart.
        pub next_serial: u64,
        /// The inode number of the next namespace.
        pub next_namespace: u64,
        /// The number of the audit session that a login began last.
        pub last_session: u32,
        /// The file under which programs of another architecture run, or 0.
        pub translator: u32,
    }

    /// The clock, by the counter of the CPUs, which runs on through the
    /// change. Rates are nanoseconds for a tick, with 32 bits after the point,
    /// and not 0.
    pub struct Clock {
        /// The counter when the monotonic clock read `base_nanos`.
        pub base_ticks: u64,
        pub base_nanos: u64,
        pub nanos_per_tick: u64,
        /// What the wall clock is ahead of the monotonic one.
        pub wall_offset: u64,
        /// The counter at the start of the first kernel, and its own rate.
        pub boot_ticks: u64,
        pub boot_nanos_per_tick: u64,
        pub steering: Steering,
    }

    /// What `adjtimex` and `adjtime` had the clock do. An amount of time to gain,
    /// and what is gained in a second, are nanoseconds with 32 bits after the
    /// point.
    pub struct Steering {
        /// `STA_*`, and `TIME_*` as if the clock were right.
        pub status: i32,
        pub state: i32,
        /// The second at whose start the leap second is, or the last there is.
        pub leap: i64,
        /// What is left to gain of an offset, and how much of it goes in a
        /// second.
        pub offset: i64,
        pub piece: i64,
        /// The same for `adjtime`.
        pub adjustment: i128,
        pub adjustment_piece: i64,
        pub frequency: i64,
        /// As `struct timex` has these four.
        pub constant: i64,
        pub tick: i64,
        pub max_error: i64,
        pub estimated_error: i64,
        /// The second of the last offset, on the wall clock.
        pub reference: i64,
        /// The seconds that international atomic time is ahead.
        pub tai: i32,
        /// When what is left was worked out: on the monotonic clock, and the
        /// second on the wall clock.
        pub last: u64,
        pub second: i64,
    }

    /// A file under `/proc/sys` that has another value than the kernel gave it.
    /// Whatever takes the value from a program takes it from the record.
    pub struct Setting {
        /// Below `/proc/sys`, such as `vm/max_map_count`.
        pub path: Bytes,
        /// What the file reads as, with the newline at the end.
        pub value: Bytes,
    }

    /// What all sockets have together.
    pub struct Network {
        /// Of the hashes that others see: where the sequence numbers, the
        /// timestamps and the ports of connections start.
        pub key: [u64; 2],
        /// Of the hashes that stay within the machine, one of which says who of
        /// several sockets at one port gets the packets of a peer.
        pub key_of_tables: [u64; 2],
        /// Since when no packet came or went.
        pub quiet_since: u64,
    }

    /// Pages that programs map and that are not private to an address space.
    pub struct Object {
        pub number: u32,
        pub contents: Contents,
        /// The length in bytes. A mapping may go on after it, where there is
        /// nothing. 0 for a file, which has its own.
        pub len: u64,
    }

    pub struct Space {
        pub number: u32,
        /// The file with its program, if it ever ran one.
        pub executable: Option<Place>,
        pub stack_top: u64,
        /// What the stack leaves free below its strings.
        pub below_strings: u64,
        /// Mappings that may go anywhere go downwards from here.
        pub mmap_top: u64,
        /// Where a position-independent program starts.
        pub program: u64,
        /// What lies between the program and its heap.
        pub before_heap: u64,
        pub heap_start: u64,
        pub heap_end: u64,
        /// Where the vDSO's code starts, or 0.
        pub vdso: u64,
        /// Where a signal handler returns that names no other place, or 0.
        pub sigreturn: u64,
        pub arguments: [u64; 2],
        pub environment: [u64; 2],
        pub auxv: Bytes,
        /// The most pages that ever were mapped, and in memory.
        pub most_pages: [u64; 2],
        /// What `mlockall` gives new mappings.
        pub future: Marks,
        /// `PR_SET_DUMPABLE`.
        pub dumpable: u16,
        /// `PR_SET_MDWE`, which version 5 has a 0 for.
        pub exec_gain: u16,
        /// `/proc/<pid>/coredump_filter`.
        pub dump_filter: u32,
        /// What `MEMBARRIER_CMD_GET_REGISTRATIONS` gives.
        pub barriers: u32,
        /// The number of the one that somebody has to be privileged in to look
        /// into it.
        pub user_namespace: u32,
        /// In the order of their addresses.
        pub mappings: Vec<Mapping>,
    }

    pub struct Mapping {
        pub start: u64,
        pub end: u64,
        pub protection: Protection,
        pub marks: Marks,
        /// The object below the private pages, or 0 for zeroes. With
        /// `is_shared`, stores go to the object, which there is then.
        pub object: u32,
        pub is_shared: bool,
        /// The page of the object at the start.
        pub first_page: u64,
        pub name: Name,
    }

    /// Where the pages of an object or the private ones of an address space
    /// are. There may be several for one owner, one after the other, as each
    /// has [so many](Runs::MOST) at the most.
    pub struct Runs {
        pub owner: Owner,
        pub runs: Vec<Run>,
    }

    /// Pages next to each other in frames next to each other.
    pub struct Run {
        /// The number of the first page, in the address space or the object.
        pub page: u64,
        pub frame: u64,
        pub count: u32,
        pub marks: RunMarks,
    }

    pub struct Terminal {
        pub number: u32,
        /// The device number, as `stat` shows it.
        pub device: u64,
        /// `struct termios2`, now and as a hangup leaves it.
        pub settings: [u8; 44],
        pub initial: [u8; 44],
        /// `struct termios` with what `TIOCSLCKTRMIOS` locked.
        pub locks: [u8; 36],
        /// Rows, columns, and the size in pixels.
        pub window: [u16; 4],
        /// The session that it controls, and its foreground group, or 0.
        pub session: i32,
        pub foreground: i32,
        /// The output is stopped.
        pub is_stopped: bool,
        /// Only `TCOON` lets it go on.
        pub is_stopped_by_call: bool,
        /// `TIOCEXCL`.
        pub is_exclusive: bool,
        pub input: Typed,
    }

    /// Input that a program gets line by line.
    pub struct Lines {
        /// Whole lines. One without a byte is an end of file.
        pub lines: Vec<Bytes>,
        pub editing: Bytes,
        /// The column where the line that is edited starts.
        pub start_column: u32,
        /// The next byte is taken as it is.
        pub is_literal_next: bool,
    }

    /// What programs see of a file that has no name, such as a pipe.
    pub struct Nameless {
        pub inode: u64,
        pub user: u32,
        pub group: u32,
        pub mode: u32,
    }

    pub struct Pipe {
        pub number: u32,
        pub file: Nameless,
        /// Whose pages in pipes it counts among.
        pub counts_for: u32,
        /// How many bytes it has room for.
        pub size: u64,
        /// How many bytes it has, which are in sections of their own.
        pub waiting: u64,
        /// How often an end to read from and one to write to was opened.
        pub readers_ever: u64,
        pub writers_ever: u64,
    }

    /// The object that has some bytes, by the kind of its section and its
    /// number.
    pub struct Holder {
        pub kind: u32,
        pub number: u32,
    }

    /// Some of the bytes that wait in an object. All parts of one but the last are
    /// [`PART`](crate::waiting::PART) long, and none is empty.
    pub struct Waiting {
        pub holder: Holder,
        /// Counted from 0.
        pub part: u32,
        /// What programs sent to each other may be secret.
        pub data: Payload,
    }

    pub struct EventFd {
        pub number: u32,
        /// What `/proc/<pid>/fdinfo` calls it.
        pub id: u64,
        pub count: u64,
        /// Whether a read takes 1 of the count and not all.
        pub is_semaphore: bool,
    }

    pub struct TimerFd {
        pub number: u32,
        /// `CLOCK_*`, as `timerfd_create` had it.
        pub clock: i32,
        pub countdown: Countdown,
        /// Whether its times are on the wall clock.
        pub is_walled: bool,
        /// How often it ran out since the last read.
        pub expirations: u64,
        /// The period asked for, in seconds and nanoseconds.
        pub interval: [u64; 2],
        /// Those of the last `timerfd_settime`.
        pub flags: u32,
        /// Whether setting the wall clock cancels it, and whether that
        /// happened and nobody read it yet.
        pub cancels: bool,
        pub is_canceled: bool,
    }

    /// A timer that somebody has to take notice of each time that it runs out.
    pub struct Countdown {
        pub phase: Phase,
        pub due: u64,
        /// 0 for one that runs out once.
        pub interval: u64,
        /// The periods that passed by while it stood still.
        pub passed: u64,
        /// What `timer_getoverrun` says.
        pub overrun: i32,
    }

    /// Options of a socket of any family that mean something to those of the
    /// Internet alone.
    pub struct KeptOptions {
        /// A bit for each that is on, by its number.
        pub on: u32,
        pub linger: [i32; 2],
        pub priority: u32,
        /// The number of the interface of `SO_BINDTODEVICE`, or 0.
        pub device: u32,
    }

    /// `SO_TIMESTAMP` and its relatives.
    pub struct StampOptions {
        /// The number of the one that is on.
        pub legacy: Option<u32>,
        /// Those of `SO_TIMESTAMPING`, and whether they came by its newer
        /// number.
        pub flags: u32,
        pub is_new: bool,
        /// `SIOCGSTAMP` asked before.
        pub was_asked: bool,
    }

    /// A socket of TCP. Those that no file is open for have a connection, which
    /// says why they are there, or a server of NFS has them.
    pub struct TcpSocket {
        pub number: u32,
        /// The number of its network namespace.
        pub net: u32,
        pub file: Nameless,
        /// Of IPv6, which may take connections over IPv4 too.
        pub is_v6: bool,
        pub options: SocketOptions,
        pub own_options: TcpOptions,
        /// The other groups of who opened it.
        pub groups: Vec<u32>,
        /// The control group that it was made in, or 0 if that is forgotten.
        pub control_group: u64,
        /// What it is bound to.
        pub local: Option<Address>,
        /// None if it is bound to an address alone, or to nothing, and for most
        /// connections that are over.
        pub hold: Option<PortShare>,
        /// A program chose the port and not the kernel.
        pub has_chosen_port: bool,
        pub life: TcpLife,
    }

    /// One end of what a socket sends and receives.
    pub struct Address {
        pub host: Host,
        pub port: u16,
        /// Those of `struct sockaddr_in6`, or 0.
        pub flow: u32,
        pub scope: u32,
    }

    /// How a socket has a port that it is bound to or listens on.
    pub struct PortHold {
        /// Its place among all that have the port. Of several that could get a
        /// packet it says who does.
        pub place: u32,
        pub rights: PortRights,
    }

    /// Who else may have a port that somebody has. That stays as it was when the
    /// port was taken, whatever became of the options of the socket since.
    pub struct PortRights {
        pub user: u32,
        /// The only interface that it takes packets from, or 0.
        pub device: u32,
        pub marks: HoldMarks,
    }

    pub struct TcpListener {
        /// How many connections may wait for `accept`.
        pub backlog: u32,
        /// The numbers of the sockets that do, the oldest first.
        pub queue: Vec<u32>,
    }

    /// The options that every socket of the Internet has. Most are 0 if nobody
    /// set them.
    pub struct SocketOptions {
        /// Who opened the socket, as files have it.
        pub user: u32,
        pub group: u32,
        pub switches: Switches,
        pub priority: u32,
        /// `SO_MAX_PACING_RATE`, in bytes for a second.
        pub rate: u64,
        /// `SO_INCOMING_CPU`.
        pub cpu: Option<u16>,
        /// The flags of `SO_TXTIME`.
        pub departures: Option<u32>,
        pub mark: u32,
        /// `SO_BINDTODEVICE`, by the number of the interface.
        pub device: u32,
        /// `SO_SNDBUF` and `SO_RCVBUF`, as `getsockopt` shows them.
        pub buffers: [u32; 2],
        /// `SO_SNDTIMEO` and `SO_RCVTIMEO`.
        pub timeouts: [Option<u64>; 2],
        /// `SO_RCVLOWAT`.
        pub low_water: u32,
        /// `SO_PEEK_OFF`.
        pub peek_offset: i32,
        /// The seconds of `SO_LINGER`.
        pub linger: Option<u32>,
        /// `IP_LOCAL_PORT_RANGE`.
        pub port_range: u32,
        pub type_of_service: u8,
        pub hops: u8,
        /// `IPV6_UNICAST_HOPS`.
        pub hops6: Option<u8>,
        /// `IP_UNICAST_IF`, `IPV6_UNICAST_IF` and `IPV6_PKTINFO`.
        pub interfaces: [u32; 3],
        /// `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER`.
        pub discover: [u32; 2],
        /// `IPV6_MTU`.
        pub fragments6: u32,
        /// `IPV6_ADDR_PREFERENCES`.
        pub preferences: u32,
        pub multicast: MulticastOptions,
        pub multicast6: MulticastOptions,
        /// `IP_MULTICAST_IF`.
        pub multicast_address: [u8; 4],
        pub tells: Tells,
        pub stamps: StampOptions,
    }

    /// How packets to a group leave, and which come.
    pub struct MulticastOptions {
        pub interface: u32,
        pub hops: u8,
        pub is_looped: bool,
        /// `IP_MULTICAST_ALL`.
        pub takes_all: bool,
    }

    /// The options of `IPPROTO_TCP`.
    pub struct TcpOptions {
        pub has_no_delay: bool,
        pub is_corked: bool,
        pub has_quick_ack: bool,
        /// `TCP_KEEPIDLE` and `TCP_KEEPINTVL`.
        pub keep_times: [Option<u64>; 2],
        pub keep_count: Option<u8>,
        /// `TCP_DEFER_ACCEPT`, in seconds.
        pub defer_accept: u32,
        pub syn_count: u32,
        pub max_segment: u32,
        /// In milliseconds.
        pub user_timeout: u32,
        /// `TCP_FASTOPEN`.
        pub fast_open: u32,
        pub linger2: i32,
        pub window_clamp: u32,
        /// `TCP_NOTSENT_LOWAT`.
        pub unsent_low_water: u32,
        /// That of the packet that began an accepted connection.
        pub arrived_type_of_service: u8,
    }

    pub struct Epoll {
        pub number: u32,
        /// The user whom its interests count for.
        pub user: u32,
    }

    /// What an epoll watches. There may be several for one, one after the
    /// other, as each has [so many](Interests::MOST) at the most.
    pub struct Interests {
        pub epoll: u32,
        pub interests: Vec<Interest>,
    }

    /// One is known by its descriptor and its file, and they are in the order
    /// of both.
    pub struct Interest {
        /// What the file was called when it was added.
        pub descriptor: u32,
        pub file: u32,
        /// `EPOLL*`. Without those to wait for, it is off until
        /// `EPOLL_CTL_MOD`.
        pub events: u32,
        pub data: u64,
        /// For a signalfd: the process whose signals it is told of, which is the
        /// one that added it, or 0 if that is gone. 0 for every other file.
        pub signals_of: i32,
    }

    /// An `AF_UNIX` socket.
    pub struct UnixSocket {
        pub number: u32,
        pub file: Nameless,
        /// The extended attributes that programs gave it, in their order.
        pub attributes: Vec<Attribute>,
        pub kind: SocketKind,
        pub address: UnixAddress,
        /// Others find it by its address. An end that `accept` returns has that
        /// of its listener, which others find instead.
        pub is_found: bool,
        /// The file by which others find one with a path, whether or not the path
        /// still leads there.
        pub bound: Option<Place>,
        pub role: Role,
        /// It is an end of a connection that nobody has accepted.
        pub is_unaccepted: bool,
        /// No file leads to it any more, but another socket does.
        pub is_closed: bool,
        /// `SHUT_RD` and `SHUT_WR`, of this end or the other.
        pub is_read_shut: bool,
        pub is_write_shut: bool,
        /// What `SO_ERROR` takes, or 0.
        pub error: u32,
        pub peer: Option<Peer>,
        pub options: UnixOptions,
        /// How many bytes its messages have, which are in sections of their own.
        pub waiting: u64,
        /// The last [`Layer`] of who made it, or 0.
        pub domain: u32,
        /// The network namespace that it was made in, where others find it by
        /// an abstract name.
        pub net: u32,
    }

    pub struct Attribute {
        pub name: Bytes,
        pub value: Bytes,
    }

    /// The extended attributes that programs gave a socket, in their order. One
    /// without any has no such section, and a UNIX socket has them itself.
    pub struct SocketAttributes {
        pub socket: Holder,
        pub attributes: Vec<Attribute>,
    }

    /// Who was at the other end of a connection when it was made.
    pub struct Peer {
        pub sender: Sender,
        pub groups: Vec<u32>,
    }

    /// A process, which may be gone, and the user and the group that it acted
    /// as.
    pub struct Sender {
        /// The serial number of the process.
        pub process: u64,
        pub user: u32,
        pub group: u32,
    }

    pub struct Listening {
        pub backlog: u64,
        /// The other ends of the connections that nobody has accepted, the
        /// first one first.
        pub pending: Vec<u32>,
    }

    /// What `setsockopt` set.
    pub struct UnixOptions {
        pub send_buffer: u32,
        pub receive_buffer: u32,
        /// `SO_PASSCRED`, `SO_PASSPIDFD` and `SO_PASSRIGHTS`.
        pub passes: [bool; 3],
        pub kept: KeptOptions,
        pub stamps: StampOptions,
        pub peek_offset: i32,
        /// `SO_INQ`
        pub tells_what_is_left: bool,
        pub low_water: i32,
        pub receive_timeout: Option<u64>,
        pub send_timeout: Option<u64>,
    }

    /// Messages that wait in a socket. There may be several of these for one,
    /// one after the other, as each has [so many](Messages::MOST) at the most.
    /// The bytes of all messages of a socket follow each other in [`Waiting`].
    pub struct Messages {
        pub socket: u32,
        pub messages: Vec<Message>,
    }

    pub struct Message {
        pub len: u32,
        /// How many of its bytes a reader of a stream has taken.
        pub taken: u32,
        pub is_peeked: bool,
        /// The files that go with it.
        pub files: Vec<u32>,
        /// The user whose files in flight it counts among, and as how many. It
        /// does so until all of it is read, also if somebody has the files.
        pub counts_for: u32,
        pub counts: u32,
        /// If one of the ends wanted to know.
        pub sender: Option<Sender>,
        pub from: UnixAddress,
        /// When it came, on the wall clock.
        pub at: Option<u64>,
        /// For a datagram: the socket that sent it, or 0 if that is gone.
        pub sent_by: u32,
    }

    /// An open file, which several descriptors may name.
    pub struct File {
        pub number: u32,
        /// `O_*`. Only that of a disk has `O_EXCL`, if it keeps others out.
        pub flags: u32,
        pub notice: Option<Notice>,
        pub to: To,
    }

    /// A terminal that programs have open.
    pub struct Line {
        pub node: Node,
        pub terminal: u32,
        /// It goes on after a hangup, as one of `/dev/console` does.
        pub outlives_hangup: bool,
        /// The terminal hung up since it was opened.
        pub is_hung_up: bool,
    }

    /// An end of a pipe. The flags of the file say which.
    pub struct End {
        pub pipe: u32,
        /// How many writers the pipe had had when this end was opened, if none
        /// was left.
        pub alone_since: Option<u64>,
    }

    pub struct Credentials {
        pub number: u32,
        /// Real, effective, saved and for files.
        pub users: [u32; 4],
        pub groups: [u32; 4],
        pub others: Vec<u32>,
        pub inheritable: u64,
        pub permitted: u64,
        pub effective: u64,
        pub bounding: u64,
        pub ambient: u64,
        pub securebits: u32,
        /// The number of the one that they are in.
        pub user_namespace: u32,
        /// The last [`Layer`] of the Landlock domain, or 0 without one.
        pub domain: u32,
    }

    /// What processes do about signals, which some share.
    pub struct Handlers {
        pub number: u32,
        /// Those that a program changed, in the order of their signals.
        pub handlers: Vec<Handler>,
    }

    /// What `CLONE_FS` has threads share.
    pub struct Places {
        pub number: u32,
        pub root: Place,
        pub working: Place,
        pub umask: u32,
    }

    /// The table of descriptors that `CLONE_FILES` has threads share.
    pub struct Descriptors {
        pub number: u32,
        pub descriptors: Vec<Descriptor>,
    }

    pub struct Process {
        pub pid: i32,
        /// The PID namespace that it is in, which has its number there.
        pub namespace: u32,
        /// 0 without a parent.
        pub parent: i32,
        /// Its place among the children of that, the oldest one first.
        pub place: u32,
        /// The thread of the parent that made it, or 0 if that ended or the
        /// process has another parent since.
        pub mother: i32,
        /// What the parent hears when it ends, or 0.
        pub exit_signal: u32,
        /// [`Process::programs_run`] of the parent when that was chosen. If
        /// it has run another since, it hears `SIGCHLD`.
        pub parent_programs: u64,
        /// `CLONE_AUTOREAP`.
        pub leaves_no_zombie: bool,
        pub group: i32,
        pub session: i32,
        /// The number of its control group.
        pub control_group: u64,
        pub life: Life,
        /// What the parent has not asked for yet.
        pub news: News,
        /// How often signals stopped it, and which one did last.
        pub stops: u64,
        pub last_stop: u32,
        /// Those of its first thread, or 0 once it has ended.
        pub space: u32,
        /// Those of its first thread, also after the end of that.
        pub credentials: u32,
        pub handlers: u32,
        /// The `e_machine` of its program.
        pub machine: u16,
        /// Its program may make calls of Epitaph's own.
        pub is_native: bool,
        pub started: u64,
        /// The terminal that controls it, or 0.
        pub terminal: u32,
        /// For the leader of a session whose terminal hung up: the foreground
        /// group and the session, which hear of its end.
        pub hung_up: Option<[i32; 2]>,
        /// Soft and hard, by the numbers of `RLIMIT_*`.
        pub limits: [[u64; 2]; 16],
        pub pending: Vec<Signal>,
        /// `SIGALRM`'s, and those that count the time of the process.
        pub timers: [Timer; 3],
        /// The id from which `timer_create` looks for a free one.
        pub next_timer: i32,
        /// `PR_SET_PDEATHSIG`, or 0.
        pub death_signal: u32,
        /// `PR_SET_PTRACER`: a process, or 0 for none and -1 for any.
        pub tracer: i32,
        pub is_subreaper: bool,
        /// The value, and the least that it may set without privilege.
        pub oom_score_adj: [i32; 2],
        /// Its program started at random addresses.
        pub is_randomized: bool,
        pub programs_run: u64,
        /// What the threads that ended used, and the children that it waited
        /// for, with theirs.
        pub ended: Usage,
        pub children: Usage,
        /// The most bytes in memory: of itself, and of any of those children.
        pub most_resident: [u64; 2],
        /// The name and the login of its first thread, if that ended.
        pub first: Option<First>,
        /// Tells it from every other process and thread that there was, or 0 if
        /// nobody asked. A pidfd has it as its inode number.
        pub serial: u64,
        /// The core dump that somebody got of it.
        pub dump: Option<Dump>,
    }

    pub struct Dump {
        /// The signal and `si_code` that it is for.
        pub signal: u32,
        pub code: u32,
        /// As `PR_GET_DUMPABLE` has it.
        pub dumpable: u32,
    }

    /// A process that somebody waited for, or a thread that has ended. Pidfds
    /// still name it, and sockets if it is a process.
    pub struct Gone {
        pub serial: u64,
        /// The number of its last control group, which may be gone as well.
        pub control_group: u64,
        /// The PID namespace that it was in.
        pub namespace: u32,
        pub was: Was,
    }

    pub struct Ended {
        /// The id that it had, which another may have.
        pub pid: i32,
        /// The number that it had in each PID namespace below the initial one,
        /// its own last.
        pub numbers: Vec<i32>,
        /// As `wait4` had it.
        pub status: u32,
        pub dump: Option<Dump>,
    }

    /// What is left of a thread that gave its process the number.
    pub struct First {
        /// Up to 15 bytes, and zeroes.
        pub name: [u8; 16],
        /// The user and the session of the login.
        pub login: [u32; 2],
        /// The user namespace that somebody has to be privileged in to look into
        /// it, unless others of its user may.
        pub guard: Option<u32>,
    }

    /// `struct sigaction` as the kernel has it.
    pub struct Handler {
        pub signal: u32,
        pub function: u64,
        pub flags: u64,
        pub restorer: u64,
        pub mask: u64,
    }

    pub struct Signal {
        /// `siginfo_t`.
        pub info: [u8; 128],
        /// The sender made it up.
        pub is_claimed: bool,
        /// It is the one of the timer that it names, which stands still until
        /// somebody takes it.
        pub is_of_timer: bool,
    }

    /// A timer of `timer_create`.
    pub struct ProcessTimer {
        pub process: i32,
        /// What the process knows it by, from 0.
        pub id: i32,
        /// Whose timers it counts among.
        pub counts_for: u32,
        /// The clock, and the number that it was named by.
        pub clock: TimerClock,
        pub named: i32,
        /// Its times are on the monotonic clock, as they were relative ones, and
        /// setting the wall clock does not change them.
        pub is_relative: bool,
        pub countdown: Countdown,
        pub tells: TimerTells,
        /// `sigev_signo`, and `sigev_value` if there was one.
        pub signal: i32,
        pub value: Option<u64>,
        /// Its signal is still to be sent: nobody would have taken it, or it
        /// was on its way.
        pub is_unsent: bool,
    }

    /// A clock of CPU time.
    pub struct CpuTime {
        pub of: Worker,
        pub kind: TimeKind,
    }

    /// What `getrusage` and `/proc/<pid>/io` add up.
    pub struct Usage {
        /// Nanoseconds in user mode and in the kernel.
        pub time: [u64; 2],
        /// Page faults without a disk, and with one.
        pub faults: [u64; 2],
        /// Switches to another thread as it waited, and as its turn was over.
        pub switches: [u64; 2],
        /// In the order of `/proc/<pid>/io`.
        pub io: [u64; 7],
    }

    pub struct Descriptor {
        pub number: u32,
        pub is_closed_by_exec: bool,
        pub file: u32,
    }

    pub struct Thread {
        pub tid: i32,
        pub process: i32,
        pub goes_on: GoesOn,
        /// What `restart_syscall` goes on with.
        pub resumes: Option<Resume>,
        pub credentials: u32,
        pub view: u32,
        pub places: u32,
        pub descriptors: u32,
        pub started: u64,
        /// Up to 15 bytes, and zeroes.
        pub name: [u8; 16],
        /// `set_tid_address` and `set_robust_list`, or 0.
        pub clear_child_tid: u64,
        pub robust_list: u64,
        /// The address, the length and the signature of `rseq`, or zeroes.
        pub rseq: [u64; 3],
        pub blocked: u64,
        /// What it blocks again after a call that waits with other signals
        /// blocked, such as `rt_sigsuspend`.
        pub blocked_before: Option<u64>,
        /// The address, the flags and the size of `sigaltstack`.
        pub alternate_stack: [u64; 3],
        pub pending: Vec<Signal>,
        /// `SCHED_*`, the real-time priority and the nice value.
        pub policy: u32,
        pub priority: u32,
        pub nice: i32,
        pub is_reset_on_fork: bool,
        /// A bit for each CPU that it asked for. Its control group may have
        /// only some of them.
        pub wish: u64,
        /// The mode of `set_mempolicy` with its flags, and a bit for each node.
        pub memory_policy: u32,
        pub memory_nodes: u64,
        /// The one that it has, and the one that it goes back to.
        pub timer_slack: [u64; 2],
        /// As `ioprio_get` has it, and a number that is the same for those that
        /// `CLONE_IO` has share it, or 0.
        pub io_priority: u32,
        pub io_context: u32,
        /// A number that is the same for those that `CLONE_SYSVSEM` has take
        /// back their semaphore operations together, or 0.
        pub semaphores: u32,
        pub has_no_new_privs: bool,
        /// Those of [`CallLimits`], or 0.
        pub limits: u32,
        /// It took a user who has more processes than the limit, which its
        /// next `execve` answers for.
        pub is_over_limit: bool,
        /// `personality`.
        pub persona: u32,
        /// The user and the session of the login.
        pub login: [u32; 2],
        pub used: Usage,
        /// As that of a process. A pidfd of the first thread names the process.
        pub serial: u64,
    }

    /// A call that was interrupted, or moved a part of what it was to move. The
    /// registers have its arguments, and what it returns if it does not go on.
    pub struct Call {
        pub like: Like,
        /// Something else than the change of kernels interrupted it as well,
        /// so it goes on only if signals let it.
        pub is_interrupted: bool,
        /// When it gives up, if it would begin its timeout anew.
        pub until: Option<u64>,
        /// How much it has moved: bytes, or whatever else it counts.
        pub done: u64,
        /// Of a call that counts messages: how many bytes of the last of them
        /// have moved, if that one goes on, or 0.
        pub part: u32,
        /// The room for a name and for control messages that a receive found
        /// in a header that it wrote over.
        pub room: Option<[u64; 2]>,
        /// When it began, if it works out more than one time from that.
        pub began: Option<u64>,
    }

    pub struct Polling {
        /// The address of the `struct pollfd`s, and their number.
        pub files: u64,
        pub count: u64,
        pub until: u64,
    }

    pub struct Sleeping {
        pub until: u64,
        /// The address that takes the time left if a signal ends the sleep, or
        /// 0.
        pub remaining: u64,
    }

    pub struct WordWait {
        pub address: u64,
        pub is_private: bool,
        pub expected: u32,
        pub until: u64,
    }

    pub struct X86Registers {
        pub thread: i32,
        /// `struct user_regs_struct`.
        pub general: [u64; 27],
        /// Why it last came to the kernel: the vector, and the error code.
        pub fault: [u64; 2],
        /// What the CPU was told to save, `XCR0`, or 0 where it saves with
        /// `fxsave`.
        pub features: u64,
        /// What `xsave` or `fxsave` wrote, not compacted.
        pub extended: Bytes,
    }

    pub struct Aarch64Registers {
        pub thread: i32,
        /// `struct user_pt_regs`: `x0` to `x30`, `sp`, `pc` and `pstate`.
        pub general: [u64; 34],
        /// The number of the last system call, or all ones, and its first
        /// argument, which `x0` loses to the result.
        pub call: [u64; 2],
        /// The syndrome of the last fault, and its address.
        pub fault: [u64; 2],
        /// `TPIDR_EL0`.
        pub thread_pointer: u64,
        /// `v0` to `v31`, the lower half of each first.
        pub vectors: [u64; 64],
        pub fpsr: u32,
        pub fpcr: u32,
    }

    /// A mounted filesystem whose disk is at rest: as if it were unmounted,
    /// but for the files without a name that are still open.
    pub struct DiskFilesystem {
        pub number: u32,
        /// The name of the disk, such as `vda`, its device number as `stat`
        /// shows it, and whether `BLKROSET` made it read-only.
        pub disk: Bytes,
        pub disk_device: u64,
        pub is_disk_protected: bool,
        /// The number of the partition, or 0 for the whole disk. Then the
        /// same of that: another device number only for a partition, and
        /// whether `BLKROSET` made it read-only alone.
        pub partition: u32,
        pub device: u64,
        pub is_protected: bool,
        /// The length of the partition, or of the disk, in bytes.
        pub len: u64,
        /// What the disk is known by. For ext4 it is the CRC-32C of the
        /// superblock without its last four bytes, and the sequence of the
        /// journal's next transaction. For FAT it is that sum of the boot
        /// sector, and of the first table. For Cairn it is that of the
        /// superblock without its sum, 0, and the generation in its
        /// [`CairnVolume`].
        pub superblock: u32,
        pub sequence: u32,
        pub is_read_only: bool,
        /// `FIFREEZE` holds changes off.
        pub is_frozen: bool,
        /// Which of the inode flags `SYNC` and `DIRSYNC` every file has.
        pub synchrony: u32,
        /// The first field of `/proc/mounts`, and all options of the
        /// filesystem in the form that `mount` takes, also those that are the
        /// default.
        pub source: Bytes,
        pub options: Bytes,
        /// In the order of their numbers. Of ext4 alone.
        pub unnamed: Vec<UnnamedFile>,
        /// Of a FAT volume alone, and of each.
        pub fat: Option<FatVolume>,
    }

    /// A FAT volume has no inode numbers on its disk: its files get theirs as
    /// somebody looks for them.
    pub struct FatVolume {
        /// The size of the table that a kernel keeps in memory, in bytes.
        pub table: u32,
        /// The last number that a file got. The root has 1.
        pub last_inode: u64,
        /// Those that are in memory, in the order of their positions. Others
        /// get another number.
        pub files: Vec<NumberedFile>,
    }

    pub struct NumberedFile {
        /// Where the volume has the entry with the short name, in bytes.
        pub position: u64,
        pub inode: u64,
    }

    /// A file without a name that somebody has open: a deleted one, or one from
    /// `O_TMPFILE`.
    pub struct UnnamedFile {
        pub inode: u32,
        pub generation: u32,
        /// `linkat` may give it a name.
        pub is_linkable: bool,
    }
}

impl Signal {
    fn word(&self, at: usize) -> i32 {
        let word = self.info[at..].first_chunk().expect("it is in there");
        i32::from_le_bytes(*word)
    }

    /// `si_signo`
    pub fn number(&self) -> i32 {
        self.word(0)
    }

    /// `si_timerid`, of the signal of a timer.
    pub fn timer_id(&self) -> i32 {
        self.word(16)
    }
}

impl Interests {
    /// The most interests that one section has room for.
    pub const MOST: usize = (section::MOST_BYTES - 2 * u32::LEAST) / Interest::LEAST;
}

impl Messages {
    /// The most messages that one section has room for. One has the longest
    /// address and up to 253 files.
    pub const MOST: usize = {
        let largest = Message::LEAST + Sender::LEAST + 253 * u32::LEAST + 128;
        (section::MOST_BYTES - 2 * u32::LEAST) / largest
    };
}

impl FatVolume {
    /// The most files that one section has room for beside the names and
    /// options of the volume, which take less than a tenth of it.
    pub const MOST: usize = section::MOST_BYTES / 10 * 9 / NumberedFile::LEAST;
}

impl Space {
    /// The most mappings that one section has room for beside the names of
    /// some and what is known of the address space itself, which together take
    /// less than a tenth of it.
    pub const MOST_MAPPINGS: usize = section::MOST_BYTES / 10 * 9 / Mapping::LEAST;
}

impl Runs {
    /// The most runs that one section has room for.
    pub const MOST: usize = {
        let around = Owner::LEAST + u32::LEAST + u32::LEAST;
        (section::MOST_BYTES - around) / Run::LEAST
    };
}

/// When a timer runs out next, and what it starts again with. Both are 0 for
/// none. That of a process's own time counts that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timer {
    pub next: u64,
    pub interval: u64,
}

impl Field for Timer {
    const LEAST: usize = 2 * u64::LEAST;

    fn put(&self, out: &mut crate::wire::Output) -> Result<(), crate::Why> {
        [self.next, self.interval].put(out)
    }

    fn get(input: &mut crate::wire::Input<'_>) -> Result<Self, crate::Why> {
        let [next, interval] = Field::get(input)?;
        Ok(Self { next, interval })
    }
}

choices! {
    pub enum Contents {
        /// A file, which has its pages itself.
        1 => File(Place),
        /// The vDSO: the page with its data, whose layout has this version,
        /// and its code.
        2 => Vdso(u32),
        /// Memory without a file, or the pages of a file in memory. A page that
        /// is in none of the runs is zeroes, and nobody may store to it if this
        /// says no.
        3 => Memory(bool),
        /// The ring of a context of `io_setup` or memory of an `io_uring`, all of
        /// whose pages are there. A program may map it longer than either lasts.
        4 => Ring,
        /// The copy for time namespaces of the vDSO that is the object with this
        /// number, which comes before it. It has no pages in the record, as the
        /// next kernel makes it from those of the other one.
        5 => VdsoInTime(u32),
        /// What a queue lends its program, which may map it longer than the
        /// queue lasts.
        6 => Pool(Pool),
    }

    /// What an open file leads to.
    pub enum To {
        1 => Line(Line),
        2 => Pipe(End),
        3 => EventFd(u32),
        4 => TimerFd(u32),
        /// A signalfd, for this set of signals.
        5 => Signals(u64),
        6 => Epoll(u32),
        /// A pidfd of the process or thread with this serial number, which may be
        /// gone.
        7 => PidFd(u64),
        8 => Unix(u32),
        9 => Master(Master),
        10 => Queue(QueueFile),
        16 => TcpSocket(u32),
        17 => UdpSocket(u32),
        18 => RawSocket(u32),
        19 => PacketSocket(u32),
        20 => NetlinkSocket(u32),
        21 => Tun(TunOpening),
        32 => Node(Node),
        33 => Watcher(Watcher),
        34 => Written(Written),
        35 => BpfProgram(u32),
        36 => BpfMap(u32),
        37 => Fifo(Fifo),
        38 => Namespace(NamespaceFile),
        39 => NativeQueue(u32),
        40 => IoRing(u32),
    }

    pub enum Host {
        4 => V4([u8; 4]),
        6 => V6([u8; 16]),
    }

    pub enum TcpLife {
        /// It has no connection and does not listen.
        0 => New,
        1 => Listens(TcpListener),
        /// It has a connection, or had one.
        2 => Connected,
    }

    pub enum PortShare {
        /// It is in the list of those that have the port.
        1 => Own(PortHold),
        /// It is one of the connections that are only counted there.
        2 => Counted(PortRights),
    }

    /// The numbers of `SOCK_*`.
    pub enum SocketKind {
        1 => Stream,
        2 => Datagram,
        5 => Packets,
    }

    pub enum UnixAddress {
        0 => Unnamed,
        /// A path as a program had it, without its NUL.
        1 => Path(Bytes),
        /// A name in the abstract namespace, without the leading NUL.
        2 => Abstract(Bytes),
    }

    pub enum Role {
        /// A new one, or one for datagrams that sends to nobody in particular.
        0 => Unconnected,
        1 => Listening(Listening),
        /// The other end, or whom datagrams go to.
        2 => Connected(u32),
        /// The other end had this address and is gone.
        3 => Disconnected(UnixAddress),
    }

    pub enum Phase {
        0 => Off,
        1 => Running,
        /// It ran out, and stands still until somebody takes notice.
        2 => Due,
    }

    pub enum TimerClock {
        1 => Wall,
        /// `CLOCK_TAI`
        2 => Atomic,
        3 => Monotonic,
        4 => Boottime,
        5 => Cpu(CpuTime),
    }

    /// Whose CPU time a clock shows.
    pub enum Worker {
        1 => Process(i32),
        2 => Thread(i32),
    }

    /// What a clock of CPU time shows.
    pub enum TimeKind {
        /// `CPUCLOCK_PROF`: all of it, in ticks.
        1 => Ticks,
        /// `CPUCLOCK_VIRT`: that in user mode, in ticks.
        2 => UserTicks,
        /// `CPUCLOCK_SCHED`: all of it.
        3 => All,
    }

    /// Whom a timer sends its signal, as `sigev_notify` has it.
    pub enum TimerTells {
        /// `SIGEV_NONE`
        0 => Nobody,
        /// `SIGEV_SIGNAL`
        1 => Process,
        /// `SIGEV_THREAD`, which is a matter of the C library.
        2 => Helper,
        /// `SIGEV_THREAD_ID`
        3 => Thread(i32),
        /// The same, but that thread has ended.
        4 => Ended(i32),
    }

    /// What `/proc/<pid>/maps` calls a mapping.
    pub enum Name {
        0 => Nothing,
        1 => Heap,
        2 => Stack,
        3 => Vdso,
        4 => Vvar,
        5 => Path(Bytes),
        /// The [`Segment`] with this number.
        6 => Segment(u32),
    }

    pub enum Owner {
        1 => Space(u32),
        2 => Object(u32),
    }

    /// What something was that is gone.
    pub enum Was {
        1 => Process(Ended),
        /// With this status, as `wait4` has it for a process.
        2 => Thread(u32),
    }

    pub enum Life {
        1 => Runs,
        /// By this signal.
        2 => Stopped(u32),
        /// With the status of `wait4`, for which its parent has not asked.
        3 => Ended(u32),
    }

    pub enum News {
        0 => Nothing,
        /// By this signal.
        1 => Stopped(u32),
        2 => Continued,
    }

    /// What a thread does first.
    pub enum GoesOn {
        /// Its registers say all.
        1 => InUserMode,
        2 => InCall(Call),
        /// It waits until this thread, which it made with `CLONE_VFORK`, runs
        /// another program or ends.
        3 => BehindChild(i32),
    }

    /// When a call that a signal interrupts is made again.
    pub enum Like {
        /// `ERESTARTSYS`: unless a handler without `SA_RESTART` runs.
        1 => Restart,
        /// `ERESTARTNOINTR`
        2 => Always,
        /// `ERESTARTNOHAND`: if no handler runs.
        3 => NoHandler,
        /// `ERESTART_RESTARTBLOCK`: if no handler runs, as `restart_syscall`.
        4 => Resume(Resume),
        /// `EINTR`
        5 => Never,
    }

    pub enum Resume {
        1 => Sleep(Sleeping),
        2 => Poll(Polling),
        3 => Futex(WordWait),
    }

    /// What a user typed and nobody read.
    pub enum Typed {
        1 => Lines(Lines),
        /// Without `ICANON`.
        2 => Raw(Bytes),
    }
}

bits! {
    /// The bits of `PROT_*`.
    pub struct Protection: u32 {
        READ = 1,
        WRITE = 1 << 1,
        EXECUTE = 1 << 2,
    }

    /// What a program asked of a mapping.
    pub struct Marks: u32 {
        DONT_FORK = 1,
        WIPE_ON_FORK = 1 << 1,
        DONT_DUMP = 1 << 2,
        LOCKED = 1 << 3,
        /// With `LOCKED`: once the page is used.
        ON_FAULT = 1 << 4,
        RANDOM = 1 << 5,
        SEQUENTIAL = 1 << 6,
        HUGE = 1 << 7,
        NO_HUGE = 1 << 8,
        SEALED = 1 << 9,
        DROPPABLE = 1 << 10,
        GROWS_DOWN = 1 << 11,
        NO_RESERVE = 1 << 12,
        /// Private memory that an `io_uring` has its ring in. It is an object
        /// that is mapped as shared, so that the kernel and the program see the
        /// same, and a child of `fork` gets a copy.
        OF_RING = 1 << 13,
    }

    /// The options of a socket that are on or off.
    pub struct Switches: u32 {
        REUSE_ADDRESS = 1,
        REUSE_PORT = 1 << 1,
        V6_ONLY = 1 << 2,
        KEEP_ALIVE = 1 << 3,
        BROADCAST = 1 << 4,
        NO_CHECK = 1 << 5,
        DONT_ROUTE = 1 << 6,
        URGENT_INLINE = 1 << 7,
        /// `IP_BIND_ADDRESS_NO_PORT`.
        NO_PORT = 1 << 8,
        FREE_BIND = 1 << 9,
        TRANSPARENT = 1 << 10,
        /// `IPV6_DONTFRAG`.
        WHOLE6 = 1 << 11,
        /// `IP_RECVERR` and `IPV6_RECVERR`.
        ERRORS = 1 << 12,
        ERRORS6 = 1 << 13,
    }

    /// Which options a socket had when it took its port.
    pub struct HoldMarks: u32 {
        V6_ONLY = 1,
        REUSE_ADDRESS = 1 << 1,
        REUSE_PORT = 1 << 2,
    }

    /// What a receive tells besides the bytes: `IP_PKTINFO` and the like.
    pub struct Tells: u32 {
        INFO = 1,
        TTL = 1 << 1,
        TOS = 1 << 2,
        INFO6 = 1 << 3,
        HOP_LIMIT = 1 << 4,
        CLASS = 1 << 5,
        DESTINATION = 1 << 6,
        DESTINATION6 = 1 << 7,
        MARK = 1 << 8,
        PRIORITY = 1 << 9,
        DROPS = 1 << 10,
        SELECT_ERROR = 1 << 11,
        TCP_INQ = 1 << 12,
        PATH_MTU = 1 << 13,
        FRAGMENT = 1 << 14,
        FRAGMENT6 = 1 << 15,
        OPTIONS = 1 << 16,
        RETURN_OPTIONS = 1 << 17,
        OLD_INFO6 = 1 << 18,
        OLD_HOP_LIMIT = 1 << 19,
    }

    pub struct RunMarks: u32 {
        /// `MADV_GUARD_INSTALL`: there are no frames, and an access faults.
        GUARD = 1,
        /// Other address spaces may have the frames as well, and whoever stores
        /// to a page gets a copy. All that name such a frame say so.
        COPIED = 1 << 1,
    }
}
