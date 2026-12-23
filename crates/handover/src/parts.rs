//! The objects of a record. Each has a number that others name it by, which
//! is not 0; a thread's and a process's is its id.
//!
//! A change to any of these structures changes the bytes of a section, so it
//! needs a new [`Section::VERSION`], a way to read the version before in
//! [`Section::older`], and an example in `tests/records`.
//!
//! Times are in nanoseconds of the monotonic clock, unless they say
//! otherwise. Pages and frames are numbers and not addresses.

use alloc::vec::Vec;

use crate::{
    section::{self, Section},
    wire::{bits, choices, fields, Bytes, Field},
};

macro_rules! sections {
    ($($kind:literal $section:ident $name:literal version $version:literal,)*) => {
        $(impl Section for $section {
            const KIND: u32 = $kind;
            const NAME: &'static str = $name;
            const VERSION: u16 = $version;
        })*

        /// What this kernel reads, in the order that a record has.
        pub const READS: &[crate::section::Reads] = &[$($section::READS),*];
    };
}

sections! {
    1 Machine "machine" version 1,
    2 Clock "clock" version 1,
    3 Object "object" version 1,
    4 Space "address space" version 1,
    5 Runs "pages" version 1,
    6 Terminal "terminal" version 1,
    7 File "file" version 1,
    8 Credentials "credentials" version 1,
    9 Process "process" version 1,
    10 Thread "thread" version 1,
    11 X86Registers "x86_64 registers" version 1,
    12 Aarch64Registers "aarch64 registers" version 1,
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
    }

    /// Pages that a program maps and that are not private to it.
    pub struct Object {
        pub number: u32,
        pub contents: Contents,
        /// The length in bytes. A mapping may go on after it, where there is
        /// nothing.
        pub len: u64,
    }

    pub struct Space {
        pub number: u32,
        /// The name of the file with its program, or nothing.
        pub executable: Bytes,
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
        /// `PR_SET_DUMPABLE`, and `/proc/<pid>/coredump_filter`.
        pub dumpable: u32,
        pub dump_filter: u32,
        /// What `MEMBARRIER_CMD_GET_REGISTRATIONS` gives.
        pub barriers: u32,
        /// In the order of their addresses.
        pub mappings: Vec<Mapping>,
    }

    pub struct Mapping {
        pub start: u64,
        pub end: u64,
        pub protection: Protection,
        pub marks: Marks,
        /// The object below the private pages, or 0 for zeroes.
        pub object: u32,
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

    /// An open file, which several descriptors may name.
    pub struct File {
        pub number: u32,
        /// What it was opened as, such as `/dev/console`.
        pub name: Bytes,
        pub terminal: u32,
        /// `O_*`.
        pub flags: u32,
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
    }

    pub struct Process {
        pub pid: i32,
        /// 0 without a parent.
        pub parent: i32,
        pub group: i32,
        pub session: i32,
        pub space: u32,
        /// The `e_machine` of its program.
        pub machine: u16,
        pub started: u64,
        /// The terminal that controls it, or 0.
        pub terminal: u32,
        /// Soft and hard, by the numbers of `RLIMIT_*`.
        pub limits: [[u64; 2]; 16],
        /// Those that a program changed, in the order of their signals.
        pub handlers: Vec<Handler>,
        pub pending: Vec<Signal>,
        /// `SIGALRM`'s, and those that count the time of the process.
        pub timers: [Timer; 3],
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
        pub descriptors: Vec<Descriptor>,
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
        pub credentials: u32,
        pub umask: u32,
        pub started: u64,
        /// Up to 15 bytes, and zeroes.
        pub name: [u8; 16],
        /// `set_tid_address` and `set_robust_list`, or 0.
        pub clear_child_tid: u64,
        pub robust_list: u64,
        /// The address, the length and the signature of `rseq`, or zeroes.
        pub rseq: [u64; 3],
        pub blocked: u64,
        /// The address, the flags and the size of `sigaltstack`.
        pub alternate_stack: [u64; 3],
        pub pending: Vec<Signal>,
        /// `SCHED_*`, the real-time priority and the nice value.
        pub policy: u32,
        pub priority: u32,
        pub nice: i32,
        pub is_reset_on_fork: bool,
        /// A bit for each CPU.
        pub affinity: u64,
        /// The mode of `set_mempolicy` with its flags, and a bit for each node.
        pub memory_policy: u32,
        pub memory_nodes: u64,
        /// The one that it has, and the one that it goes back to.
        pub timer_slack: [u64; 2],
        /// As `ioprio_get` has it.
        pub io_priority: u32,
        pub has_no_new_privs: bool,
        /// It took a user who has more processes than the limit, which its
        /// next `execve` answers for.
        pub is_over_limit: bool,
        /// `personality`.
        pub persona: u32,
        /// The user and the session of the login.
        pub login: [u32; 2],
        pub used: Usage,
    }

    pub struct X86Registers {
        pub thread: i32,
        /// `struct user_regs_struct`.
        pub general: [u64; 27],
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
        /// `TPIDR_EL0`.
        pub thread_pointer: u64,
        /// `v0` to `v31`, the lower half of each first.
        pub vectors: [u64; 64],
        pub fpsr: u32,
        pub fpcr: u32,
    }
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
        /// All pages of a file that a mapping covers, by the file's name.
        1 => File(Bytes),
        /// The vDSO: the page with its data, whose layout has this version,
        /// and its code.
        2 => Vdso(u32),
    }

    /// What `/proc/<pid>/maps` calls a mapping.
    pub enum Name {
        0 => Nothing,
        1 => Heap,
        2 => Stack,
        3 => Vdso,
        4 => Vvar,
        5 => Path(Bytes),
    }

    pub enum Owner {
        1 => Space(u32),
        2 => Object(u32),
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
    }

    pub struct RunMarks: u32 {
        /// `MADV_GUARD_INSTALL`: there are no frames, and an access faults.
        GUARD = 1,
    }
}
