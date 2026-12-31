//! Control groups: what somebody set, and what was counted so far. Who is in one
//! says the process.

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use super::{Attribute, Owned};
use crate::{
    section,
    wire::{bits, choices, fields, Bytes, Field},
};

fields! {
    /// What all control groups have together.
    pub struct Groups {
        /// The number of the last one that somebody made. None is used twice.
        pub last: u64,
    }

    /// Each comes after the one above it.
    pub struct Group {
        /// 1 for the root.
        pub number: u64,
        /// 0 for the root.
        pub above: u64,
        pub name: Bytes,
        /// Nothing names it any more, but a process that nobody waited for is
        /// counted in it, or there is such a group below it.
        pub is_removed: bool,
        pub directory: GroupInode,
        /// The user and the group that its files are of at first.
        pub owner: [u32; 2],
        /// Those that it gives the groups below it.
        pub controllers: GroupControllers,
        /// The most levels of groups below it, and the most groups.
        pub most_levels: Option<u32>,
        pub most_groups: Option<u32>,
        /// `cgroup.freeze`.
        pub is_to_freeze: bool,
        pub time: GroupTime,
        pub cpus: GroupCpus,
        pub memory: GroupMemory,
        pub processes: GroupProcesses,
        /// None if the kernel measures none.
        pub pressure: Option<GroupPressure>,
    }

    /// What a group sent to disks, and what it is to have of them. There is none
    /// for one that sent nothing and has the weights of a new group.
    pub struct GroupDisks {
        pub group: u64,
        /// `io.weight` for the disks that have none of their own.
        pub weight: u32,
        /// In the order of their numbers.
        pub disks: Vec<GroupDisk>,
    }

    pub struct GroupDisk {
        /// The number of the block device, which is all of a disk.
        pub device: u64,
        pub weight: Option<u32>,
        /// What was read, written and discarded for the group, and for those that
        /// were below it and are gone.
        pub bytes: [u64; 3],
        pub requests: [u64; 3],
    }

    /// What programs may change of a file of `cgroup2`.
    pub struct GroupInode {
        pub own: Owned,
        pub attributes: Vec<Attribute>,
    }

    /// A file of a group that somebody changed since the kernel made it.
    pub struct GroupFile {
        pub group: u64,
        pub name: Bytes,
        pub inode: GroupInode,
    }

    /// The CPU time of a group. All times are in nanoseconds.
    pub struct GroupTime {
        /// Its weight, where a task's is 1024.
        pub shares: u32,
        /// `cpu.max`: what it may run in each period, if there is a limit.
        pub quota: Option<u64>,
        pub period: u64,
        /// What is left of that, or less than nothing if it ran on without.
        pub left: i64,
        /// When the period is over, and whether anybody ran in it.
        pub period_end: Option<u64>,
        pub was_used: bool,
        /// The periods in which it ran, those in which it had to stop, and for
        /// how long that was.
        pub periods: u64,
        pub throttled_periods: u64,
        pub throttled: u64,
        /// What its own tasks used, and groups that were below it: all of it, and
        /// the ticks in user mode and in the kernel.
        pub used: [u64; 3],
        /// What it was last said to have used in user mode and in the kernel.
        pub shown: [u64; 2],
    }

    /// What was asked for, with a bit for each CPU or node.
    pub struct GroupCpus {
        pub cpus: u64,
        pub nodes: u64,
        pub exclusive: u64,
        pub partition: GroupPartition,
    }

    /// Limits are in pages.
    pub struct GroupMemory {
        pub most: Option<u64>,
        pub high: Option<u64>,
        pub least: Option<u64>,
        pub low: Option<u64>,
        pub most_swap: Option<u64>,
        /// `memory.oom.group`.
        pub ends_whole: bool,
        /// What `memory.events` counts, in the order of its lines, and what
        /// `memory.events.local` does.
        pub events: [u64; 6],
        pub own_events: [u64; 6],
        /// None if nobody counts its memory.
        pub counted: Option<GroupPages>,
    }

    /// What was counted besides the pages that are charged to it.
    pub struct GroupPages {
        /// Those of programs and files that go along and that it pays for by
        /// itself, which [`Payers`] names.
        pub pages: u64,
        /// The most pages that it had, and since somebody last wrote to
        /// `memory.peak`.
        pub peak: u64,
        pub recent_peak: u64,
        pub swap_peak: u64,
        /// How often a page could not go to swap: for a limit, and at all.
        pub swap_events: [u64; 2],
        /// What `memory.stat` has under `pgscan` and `pgsteal`, each for
        /// `kswapd`, `direct` and `proactive`, and under `pgrefill`.
        pub scanned: [u64; 3],
        pub taken: [u64; 3],
        pub aged: u64,
        pub faults: u64,
        pub major_faults: u64,
    }

    pub struct GroupProcesses {
        /// `pids.max`.
        pub most: Option<u32>,
        pub peak: u64,
        /// How often a fork failed for the limit of the group or of one below it,
        /// and for its own.
        pub refused: u64,
        pub own_refused: u64,
    }

    /// For how long its tasks could not go on. Each list has `some` and `full` of
    /// I/O, of memory and of the CPUs, in nanoseconds.
    pub struct GroupPressure {
        /// `cgroup.pressure`.
        pub is_measured: bool,
        pub times: [u64; 6],
        /// What the times were when the averages were last worked out.
        pub sampled: [u64; 6],
        /// Over 10, 60 and 300 seconds, in parts of 2048.
        pub averages: [[u64; 3]; 6],
        /// When that was, and when it is to be again.
        pub last: u64,
        pub next: u64,
        /// The times that triggers with a window of any length look at, if there
        /// are such.
        pub fast_times: Option<[u64; 6]>,
    }

    /// Who pays for frames with the pages of programs and files. Each pays for
    /// those from its first one on until that of the next, but for frames that
    /// are nobody's.
    pub struct Payers {
        /// In the order of the frames.
        pub payers: Vec<Payer>,
    }

    pub struct Payer {
        pub frame: u64,
        /// 0 for nobody.
        pub group: u64,
    }

    /// What an opening of a file of a group has that others do not, or of one
    /// about the pressure of the machine.
    pub struct GroupOpening {
        pub file: u32,
        /// The control group namespace of who opened it, which says where they
        /// may move a process.
        pub namespace: u32,
        /// The pages in use when it wrote to `memory.peak`.
        pub peak: Option<u64>,
        pub trigger: Option<PressureTrigger>,
        /// It is about the pressure of a group that was handed over to who
        /// opened it, and takes no trigger.
        pub takes_none: bool,
    }

    /// Tells of tasks that could not go on for `threshold` nanoseconds within a
    /// `window`.
    pub struct PressureTrigger {
        /// The place in the lists of [`GroupPressure`].
        pub state: u32,
        pub threshold: u64,
        pub window: u64,
        /// It looks at [`GroupPressure::fast_times`].
        pub is_fast: bool,
        /// When the window began, and the time that was lost until then.
        pub start: u64,
        pub initial: u64,
        /// What was lost in the window before.
        pub previous: u64,
        /// The time that was lost at the last look, and when that was more than
        /// before.
        pub seen: u64,
        pub grown_at: Option<u64>,
        /// When it may tell again.
        pub allowed: u64,
        pub is_pending: bool,
        /// It told, and nobody asked yet.
        pub has_news: bool,
    }
}

choices! {
    /// `cpuset.cpus.partition`.
    pub enum GroupPartition {
        1 => Member,
        2 => Root,
        3 => Isolated,
    }
}

bits! {
    pub struct GroupControllers: u32 {
        CPU = 1,
        MEMORY = 1 << 1,
        PIDS = 1 << 2,
        CPUSET = 1 << 3,
        IO = 1 << 4,
    }
}

impl Group {
    /// The number of the one that all others are below.
    pub const ROOT: u64 = 1;

    pub(super) fn needs_version(&self) -> u16 {
        // Kernels that read no more than version 1 have no such controller.
        match self.controllers.contains(GroupControllers::IO) {
            true => 2,
            false => 1,
        }
    }
}

impl GroupDisks {
    /// The least and the most that a weight may be.
    pub const WEIGHTS: RangeInclusive<u32> = 1..=10_000;
}

impl GroupPressure {
    pub const STATES: usize = 6;
}

impl Payers {
    /// How many fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / Payer::LEAST;
}
