//! The queues that interfaces send by, as `tc` shows them.

use alloc::vec::Vec;

use crate::wire::{choices, fields};

fields! {
    /// One of the rings by which a card sends, or all that another interface
    /// sends. An interface has these for each of its rings, or none if they are
    /// as any interface gets them.
    pub struct TransmitQueue {
        /// The number of its network namespace.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        /// The number of the ring, from 0.
        pub ring: u32,
        /// What the discipline `mq` around those of all rings is called, or 0.
        pub root: u32,
        /// Of a card.
        pub bytes: Option<ByteLimits>,
        /// The discipline of the ring, and after each the ones of its classes.
        /// How many classes one has its kind says.
        pub disciplines: Vec<Discipline>,
    }

    /// How many bytes a card may have on their way, as in `byte_queue_limits`.
    pub struct ByteLimits {
        pub least: u64,
        pub most: u64,
        /// For how many nanoseconds slack has to last.
        pub hold: u64,
    }

    pub struct Discipline {
        pub kind: DisciplineKind,
        /// In packets or bytes, as the kind has it.
        pub limit: u32,
        /// Its name for `tc`, or 0 for one that nobody chose.
        pub handle: u32,
        /// Those that wait are lost, and count as dropped.
        pub counts: DisciplineCounts,
    }

    /// As `tc -s qdisc` has them.
    pub struct DisciplineCounts {
        pub packets: u64,
        pub bytes: u64,
        pub dropped: u32,
        pub over_limits: u32,
        /// Marked instead of dropped, and for a delay over the threshold.
        pub marked: u32,
        pub marked_late: u32,
        pub largest_packet: u32,
        pub over_memory: u32,
        pub new_flows: u32,
        pub beyond_horizon: u32,
        pub capped_at_horizon: u32,
        pub over_flow_limit: u32,
        pub throttled: u64,
        pub dropped_of_bands: [u64; 3],
        pub over_limit: u32,
    }

    /// Strict priorities.
    pub struct PriorityBands {
        /// How many classes it has.
        pub bands: u8,
        /// The class of each priority.
        pub map: [u8; 16],
    }

    /// CoDel. The times are nanoseconds, and a threshold of the largest number
    /// is none.
    pub struct ControlledDelay {
        pub target: u64,
        pub interval: u64,
        pub mtu: u32,
        /// Whether it marks what can be marked.
        pub marks: bool,
        pub threshold: u64,
    }

    /// `fq_codel`.
    pub struct FairFlows {
        pub flows: u32,
        pub quantum: u32,
        pub memory: u32,
        pub batch: u32,
        pub delay: ControlledDelay,
    }

    /// `fq`. The rates are bytes in a second.
    pub struct PacedFlows {
        pub quantum: u32,
        pub initial: u32,
        pub flow_limit: u32,
        pub paces: bool,
        pub most_rate: u64,
        pub horizon: u64,
        /// Drops what is to leave beyond the horizon.
        pub drops_late: bool,
        pub map: [u8; 16],
        pub weights: [u32; 3],
        pub threshold: u64,
        pub slack: u32,
        pub refill: u64,
        pub low_rate: u32,
        pub buckets: u32,
        pub orphans: u32,
    }

    /// `tbf`.
    pub struct TokenBucket {
        /// In bytes in a second.
        pub rate: u64,
        /// In bytes.
        pub burst: u32,
        /// What it may send at once, in billionths of a byte.
        pub tokens: u64,
    }
}

choices! {
    pub enum DisciplineKind {
        /// None: each packet leaves at once.
        1 => Nothing,
        2 => Packets,
        3 => Bytes,
        /// The three bands of `pfifo_fast`.
        4 => FastBands,
        5 => Priorities(PriorityBands),
        6 => Delay(ControlledDelay),
        7 => Fair(FairFlows),
        8 => Paced(PacedFlows),
        9 => Bucket(TokenBucket),
    }
}

impl DisciplineKind {
    /// How many classes it has, each with a discipline of its own.
    pub fn classes(&self) -> usize {
        match self {
            Self::Priorities(own) => own.bands.into(),
            Self::FastBands => 3,
            Self::Bucket(_) => 1,
            _ => 0,
        }
    }
}
