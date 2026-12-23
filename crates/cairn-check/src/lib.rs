//! Read-only check of CAIRN006, specified in docs/cairn.md.
#![forbid(unsafe_code)]

use cairn_device::Device;
use crc32c::crc32c as checksum;
use std::collections::{BTreeMap, HashMap, HashSet};

mod checkpoint;
mod items;
mod log;

const BLOCK: usize = 4096;
const FIRST: u32 = 65538;
const GROUP: u32 = 262144;
const RING: u32 = 524288;
type Key = (u64, u8, u64);

const INODE: u8 = 1;
const NAME: u8 = 2;
const INLINE: u8 = 3;
const EXTENT: u8 = 4;
const PARENT: u8 = 5;
const ATTRIBUTE: u8 = 6;
const ORPHAN: u8 = 7;

// Callers check the enclosing fixed-width field before decoding it.
fn word(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

fn long(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

fn key(b: &[u8]) -> Key {
    (long(b), b[8], long(&b[9..]))
}

#[derive(Default, Debug)]
pub struct Report {
    pub errors: Vec<String>,
    /// What a power cut can leave and a mount passes over: a record that is
    /// not whole at the end of the log, or one bad superblock beside a good
    /// one. An offline check still reports where, since damage can look the
    /// same.
    pub interrupted: Vec<String>,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.errors.is_empty() && self.interrupted.is_empty()
    }
}

pub fn check(disk: &mut impl Device) -> Report {
    Prefix::default().check(disk)
}

/// Reuse a verified prefix only on a device known to have appended to the
/// log without changing any prior sector. Start afresh after a checkpoint.
#[derive(Default)]
pub struct Prefix {
    state: State,
    generation: u64,
    head: u32,
    sectors: u32,
    chain: u32,
}

impl Prefix {
    pub fn check(&mut self, disk: &mut impl Device) -> Report {
        let mut report = Report::default();
        let mut scan = Scan {
            disk,
            report: &mut report,
        };
        if self.generation == 0 && !self.checkpoint(&mut scan) {
            return report;
        }
        self.log(&mut scan);
        self.state.verify_data(&mut scan);
        if !report.is_clean() {
            *self = Self::default();
        }
        report
    }
}

struct Scan<'a, D> {
    disk: &'a mut D,
    report: &'a mut Report,
}

impl<D: Device> Scan<'_, D> {
    fn read(&mut self, sector: u64, bytes: &mut [u8]) -> bool {
        if self.disk.read_sectors(sector, bytes).is_err() {
            self.report
                .errors
                .push(format!("sector {sector}: read failed"));
            return false;
        }
        true
    }
}

#[derive(Default)]
struct State {
    end: u32,
    next: u64,
    /// The key of the hashes.
    secret: [u64; 2],
    nodes: HashSet<u32>,
    items: BTreeMap<Key, Vec<u8>>,
    incoming: HashMap<u64, Vec<items::Link>>,
    blocks: HashMap<u32, items::Allocation>,
    // How many blocks the extents of each file cover.
    counts: HashMap<u64, u64>,
    changed: HashSet<u64>,
    touched: HashSet<u32>,
    unread: Vec<u32>,
    tails: HashSet<u64>,
}

impl State {
    fn fits(&self, start: u32, count: u32) -> bool {
        start >= FIRST
            && count > 0
            && count <= self.end.saturating_sub(start)
            && (start - FIRST) % GROUP >= 18
            && count <= GROUP - (start - FIRST) % GROUP
    }
}
