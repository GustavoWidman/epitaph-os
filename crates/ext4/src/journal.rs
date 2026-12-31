//! The jbd2 journal: its superblock, replay of the transactions a crash
//! left in the log, and the writing of new ones.
//!
//! Every journal structure is big-endian. The log is the circular run of
//! journal blocks from `s_first` to `s_maxlen`; `s_start` names where its
//! oldest transaction starts, with sequence `s_sequence`, or is 0 when the
//! log holds nothing to replay. A transaction is a descriptor block that
//! tags the filesystem blocks whose copies follow it, more descriptors and
//! copies, and a commit block. Revoke blocks list filesystem blocks whose
//! copies in this and earlier transactions must not be replayed.
//!
//! This writer appends each transaction at the log head, after the ones
//! before it, and leaves the blocks it logged to be written to their
//! places later, by a checkpoint, once the log runs short of room or at
//! unmount. The journal superblock changes only when the log's tail moves:
//! when the log goes from empty to holding a transaction, written with that
//! transaction's blocks, and after a checkpoint, which writes every logged
//! block to its place and then marks the log empty. A transaction that
//! frees a block an earlier transaction still in the log holds a copy of
//! carries a revoke record for it, so replay never writes that copy over
//! whatever the block holds next. Replay reads everything jbd2 writes:
//! revoke records, 32- and 64-bit tags, and version 2 and 3 checksums,
//! which it verifies.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::superblock::{self, Superblock};
use crate::{BlockDevice, BlockSource, Error, Filesystem, Options};

const MAGIC: u32 = 0xC03B_3998;
const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const SUPERBLOCK_V1: u32 = 3;
const SUPERBLOCK_V2: u32 = 4;
const REVOKE: u32 = 5;

const COMPAT_CHECKSUM: u32 = 0x1;
const INCOMPAT_REVOKE: u32 = 0x1;
const INCOMPAT_64BIT: u32 = 0x2;
const INCOMPAT_ASYNC_COMMIT: u32 = 0x4;
const INCOMPAT_CSUM_V2: u32 = 0x8;
const INCOMPAT_CSUM_V3: u32 = 0x10;
const INCOMPAT_KNOWN: u32 =
    INCOMPAT_REVOKE | INCOMPAT_64BIT | INCOMPAT_ASYNC_COMMIT | INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3;

const FLAG_ESCAPE: u32 = 0x1;
const FLAG_SAME_UUID: u32 = 0x2;
const FLAG_LAST_TAG: u32 = 0x8;

/// `s_checksum_type` of version 2 and 3 checksums.
const CRC32C: u8 = 4;
/// Where the superblock keeps the error for which Linux stopped, `s_errno`.
const ERROR_AT: usize = 0x20;
/// Where the superblock keeps its checksum, and how many bytes it covers.
const SB_CHECKSUM_AT: usize = 0xFC;
pub(crate) const SB_LEN: usize = 1024;
/// The bytes of a block header: magic, type, sequence.
const HEADER: usize = 12;
/// Where a commit block keeps its checksum and its time in seconds, and the
/// bytes that hold anything; zeros follow.
const COMMIT_CHECKSUM_AT: usize = 16;
const COMMIT_SEC_AT: usize = 48;
const COMMIT_LEN: usize = 64;

/// The superblock of an empty journal of `blocks` blocks.
#[cfg(feature = "craft")]
pub(crate) fn empty(block_size: u32, blocks: u32) -> [u8; SB_LEN] {
    let mut raw = [0; SB_LEN];
    let words = [
        (0x00, MAGIC),
        (0x04, SUPERBLOCK_V2),
        (0x0C, block_size),
        (0x10, blocks),
        // The first block of the log, the first sequence and one user.
        (0x14, 1),
        (0x18, 1),
        (0x40, 1),
    ];
    for (at, word) in words {
        put32(&mut raw, at, word);
    }
    raw
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// An open journal: where its blocks live and what its superblock says.
pub(crate) struct Journal {
    /// The journal inode's blocks as runs: logical start, physical start,
    /// length.
    runs: Vec<(u32, u64, u32)>,
    block_size: usize,
    first: u32,
    maxlen: u32,
    /// The sequence the next transaction takes.
    pub(crate) sequence: u32,
    /// The sequence of the last transaction whose commit finished.
    pub(crate) committed: u32,
    /// The log start the superblock holds, or will once the transaction
    /// being committed is written: the first block of the oldest
    /// transaction in the log, 0 when the log is empty.
    start: u32,
    /// The log block the next transaction starts at.
    head: u32,
    /// The log blocks the transactions in the log take, from `start` to
    /// `head`: counted, since a full log has `head == start` as an empty
    /// one does.
    used: u32,
    compat: u32,
    incompat: u32,
    /// The superblock block as read, kept to rewrite it.
    superblock: Vec<u8>,
    csum_seed: u32,
}

impl Journal {
    /// Where the log starts, 0 when it holds nothing to replay.
    pub(crate) fn start(&self) -> u32 {
        self.start
    }

    /// Whether Linux left an error in the journal, for the superblock of the
    /// filesystem to have.
    pub(crate) fn has_error(&self) -> bool {
        be32(&self.superblock, ERROR_AT) != 0
    }

    pub(crate) fn clear_error(&mut self) {
        put32(&mut self.superblock, ERROR_AT, 0);
    }

    fn csum_v2v3(&self) -> bool {
        self.incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0
    }

    fn is_64bit(&self) -> bool {
        self.incompat & INCOMPAT_64BIT != 0
    }

    /// The bytes of one descriptor tag, before any UUID.
    fn tag_bytes(&self) -> usize {
        if self.incompat & INCOMPAT_CSUM_V3 != 0 {
            return 16;
        }
        let mut size = 12;
        if self.incompat & INCOMPAT_CSUM_V2 != 0 {
            size += 2;
        }
        if self.is_64bit() {
            size
        } else {
            size - 4
        }
    }

    /// The bytes at the end of a descriptor or revoke block its checksum
    /// takes.
    fn tail_bytes(&self) -> usize {
        if self.csum_v2v3() {
            4
        } else {
            0
        }
    }

    /// The filesystem block of journal block `logical`.
    fn physical(&self, logical: u32) -> Result<u64, Error> {
        let at = self.runs.partition_point(|&(start, _, _)| start <= logical);
        let (start, physical, len) = *self
            .runs
            .get(at.wrapping_sub(1))
            .ok_or(Error::Corrupt("journal block"))?;
        if logical - start >= len {
            return Err(Error::Corrupt("journal block"));
        }
        Ok(physical + (logical - start) as u64)
    }

    /// The log block after `block`, wrapping from the end to `s_first`.
    fn next(&self, block: u32) -> u32 {
        if block + 1 >= self.maxlen {
            self.first
        } else {
            block + 1
        }
    }

    /// Blocks the log has room for.
    pub(crate) fn capacity(&self) -> u32 {
        self.maxlen - self.first
    }

    /// Blocks of the log no transaction in it takes.
    pub(crate) fn free(&self) -> u32 {
        self.capacity() - self.used
    }

    /// Whether the log holds no transaction.
    pub(crate) fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// Tags one descriptor block holds: the first carries the UUID too.
    fn per_descriptor(&self) -> usize {
        (self.block_size - HEADER - self.tail_bytes() - 16) / self.tag_bytes()
    }

    /// Bytes of one revoke record.
    fn revoke_bytes(&self) -> usize {
        if self.is_64bit() {
            8
        } else {
            4
        }
    }

    /// Records one revoke block holds after its 16-byte header.
    fn per_revoke(&self) -> usize {
        (self.block_size - 16 - self.tail_bytes()) / self.revoke_bytes()
    }

    /// The log blocks a transaction of `blocks` blocks and `revokes`
    /// revoke records takes: revoke blocks, descriptors, copies and the
    /// commit block.
    pub(crate) fn log_blocks(&self, blocks: usize, revokes: usize) -> usize {
        revokes.div_ceil(self.per_revoke()) + blocks.div_ceil(self.per_descriptor()) + blocks + 1
    }

    /// Whether `block`'s checksum tail (the last four bytes) is right.
    fn tail_ok(&self, block: &[u8]) -> bool {
        if !self.csum_v2v3() {
            return true;
        }
        let at = block.len() - 4;
        let crc = crc32c(crc32c(self.csum_seed, &block[..at]), &[0; 4]);
        crc == be32(block, at)
    }

    /// Whether commit block `block` has the right checksum. As in jbd2, one
    /// of which only the start reached the disk does: the rest is zeros.
    fn commit_ok(&self, block: &[u8]) -> bool {
        if !self.csum_v2v3() {
            return true;
        }
        let mut copy = block.to_vec();
        put32(&mut copy, COMMIT_CHECKSUM_AT, 0);
        let expected = be32(block, COMMIT_CHECKSUM_AT);
        let is_right = |copy: &[u8]| crc32c(self.csum_seed, copy) == expected;
        is_right(&copy) || {
            copy[COMMIT_LEN..].fill(0);
            is_right(&copy)
        }
    }

    fn set_tail(&self, block: &mut [u8]) {
        if self.csum_v2v3() {
            let at = block.len() - 4;
            put32(block, at, 0);
            let crc = crc32c(self.csum_seed, block);
            put32(block, at, crc);
        }
    }

    /// The superblock with `start` and `sequence`, checksummed, in the memory
    /// of `block`.
    fn superblock_with(&mut self, start: u32, sequence: u32, mut block: Vec<u8>) -> Vec<u8> {
        self.start = start;
        let checksummed = self.csum_v2v3();
        let sb = &mut self.superblock;
        put32(sb, 0x18, sequence);
        put32(sb, 0x1C, start);
        put32(sb, 0x24, self.compat);
        put32(sb, 0x28, self.incompat);
        if checksummed {
            sb[0x50] = CRC32C;
            put32(sb, SB_CHECKSUM_AT, 0);
            let crc = crc32c(!0, &sb[..SB_LEN]);
            put32(sb, SB_CHECKSUM_AT, crc);
        }
        block.clear();
        block.extend_from_slice(sb);
        block
    }
}

/// One copy a descriptor tags: where it goes, the log block that holds it,
/// whether its first word was escaped, and the checksum its tag carries
/// (all 32 bits with version 3, the low 16 with version 2).
struct Copy {
    target: u64,
    log_block: u32,
    escaped: bool,
    checksum: Option<(u32, bool)>,
}

/// One transaction found in the log, as replay sees it.
struct Found {
    sequence: u32,
    copies: Vec<Copy>,
}

/// Why a log cannot be replayed.
enum Refusal {
    /// This log block of a committed transaction has a wrong checksum.
    Damaged(u32),
    /// The commit block does, which jbd2 has another error for.
    DamagedCommit(u32),
    Failed(Error),
}

impl From<Error> for Refusal {
    fn from(err: Error) -> Self {
        Self::Failed(err)
    }
}

impl Refusal {
    fn error(self) -> Error {
        match self {
            Self::Damaged(_) => Error::Checksum("journal block"),
            Self::DamagedCommit(_) => Error::Corrupt("journal commit block"),
            Self::Failed(err) => err,
        }
    }
}

/// What a replay writes.
struct Replay {
    /// How many transactions the log holds.
    transactions: usize,
    /// The sequence after the last of them.
    next: u32,
    /// The last copy of each block that they changed and did not revoke.
    copies: BTreeMap<u64, Copy>,
}

/// How many blocks a replay has in memory at once.
const REPLAYED_AT_ONCE: usize = 256;

impl<S: BlockSource> Filesystem<S> {
    /// Opens the journal of inode `s_journal_inum`, its superblock
    /// checked. `None` for a filesystem without one.
    pub(crate) fn open_journal(&self) -> Result<Option<Journal>, Error> {
        if self.sb.compat & superblock::COMPAT_HAS_JOURNAL == 0 {
            return Ok(None);
        }
        if self.sb.journal_inum == 0 {
            return Err(Error::Unsupported("journal_dev"));
        }
        let inode = self.inode(self.sb.journal_inum)?;
        let bs = self.sb.block_size as u64;
        let blocks = inode.size / bs;
        if blocks < 4 || blocks > u32::MAX as u64 {
            return Err(Error::Corrupt("journal size"));
        }
        let mut runs: Vec<(u32, u64, u32)> = Vec::new();
        let mut logical = 0;
        while logical < blocks {
            let mapping = self.map(&inode, logical)?;
            let physical = mapping.physical.ok_or(Error::Corrupt("journal hole"))?;
            let len = mapping.len.min(blocks - logical);
            runs.push((logical as u32, physical, len as u32));
            logical += len;
        }
        let first = self.physical_of(&runs, 0)?;
        let raw = self.read_block(first)?;
        if be32(&raw, 0) != MAGIC {
            return Err(Error::Corrupt("journal superblock magic"));
        }
        let version = be32(&raw, 4);
        if version != SUPERBLOCK_V1 && version != SUPERBLOCK_V2 {
            return Err(Error::Corrupt("journal superblock type"));
        }
        let (compat, incompat) = if version == SUPERBLOCK_V2 {
            (be32(&raw, 0x24), be32(&raw, 0x28))
        } else {
            (0, 0)
        };
        if incompat & !INCOMPAT_KNOWN != 0 {
            return Err(Error::Unsupported("journal feature"));
        }
        let csum = incompat & (INCOMPAT_CSUM_V2 | INCOMPAT_CSUM_V3) != 0;
        if csum {
            let mut copy = raw[..SB_LEN].to_vec();
            put32(&mut copy, SB_CHECKSUM_AT, 0);
            if crc32c(!0, &copy) != be32(&raw, SB_CHECKSUM_AT) {
                return Err(Error::Checksum("journal superblock"));
            }
        }
        let block_size = be32(&raw, 0x0C);
        let maxlen = be32(&raw, 0x10);
        let first_log = be32(&raw, 0x14);
        if block_size != self.sb.block_size
            || maxlen as u64 > blocks
            || first_log == 0
            || first_log >= maxlen
        {
            return Err(Error::Corrupt("journal geometry"));
        }
        let start = be32(&raw, 0x1C);
        if start != 0 && (start < first_log || start >= maxlen) {
            return Err(Error::Corrupt("journal start"));
        }
        let uuid = &raw[0x30..0x40];
        let sequence = be32(&raw, 0x18);
        Ok(Some(Journal {
            runs,
            block_size: block_size as usize,
            first: first_log,
            maxlen,
            sequence,
            committed: sequence.wrapping_sub(1),
            start,
            head: first_log,
            used: 0,
            compat,
            incompat,
            superblock: raw.to_vec(),
            csum_seed: crc32c(!0, uuid),
        }))
    }

    fn physical_of(&self, runs: &[(u32, u64, u32)], logical: u32) -> Result<u64, Error> {
        runs.iter()
            .find(|&&(start, _, len)| (start..start + len).contains(&logical))
            .map(|&(start, physical, _)| physical + (logical - start) as u64)
            .ok_or(Error::Corrupt("journal block"))
    }

    fn journal_block(&self, journal: &Journal, logical: u32) -> Result<Vec<u8>, Error> {
        let physical = journal.physical(logical)?;
        Ok(self.read_block(physical)?.to_vec())
    }

    /// Walks the log from its start and returns the transactions that
    /// committed, in order, and the revoke records: each revoked block with
    /// the latest sequence that revoked it.
    ///
    /// A power cut leaves a transaction without a commit block, and the
    /// log ends before it whatever else is wrong with it. A block with a
    /// wrong checksum in one that has a commit block is damage, unless the
    /// commit is older than the one before it: then the blocks are left
    /// from an earlier use of the log, and it ends there too. So does a log
    /// with asynchronous commits at a wrong commit block, as those may
    /// reach the disk before what they commit. jbd2 decides the same.
    fn scan(&self, journal: &Journal) -> Result<(Vec<Found>, BTreeMap<u64, u32>), Refusal> {
        let mut found = Vec::new();
        let mut revoked: BTreeMap<u64, u32> = BTreeMap::new();
        if journal.start == 0 {
            return Ok((found, revoked));
        }
        let bs = journal.block_size;
        let mut block = journal.start;
        let mut sequence = journal.sequence;
        let mut current = Found {
            sequence,
            copies: Vec::new(),
        };
        let mut current_revokes: Vec<u64> = Vec::new();
        // The first block of the current transaction with a wrong checksum.
        let mut damaged = None;
        let mut last_time = 0;
        // A log has at most `capacity` blocks; a longer walk is a loop.
        let mut budget = journal.capacity() as u64 + 1;
        'log: while budget > 0 {
            budget -= 1;
            let raw = self.journal_block(journal, block)?;
            if be32(&raw, 0) != MAGIC || be32(&raw, 8) != sequence {
                break;
            }
            match be32(&raw, 4) {
                DESCRIPTOR => {
                    if !journal.tail_ok(&raw) {
                        damaged = damaged.or(Some(block));
                    }
                    let tag_bytes = journal.tag_bytes();
                    let v3 = journal.incompat & INCOMPAT_CSUM_V3 != 0;
                    let v2 = journal.incompat & INCOMPAT_CSUM_V2 != 0;
                    let end = bs - journal.tail_bytes();
                    let mut at = HEADER;
                    let mut data = journal.next(block);
                    while at + tag_bytes <= end {
                        if budget == 0 {
                            break 'log;
                        }
                        budget -= 1;
                        let tag = &raw[at..at + tag_bytes];
                        let (low, flags, high, checksum) = if v3 {
                            (
                                be32(tag, 0),
                                be32(tag, 4),
                                be32(tag, 8),
                                Some((be32(tag, 12), true)),
                            )
                        } else {
                            let high = if journal.is_64bit() { be32(tag, 8) } else { 0 };
                            let flags = u16::from_be_bytes([tag[6], tag[7]]) as u32;
                            let sum = u16::from_be_bytes([tag[4], tag[5]]) as u32;
                            (be32(tag, 0), flags, high, v2.then_some((sum, false)))
                        };
                        let high = if journal.is_64bit() {
                            (high as u64) << 32
                        } else {
                            0
                        };
                        current.copies.push(Copy {
                            target: low as u64 | high,
                            log_block: data,
                            escaped: flags & FLAG_ESCAPE != 0,
                            checksum,
                        });
                        data = journal.next(data);
                        at += tag_bytes;
                        if flags & FLAG_SAME_UUID == 0 {
                            at += 16;
                        }
                        if flags & FLAG_LAST_TAG != 0 {
                            break;
                        }
                    }
                    block = data;
                    continue;
                }
                COMMIT => {
                    let time = (be32(&raw, COMMIT_SEC_AT) as u64) << 32
                        | be32(&raw, COMMIT_SEC_AT + 4) as u64;
                    let commit_ok = journal.commit_ok(&raw);
                    if damaged.is_some() || !commit_ok {
                        let is_async = journal.incompat & INCOMPAT_ASYNC_COMMIT != 0;
                        if time < last_time || damaged.is_none() && is_async {
                            break;
                        }
                        return Err(match damaged {
                            Some(block) => Refusal::Damaged(block),
                            None => Refusal::DamagedCommit(block),
                        });
                    }
                    last_time = time;
                    for target in current_revokes.drain(..) {
                        let entry = revoked.entry(target).or_insert(sequence);
                        if sequence.wrapping_sub(*entry) as i32 > 0 {
                            *entry = sequence;
                        }
                    }
                    sequence = sequence.wrapping_add(1);
                    found.push(core::mem::replace(
                        &mut current,
                        Found {
                            sequence,
                            copies: Vec::new(),
                        },
                    ));
                }
                REVOKE => {
                    if !journal.tail_ok(&raw) {
                        damaged = damaged.or(Some(block));
                        block = journal.next(block);
                        continue;
                    }
                    let used = be32(&raw, 12) as usize;
                    let width = if journal.is_64bit() { 8 } else { 4 };
                    if used > bs - journal.tail_bytes() {
                        return Err(Error::Corrupt("journal revoke block").into());
                    }
                    let mut at = 16;
                    while at + width <= used {
                        let target = if width == 8 {
                            (be32(&raw, at) as u64) << 32 | be32(&raw, at + 4) as u64
                        } else {
                            be32(&raw, at) as u64
                        };
                        current_revokes.push(target);
                        at += width;
                    }
                }
                _ => break,
            }
            block = journal.next(block);
        }
        Ok((found, revoked))
    }

    /// Finds what the committed transactions of `journal` write to their
    /// places, without the revoked copies, and checks all of it.
    fn read_log(&self, journal: &Journal) -> Result<Replay, Refusal> {
        let (found, revoked) = self.scan(journal)?;
        let transactions = found.len();
        let last = found.last().map(|last| last.sequence);
        let next = last.map_or(journal.sequence, |last| last.wrapping_add(1));
        let mut copies = BTreeMap::new();
        for transaction in found {
            for copy in transaction.copies {
                if let Some(&revoked_in) = revoked.get(&copy.target) {
                    if revoked_in.wrapping_sub(transaction.sequence) as i32 >= 0 {
                        continue;
                    }
                }
                let bytes = self.journal_block(journal, copy.log_block)?;
                if let Some((expected, full)) = copy.checksum {
                    let seq = transaction.sequence.to_be_bytes();
                    let crc = crc32c(crc32c(journal.csum_seed, &seq), &bytes);
                    let crc = if full { crc } else { crc & 0xFFFF };
                    if crc != expected {
                        return Err(Refusal::Damaged(copy.log_block));
                    }
                }
                copies.insert(copy.target, copy);
            }
        }
        // While it is mounted Linux makes a filesystem larger in steps: the
        // bitmaps and descriptors of the new groups, then the superblock. The
        // one in place is as old as the rest of what the log changes.
        let home = superblock::OFFSET >> self.sb.block_shift;
        let blocks_count = match copies.get(&home) {
            Some(copy) => {
                let block = self.replayed(journal, copy)?;
                let at = (superblock::OFFSET - (home << self.sb.block_shift)) as usize;
                let bytes = &block[at..at + superblock::LEN];
                Superblock::parse(bytes, Options { read_only: true })?.blocks_count
            }
            None => self.sb.blocks_count,
        };
        copies.retain(|&target, _| target < blocks_count);
        // A copy is read again once others are in their places.
        let into_log = |&(_, physical, len): &(u32, u64, u32)| {
            let blocks = physical..physical + u64::from(len);
            copies.range(blocks).next().is_some()
        };
        if journal.runs.iter().any(into_log) {
            return Err(Error::Corrupt("journal block").into());
        }
        Ok(Replay {
            transactions,
            next,
            copies,
        })
    }

    /// The block that `copy` has the contents of.
    fn replayed(&self, journal: &Journal, copy: &Copy) -> Result<Vec<u8>, Error> {
        let mut bytes = self.journal_block(journal, copy.log_block)?;
        if copy.escaped {
            put32(&mut bytes, 0, MAGIC);
        }
        Ok(bytes)
    }

    /// The block of the journal whose wrong checksum has
    /// [`Filesystem::mount`] fail with `Checksum`, or with `Corrupt` for a
    /// commit block, if that is why, counted from the start of the journal.
    pub fn damaged_journal_block(&self) -> Result<Option<u32>, Error> {
        let Some(journal) = self.open_journal()? else {
            return Ok(None);
        };
        match self.read_log(&journal) {
            Err(Refusal::Damaged(block) | Refusal::DamagedCommit(block)) => Ok(Some(block)),
            Err(Refusal::Failed(err)) => Err(err),
            Ok(_) => Ok(None),
        }
    }
}

impl<S: BlockDevice> Filesystem<S> {
    /// Replays the committed transactions of `journal` to their places,
    /// skipping revoked copies, flushes, and marks the log empty. The
    /// superblock goes last, once the others are durable: it may count groups
    /// that only the log has. Returns the number of transactions replayed.
    /// Every checksum is verified before the first write: a damaged log fails
    /// with `Checksum`, and it and the filesystem stay as they are for e2fsck.
    /// What the superblock tells of damage stays, see
    /// [`Filesystem::keep_told`].
    pub(crate) fn replay(&self, journal: &mut Journal) -> Result<usize, Error> {
        let Replay {
            transactions,
            next,
            mut copies,
        } = self.read_log(journal).map_err(Refusal::error)?;
        let (home, _) = self.superblock_place();
        let last = copies.remove(&home);
        let mut copies = copies.iter();
        loop {
            let blocks = copies
                .by_ref()
                .take(REPLAYED_AT_ONCE)
                .map(|(&target, copy)| Ok((target, self.replayed(journal, copy)?)))
                .collect::<Result<Vec<_>, Error>>()?;
            if blocks.is_empty() {
                break;
            }
            let list: Vec<(u64, &[u8])> = blocks
                .iter()
                .map(|(target, bytes)| (target << self.sb.block_shift, &bytes[..]))
                .collect();
            self.source.write(&list)?;
        }
        self.source.flush()?;
        if let Some(copy) = last {
            let mut bytes = self.replayed(journal, &copy)?;
            self.keep_told(&mut bytes)?;
            let at = home << self.sb.block_shift;
            self.source.write_durable(&[(at, &bytes)])?;
        }
        journal.sequence = next;
        self.write_journal_superblock(journal, 0)?;
        Ok(transactions)
    }

    /// Writes the journal superblock with log start `start` and the next
    /// sequence, and flushes it.
    pub(crate) fn write_journal_superblock(
        &self,
        journal: &mut Journal,
        start: u32,
    ) -> Result<(), Error> {
        let sequence = journal.sequence;
        let bytes = journal.superblock_with(start, sequence, Vec::new());
        let at = journal.physical(0)? * self.sb.block_size as u64;
        self.source.write_durable(&[(at, &bytes)])
    }

    /// Turns on the records, checksums and block numbers this writer uses:
    /// revoke records, version 3 checksums when the filesystem has
    /// `metadata_csum`, as Linux does at mount, and 64-bit tags on a 64-bit
    /// filesystem.
    pub(crate) fn set_journal_features(&self, journal: &mut Journal) -> Result<(), Error> {
        journal.incompat |= INCOMPAT_REVOKE;
        if self.sb.csum_seed.is_some() {
            journal.compat &= !COMPAT_CHECKSUM;
            journal.incompat &= !INCOMPAT_CSUM_V2;
            journal.incompat |= INCOMPAT_CSUM_V3;
        }
        if self.sb.is_64bit {
            journal.incompat |= INCOMPAT_64BIT;
        }
        if be32(&journal.superblock, 4) == SUPERBLOCK_V1 {
            put32(&mut journal.superblock, 4, SUPERBLOCK_V2);
        }
        Ok(())
    }
}

/// The bytes of a block, shared between the transaction, the committed blocks
/// and the writes. They lie apart from the counts of the `Arc`, as both
/// together would take more than a page.
pub(crate) type Block = Arc<Vec<u8>>;

/// A write of one whole block: its byte offset on the device and its bytes,
/// shared so that a write made without the filesystem's lock can hold them.
pub(crate) type BlockWrite = (u64, Block);

/// An empty list with room for `count` values.
pub(crate) fn list<T>(count: usize) -> Result<Vec<T>, Error> {
    let mut list = Vec::new();
    let room = list.try_reserve_exact(count);
    room.map(|()| list).map_err(|_| Error::NoMemory)
}

/// A block of the same bytes that shares nothing with `bytes`.
pub(crate) fn copy_of(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut copy = list(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

/// The memory of what a commit or a checkpoint writes, taken before it changes
/// anything.
pub(crate) struct Room {
    /// The writes, none yet.
    pub(crate) writes: Vec<BlockWrite>,
    /// The list of them that the device gets.
    pub(crate) sent: Vec<(u64, &'static [u8])>,
    /// Blocks to fill.
    spare: Vec<Vec<u8>>,
    block_size: usize,
}

impl Room {
    /// Room for `writes` writes, `spare` of them of blocks that are not there
    /// yet, if `device` has memory for that and `besides` bytes.
    pub(crate) fn new<D: BlockDevice>(
        device: &D,
        writes: usize,
        spare: usize,
        block_size: usize,
        besides: usize,
    ) -> Result<Room, Error> {
        let each = size_of::<BlockWrite>() + size_of::<(u64, &[u8])>();
        if !device.has_memory(writes * each + spare * block_size + besides) {
            return Err(Error::NoMemory);
        }
        let mut room = Room {
            writes: list(writes)?,
            sent: list(writes)?,
            spare: list(spare)?,
            block_size,
        };
        for _ in 0..spare {
            room.spare.push(list(block_size)?);
        }
        Ok(room)
    }

    /// A block of zeroes.
    fn block(&mut self) -> Vec<u8> {
        let mut block = self.spare.pop().unwrap_or_default();
        block.resize(self.block_size, 0);
        block
    }

    /// A copy of `bytes`.
    fn copy(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut block = self.spare.pop().unwrap_or_default();
        block.extend_from_slice(bytes);
        block
    }
}

/// Whether the log holds a copy of `contents` with another first word.
fn is_escaped(contents: &[u8]) -> bool {
    be32(contents, 0) == MAGIC
}

/// One transaction laid out in the log: the blocks to write and flush
/// before the commit block, which hold the journal superblock too when the
/// log was empty, and the commit block, which makes it count.
pub(crate) struct Logged {
    pub(crate) sequence: u32,
    pub(crate) blocks: Vec<BlockWrite>,
    pub(crate) commit: BlockWrite,
}

impl Journal {
    /// The byte offset of log block `logical`.
    fn offset(&self, logical: u32) -> Result<u64, Error> {
        Ok(self.physical(logical)? * self.block_size as u64)
    }

    /// The memory that [`Journal::log`] needs for `blocks` and `revokes` revoke
    /// records, as [`Room::new`].
    pub(crate) fn room<D: BlockDevice>(
        &self,
        device: &D,
        blocks: &BTreeMap<u64, Block>,
        revokes: usize,
        besides: usize,
    ) -> Result<Room, Error> {
        let logged = self.log_blocks(blocks.len(), revokes);
        let escaped = blocks.values().filter(|bytes| is_escaped(bytes)).count();
        // With the journal superblock.
        let spare = logged - blocks.len() + escaped + 1;
        Room::new(device, logged + 1, spare, self.block_size, besides)
    }

    /// Lays out the next transaction at the log head: revoke blocks for
    /// `revokes`, descriptors tagging `blocks` (filesystem block,
    /// contents) with their copies, the first word of a copy that starts
    /// with the journal magic escaped, and the commit block stamped `now`.
    /// The transaction takes the next sequence and its blocks of the log.
    /// `NoSpace` when the log has no room for it: the caller checkpoints
    /// first. Takes its memory from `room`.
    pub(crate) fn log(
        &mut self,
        blocks: &BTreeMap<u64, Block>,
        revokes: &[u64],
        now: (i64, u32),
        mut room: Room,
    ) -> Result<Logged, Error> {
        let needed = self.log_blocks(blocks.len(), revokes.len());
        if needed > self.free() as usize {
            return Err(Error::NoSpace);
        }
        let sequence = self.sequence;
        let mut log = core::mem::take(&mut room.writes);
        if self.is_empty() {
            let at = self.offset(0)?;
            let superblock = self.superblock_with(self.head, sequence, room.block());
            log.push((at, superblock.into()));
        }
        let mut position = self.head;
        let width = self.revoke_bytes();
        for chunk in revokes.chunks(self.per_revoke()) {
            let mut block = room.block();
            put32(&mut block, 0, MAGIC);
            put32(&mut block, 4, REVOKE);
            put32(&mut block, 8, sequence);
            let mut at = 16;
            for &target in chunk {
                if width == 8 {
                    put32(&mut block, at, (target >> 32) as u32);
                    put32(&mut block, at + 4, target as u32);
                } else {
                    put32(&mut block, at, target as u32);
                }
                at += width;
            }
            put32(&mut block, 12, at as u32);
            self.set_tail(&mut block);
            log.push((self.offset(position)?, block.into()));
            position = self.next(position);
        }
        let tag_bytes = self.tag_bytes();
        let v3 = self.incompat & INCOMPAT_CSUM_V3 != 0;
        let uuid: [u8; 16] = self.superblock[0x30..0x40].try_into().expect("16 bytes");
        let mut blocks = blocks.iter();
        while blocks.len() > 0 {
            let count = blocks.len().min(self.per_descriptor());
            let mut descriptor = room.block();
            put32(&mut descriptor, 0, MAGIC);
            put32(&mut descriptor, 4, DESCRIPTOR);
            put32(&mut descriptor, 8, sequence);
            let descriptor_at = position;
            position = self.next(position);
            let mut at = HEADER;
            let first = log.len();
            for (index, (&target, contents)) in blocks.by_ref().take(count).enumerate() {
                let mut flags = 0;
                let copy: Block = if is_escaped(contents) {
                    let mut escaped = room.copy(contents);
                    put32(&mut escaped, 0, 0);
                    flags |= FLAG_ESCAPE;
                    escaped.into()
                } else {
                    contents.clone()
                };
                if index > 0 {
                    flags |= FLAG_SAME_UUID;
                }
                if index + 1 == count {
                    flags |= FLAG_LAST_TAG;
                }
                let tag = &mut descriptor[at..at + tag_bytes];
                put32(tag, 0, target as u32);
                if v3 {
                    put32(tag, 4, flags);
                    put32(tag, 8, (target >> 32) as u32);
                    let crc = crc32c(crc32c(self.csum_seed, &sequence.to_be_bytes()), &copy);
                    put32(tag, 12, crc);
                } else {
                    tag[6..8].copy_from_slice(&(flags as u16).to_be_bytes());
                    if self.is_64bit() {
                        put32(tag, 8, (target >> 32) as u32);
                    }
                }
                at += tag_bytes;
                if index == 0 {
                    descriptor[at..at + 16].copy_from_slice(&uuid);
                    at += 16;
                }
                log.push((self.offset(position)?, copy));
                position = self.next(position);
            }
            self.set_tail(&mut descriptor);
            log.insert(first, (self.offset(descriptor_at)?, descriptor.into()));
        }
        let mut commit = room.block();
        put32(&mut commit, 0, MAGIC);
        put32(&mut commit, 4, COMMIT);
        put32(&mut commit, 8, sequence);
        commit[0x30..0x38].copy_from_slice(&(now.0 as u64).to_be_bytes());
        put32(&mut commit, 0x38, now.1);
        if self.csum_v2v3() {
            let crc = crc32c(self.csum_seed, &commit);
            put32(&mut commit, 16, crc);
        }
        let commit = (self.offset(position)?, commit.into());
        self.head = self.next(position);
        self.used += needed as u32;
        self.sequence = sequence.wrapping_add(1);
        Ok(Logged {
            sequence,
            blocks: log,
            commit,
        })
    }

    /// Marks the log empty once every block in it is in its place: the
    /// journal superblock that says so, with the sequence the next
    /// transaction takes, in memory from `room`. The log head stays where it is.
    pub(crate) fn checkpointed(&mut self, room: &mut Room) -> Result<BlockWrite, Error> {
        let at = self.offset(0)?;
        let superblock = self.superblock_with(0, self.sequence, room.block());
        self.used = 0;
        Ok((at, superblock.into()))
    }
}
