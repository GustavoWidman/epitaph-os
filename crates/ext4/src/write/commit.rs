//! Commits, checkpoints and unmount.
//!
//! Both a commit and a checkpoint come in three steps: a `prepare_` call
//! that does under the filesystem's `&mut` what must not race with changes
//! and hands out what to write, a `write` that only does I/O and needs no
//! access to the filesystem, and a `finish_` call that records the outcome.
//! A caller that guards the filesystem with a lock holds it for the first
//! and last steps only. [`Filesystem::commit`] and
//! [`Filesystem::checkpoint`] run all three in a row.

use alloc::{collections::BTreeMap, vec::Vec};
use core::cell::Cell;

use super::{say_in_use, InFlight, State, STATE_AT, VALID_FS};
use crate::crc::crc32c;
use crate::journal::{copy_of, list, Block, BlockWrite, Room};
use crate::superblock::{self, INCOMPAT_RECOVER};
use crate::{le16, le32, set16, set32, BlockDevice, BlockSource, Error, Filesystem};

/// A committed transaction on its way to the disk, from
/// [`Filesystem::prepare_commit`]: [`Commit::write`] writes it, then
/// [`Filesystem::finish_commit`] takes it back.
///
/// At most one commit, checkpoint or [`Trim`] is out at a time, and the caller
/// finishes it before it prepares the next: a `prepare_` call fails with
/// `Invalid` while one is out, and so do [`Filesystem::commit`],
/// [`Filesystem::checkpoint`] and [`Filesystem::unmount`]. Changes go on
/// meanwhile, into a new running transaction, and read the committing
/// transaction's blocks.
#[must_use = "a commit holds the filesystem until finish_commit takes it back"]
pub struct Commit {
    /// The transaction's sequence, `None` without a journal.
    sequence: Option<u32>,
    writes: Ordered,
    /// The ranges it freed, byte offset and length, which stay out of the
    /// allocator until it is finished.
    freed: Vec<(u64, u64)>,
}

/// A checkpoint on its way to the disk, from
/// [`Filesystem::prepare_checkpoint`]: [`Checkpoint::write`] writes it, then
/// [`Filesystem::finish_checkpoint`] takes it back. The rules of [`Commit`]
/// hold: it is the only commit or checkpoint out until it is finished.
#[must_use = "a checkpoint holds the filesystem until finish_checkpoint takes it back"]
pub struct Checkpoint {
    writes: Ordered,
}

/// Blocks to write and flush, then one block more to write and flush once
/// they are durable: a transaction's log blocks and its commit block, or a
/// checkpoint's blocks and the journal superblock that empties the log.
struct Ordered {
    blocks: Vec<BlockWrite>,
    /// The superblock on its way to its place, if it says that the filesystem
    /// is larger than the one there does. It goes between the others and the
    /// seal: whoever finds it looks for the descriptors of all its groups
    /// before the journal.
    size: Option<BlockWrite>,
    /// Whether the blocks go to their places, not to the log.
    in_place: bool,
    seal: Option<BlockWrite>,
    /// Room for the list of `blocks` that the device gets.
    sent: Cell<Vec<(u64, &'static [u8])>>,
}

impl Ordered {
    fn write<D: BlockDevice>(&self, device: &D) -> Result<(), Error> {
        let mut list: Vec<(u64, &[u8])> = self.sent.take();
        list.extend(self.blocks.iter().map(|(at, bytes)| (*at, &bytes[..])));
        match self.in_place {
            _ if list.is_empty() => {}
            true => device.write_in_place(&list)?,
            false => device.write(&list)?,
        }
        device.flush()?;
        for (at, bytes) in self.size.iter().chain(&self.seal) {
            device.write_durable(&[(*at, bytes)])?;
        }
        Ok(())
    }
}

impl Commit {
    /// Writes the transaction to the log, with the journal superblock when
    /// the log was empty, flushes, writes its commit block and flushes;
    /// without a journal, writes its blocks to their places and flushes.
    /// Once it returns `Ok`, the transaction survives a crash, and the
    /// device has discarded the blocks it freed. It needs nothing of the
    /// filesystem, so a caller runs it without the lock it guards the
    /// filesystem with.
    pub fn write<D: BlockDevice>(&self, device: &D) -> Result<(), Error> {
        self.writes.write(device)?;
        if !self.freed.is_empty() {
            // A hint: the blocks are free whether it knows or not.
            let _ = device.discard(&self.freed);
        }
        Ok(())
    }
}

impl Checkpoint {
    /// Writes every block the log holds to its place, flushes, then writes
    /// the journal superblock that marks the log empty and flushes. Until
    /// that last flush, a crash leaves the log to replay as it was. Like
    /// [`Commit::write`], it runs without the filesystem.
    pub fn write<D: BlockDevice>(&self, device: &D) -> Result<(), Error> {
        self.writes.write(device)
    }
}

/// Adds the writes of `blocks` to their places to `room`, without the block
/// `last`, whose write it returns.
fn in_place(
    blocks: &BTreeMap<u64, Block>,
    block_size: u64,
    last: Option<u64>,
    room: &mut Room,
) -> Option<BlockWrite> {
    let write = |(&block, bytes): (&u64, &Block)| (block * block_size, bytes.clone());
    let is_last = |block: &u64| Some(*block) == last;
    let others = blocks.iter().filter(|(block, _)| !is_last(block));
    room.writes.extend(others.map(write));
    blocks.iter().find(|(block, _)| is_last(block)).map(write)
}

impl State {
    /// The blocks the running transaction freed that a transaction in the
    /// log holds a copy of: each needs a revoke record.
    fn revokes(&self) -> impl Iterator<Item = u64> + '_ {
        self.freed
            .iter()
            .flat_map(|(start, len)| self.committed.range(start..start + len))
            .map(|(&block, _)| block)
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// The sequence the running transaction will commit as; `None` without
    /// a journal. A change made while it is `n` is durable once
    /// [`Filesystem::committed_sequence`] reaches `n`.
    pub fn running_sequence(&self) -> Option<u32> {
        let journal = self.state.as_ref()?.journal.as_ref()?;
        Some(journal.sequence)
    }

    /// The sequence of the last transaction whose commit finished; `None`
    /// without a journal.
    pub fn committed_sequence(&self) -> Option<u32> {
        let journal = self.state.as_ref()?.journal.as_ref()?;
        Some(journal.committed)
    }

    /// Blocks committed but not yet in their places, which the filesystem
    /// holds in memory until a checkpoint.
    pub fn checkpoint_blocks(&self) -> usize {
        self.state.as_ref().map_or(0, |state| state.committed.len())
    }

    /// Whether the log lacks room for a transaction of the running one's
    /// size or [`Filesystem::transaction_limit`], whichever is larger, so
    /// a checkpoint should come before the next commit. A commit that finds
    /// no room checkpoints first itself, under the caller's lock.
    pub fn needs_checkpoint(&self) -> bool {
        let Some(state) = &self.state else {
            return false;
        };
        let Some(journal) = &state.journal else {
            return false;
        };
        let blocks = state.txn.blocks.len().max(self.transaction_limit());
        !journal.is_empty()
            && (journal.free() as usize) < journal.log_blocks(blocks, state.revokes().count())
    }
}

impl<S: BlockDevice> Filesystem<S> {
    /// Commits the running transaction: [`Filesystem::prepare_commit`],
    /// [`Commit::write`] and [`Filesystem::finish_commit`]. Once it returns,
    /// the changes survive a crash. A failure leaves the filesystem failed:
    /// every later change fails with `Io`, and a remount replays what the
    /// journal holds.
    pub fn commit(&mut self) -> Result<(), Error> {
        let Some(commit) = self.prepare_commit()? else {
            return Ok(());
        };
        let written = commit.write(&self.source);
        self.finish_commit(commit, written)
    }

    /// Takes the running transaction out to commit it, `None` when it holds
    /// nothing, and starts an empty one. Brings its checksums and counts up
    /// to date, lays it out in the log with a revoke record for each block
    /// it freed that the log holds a copy of, and keeps its blocks in memory
    /// for reads until a checkpoint. When the log lacks room, it
    /// checkpoints first. `NoSpace` for a transaction larger than the log.
    /// A failure leaves the filesystem failed, as [`Filesystem::commit`]
    /// does, but where there is no memory or a read would have to wait:
    /// the transaction runs on then, for a later commit.
    pub fn prepare_commit(&mut self) -> Result<Option<Commit>, Error> {
        let state = self.state()?;
        if state.txn.blocks.is_empty() {
            return Ok(None);
        }
        if state.in_flight.is_some() {
            return Err(Error::Invalid);
        }
        let result = self.take_transaction();
        if !matches!(result, Ok(_) | Err(Error::NoMemory | Error::WouldWait)) {
            if let Some(state) = self.state.as_mut() {
                state.failed = true;
            }
        }
        result.map(Some)
    }

    /// [`Filesystem::prepare_commit`] for a transaction with blocks. Takes all
    /// the memory that a large one needs, and reads what it has to, before it
    /// changes anything, so it may be done again after a failure of either.
    fn take_transaction(&mut self) -> Result<Commit, Error> {
        let state = self.state()?;
        if state.clean {
            self.mark_in_use()?;
            self.state()?.clean = false;
        }
        self.ready_superblock()?;
        let state = self.state()?;
        if let Some(journal) = &state.journal {
            let count = state.txn.blocks.len();
            if journal.log_blocks(count, 0) > journal.capacity() as usize {
                return Err(Error::NoSpace);
            }
            if (journal.free() as usize) < journal.log_blocks(count, state.revokes().count()) {
                self.checkpoint()?;
                // The log may have been the one to have it.
                self.ready_superblock()?;
            }
        }
        let bs = self.sb.block_size as u64;
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        let blocks = &state.txn.blocks;
        let (revoked, freed) = (state.revokes().count(), state.freed.iter().count());
        let besides = revoked * size_of::<u64>() + freed * size_of::<(u64, u64)>();
        let mut room = match &state.journal {
            Some(journal) => journal.room(&self.source, blocks, revoked, besides)?,
            None => Room::new(&self.source, blocks.len(), 0, bs as usize, besides)?,
        };
        let sent = Cell::new(core::mem::take(&mut room.sent));
        let mut revokes = list(revoked)?;
        revokes.extend(state.revokes());
        let mut runs = list(freed)?;
        runs.extend(
            state
                .freed
                .iter()
                .map(|(start, len)| (start * bs, len * bs)),
        );

        self.finish_transaction()?;
        let (home, _) = self.superblock_place();
        let state = self.state()?;
        let now = (state.now.sec, state.now.nsec);
        let blocks = &state.txn.blocks;
        let (sequence, writes, size, seal) = match &mut state.journal {
            Some(journal) => {
                let logged = journal.log(blocks, &revokes, now, room)?;
                let sequence = Some(logged.sequence);
                (sequence, logged.blocks, None, Some(logged.commit))
            }
            None => {
                let size = in_place(blocks, bs, state.grown.then_some(home), &mut room);
                state.grown = false;
                (None, room.writes, size, None)
            }
        };
        let blocks = core::mem::take(&mut state.txn.blocks);
        match state.committed.is_empty() {
            true => state.committed = blocks,
            false => state.committed.extend(blocks),
        }
        let freed = core::mem::take(&mut state.freed);
        state.in_flight = Some(InFlight::Commit { sequence, freed });
        Ok(Commit {
            sequence,
            writes: Ordered {
                in_place: sequence.is_none(),
                blocks: writes,
                size,
                seal,
                sent,
            },
            freed: runs,
        })
    }

    /// Takes back `commit` with what [`Commit::write`] returned. On `Ok`
    /// the transaction counts as committed and the blocks it freed go back
    /// to the allocator: they leave the committed blocks, so no checkpoint
    /// writes an old copy over what they hold next. On `Err` the filesystem
    /// is failed, as [`Filesystem::commit`] leaves it, and the error comes
    /// back.
    pub fn finish_commit(
        &mut self,
        commit: Commit,
        written: Result<(), Error>,
    ) -> Result<(), Error> {
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        let freed = match state.in_flight.take() {
            Some(InFlight::Commit { sequence, freed }) if sequence == commit.sequence => freed,
            other => {
                state.in_flight = other;
                return Err(Error::Invalid);
            }
        };
        if let Err(err) = written {
            state.failed = true;
            return Err(err);
        }
        match (&mut state.journal, commit.sequence) {
            (Some(journal), Some(sequence)) => journal.committed = sequence,
            // Without a journal the commit wrote its blocks in place.
            _ => state.committed.clear(),
        }
        for (start, len) in freed.iter() {
            let copy = |committed: &BTreeMap<u64, Block>| {
                let mut copies = committed.range(start..start + len);
                copies.next().map(|(&block, _)| block)
            };
            while let Some(block) = copy(&state.committed) {
                state.committed.remove(&block);
            }
        }
        self.worth_trimming(&freed);
        self.forget_longest(&freed);
        Ok(())
    }

    /// Writes every block the log holds to its place and marks the log
    /// empty: [`Filesystem::prepare_checkpoint`], [`Checkpoint::write`] and
    /// [`Filesystem::finish_checkpoint`]. A failure leaves the filesystem
    /// failed.
    pub fn checkpoint(&mut self) -> Result<(), Error> {
        let Some(checkpoint) = self.prepare_checkpoint()? else {
            return Ok(());
        };
        let written = checkpoint.write(&self.source);
        self.finish_checkpoint(checkpoint, written)
    }

    /// Takes out a checkpoint of every block the log holds, `None` when the
    /// log is empty or there is no journal. The blocks stay readable in
    /// memory until [`Filesystem::finish_checkpoint`].
    pub fn prepare_checkpoint(&mut self) -> Result<Option<Checkpoint>, Error> {
        let bs = self.sb.block_size as u64;
        let (home, _) = self.superblock_place();
        self.state()?;
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        if state.in_flight.is_some() {
            return Err(Error::Invalid);
        }
        let Some(journal) = state.journal.as_mut() else {
            return Ok(None);
        };
        if journal.is_empty() {
            return Ok(None);
        }
        let mut room = Room::new(&self.source, state.committed.len(), 1, bs as usize, 0)?;
        let sent = Cell::new(core::mem::take(&mut room.sent));
        let seal = journal.checkpointed(&mut room)?;
        // A growth that has not committed yet comes to its place with a later
        // checkpoint, which this leaves to do the same.
        let last = state.grown.then_some(home);
        let size = in_place(&state.committed, bs, last, &mut room);
        state.grown &= state.txn.blocks.contains_key(&home);
        state.in_flight = Some(InFlight::Checkpoint);
        Ok(Some(Checkpoint {
            writes: Ordered {
                blocks: room.writes,
                size,
                in_place: true,
                seal: Some(seal),
                sent,
            },
        }))
    }

    /// Takes back `checkpoint` with what [`Checkpoint::write`] returned. On
    /// `Ok` its blocks are in their places and leave memory; on `Err` the
    /// filesystem is failed and the error comes back.
    pub fn finish_checkpoint(
        &mut self,
        checkpoint: Checkpoint,
        written: Result<(), Error>,
    ) -> Result<(), Error> {
        let state = self.state.as_mut().ok_or(Error::Invalid)?;
        if !matches!(state.in_flight, Some(InFlight::Checkpoint)) {
            return Err(Error::Invalid);
        }
        state.in_flight = None;
        drop(checkpoint);
        if let Err(err) = written {
            state.failed = true;
            return Err(err);
        }
        // No commit ran since the checkpoint was prepared, so it wrote
        // every committed block.
        state.committed.clear();
        Ok(())
    }

    /// Has the superblock on the disk say that the filesystem is in use, and
    /// changes nothing else there, before a transaction enters an empty log or
    /// goes to its place: Linux and e2fsck throw away a log whose filesystem
    /// does not say it needs recovery. The transaction says so too.
    fn mark_in_use(&mut self) -> Result<(), Error> {
        let has_journal = self.state()?.journal.is_some();
        let shift = self.sb.block_shift;
        let (block, at) = self.superblock_place();
        self.own_block(block)?;
        let len = self.sb.block_size as usize;
        let mut bytes = match self.state()?.committed.get(&block) {
            Some(committed) => copy_of(committed)?,
            None => copy_of(&crate::read_exact(&self.source, block << shift, len)?)?,
        };
        let sb = &mut bytes[at..at + superblock::LEN];
        say_in_use(sb, has_journal);
        if self.sb.csum_seed.is_some() {
            let crc = crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
            set32(sb, superblock::CHECKSUM_AT, crc);
        }
        self.source.write_durable(&[(block << shift, &bytes)])?;
        say_in_use(self.sb_mut()?, has_journal);
        Ok(())
    }

    /// Writes the transaction's blocks to their places, flushes, and starts
    /// an empty one, for the transactions of mount and unmount, which run
    /// with the log empty and free no blocks.
    pub(super) fn write_in_place(&mut self) -> Result<(), Error> {
        let bs = self.sb.block_size as u64;
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        let list: Vec<(u64, &[u8])> = state
            .txn
            .blocks
            .iter()
            .map(|(&block, bytes)| (block * bs, &bytes[..]))
            .collect();
        if !list.is_empty() {
            self.source.write(&list)?;
        }
        self.source.flush()?;
        self.state
            .as_mut()
            .ok_or(Error::Invalid)?
            .txn
            .blocks
            .clear();
        Ok(())
    }

    /// Commits, writes every logged block to its place, and marks the
    /// journal empty and the filesystem cleanly unmounted. The filesystem
    /// stays usable: a later change marks it in use again when it commits.
    pub fn unmount(&mut self) -> Result<(), Error> {
        self.commit()?;
        self.checkpoint()?;
        let state = self.state()?;
        let (has_journal, was_whole) = (state.journal.is_some(), state.was_whole);
        let sb = self.sb_mut()?;
        if has_journal {
            let incompat = le32(sb, 0x60) & !INCOMPAT_RECOVER;
            set32(sb, 0x60, incompat);
        } else if was_whole {
            let state = le16(sb, STATE_AT) | VALID_FS;
            set16(sb, STATE_AT, state);
        }
        self.finish_transaction()?;
        self.write_in_place()?;
        self.state()?.clean = true;
        Ok(())
    }
}
