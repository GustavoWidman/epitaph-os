//! Commits, checkpoints and unmount.
//!
//! Both a commit and a checkpoint come in three steps: a `prepare_` call
//! that does under the filesystem's `&mut` what must not race with changes
//! and hands out what to write, a `write` that only does I/O and needs no
//! access to the filesystem, and a `finish_` call that records the outcome.
//! A caller that guards the filesystem with a lock holds it for the first
//! and last steps only. [`Filesystem::commit`] and
//! [`Filesystem::checkpoint`] run all three in a row.

use alloc::vec::Vec;

use super::{InFlight, State};
use crate::crc::crc32c;
use crate::journal::{Block, BlockWrite};
use crate::superblock::{self, INCOMPAT_RECOVER};
use crate::{le32, set32, BlockDevice, BlockSource, Error, Filesystem};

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
    seal: Option<BlockWrite>,
}

impl Ordered {
    fn write<D: BlockDevice>(&self, device: &D) -> Result<(), Error> {
        let list: Vec<(u64, &[u8])> = self
            .blocks
            .iter()
            .map(|(at, bytes)| (*at, &bytes[..]))
            .collect();
        if !list.is_empty() {
            device.write(&list)?;
        }
        device.flush()?;
        if let Some((at, bytes)) = &self.seal {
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

impl State {
    /// The blocks the running transaction freed that a transaction in the
    /// log holds a copy of: each needs a revoke record.
    fn revokes(&self) -> Vec<u64> {
        self.freed
            .iter()
            .flat_map(|(start, len)| self.committed.range(start..start + len))
            .map(|(&block, _)| block)
            .collect()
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

    /// The bytes on the disk where each run of the journal's log starts and
    /// how many it has, for whoever erases an empty one.
    pub fn log_runs(&self) -> Result<Vec<(u64, u64)>, Error> {
        let state = self.state.as_ref().ok_or(Error::Invalid)?;
        let journal = state.journal.as_ref().ok_or(Error::Invalid)?;
        match journal.is_empty() {
            true => Ok(journal.log_runs()),
            false => Err(Error::Invalid),
        }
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
            && (journal.free() as usize) < journal.log_blocks(blocks, state.revokes().len())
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
    /// does, but for a read without memory or one that would have to wait:
    /// the transaction runs on then, for a later commit.
    pub fn prepare_commit(&mut self) -> Result<Option<Commit>, Error> {
        let state = self.state()?;
        if state.txn.blocks.is_empty() {
            return Ok(None);
        }
        if state.in_flight.is_some() {
            return Err(Error::Invalid);
        }
        let result = self.ready_to_commit().and_then(|()| {
            // Nothing below reads from the disk.
            self.take_transaction()
        });
        if !matches!(result, Ok(_) | Err(Error::NoMemory | Error::WouldWait)) {
            if let Some(state) = self.state.as_mut() {
                state.failed = true;
            }
        }
        result.map(Some)
    }

    /// Reads what [`Filesystem::take_transaction`] needs, and marks the
    /// filesystem in use if it is not. May be done again after a failure.
    fn ready_to_commit(&mut self) -> Result<(), Error> {
        let state = self.state()?;
        if state.clean && state.journal.is_some() {
            self.mark_in_use()?;
            self.state()?.clean = false;
        }
        let block = superblock::OFFSET >> self.sb.block_shift;
        match self.state()?.latest(block) {
            Some(_) => Ok(()),
            None => self.sb_mut().map(drop),
        }
    }

    fn take_transaction(&mut self) -> Result<Commit, Error> {
        self.finish_transaction()?;
        let bs = self.sb.block_size as u64;
        let state = self.state()?;
        let Some(journal) = &state.journal else {
            let blocks = core::mem::take(&mut state.txn.blocks);
            let writes = blocks
                .iter()
                .map(|(&block, bytes)| (block * bs, bytes.clone()))
                .collect();
            state.committed = blocks;
            let freed = core::mem::take(&mut state.freed);
            let runs = freed
                .iter()
                .map(|(start, len)| (start * bs, len * bs))
                .collect();
            state.in_flight = Some(InFlight::Commit {
                sequence: None,
                freed,
            });
            return Ok(Commit {
                sequence: None,
                writes: Ordered {
                    blocks: writes,
                    seal: None,
                },
                freed: runs,
            });
        };
        let count = state.txn.blocks.len();
        if journal.log_blocks(count, 0) > journal.capacity() as usize {
            return Err(Error::NoSpace);
        }
        if (journal.free() as usize) < journal.log_blocks(count, state.revokes().len()) {
            self.checkpoint()?;
        }
        let state = self.state()?;
        let revokes = state.revokes();
        let blocks: Vec<(u64, Block)> =
            core::mem::take(&mut state.txn.blocks).into_iter().collect();
        let now = (state.now.sec, state.now.nsec);
        let journal = state.journal.as_mut().ok_or(Error::Invalid)?;
        let logged = journal.log(&blocks, &revokes, now)?;
        state.committed.extend(blocks);
        let freed = core::mem::take(&mut state.freed);
        let runs = freed
            .iter()
            .map(|(start, len)| (start * bs, len * bs))
            .collect();
        state.in_flight = Some(InFlight::Commit {
            sequence: Some(logged.sequence),
            freed,
        });
        Ok(Commit {
            sequence: Some(logged.sequence),
            writes: Ordered {
                blocks: logged.blocks,
                seal: Some(logged.commit),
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
            let copies: Vec<u64> = state
                .committed
                .range(start..start + len)
                .map(|(&block, _)| block)
                .collect();
            for block in copies {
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
        let state = self.state()?;
        if state.in_flight.is_some() {
            return Err(Error::Invalid);
        }
        let Some(journal) = state.journal.as_mut() else {
            return Ok(None);
        };
        if journal.is_empty() {
            return Ok(None);
        }
        let seal = journal.checkpointed()?;
        let blocks = state
            .committed
            .iter()
            .map(|(&block, bytes)| (block * bs, bytes.clone()))
            .collect();
        state.in_flight = Some(InFlight::Checkpoint);
        Ok(Some(Checkpoint {
            writes: Ordered {
                blocks,
                seal: Some(seal),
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

    /// Sets `needs_recovery` in the superblock on the disk, and nothing
    /// else, before a transaction enters an empty log: Linux and e2fsck
    /// throw away a log whose filesystem does not say it needs recovery.
    /// The transaction carries the flag too.
    fn mark_in_use(&mut self) -> Result<(), Error> {
        let shift = self.sb.block_shift;
        let block = superblock::OFFSET >> shift;
        let at = (superblock::OFFSET - (block << shift)) as usize;
        let len = self.sb.block_size as usize;
        let mut bytes = match self.state()?.committed.get(&block) {
            Some(committed) => committed.to_vec(),
            None => crate::read_exact(&self.source, block << shift, len)?.to_vec(),
        };
        let sb = &mut bytes[at..at + superblock::LEN];
        set32(sb, 0x60, le32(sb, 0x60) | INCOMPAT_RECOVER);
        if self.sb.csum_seed.is_some() {
            let crc = crc32c(!0, &sb[..superblock::CHECKSUM_AT]);
            set32(sb, superblock::CHECKSUM_AT, crc);
        }
        self.source.write_durable(&[(block << shift, &bytes)])?;
        let sb = self.sb_mut()?;
        let incompat = le32(sb, 0x60) | INCOMPAT_RECOVER;
        set32(sb, 0x60, incompat);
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
        if self.state()?.journal.is_some() {
            let sb = self.sb_mut()?;
            let incompat = le32(sb, 0x60) & !INCOMPAT_RECOVER;
            set32(sb, 0x60, incompat);
        }
        self.finish_transaction()?;
        self.write_in_place()?;
        self.state()?.clean = true;
        Ok(())
    }
}
