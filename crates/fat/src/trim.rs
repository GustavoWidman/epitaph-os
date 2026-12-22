//! Telling the device which clusters are free, for `FITRIM`.

use crate::{BlockDevice, Error, Filesystem, Result};

/// The most bytes one step discards of a run longer than that.
const BYTES_AT_ONCE: u32 = 128 << 20;
/// The most clusters in use that one step passes.
const ENTRIES_AT_ONCE: u32 = 1 << 16;

/// A trim of the free clusters of a range, and how far it got.
pub struct Trimming {
    /// The next cluster to look at, and the one after the range.
    next: u32,
    end: u32,
    /// The shortest run of free clusters worth a discard.
    least: u32,
    /// Whether the last step ended inside a run.
    inside: bool,
    trimmed: u64,
}

impl Trimming {
    /// The bytes discarded so far.
    pub fn trimmed(&self) -> u64 {
        self.trimmed
    }
}

impl<D: BlockDevice> Filesystem<D> {
    /// Starts a trim of `len` bytes from byte `start`, leaving alone runs of
    /// free clusters shorter than `shortest` bytes. As on Linux, byte 0 is
    /// where cluster 0 would be, two clusters before the first there is.
    pub fn trim(&self, start: u64, len: u64, shortest: u64) -> Result<Trimming> {
        let bytes = u64::from(self.stats.cluster_bytes);
        let limit = u64::from(self.stats.clusters) + 2;
        let first = (start / bytes).max(2);
        if first >= limit || len < bytes {
            return Err(Error::Invalid);
        }
        Ok(Trimming {
            next: first as u32,
            end: (first + len / bytes).min(limit) as u32,
            least: (shortest / bytes).clamp(1, limit) as u32,
            inside: false,
            trimmed: 0,
        })
    }

    /// Discards the next free clusters of `trimming`. Returns whether there
    /// may be more; the caller lets others change the volume in between.
    pub fn trim_step(&mut self, trimming: &mut Trimming) -> Result<bool> {
        if self.unflushed || !self.dirty.is_empty() {
            // After a crash the table may still name what was freed.
            self.sync()?;
        }
        let stop = trimming.end.min(trimming.next + ENTRIES_AT_ONCE);
        let Some(first) = (trimming.next..stop).find(|&n| self.get(n) == 0) else {
            trimming.next = stop;
            trimming.inside = false;
            return Ok(stop < trimming.end);
        };
        let most = (BYTES_AT_ONCE / self.stats.cluster_bytes).max(trimming.least);
        let end = trimming.end.min(first.saturating_add(most));
        let end = (first..end).find(|&n| self.get(n) != 0).unwrap_or(end);
        let goes_on = trimming.inside && first == trimming.next;
        if goes_on || end - first >= trimming.least {
            let len = u64::from(end - first) * u64::from(self.stats.cluster_bytes);
            self.device.discard(self.cluster(first), len)?;
            trimming.trimmed += len;
        }
        trimming.next = end;
        trimming.inside = end < trimming.end && self.get(end) == 0;
        Ok(end < trimming.end)
    }
}
