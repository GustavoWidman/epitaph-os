//! Whether what programs log is read. Nobody waits for the manager while the
//! writer keeps up. Above a mark they do, as they would for journald, so
//! that their records reach the files. A writer that has stopped does not
//! hold them for longer than [`Gate::PATIENCE`].
use super::Queue;
use unit::value::SEC;

/// The gate shuts above these. What is left of the queue takes the largest
/// record that one packet can bring, and the manager's own messages.
const SHUT_RECORDS: usize = 3072;
const SHUT_BYTES: usize = 1280 << 10;
/// It opens again at these, for a good many records at a time.
const OPEN_RECORDS: usize = SHUT_RECORDS / 2;
const OPEN_BYTES: usize = SHUT_BYTES / 2;

#[derive(Debug, Default)]
pub struct Gate {
    shut: bool,
    /// The writer did nothing for too long. Records are lost rather than
    /// waited for until it acknowledges one.
    given_up: bool,
    /// How many acknowledgements there were at the last look.
    acknowledged: u64,
    /// Since when it is shut without another one.
    since: Option<u64>,
}

impl Gate {
    /// How long a writer that acknowledges nothing holds up the programs.
    pub const PATIENCE: u64 = 5 * SEC;

    /// Whether to leave what programs log where it is.
    pub fn full(&mut self, queue: &Queue) -> bool {
        let above = queue.count() > SHUT_RECORDS || queue.charged() > SHUT_BYTES;
        if above && !self.shut && !self.given_up {
            self.shut = true;
            self.since = None;
        }
        self.shut
    }

    /// Opens the gate when there is room again or no use in waiting.
    pub fn look(&mut self, queue: &Queue, now: u64) {
        if queue.acknowledged != self.acknowledged {
            self.acknowledged = queue.acknowledged;
            self.since = None;
            self.given_up = false;
        }
        if queue.count() <= OPEN_RECORDS && queue.charged() <= OPEN_BYTES {
            self.shut = false;
        }
        if self.shut && now >= *self.since.get_or_insert(now) + Self::PATIENCE {
            self.shut = false;
            self.given_up = true;
        }
    }

    /// When to look again even if nothing happens.
    pub fn deadline(&self) -> Option<u64> {
        let since = self.since.filter(|_| self.shut)?;
        Some(since + Self::PATIENCE)
    }
}
