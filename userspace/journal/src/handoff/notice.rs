//! When to say that records are missing. The notice is a record like any
//! other, so that whoever reads the files learns of the gap.
use super::Queue;
use unit::value::SEC;

const FIRST: u64 = SEC;
const LAST: u64 = 3600 * SEC;
/// The queue takes the notice once it is no fuller than this.
const ROOM: usize = 1 << 20;

#[derive(Debug, Default)]
pub struct Notice {
    /// How many lost records were told of, and when.
    told: u64,
    at: Option<u64>,
    /// What was published by then.
    published: u64,
    delay: u64,
}

impl Notice {
    /// When the next one is due, if records were lost since the last. A
    /// store that fails loses the notice too, which calls for another. They
    /// get rarer until the store takes something.
    pub fn due(&self, queue: &Queue) -> Option<u64> {
        if queue.loss.records <= self.told || queue.charged() >= ROOM {
            return None;
        }
        let works = queue.published != self.published;
        let delay = if works { FIRST } else { self.delay };
        Some(self.at.map_or(0, |at| at.saturating_add(delay)))
    }

    pub fn tell(&mut self, queue: &Queue, now: u64) -> String {
        let total = queue.loss.records;
        let lost = total - self.told;
        let works = self.at.is_none() || queue.published != self.published;
        self.delay = if works {
            FIRST
        } else {
            (self.delay * 2).min(LAST)
        };
        self.told = total;
        self.at = Some(now);
        self.published = queue.published;
        format!("journal writer lost or could not confirm {lost} records, {total} since boot")
    }
}
