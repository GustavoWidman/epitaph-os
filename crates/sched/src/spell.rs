//! The spells in which the idle CPUs of a virtual machine leave the CPUs of
//! the host to others.
//!
//! An idle CPU that watches for work takes time of the host's CPU. If the host
//! has something else to run it takes that time out of what the machine gets,
//! and shows it by taking the CPU away in the middle.

use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

const FIRST: Duration = Duration::from_millis(100);
const MOST: Duration = Duration::from_secs(1);

/// Times are in nanoseconds of any clock that never goes back.
pub struct Spell {
    until: AtomicU64,
    length: AtomicU64,
}

impl Spell {
    pub const fn new() -> Spell {
        Spell {
            until: AtomicU64::new(0),
            length: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_on(&self, now: u64) -> bool {
        now < self.until.load(Ordering::Relaxed)
    }

    /// The host took a CPU that watched. A spell begins, twice as long as the
    /// last one if that ended less than its own length ago. Two CPUs that say
    /// so at the same moment may each begin it, which is no harm.
    pub fn begin(&self, now: u64) {
        let until = self.until.load(Ordering::Relaxed);
        if now < until {
            return;
        }
        let last = self.length.load(Ordering::Relaxed);
        let length = match now - until < last {
            true => (last * 2).min(MOST.as_nanos() as u64),
            false => FIRST.as_nanos() as u64,
        };
        self.length.store(length, Ordering::Relaxed);
        self.until.store(now + length, Ordering::Relaxed);
    }
}

impl Default for Spell {
    fn default() -> Spell {
        Spell::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// How long after `now` a spell that begins then is on, in milliseconds.
    fn length(spell: &Spell, now: u64) -> u64 {
        spell.begin(now);
        (0..)
            .find(|ms| !spell.is_on(now + ms * MS))
            .expect("an end")
    }

    #[test]
    fn a_spell_grows_while_the_host_is_busy() {
        let spell = Spell::new();
        assert!(!spell.is_on(0));
        let mut now = 5000 * MS;
        for want in [100, 200, 400, 800, 1000, 1000] {
            assert_eq!(length(&spell, now), want);
            // The first watch after it is cut short as well.
            now += (want + 1) * MS;
        }
    }

    #[test]
    fn a_spell_after_a_quiet_time_is_short() {
        let spell = Spell::new();
        assert_eq!(length(&spell, 5000 * MS), 100);
        assert_eq!(length(&spell, 5101 * MS), 200);
        assert_eq!(length(&spell, 5501 * MS), 100);
    }

    #[test]
    fn a_spell_that_is_on_stays_as_it_is() {
        let spell = Spell::new();
        spell.begin(5000 * MS);
        spell.begin(5050 * MS);
        assert!(!spell.is_on(5100 * MS));
        assert_eq!(length(&spell, 5100 * MS), 200);
    }
}
