//! The `memory` controller: the numbers its files take, the account that
//! pages are charged to, and what a CPU has charged ahead of it.

mod account;
mod bytes;
mod protection;
mod reclaim;
mod stock;
#[cfg(test)]
mod tests;

use alloc::{format, string::String};
use core::fmt::Write;

use abi::Errno;

pub use self::account::{Account, Counted, Kind, SwapEvent, Tally, MOST_SWAP};
pub use self::bytes::{Bytes, Loose};
pub use self::protection::{Protection, Spare};
pub use self::reclaim::{Batch, Looks, Reclaimed, Reclaimer, Reclaims};
pub use self::stock::Stock;
use super::Result;

/// The bytes of a page, which is what everything is counted in.
const PAGE: u64 = 4096;

/// The limit that is no limit, in pages.
pub const NO_LIMIT: u64 = i64::MAX as u64 / PAGE;

/// How many pages a CPU charges at a time.
pub const BATCH: u32 = 32;

/// What a group may use, in pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Past this much nothing is charged without something else going.
    pub max: u64,
    /// Past this much the group is slowed down.
    pub high: u64,
    /// So much is never taken back for others.
    pub min: u64,
    /// So much is taken back for others only when nothing else is left.
    pub low: u64,
    /// Past this much in swap, no page of the group goes there.
    pub swap_max: u64,
    /// Whether the group ends as a whole when it has to give memory back.
    pub whole: bool,
}

impl Settings {
    pub const DEFAULT: Settings = Settings {
        max: NO_LIMIT,
        high: NO_LIMIT,
        min: 0,
        low: 0,
        swap_max: NO_LIMIT,
        whole: false,
    };
}

/// What `memory.max` and the files like it say for `pages`.
pub(crate) fn line(pages: u64) -> String {
    match pages {
        NO_LIMIT => "max\n".into(),
        pages => format!("{}\n", pages * PAGE),
    }
}

/// The whole pages in the limit that `text` gives.
pub(crate) fn limit(text: &str) -> Result<u64> {
    match text {
        "max" => Ok(NO_LIMIT),
        text => Ok((bytes(text)? / PAGE).min(NO_LIMIT)),
    }
}

/// What a write to `memory.reclaim` asks for, in pages: an amount, and
/// after it how much to prefer memory that only swapping would free, which
/// makes no difference without swap.
pub(crate) fn amount(text: &str) -> Result<u64> {
    let mut words = text.split_ascii_whitespace();
    let pages = bytes(words.next().ok_or(Errno::EINVAL)?)? / PAGE;
    for word in words {
        let swappiness = word.strip_prefix("swappiness=").ok_or(Errno::EINVAL)?;
        let known = swappiness == "max" || swappiness.parse().is_ok_and(|value: u32| value <= 200);
        if !known {
            return Err(Errno::EINVAL);
        }
    }
    Ok(pages)
}

/// A number of bytes in decimal, hexadecimal after `0x` or octal after `0`,
/// and what it is multiplied by, from `K` to `E`. No digits are 0, and a
/// number too large loses its upper bits, as on Linux.
fn bytes(text: &str) -> Result<u64> {
    let hexadecimal = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .filter(|digits| digits.starts_with(|c: char| c.is_ascii_hexdigit()));
    let (text, radix) = match hexadecimal {
        Some(digits) => (digits, 16),
        None if text.starts_with('0') => (text, 8),
        None => (text, 10),
    };
    let end = text.find(|c: char| !c.is_digit(radix));
    let (digits, unit) = text.split_at(end.unwrap_or(text.len()));
    let value = digits
        .chars()
        .filter_map(|c| c.to_digit(radix))
        .fold(0u64, |value, digit| {
            value
                .wrapping_mul(u64::from(radix))
                .wrapping_add(u64::from(digit))
        });
    let shift = match unit {
        "" => 0,
        "K" | "k" => 10,
        "M" | "m" => 20,
        "G" | "g" => 30,
        "T" | "t" => 40,
        "P" | "p" => 50,
        "E" | "e" => 60,
        _ => return Err(Errno::EINVAL),
    };
    Ok(value << shift)
}

/// What happened to a group for its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// It gave up memory that `memory.low` protects.
    Low,
    /// It was past `memory.high` and gave memory back.
    High,
    /// It would have gone past `memory.max`.
    Max,
    /// Giving back what it could do without was not enough.
    Out,
    /// A process ended for that.
    Kill,
    /// A group ended as a whole for that.
    KillWhole,
}

/// How many kinds of [`Event`] there are.
pub const EVENTS: usize = 6;

/// How often each [`Event`] happened.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Events(pub(crate) [u64; EVENTS]);

impl Events {
    pub(crate) fn kills(self) -> u64 {
        self.0[Event::Kill as usize]
    }

    pub(crate) fn count(&mut self, event: Event) {
        self.0[event as usize] += 1;
    }

    pub(crate) fn text(self) -> String {
        let [low, high, max, out, kill, whole] = self.0;
        format!(
            "low {low}\nhigh {high}\nmax {max}\noom {out}\noom_kill {kill}\noom_group_kill {whole}\nsock_throttled 0\n"
        )
    }
}

/// What the `memory` controller keeps of a group in the hierarchy.
#[derive(Debug)]
pub(crate) struct Memory {
    pub(crate) settings: Settings,
    /// What happened to the group and those below it, and to it alone.
    pub(crate) events: Events,
    pub(crate) local_events: Events,
}

impl Memory {
    pub(crate) const fn new() -> Memory {
        Memory {
            settings: Settings::DEFAULT,
            events: Events([0; EVENTS]),
            local_events: Events([0; EVENTS]),
        }
    }
}

impl Tally {
    /// What `memory.stat` says of these pages. Memory that only swapping
    /// would free is always in use, and the cache of files is what goes
    /// first.
    pub fn text(&self) -> String {
        let mut text = String::new();
        let cache = self.files + self.shared;
        let kernel = self.stacks + self.tables + self.buffers + self.objects;
        for (name, pages) in [
            ("anon", self.private),
            ("file", cache),
            ("kernel", kernel),
            ("kernel_stack", self.stacks),
            ("pagetables", self.tables),
            // No virtual machine has tables of its own, there is no zswap,
            // and no huge page is given to a program.
            ("sec_pagetables", 0),
            ("vmalloc", self.buffers),
            ("shmem", self.shared),
            ("zswap", 0),
            ("zswapped", 0),
            ("anon_thp", 0),
            ("file_thp", 0),
            ("shmem_thp", 0),
            ("inactive_anon", 0),
            ("active_anon", self.private + self.shared),
            ("inactive_file", self.files),
            ("active_file", 0),
            ("unevictable", 0),
            ("slab_reclaimable", 0),
            ("slab_unreclaimable", self.objects),
            ("slab", self.objects),
        ] {
            let _ = writeln!(text, "{name} {}", pages * PAGE);
        }
        let reclaimed = &self.reclaimed;
        for (name, count) in reclaimed.named().into_iter().chain([
            ("pgrefill", reclaimed.aged),
            ("pgscan", reclaimed.scanned()),
            ("pgsteal", reclaimed.taken()),
            ("pgfault", self.faults),
            ("pgmajfault", self.major_faults),
            ("thp_fault_alloc", 0),
            ("thp_collapse_alloc", 0),
        ]) {
            let _ = writeln!(text, "{name} {count}");
        }
        text
    }
}
