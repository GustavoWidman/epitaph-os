//! Inspect only the bounded header of an inherited file. Foreign offsets
//! never reach the writer's object lookup code.
#[cfg(target_os = "linux")]
use std::io;
use unit::journal::{valid_clock, Id};
use unit::manager::Clock;

use crate::format::{HEADER, STATE};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub domain: Id,
    pub sequence: u64,
    pub realtime: u64,
}

impl Head {
    pub fn archive(self, stem: &str) -> String {
        format!(
            "{stem}@{}-{:016x}-{:016x}.journal",
            self.domain, self.sequence, self.realtime
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    Empty,
    Closed(Head),
    Suspect,
    Foreign,
}

fn wide(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn small(bytes: &[u8], at: usize) -> u64 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()).into()
}

pub fn inspect(bytes: &[u8], len: u64, machine: Id) -> State {
    use State::*;
    // Ownership and link checks establish trust before reading. A newer
    // format or unexpected machine ID still leaves a file to quarantine.
    if bytes.len() < 208
        || &bytes[..8] != b"LPKSHHRH"
        || bytes[40..56] != machine.bytes()
        || small(bytes, 8) & !7 != 0
        || small(bytes, 12) & !31 != 0
        || bytes[STATE] == 1
        || bytes[STATE] > 2
    {
        return Suspect;
    }
    let w = |at| wide(bytes, at);
    let size = w(88);
    let Some(end) = size.checked_add(w(96)) else {
        return Suspect;
    };
    let tail = w(136);
    let objects = w(144);
    let entries = w(152);
    if !(208..=HEADER as u64).contains(&size)
        || !size.is_multiple_of(8)
        || size > bytes.len() as u64
        || end > len
        || tail < size
        || !tail.is_multiple_of(8)
        || tail > end.saturating_sub(16)
        || bytes[24..40] == [0; 16]
        || objects < 2
        || objects > w(96) / 16
        || entries > objects
        || (208..240.min(size as usize))
            .step_by(8)
            .any(|at| w(at) > objects)
    {
        return Suspect;
    }
    for at in [104, 120] {
        let (start, n) = (w(at), w(at + 8));
        if start < size + 16
            || !start.is_multiple_of(8)
            || start - 16 > tail
            || n == 0
            || !n.is_multiple_of(16)
            || start.checked_add(n).is_none_or(|e| e > end)
        {
            return Suspect;
        }
    }
    // Each table starts with an object header, excluded from its bucket
    // range. Overlap would make even an apparently empty file suspect.
    let (first, last) = if w(104) < w(120) {
        (104, 120)
    } else {
        (120, 104)
    };
    let first_end = w(first) + w(first + 8);
    if first_end > w(last) - 16 {
        return Suspect;
    }
    let offset = |n: u64| n >= size && n.is_multiple_of(8) && n <= tail;
    let root = w(176);
    if size >= 264 {
        let (array, used) = (small(bytes, 256), small(bytes, 260));
        if used > entries
            || (array == 0) != (used == 0)
            || (array == 0) != (root == 0)
            || array < root
            || (array != 0
                && (!offset(array)
                    || used * (if small(bytes, 12) & 16 != 0 { 4 } else { 8 }) + 24 > end - array))
        {
            return Suspect;
        }
    }
    if size >= 272
        && (if entries == 0 {
            w(264) != 0
        } else {
            !offset(w(264))
        })
    {
        return Suspect;
    }
    if entries == 0 {
        return if objects == 2
            && root == 0
            && w(168) == 0
            && w(184) == 0
            && w(192) == 0
            && w(200) == 0
            && w(first) == size + 16
            && first_end == w(last) - 16
            && tail == w(last) - 16
            && small(bytes, 8) & 1 == 0
            && bytes[72..88] != [0; 16]
            && (208..240.min(size as usize))
                .step_by(8)
                .all(|at| w(at) == 0)
        {
            Empty
        } else {
            Suspect
        };
    }
    let Some(domain) = Id::from_bytes(bytes[72..88].try_into().unwrap()) else {
        return Suspect;
    };
    if !offset(root)
        || w(168) == 0
        || w(160) < w(168)
        || bytes[56..72] == [0; 16]
        || !valid_clock(Clock {
            realtime: w(184),
            monotonic: 0,
        })
        || !valid_clock(Clock {
            realtime: w(192),
            monotonic: w(200),
        })
    {
        return Suspect;
    }
    Closed(Head {
        domain,
        sequence: w(168),
        realtime: w(184),
    })
}

/// Only the fixed fields identifying a renamed ONLINE file are usable.
/// Its tail and the offsets it contains may never have reached disk.
#[cfg(target_os = "linux")]
pub(crate) fn interrupted(bytes: &[u8], machine: Id) -> Option<Head> {
    if bytes.len() < 208
        || &bytes[..8] != b"LPKSHHRH"
        || bytes[40..56] != machine.bytes()
        || bytes[STATE] != 1
        || small(bytes, 8) & !7 != 0
        || small(bytes, 12) & !31 != 0
    {
        return None;
    }
    let first = head(bytes).ok()?;
    (first.sequence != 0 && first.realtime != 0).then_some(first)
}

#[cfg(target_os = "linux")]
pub(crate) fn head(image: &[u8]) -> io::Result<Head> {
    Ok(Head {
        domain: Id::from_bytes(image[72..88].try_into().unwrap())
            .ok_or(io::ErrorKind::InvalidData)?,
        sequence: wide(image, 168),
        realtime: wide(image, 184),
    })
}
