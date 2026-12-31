//! What a page has that it had before.

use crate::{
    literals::{Room, SLACK},
    PAGE,
};

/// The offsets of the last matches, which have a short name.
#[derive(Clone, Copy)]
pub struct Last([usize; 3]);

impl Last {
    pub const NEW: Self = Self([1, 4, 8]);

    /// The offset that `value` stands for. `follows` says that no literal is
    /// between this match and the last one. 0 is for none.
    #[inline(always)]
    pub fn find(&mut self, value: usize, follows: bool) -> usize {
        let [first, second, third] = self.0;
        let offset = match value + usize::from(follows && value <= 3) {
            1 => return first,
            2 => {
                self.0 = [second, first, third];
                return second;
            }
            3 => third,
            4 if follows && value == 3 => first - 1,
            _ => value.wrapping_sub(3),
        };
        self.0 = [offset, first, second];
        offset
    }

    /// The value that stands for `offset`.
    pub fn name(&mut self, offset: usize, follows: bool) -> usize {
        let [first, second, third] = self.0;
        let value = match follows {
            false if offset == first => 1,
            false if offset == second => 2,
            false if offset == third => 3,
            true if offset == second => 1,
            true if offset == third => 2,
            true if offset + 1 == first => 3,
            _ => offset + 3,
        };
        self.find(value, follows);
        value
    }
}

/// Some literals, and the match after them.
#[derive(Clone, Copy, Default)]
pub struct Sequence {
    pub literals: u16,
    /// What stands for the offset.
    pub offset: u16,
    pub len: u16,
}

/// The logarithm of how many places are kept.
const PLACES_LOG: u32 = 12;
/// Where bytes with a hash came last, and one more.
pub type Places = [u16; 1 << PLACES_LOG];
/// The bytes of the shortest match that it looks for.
const LEAST: usize = 4;
/// The most sequences that a page has.
pub const MOST: usize = PAGE / LEAST;
/// No match begins behind here.
const END: usize = PAGE - 8;

#[inline(always)]
fn word(page: &[u8; PAGE], at: usize) -> u64 {
    page[at..]
        .first_chunk()
        .map_or(0, |bytes| u64::from_le_bytes(*bytes))
}

#[inline(always)]
fn place(word: u64) -> usize {
    ((word as u32).wrapping_mul(0x9e37_79b1) >> (32 - PLACES_LOG)) as usize
}

/// How many bytes from `at` on are the same as those from `from` on.
#[inline(always)]
fn same(page: &[u8; PAGE], from: usize, at: usize) -> usize {
    let mut len = 0;
    while at + len <= END {
        let other = word(page, from + len) ^ word(page, at + len);
        if other != 0 {
            return len + other.trailing_zeros() as usize / 8;
        }
        len += 8;
    }
    let rest = page[at + len..].iter().zip(&page[from + len..]);
    len + rest.take_while(|(one, other)| one == other).count()
}

#[derive(Clone, Copy)]
struct Match {
    offset: usize,
    len: usize,
}

impl Match {
    /// About how many quarters of a byte it saves.
    fn gain(self, last: &Last) -> i32 {
        let price = match self.offset == last.0[0] {
            true => 0,
            false => self.offset.ilog2() as i32,
        };
        self.len as i32 * 4 - price
    }
}

/// Finds the matches of `page`, and returns how many there are and where the last
/// ends. The bytes that they lack go to `literals`.
pub fn find(
    page: &[u8; PAGE],
    places: &mut Places,
    sequences: &mut [Sequence; MOST],
    literals: &mut Room,
) -> (usize, usize) {
    places.fill(0);
    let mut last = Last::NEW;
    let mut count = 0;
    let mut kept = 0;
    // Where the last match ended.
    let mut start = 0;
    let mut at = 0;
    while at < END {
        let Some(mut found) = look(page, places, &last, at) else {
            // Where there was none for long, there will hardly be one.
            at += 1 + ((at - start) >> 7);
            continue;
        };
        while at + 1 < END {
            let Some(next) = look(page, places, &last, at + 1) else {
                break;
            };
            if next.gain(&last) <= found.gain(&last) + 4 {
                break;
            }
            found = next;
            at += 1;
        }
        while at > start && at > found.offset && page[at - 1] == page[at - 1 - found.offset] {
            at -= 1;
            found.len += 1;
        }
        let before = at - start;
        match (
            before,
            page[start..].first_chunk::<SLACK>(),
            literals[kept..].first_chunk_mut(),
        ) {
            (..=SLACK, Some(from), Some(to)) => *to = *from,
            _ => literals[kept..kept + before].copy_from_slice(&page[start..at]),
        }
        kept += before;
        sequences[count] = Sequence {
            literals: before as u16,
            offset: last.name(found.offset, before == 0) as u16,
            len: found.len as u16,
        };
        count += 1;
        start = at + found.len;
        for at in (at + 2..start.min(END)).step_by(2) {
            places[place(word(page, at))] = at as u16 + 1;
        }
        at = start;
    }
    let rest = &page[start..];
    literals[kept..kept + rest.len()].copy_from_slice(rest);
    (count, kept + rest.len())
}

/// A match at `at`, which it notes down. One that is as far back as the last is
/// cheap, so that it comes first.
#[inline(always)]
fn look(page: &[u8; PAGE], places: &mut Places, last: &Last, at: usize) -> Option<Match> {
    let own = word(page, at);
    let place = &mut places[place(own)];
    // Behind all others if there is none.
    let from = usize::from(*place).wrapping_sub(1);
    *place = at as u16 + 1;
    let starts = [at.wrapping_sub(last.0[0]), from, at.wrapping_sub(last.0[1])];
    let from = starts
        .into_iter()
        .find(|from| *from < at && word(page, *from) as u32 == own as u32)?;
    Some(Match {
        offset: at - from,
        len: same(page, from, at),
    })
}
