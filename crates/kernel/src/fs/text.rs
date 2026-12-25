//! The text of a file that the kernel writes when it is read, as one
//! opening of the file sees it.

use alloc::vec::Vec;

use abi::Errno;
use cred::{Capability, Cred};
use handover::parts;

use crate::{
    cgroup::memory::patiently,
    kexec::memory::make_room,
    mm::bytes_taken,
    process::{Counted, TEXT_BYTES},
    sched,
    sync::Mutex,
};

/// Where a piece of a text starts. Whoever writes the text gives the numbers
/// their meaning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// Something comes before it.
    pub is_inside: bool,
    /// The entry that it starts from, or the section that this is in.
    pub at: u64,
    pub within: u64,
    /// What tells entries of a section apart whose place in it does not.
    pub key: [u128; 2],
    /// How many entries were numbered before it.
    pub count: u64,
}

impl Place {
    /// Behind the start, with an entry that `at` alone tells.
    pub fn from(at: u64) -> Place {
        Place {
            is_inside: true,
            at,
            ..Place::default()
        }
    }
}

/// The most memory that text waits in to be read, in the files a user opened:
/// as much as Linux lets the pipes of a user hold. Hundreds of tables of
/// ordinary processes fit in there, for a monitor that keeps them open.
const LIMIT: u64 = 64 << 20;

/// What an opening was last given to read. A read that goes on where the
/// last one ended gets the rest of the same text, so whoever reads a file
/// in pieces reads what it said at one moment, and the kernel writes it
/// once. Any other read has it written anew, and so has every one of a user
/// who left more than [`LIMIT`] unread, unless they have
/// `CAP_SYS_RESOURCE`.
///
/// A file that can be long is written in pieces instead, by
/// [`Text::read_pieces`]: an opening keeps one of them at most.
pub struct Text {
    last: Mutex<Last>,
    /// The real user who opened the file, and what they may leave unread.
    uid: u32,
    limit: u64,
}

#[derive(Default)]
struct Last {
    /// Nothing once a read has reached the end.
    text: Vec<u8>,
    /// Where in the file that starts, but for one in pieces.
    start: u64,
    /// Where the last read ended.
    end: u64,
    /// That was the end of the text.
    is_over: bool,
    /// Its bytes among those of the user, while some are left to read.
    held: Option<Counted>,
    /// Of a file in pieces, how much of the one in `text` was read, and what
    /// the next one starts from.
    used: usize,
    next: Place,
    /// Nothing comes after `text`.
    is_last: bool,
}

/// How far somebody has read a file, and what they get if they go on.
#[derive(Default)]
pub struct Reading {
    /// Where the last read ended.
    pub end: u64,
    /// That was the end of the text.
    pub is_over: bool,
    /// The rest of the text, or nothing if it is written anew.
    pub unread: Vec<u8>,
}

impl Text {
    /// For a file that somebody with `cred` opens.
    pub fn new(cred: &Cred) -> Text {
        Text {
            last: Mutex::default(),
            uid: cred.uid,
            limit: match cred.capable(Capability::SysResource) {
                true => u64::MAX,
                false => LIMIT,
            },
        }
    }

    /// For a file that somebody with `cred` opened under the last kernel, which
    /// `left` it with `unread` text. That waits however much the user has.
    pub fn arrived(cred: &Cred, left: &parts::Written, unread: Vec<u8>) -> Text {
        let bytes = bytes_taken(&unread) as u64;
        let held = (!unread.is_empty()).then(|| TEXT_BYTES.add(cred.uid, bytes, u64::MAX));
        let last = Last {
            text: unread,
            start: left.end,
            end: left.end,
            is_over: left.is_over,
            held: held.flatten(),
            is_last: true,
            ..Last::default()
        };
        Text {
            last: Mutex::new(last),
            ..Text::new(cred)
        }
    }

    /// What of a file that is written at once is left to read.
    pub fn leave(&self) -> Result<Reading, Errno> {
        let last = self.last.lock();
        let is_kept = last.held.is_some() && !last.is_over;
        let rest = is_kept.then(|| last.text.get((last.end - last.start) as usize..));
        let rest = rest.flatten().unwrap_or_default();
        let mut unread = Vec::new();
        make_room(&mut unread, rest.len())?;
        unread.extend_from_slice(rest);
        Ok(Reading {
            end: last.end,
            is_over: last.is_over,
            unread,
        })
    }

    /// The same of a file that `write` gives a piece of at a time. The next
    /// kernel may give the places of pieces another meaning, so this has all
    /// of them written.
    pub fn leave_pieces(
        &self,
        mut write: impl FnMut(Place) -> Result<Option<(Vec<u8>, Place)>, Errno>,
    ) -> Result<Reading, Errno> {
        let last = self.last.lock();
        if last.end == 0 {
            return Ok(Reading::default());
        }
        let mut unread = Vec::new();
        let mut add = |piece: &[u8]| -> Result<(), Errno> {
            // Twice the room each time, as there may be many pieces.
            let more = if piece.len() > unread.capacity() - unread.len() {
                piece.len().max(unread.len())
            } else {
                0
            };
            make_room(&mut unread, more)?;
            unread.extend_from_slice(piece);
            Ok(())
        };
        add(&last.text[last.used..])?;
        let mut next = (!last.is_over && !last.is_last).then_some(last.next);
        while let Some(place) = next.take() {
            if let Some((piece, after)) = write(place)? {
                add(&piece)?;
                next = Some(after);
            }
        }
        Ok(Reading {
            end: last.end,
            is_over: last.is_over,
            unread,
        })
    }

    /// Whether somebody has read some pieces of the file, and not all.
    pub fn is_in_pieces(&self) -> bool {
        let last = self.last.lock();
        last.end != 0 && !last.is_over && !last.is_last
    }

    /// A write through this opening ends its current reading.
    pub fn invalidate(&self) {
        *self.last.lock() = Last::default();
    }

    /// Reads at `offset` into `buf`, from what `write` returns if the text
    /// has to be written. It is asked again for a while if it finds no memory.
    pub fn read_at(
        &self,
        offset: u64,
        buf: &mut [u8],
        write: impl FnMut() -> Result<Vec<u8>, Errno>,
    ) -> Result<usize, Errno> {
        let mut last = self.last.lock();
        let goes_on = offset != 0 && offset == last.end;
        if goes_on && last.is_over {
            return Ok(0);
        }
        if !goes_on || last.held.is_none() {
            *last = Last {
                text: patiently(write)?,
                ..Last::default()
            };
        }
        let rest = offset
            .checked_sub(last.start)
            .and_then(|offset| last.text.get(usize::try_from(offset).ok()?..))
            .unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        last.is_over = len == rest.len();
        last.end = offset + len as u64;
        if last.is_over {
            last.text = Vec::new();
            last.held = None;
        } else if last.held.is_none() {
            last.held = TEXT_BYTES.add(self.uid, bytes_taken(&last.text) as u64, self.limit);
            if last.held.is_none() {
                last.text = Vec::new();
            }
        }
        Ok(len)
    }

    /// Reads at `offset` into `buf` from a file whose text `write` gives a
    /// piece of at a time: the one that starts from a place, the first from
    /// the default, and the place that the next one starts from. A read that
    /// goes on where the last one ended has no more written than it takes,
    /// and gets what the file says by then. Any other passes over the text
    /// from its start.
    pub fn read_pieces(
        &self,
        offset: u64,
        buf: &mut [u8],
        mut write: impl FnMut(Place) -> Result<Option<(Vec<u8>, Place)>, Errno>,
    ) -> Result<usize, Errno> {
        let mut last = self.last.lock();
        let mut before = 0;
        if offset == 0 || offset != last.end {
            *last = Last::default();
            before = offset;
        }
        let mut len = 0;
        while len < buf.len() && !last.is_over {
            if last.used == last.text.len() {
                let next = match last.is_last {
                    true => Ok(None),
                    false => patiently(|| write(last.next)),
                };
                match next {
                    Ok(Some((text, next))) => {
                        last.text = text;
                        last.next = next;
                    }
                    Ok(None) => {
                        last.text = Vec::new();
                        last.held = None;
                        last.is_over = true;
                    }
                    // The next read meets it again.
                    Err(_) if len != 0 => break,
                    Err(err) => {
                        *last = Last::default();
                        return Err(err);
                    }
                }
                last.used = 0;
                sched::reschedule_if_needed();
            }
            let passed = before.min((last.text.len() - last.used) as u64);
            before -= passed;
            last.used += passed as usize;
            let rest = &last.text[last.used..];
            let count = rest.len().min(buf.len() - len);
            buf[len..][..count].copy_from_slice(&rest[..count]);
            len += count;
            last.used += count;
        }
        last.end = offset + len as u64;
        Ok(len)
    }
}
