use core::fmt::{self, Write};

use crate::record::{Priority, Record, TEXT_MAX};

/// What is in the ring before the text of a message: its time, the length of
/// its text, its priority and its lines.
const HEADER: usize = 16;

/// The last messages in `SIZE` bytes. The oldest go to make room.
pub struct Ring<const SIZE: usize> {
    bytes: [u8; SIZE],
    first: Cursor,
    end: Cursor,
}

/// Between two messages, or before the first that there was.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// How many messages came before it since boot.
    pub number: u64,
    /// How many bytes those took.
    at: u64,
}

impl Cursor {
    pub const START: Cursor = Cursor { number: 0, at: 0 };

    fn after(self, record: &Record) -> Cursor {
        Cursor {
            number: self.number + 1,
            at: self.at + (HEADER + record.len) as u64,
        }
    }
}

impl<const SIZE: usize> Ring<SIZE> {
    const HOLDS_ANY: () = assert!(SIZE >= 2 * (HEADER + TEXT_MAX));

    pub const fn new() -> Ring<SIZE> {
        let () = Self::HOLDS_ANY;
        Ring {
            bytes: [0; SIZE],
            first: Cursor::START,
            end: Cursor::START,
        }
    }

    /// Before the oldest message that is left.
    pub fn first(&self) -> Cursor {
        self.first
    }

    /// After the last message.
    pub fn end(&self) -> Cursor {
        self.end
    }

    /// `cursor`, or the oldest message if the next one from there is gone.
    pub fn valid(&self, cursor: Cursor) -> Cursor {
        match cursor.number < self.first.number {
            true => self.first,
            false => cursor,
        }
    }

    /// Adds a message that comes `nanos` nanoseconds after boot. A newline
    /// at its end is not part of it.
    pub fn add(&mut self, priority: Priority, nanos: u64, text: fmt::Arguments<'_>) {
        let mut message = self.message();
        let _ = message.write_fmt(text);
        message.finish(priority, nanos);
    }

    /// [`Self::add`] for text that may be anything.
    pub fn add_bytes(&mut self, priority: Priority, nanos: u64, text: &[u8]) {
        let mut message = self.message();
        message.push(text);
        message.finish(priority, nanos);
    }

    fn message(&mut self) -> Message<'_, SIZE> {
        self.make_room(HEADER);
        Message { ring: self, len: 0 }
    }

    /// The message after `cursor`, with its text in `text`, and where the
    /// next one is. `None` after the last. A message is cut to what `text`
    /// holds.
    pub fn read(&self, cursor: Cursor, text: &mut [u8]) -> Option<(Record, Cursor)> {
        let cursor = self.valid(cursor);
        let record = self.record(cursor)?;
        let len = record.len.min(text.len());
        self.copy_out(cursor.at + HEADER as u64, &mut text[..len]);
        Some((record, cursor.after(&record)))
    }

    /// How long the lines of all messages after `cursor` are.
    pub fn lines_len(&self, cursor: Cursor) -> usize {
        let records = self.records(self.valid(cursor));
        records.map(|(_, record)| record.lines_len()).sum()
    }

    /// Where the messages begin that are the last after `cursor` and whose
    /// lines take `room` bytes at most.
    pub fn last(&self, cursor: Cursor, room: usize) -> Cursor {
        let mut len = self.lines_len(cursor);
        let mut records = self.records(self.valid(cursor));
        let fits = records.find(|(_, record)| {
            let fits = len <= room;
            len -= record.lines_len();
            fits
        });
        fits.map_or(self.end, |(at, _)| at)
    }

    /// Every message after `cursor` and where it is.
    fn records(&self, cursor: Cursor) -> impl Iterator<Item = (Cursor, Record)> + '_ {
        let mut next = cursor;
        core::iter::from_fn(move || {
            let (at, record) = (next, self.record(next)?);
            next = at.after(&record);
            Some((at, record))
        })
    }

    /// The message right after `cursor`, which is not gone.
    fn record(&self, cursor: Cursor) -> Option<Record> {
        if cursor.at >= self.end.at {
            return None;
        }
        let mut header = [0; HEADER];
        self.copy_out(cursor.at, &mut header);
        let (nanos, rest) = header.split_at(8);
        let field = |index: usize| u16::from_le_bytes([rest[2 * index], rest[2 * index + 1]]);
        Some(Record {
            number: cursor.number,
            nanos: u64::from_le_bytes(nanos.try_into().expect("eight bytes")),
            len: field(0).into(),
            priority: Priority(field(1)),
            lines: field(2).into(),
        })
    }

    /// Drops the oldest messages until `len` bytes fit after the last one.
    fn make_room(&mut self, len: usize) {
        while self.end.at + len as u64 - self.first.at > SIZE as u64 {
            let oldest = self.record(self.first).expect("a message in the way");
            self.first = self.first.after(&oldest);
        }
    }

    fn copy_in(&mut self, at: u64, bytes: &[u8]) {
        let at = (at % SIZE as u64) as usize;
        let (now, around) = bytes.split_at(bytes.len().min(SIZE - at));
        self.bytes[at..at + now.len()].copy_from_slice(now);
        self.bytes[..around.len()].copy_from_slice(around);
    }

    fn copy_out(&self, at: u64, out: &mut [u8]) {
        let at = (at % SIZE as u64) as usize;
        let (now, around) = out.split_at_mut(out.len().min(SIZE - at));
        now.copy_from_slice(&self.bytes[at..at + now.len()]);
        around.copy_from_slice(&self.bytes[..around.len()]);
    }
}

impl<const SIZE: usize> Default for Ring<SIZE> {
    fn default() -> Ring<SIZE> {
        Ring::new()
    }
}

/// A message on its way into the ring, after the last one that is in it.
struct Message<'a, const SIZE: usize> {
    ring: &'a mut Ring<SIZE>,
    /// How much of its text is there.
    len: usize,
}

impl<const SIZE: usize> Message<'_, SIZE> {
    fn push(&mut self, text: &[u8]) {
        let text = &text[..text.len().min(TEXT_MAX - self.len)];
        self.ring.make_room(HEADER + self.len + text.len());
        self.ring.copy_in(self.text_at(), text);
        self.len += text.len();
    }

    fn text_at(&self) -> u64 {
        self.ring.end.at + (HEADER + self.len) as u64
    }

    fn finish(mut self, priority: Priority, nanos: u64) {
        let start = self.ring.end.at + HEADER as u64;
        let byte = |ring: &Ring<SIZE>, index: usize| {
            ring.bytes[((start + index as u64) % SIZE as u64) as usize]
        };
        if self.len > 0 && byte(self.ring, self.len - 1) == b'\n' {
            self.len -= 1;
        }
        let newlines = (0..self.len).filter(|&index| byte(self.ring, index) == b'\n');
        let record = Record {
            number: self.ring.end.number,
            nanos,
            priority,
            len: self.len,
            lines: newlines.count() + 1,
        };
        let mut header = [0; HEADER];
        header[..8].copy_from_slice(&nanos.to_le_bytes());
        header[8..10].copy_from_slice(&(record.len as u16).to_le_bytes());
        header[10..12].copy_from_slice(&priority.0.to_le_bytes());
        header[12..14].copy_from_slice(&(record.lines as u16).to_le_bytes());
        self.ring.copy_in(self.ring.end.at, &header);
        self.ring.end = self.ring.end.after(&record);
    }
}

impl<const SIZE: usize> Write for Message<'_, SIZE> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text.as_bytes());
        Ok(())
    }
}
