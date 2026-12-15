//! The kernel's log without a kernel: the last messages in a ring of bytes,
//! which readers get as lines.

#![no_std]

use core::fmt::{self, Write};

/// `<6>`: what every message is, informational.
pub const LEVEL: u8 = 6;

/// A ring of `SIZE` bytes. Each line in it begins with its level and the time
/// it came, as `<6>[    1.234567] `. One that does not fit any more goes as a
/// whole.
///
/// A position counts the bytes since boot.
pub struct Ring<const SIZE: usize> {
    bytes: [u8; SIZE],
    /// Where the oldest line begins.
    first: u64,
    /// Where the next byte goes.
    end: u64,
    /// The last message did not end its line.
    open: bool,
}

impl<const SIZE: usize> Ring<SIZE> {
    pub const fn new() -> Ring<SIZE> {
        Ring {
            bytes: [0; SIZE],
            first: 0,
            end: 0,
            open: false,
        }
    }

    /// A writer of a message that comes `nanos` nanoseconds after boot.
    pub fn at(&mut self, nanos: u64) -> Message<'_, SIZE> {
        Message { ring: self, nanos }
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    /// `position`, or where the oldest line begins if that is gone.
    pub fn valid(&self, position: u64) -> u64 {
        position.clamp(self.first, self.end)
    }

    /// Copies what comes from `position` on, as far as `out` has room, and
    /// returns how much.
    pub fn read(&self, position: u64, out: &mut [u8]) -> usize {
        let from = self.valid(position);
        let len = out.len().min((self.end - from) as usize);
        for (at, byte) in (from..).zip(&mut out[..len]) {
            *byte = self.byte(at);
        }
        len
    }

    /// Where the lines begin that are the last from `position` on and take
    /// `room` bytes at most.
    pub fn last(&self, position: u64, room: usize) -> u64 {
        let from = self.valid(position);
        if self.end - from <= room as u64 {
            return from;
        }
        self.line_after(self.end - room as u64)
    }

    fn byte(&self, position: u64) -> u8 {
        self.bytes[(position % SIZE as u64) as usize]
    }

    /// Where the first line begins that does so at `position` or after it.
    fn line_after(&self, position: u64) -> u64 {
        let mut ends = position.saturating_sub(1)..self.end;
        let end = ends.find(|&at| self.byte(at) == b'\n');
        end.map_or(self.end, |end| end + 1)
    }

    fn push(&mut self, byte: u8) {
        if self.end - self.first == SIZE as u64 {
            self.first = self.line_after(self.first + 1);
        }
        self.bytes[(self.end % SIZE as u64) as usize] = byte;
        self.end += 1;
    }
}

impl<const SIZE: usize> Default for Ring<SIZE> {
    fn default() -> Ring<SIZE> {
        Ring::new()
    }
}

pub struct Message<'a, const SIZE: usize> {
    ring: &'a mut Ring<SIZE>,
    nanos: u64,
}

impl<const SIZE: usize> Write for Message<'_, SIZE> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            if !self.ring.open {
                self.ring.open = true;
                let micros = self.nanos / 1000;
                let (seconds, micros) = (micros / 1_000_000, micros % 1_000_000);
                // It has no line of its own, and so opens none.
                write!(self, "<{LEVEL}>[{seconds:5}.{micros:06}] ")?;
            }
            self.ring.push(byte);
            self.ring.open = byte != b'\n';
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{format, string::String, vec};

    use super::*;

    fn read<const SIZE: usize>(ring: &Ring<SIZE>, position: u64, room: usize) -> String {
        let mut out = vec![0; room];
        let len = ring.read(position, &mut out);
        String::from_utf8(out[..len].to_vec()).expect("text")
    }

    #[test]
    fn lines_have_a_level_and_a_time() {
        let mut ring = Ring::<256>::new();
        ring.at(1_234_567_890).write_str("one\ntwo ").unwrap();
        ring.at(2_000_000_000).write_str("more\n").unwrap();
        ring.at(12_345_000_000_000).write_str("\n").unwrap();
        let text = "<6>[    1.234567] one\n<6>[    1.234567] two more\n<6>[12345.000000] \n";
        assert_eq!(read(&ring, 0, 256), text);
        assert_eq!(ring.end(), text.len() as u64);
    }

    #[test]
    fn old_lines_go_as_a_whole() {
        let mut ring = Ring::<64>::new();
        for number in 0..10 {
            writeln!(ring.at(0), "{number}").unwrap();
        }
        let line = |number| format!("<6>[    0.000000] {number}\n");
        assert_eq!(read(&ring, 0, 64), line(7) + &line(8) + &line(9));
        // A line of more than the ring leaves the end of it.
        writeln!(ring.at(0), "{}", "x".repeat(100)).unwrap();
        let left = read(&ring, 0, 64);
        assert!(left.len() <= 64 && left.trim_end().chars().all(|c| c == 'x'));
    }

    #[test]
    fn readers_get_the_last_lines_that_fit() {
        let mut ring = Ring::<256>::new();
        let positions = [1, 2, 3].map(|number| {
            let begins = ring.end();
            writeln!(ring.at(0), "{number}").unwrap();
            begins
        });
        let line = positions[1] as usize;
        assert_eq!(ring.last(0, 3 * line), 0);
        assert_eq!(ring.last(0, 3 * line - 1), positions[1]);
        assert_eq!(ring.last(0, line), positions[2]);
        assert_eq!(ring.last(0, line - 1), ring.end());
        assert_eq!(ring.last(positions[2], 256), positions[2]);
        assert_eq!(read(&ring, positions[2], 5), "<6>[ ");
    }
}
