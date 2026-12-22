//! The lines that files of `/proc` hold. A name in them is bytes, whatever
//! they mean, except those that would end the field it is in.

use alloc::vec::Vec;
use core::fmt;

/// What ends a field or a line, or begins an escape.
pub(super) const FIELD: [u8; 4] = *b" \t\n\\";
/// [`FIELD`] and what would begin a comment. The tables of mounts escape it
/// in what is mounted, but not in where.
pub(super) const SOURCE: [u8; 5] = *b" \t\n\\#";
/// What ends a line, for a name that is the last field of its own.
pub(super) const LINE: [u8; 1] = *b"\n";

/// Lines that are being written.
#[derive(Default)]
pub(super) struct Lines(Vec<u8>);

impl Lines {
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub(super) fn push(&mut self, text: &str) {
        self.0.extend_from_slice(text.as_bytes());
    }

    pub(super) fn push_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Adds `name`, with each byte of it that is one of `special` as a
    /// backslash and three octal digits.
    pub(super) fn push_name<const N: usize>(&mut self, name: &[u8], special: [u8; N]) {
        let mut rest = name;
        while let Some(at) = rest.iter().position(|byte| special.contains(byte)) {
            let byte = rest[at];
            self.0.extend_from_slice(&rest[..at]);
            let digits = [byte >> 6, byte >> 3 & 7, byte & 7].map(|digit| b'0' + digit);
            self.0.push(b'\\');
            self.0.extend_from_slice(&digits);
            rest = &rest[at + 1..];
        }
        self.0.extend_from_slice(rest);
    }
}

impl fmt::Write for Lines {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text);
        Ok(())
    }
}
