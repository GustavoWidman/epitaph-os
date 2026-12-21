//! Bash read consumes exactly through its delimiter, even on a pipe.
use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStringExt;

/// Input up to a delimiter, with a mark for each escaped byte.
pub(super) struct Line {
    bytes: Vec<u8>,
    escaped: Vec<bool>,
}

fn byte() -> io::Result<Option<u8>> {
    let mut byte = 0u8;
    // SAFETY: a single byte is writable until read returns.
    let count = crate::signal::retry(|| {
        crate::sys::check(unsafe { libc::read(0, (&mut byte as *mut u8).cast(), 1) } as i32)
    })?;
    // A fatal signal can arrive with the end of the input. It ends the
    // shell before any name gets a value.
    if crate::signal::pending().is_some() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok((count != 0).then_some(byte))
}

/// Tell why a read failed. A fatal signal needs no message.
pub(super) fn report(error: &io::Error) {
    if error.kind() != io::ErrorKind::Interrupted {
        let _ = writeln!(io::stderr(), "read: {error}");
    }
}

pub(super) fn line(raw: bool, nul: bool) -> io::Result<(i32, Line)> {
    let mut line = Line {
        bytes: Vec::new(),
        escaped: Vec::new(),
    };
    let mut quote = false;
    let delimiter = if nul { 0 } else { b'\n' };
    let status = loop {
        let Some(byte) = byte()? else { break 1 };
        if !quote && byte == delimiter {
            break 0;
        }
        if byte == 0 {
            continue;
        }
        if !raw && !quote && byte == b'\\' {
            quote = true;
            continue;
        }
        if !(quote && byte == b'\n') {
            line.bytes.push(byte);
            line.escaped.push(quote);
        }
        quote = false;
    };
    Ok((status, line))
}

/// The elements for readarray, which takes an error for the end. A string
/// ends at a null byte in any case.
pub(super) fn lines(nul: bool, strip: bool) -> Vec<OsString> {
    let delimiter = if nul { 0 } else { b'\n' };
    let mut lines = Vec::new();
    let mut text = Vec::new();
    let mut push = |text: &mut Vec<u8>| {
        let mut line = std::mem::take(text);
        if let Some(end) = line.iter().position(|b| *b == 0) {
            line.truncate(end);
        }
        lines.push(OsString::from_vec(line));
    };
    while let Ok(Some(byte)) = byte() {
        if byte != delimiter {
            text.push(byte);
            continue;
        }
        if !strip {
            text.push(byte);
        }
        push(&mut text);
    }
    if !text.is_empty() {
        push(&mut text);
    }
    lines
}

impl Line {
    fn separator(&self, at: usize, ifs: &[u8]) -> bool {
        at < self.bytes.len() && !self.escaped[at] && ifs.contains(&self.bytes[at])
    }

    fn blank(&self, at: usize, ifs: &[u8]) -> bool {
        self.separator(at, ifs) && b" \t\n".contains(&self.bytes[at])
    }

    fn skip_blanks(&self, mut at: usize, ifs: &[u8]) -> usize {
        while self.blank(at, ifs) {
            at += 1;
        }
        at
    }

    /// The end of the field at `start`, and the start of the next one.
    fn field(&self, start: usize, ifs: &[u8]) -> (usize, usize) {
        let mut end = start;
        while end < self.bytes.len() && !self.separator(end, ifs) {
            end += 1;
        }
        let mut next = self.skip_blanks(end, ifs);
        if self.separator(next, ifs) {
            next += 1;
        }
        (end, self.skip_blanks(next, ifs))
    }

    fn text(&self, start: usize, end: usize) -> OsString {
        OsString::from_vec(self.bytes[start..end].to_vec())
    }

    pub(super) fn whole(&self) -> OsString {
        self.text(0, self.bytes.len())
    }

    pub(super) fn fields(&self, ifs: &[u8]) -> Vec<OsString> {
        let mut result = Vec::new();
        let mut at = self.skip_blanks(0, ifs);
        while at < self.bytes.len() {
            let (end, next) = self.field(at, ifs);
            result.push(self.text(at, end));
            at = next;
        }
        result
    }

    /// Exactly `count` fields. The last one takes the rest of the line.
    pub(super) fn split(&self, ifs: &[u8], count: usize) -> Vec<OsString> {
        let mut result = Vec::new();
        let mut at = self.skip_blanks(0, ifs);
        for index in 0..count {
            let (mut end, next) = self.field(at, ifs);
            if index + 1 == count && next < self.bytes.len() {
                end = self.bytes.len();
                while end > at && self.blank(end - 1, ifs) {
                    end -= 1;
                }
            }
            result.push(self.text(at, end));
            at = next;
        }
        result
    }
}
