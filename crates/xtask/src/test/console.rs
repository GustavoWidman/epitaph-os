//! What a machine says on its console, as it arrives.
//!
//! QEMU may hand over a byte at a time, and whoever waits for something looks
//! after each piece. So that this takes no longer the more was said, only what
//! is new becomes text, and a search goes on where the last one for the same
//! ended.

use std::borrow::Cow;
use std::collections::HashMap;
use std::str;
use std::sync::mpsc;
use std::time::Duration;

use crate::commands::QemuOutput;

const POLL: Duration = Duration::from_millis(20);

/// A machine's console and stderr.
#[derive(Default)]
pub(super) struct Console {
    bytes: Vec<u8>,
    /// `bytes` without carriage returns.
    text: String,
    /// How many of `bytes` are in `text`: all but a character that is cut off.
    read: usize,
    stderr: String,
    /// What `text` does not have up to there.
    searched: HashMap<String, usize>,
    /// How much of `text`, in whole lines, was searched for a fatal error.
    checked: usize,
}

impl Console {
    /// Takes all that has arrived, or what does within a poll interval. Returns
    /// false once both pipes are closed.
    pub(super) fn poll(&mut self, rx: &mpsc::Receiver<QemuOutput>) -> bool {
        let first = rx.recv_timeout(POLL);
        let is_open = !matches!(first, Err(mpsc::RecvTimeoutError::Disconnected));
        for output in first.into_iter().chain(rx.try_iter()) {
            match output {
                QemuOutput::Stdout(chunk) => self.hear(&chunk),
                QemuOutput::Stderr(text) => self.stderr.push_str(&text),
            }
        }
        is_open
    }

    /// Adds `bytes` to what the machine said.
    pub(super) fn hear(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        for piece in self.bytes[self.read..].utf8_chunks() {
            for part in piece.valid().split('\r') {
                self.text.push_str(part);
            }
            self.read += piece.valid().len();
            let wrong = piece.invalid();
            let is_last = self.read + wrong.len() == self.bytes.len();
            if is_last && str::from_utf8(wrong).is_err_and(|err| err.error_len().is_none()) {
                // The rest of the character may come yet.
                break;
            }
            if !wrong.is_empty() {
                self.text.push(char::REPLACEMENT_CHARACTER);
                self.read += wrong.len();
            }
        }
    }

    /// How many bytes came so far.
    pub(super) fn heard(&self) -> usize {
        self.bytes.len()
    }

    /// What the console said so far.
    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// The same as it came.
    pub(super) fn raw(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    pub(super) fn stderr(&self) -> &str {
        &self.stderr
    }

    /// All of it for a log.
    pub(super) fn log(&self) -> String {
        self.text.replace('\x1e', "") + &self.stderr
    }

    pub(super) fn has(&mut self, needle: &str) -> bool {
        let from = self.searched.get(needle).copied().unwrap_or(0);
        if self.text[from..].contains(needle) {
            return true;
        }
        // Its last byte may be yet to come.
        let from = (self.text.len() + 1).saturating_sub(needle.len());
        let from = self.text.floor_char_boundary(from);
        self.searched.insert(needle.to_string(), from);
        false
    }

    /// The complete lines so far.
    pub(super) fn lines(&self) -> str::Lines<'_> {
        self.text[..self.end_of_lines()].lines()
    }

    fn end_of_lines(&self) -> usize {
        self.text.rfind('\n').map_or(0, |end| end + 1)
    }

    /// The first line with `needle` in it.
    pub(super) fn line_with(&self, needle: &str) -> Option<String> {
        let line = self.lines().find(|line| line.contains(needle))?;
        Some(line.replace('\x1e', ""))
    }

    /// The first line of those that came since the last call in which a
    /// kernel says that it failed.
    pub(super) fn fatal(&mut self) -> Option<String> {
        const SAYS: [&str; 3] = [
            "Epitaph panic:",
            "Kernel panic - not syncing",
            "Epitaph init exited",
        ];
        let end = self.end_of_lines();
        let unread = &self.text[self.checked..end];
        self.checked = end;
        let says = |line: &&str| SAYS.iter().any(|pattern| line.contains(pattern));
        let line = unread.lines().find(says)?;
        Some(line.replace('\x1e', ""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heard(pieces: &[&[u8]]) -> Console {
        let mut console = Console::default();
        pieces.iter().for_each(|piece| console.hear(piece));
        console
    }

    #[test]
    fn pieces_make_the_text_of_the_whole() {
        let whole = "a\r\n\u{1e}EPT \u{20ac}\u{1f980}\r\nb".as_bytes();
        let mut wrong = whole.to_vec();
        // A character that breaks off, and bytes that are in none.
        wrong.extend(b"\xe2\x82c\xff\xfe\r\n\xf0\x9f\xa6");
        for bytes in [whole, &wrong] {
            let text = String::from_utf8_lossy(bytes).replace('\r', "");
            for size in 1..=bytes.len() {
                let pieces: Vec<&[u8]> = bytes.chunks(size).collect();
                let mut console = heard(&pieces);
                assert_eq!(console.raw(), String::from_utf8_lossy(bytes));
                // What is cut off is no text yet.
                console.hear(b"!");
                assert_eq!(console.text(), format!("{text}!"), "in {size}s");
            }
        }
    }

    #[test]
    fn a_search_finds_what_comes_in_pieces() {
        let mut console = Console::default();
        for piece in "\u{20ac} the test pas\r".as_bytes().chunks(1) {
            console.hear(piece);
            assert!(!console.has("test pass"));
            assert!(!console.has("sed"));
        }
        console.hear(b"s");
        assert!(console.has("test pass") && !console.has("sed"));
        console.hear(b"ed\r\n");
        assert!(console.has("test pass") && console.has("sed") && console.has("the"));
    }

    #[test]
    fn a_fatal_line_is_told_once_and_whole() {
        let mut console = heard(&[b"fine\r\n[  1.0] Epitaph panic: no"]);
        assert_eq!(console.fatal(), None);
        console.hear(b" memory\r\nEpitaph init");
        let line = "[  1.0] Epitaph panic: no memory";
        assert_eq!(console.fatal().as_deref(), Some(line));
        assert_eq!(console.fatal(), None);
        assert_eq!(console.line_with("panic").as_deref(), Some(line));
        assert_eq!(console.lines().count(), 2);
    }
}
