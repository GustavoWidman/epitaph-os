use std::collections::VecDeque;
use std::io::{ErrorKind, Write};

/// How much waits at most.
const ROOM: usize = 1 << 20;

/// How much goes out at once: a serial port that is ready has room for 3,840
/// bytes on Linux.
const CHUNK: usize = 2048;

/// Messages for a console that takes them slower than they come.
#[derive(Default)]
pub struct Backlog {
    waiting: VecDeque<u8>,
    /// How many found no room.
    lost: u64,
}

impl Backlog {
    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// Adds a message, which ends with a line.
    pub fn push(&mut self, message: &str) {
        // Once a message is lost, all are until those before it are out, so
        // that there is one gap and not many.
        if self.lost > 0 || self.waiting.len() + message.len() > ROOM {
            self.lost += 1;
        } else {
            self.waiting.extend(message.as_bytes());
        }
    }

    /// Writes some of what waits, in whole lines unless one is too long.
    /// Returns whether the console took any.
    pub fn write_to(&mut self, console: &mut impl Write) -> bool {
        let count = self.waiting.len().min(CHUNK);
        if self.waiting.as_slices().0.len() < count {
            self.waiting.make_contiguous();
        }
        let chunk = &self.waiting.as_slices().0[..count];
        let end = chunk.iter().rposition(|byte| *byte == b'\n');
        let lines = &chunk[..end.map_or(count, |last| last + 1)];
        match console.write(lines) {
            Ok(count) => {
                self.waiting.drain(..count);
                if self.waiting.is_empty() && self.lost > 0 {
                    let lost = std::mem::take(&mut self.lost);
                    self.push(&format!(
                        "{lost} messages did not fit on the console, see the journal\r\n"
                    ));
                }
                count > 0
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => false,
            // Nobody can see them.
            Err(_) => {
                *self = Backlog::default();
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// A console that takes `room` more bytes, and the pieces it got.
    #[derive(Default)]
    struct Port {
        sent: Vec<Vec<u8>>,
        room: usize,
    }

    impl Write for Port {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(ErrorKind::WouldBlock.into());
            }
            let count = bytes.len().min(self.room);
            self.room -= count;
            self.sent.push(bytes[..count].to_vec());
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Port {
        fn text(&self) -> String {
            String::from_utf8(self.sent.concat()).unwrap()
        }
    }

    #[test]
    fn a_slow_console_gets_every_message_in_order() {
        let (mut backlog, mut port) = (Backlog::default(), Port::default());
        let mut expected = String::new();
        for number in 0..1000 {
            let line = format!("line {number}\r\n");
            expected.push_str(&line);
            backlog.push(&line);
            port.room = 7;
            backlog.write_to(&mut port);
        }
        port.room = usize::MAX;
        while backlog.write_to(&mut port) && !backlog.is_empty() {}
        assert_eq!(port.text(), expected);
        assert!(backlog.is_empty());
    }

    #[test]
    fn writes_whole_lines() {
        let (mut backlog, mut port) = (Backlog::default(), Port::default());
        port.room = usize::MAX;
        // Enough of them to go around the ring's end a few times.
        for number in 0..20_000 {
            backlog.push(&format!("a line with the number {number}\r\n"));
            if number % 3 > 0 {
                backlog.write_to(&mut port);
            }
        }
        assert!(port.sent.iter().all(|piece| piece.ends_with(b"\n")));

        let long = "x".repeat(CHUNK) + "\r\n";
        let (mut backlog, mut port) = (Backlog::default(), Port::default());
        port.room = usize::MAX;
        backlog.push(&long);
        while backlog.write_to(&mut port) && !backlog.is_empty() {}
        assert_eq!(port.text(), long);
    }

    #[test]
    fn says_once_how_many_messages_were_lost() {
        let (mut backlog, mut port) = (Backlog::default(), Port::default());
        let line = format!("{}\r\n", "x".repeat(ROOM / 4 - 2));
        for _ in 0..7 {
            backlog.push(&line);
        }
        // Room for one more does not start a second gap.
        port.room = line.len();
        while backlog.write_to(&mut port) {}
        backlog.push("lost too\r\n");
        port.room = usize::MAX;
        while !backlog.is_empty() {
            backlog.write_to(&mut port);
        }
        backlog.push("shown\r\n");
        backlog.write_to(&mut port);
        let expected =
            line.repeat(4) + "4 messages did not fit on the console, see the journal\r\nshown\r\n";
        assert!(port.text() == expected);
    }

    #[test]
    fn a_console_that_is_gone_keeps_nothing() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(ErrorKind::Other.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut backlog = Backlog::default();
        backlog.push("line\r\n");
        assert!(!backlog.write_to(&mut Gone));
        assert!(backlog.is_empty());
    }
}
