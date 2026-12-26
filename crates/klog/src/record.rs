use core::fmt::{self, Write};

/// How much text a message may have. The rest of a longer one is gone.
pub const TEXT_MAX: usize = 1024;

/// How bad a message says it is, the worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    /// The system cannot go on.
    Emergency,
    Alert,
    Critical,
    Error,
    Warning,
    Notice,
    Info,
    Debug,
}

impl Level {
    const ALL: [Level; 8] = [
        Level::Emergency,
        Level::Alert,
        Level::Critical,
        Level::Error,
        Level::Warning,
        Level::Notice,
        Level::Info,
        Level::Debug,
    ];

    pub fn from_number(number: u32) -> Option<Level> {
        Level::ALL.get(number as usize).copied()
    }
}

/// A level and who the message is from, as `syslog(3)` numbers them: the
/// kernel is 0 and programs are 1 and more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority(pub(crate) u16);

impl Priority {
    const PROGRAMS: u16 = 1 << 3;

    /// Of a message by the kernel.
    pub fn kernel(level: Level) -> Priority {
        Priority(level as u16)
    }

    /// Of what a program wrote, and its text: `<priority>` may come first,
    /// and else it has `level`. No program speaks for the kernel.
    pub fn of_program(message: &[u8], level: Level) -> (Priority, &[u8]) {
        let given = || {
            let rest = message.strip_prefix(b"<")?;
            let digits = rest.iter().position(|&byte| byte == b'>')?;
            let number: u32 = core::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
            Some((number as u16, &rest[digits + 1..]))
        };
        let (number, text) = given().unwrap_or((level as u16, message));
        let number = match number >> 3 {
            0 => number | Priority::PROGRAMS,
            _ => number,
        };
        (Priority(number), text)
    }

    /// As a number, which [`Self::from_number`] takes.
    pub fn number(self) -> u16 {
        self.0
    }

    pub fn from_number(number: u16) -> Priority {
        Priority(number)
    }

    pub fn level(self) -> Level {
        Level::ALL[usize::from(self.0 % 8)]
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// What is known of a message besides its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    /// How many came before it, also under the kernels before this one that left
    /// their log.
    pub number: u64,
    /// When it came, in nanoseconds since boot.
    pub nanos: u64,
    pub priority: Priority,
    /// How much text it has.
    pub len: usize,
    /// How many lines that is.
    pub lines: usize,
}

impl Record {
    /// Writes the message as `syslog(2)` gives it: each of its lines begins
    /// with the priority and the time, as `<6>[    1.234567] `.
    pub fn write_lines(&self, text: &[u8], out: &mut dyn FnMut(&[u8])) {
        for line in text.split(|&byte| byte == b'\n') {
            let _ = self.write_start(&mut Bytes(out));
            out(line);
            out(b"\n");
        }
    }

    /// How much [`Self::write_lines`] writes.
    pub fn lines_len(&self) -> usize {
        let mut start = 0;
        let _ = self.write_start(&mut Bytes(&mut |bytes| start += bytes.len()));
        // All but the last end in a byte of the text.
        self.lines * start + self.len + 1
    }

    fn write_start(&self, out: &mut impl Write) -> fmt::Result {
        let micros = self.nanos / 1000;
        let (seconds, micros) = (micros / 1_000_000, micros % 1_000_000);
        write!(out, "<{}>[{seconds:5}.{micros:06}] ", self.priority)
    }

    /// Writes the message as `/dev/kmsg` gives it, in one line whatever is
    /// in it: `6,339,5140900,-;text`.
    pub fn write_message(&self, text: &[u8], out: &mut dyn FnMut(&[u8])) {
        let (number, micros) = (self.number, self.nanos / 1000);
        let _ = write!(Bytes(out), "{},{number},{micros},-;", self.priority);
        let is_plain = |byte: u8| matches!(byte, b' '..=b'~') && byte != b'\\';
        for piece in text.chunk_by(|&a, &b| is_plain(a) && is_plain(b)) {
            match *piece {
                [byte] if !is_plain(byte) => {
                    let _ = write!(Bytes(out), "\\x{byte:02x}");
                }
                _ => out(piece),
            }
        }
        out(b"\n");
    }
}

struct Bytes<'a>(&'a mut dyn FnMut(&[u8]));

impl Write for Bytes<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        (self.0)(text.as_bytes());
        Ok(())
    }
}
