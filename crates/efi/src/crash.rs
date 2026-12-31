//! The last lines of a kernel that failed, in variables of the firmware, with
//! the names and the contents that Linux's `efi_pstore` gives them. So each of
//! the two kernels reads what the other one left.
//!
//! A variable holds a part of the log, whose first line names the part. The
//! first part has the newest lines.

#[cfg(feature = "alloc")]
use alloc::{format, string::String, vec::Vec};
use core::fmt::{self, Write};

/// The most that a variable holds, which every firmware takes.
pub const PART: usize = 1024;

/// How long a name may be, with the zero that ends it.
pub const NAME: usize = 66;

/// What Linux calls the kinds of records, by their number. The log is first.
#[cfg(feature = "alloc")]
const KINDS: [&str; 9] = [
    "dmesg",
    "mce",
    "console",
    "ftrace",
    "rtas",
    "powerpc-ofw",
    "powerpc-common",
    "pmsg",
    "powerpc-opal",
];

/// What the name of a variable says of what is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    kind: u32,
    pub part: u32,
    /// How many failures the kernel had until then.
    count: u32,
    /// In seconds since 1970.
    pub time: u64,
    /// Whether it is a stream of deflate.
    pub is_compressed: bool,
}

impl Record {
    /// Part `part` of what a kernel left that failed at `time`.
    pub fn new(part: u32, time: u64) -> Self {
        Self {
            kind: 0,
            part,
            count: 1,
            time,
            is_compressed: false,
        }
    }

    /// Reads the `name` of a variable. Older versions of Linux left out the
    /// letter at its end, or the count too.
    pub fn parse(name: &[u16]) -> Option<Self> {
        let mut text = [0; NAME];
        let text = text.get_mut(..name.len())?;
        for (to, &unit) in text.iter_mut().zip(name) {
            *to = u8::try_from(unit).ok()?;
        }
        let rest = str::from_utf8(text).ok()?.strip_prefix("dump-type")?;
        let mut fields = [""; 5];
        let mut len = 0;
        for field in rest.split('-') {
            *fields.get_mut(len)? = field;
            len += 1;
        }
        let (count, time, letter) = match fields[..len] {
            [_, _, time] => ("0", time, "D"),
            [_, _, count, time] => (count, time, "D"),
            [_, _, count, time, letter] => (count, time, letter),
            _ => return None,
        };
        Some(Self {
            kind: number(fields[0])?,
            part: number(fields[1])?,
            count: number(count)?,
            time: number(time)?,
            is_compressed: letter == "C",
        })
    }

    /// What tells it from every other one. The tools that sort the parts of a
    /// log know how it is made.
    pub fn id(&self) -> u64 {
        let failure = self.time.wrapping_mul(100).wrapping_add(self.part.into());
        failure.wrapping_mul(1000).wrapping_add(self.count.into())
    }

    /// The name of its file, which says whether that `is_packed`: compressed
    /// in a way that nobody here could undo.
    #[cfg(feature = "alloc")]
    pub fn file_name(&self, is_packed: bool) -> String {
        let kind = KINDS.get(self.kind as usize).unwrap_or(&"unknown");
        let end = if is_packed { ".enc.z" } else { "" };
        format!("{kind}-efi_pstore-{}{end}", self.id())
    }

    /// Writes the name of its variable, with the zero at the end.
    pub fn write_name(&self, name: &mut [u16; NAME]) {
        let letter = if self.is_compressed { 'C' } else { 'D' };
        let Self {
            kind,
            part,
            count,
            time,
            ..
        } = self;
        name.fill(0);
        // The longest numbers there are leave room for the zero.
        let _ = write!(
            Units(&mut name[..NAME - 1]),
            "dump-type{kind}-{part}-{count}-{time}-{letter}"
        );
    }
}

fn number<T: core::str::FromStr>(digits: &str) -> Option<T> {
    let is_plain = digits.bytes().all(|byte| byte.is_ascii_digit());
    is_plain.then(|| digits.parse().ok()).flatten()
}

/// Text that goes into the units of a name, as far as they go.
struct Units<'a>(&'a mut [u16]);

impl Write for Units<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let units = core::mem::take(&mut self.0);
        let (now, rest) = units.split_at_mut_checked(text.len()).ok_or(fmt::Error)?;
        for (to, from) in now.iter_mut().zip(text.bytes()) {
            *to = from.into();
        }
        self.0 = rest;
        Ok(())
    }
}

/// How many more parts a store has room for that has `left` bytes of its
/// `total` free and takes variables of up to `largest`. Half of it stays free,
/// as on Linux: there is firmware that never starts again with a full one.
pub fn room(total: u64, left: u64, largest: u64) -> u32 {
    /// The name, and more than any firmware adds of its own.
    const MORE: usize = 2 * NAME + 128;
    let part = (PART + MORE) as u64;
    let parts = left.saturating_sub(total.div_ceil(2)) / part;
    match largest < part {
        true => 0,
        false => u32::try_from(parts).unwrap_or(u32::MAX),
    }
}

/// Fills `out` with the first line of part `part` and with `lines`, as far as
/// they fit, and returns how long that is.
pub fn fill(part: u32, lines: &[u8], out: &mut [u8; PART]) -> usize {
    let mut head = Head { out, len: 0 };
    let _ = writeln!(head, "Panic#1 Part{part}");
    let start = head.len;
    let len = lines.len().min(PART - start);
    out[start..start + len].copy_from_slice(&lines[..len]);
    start + len
}

struct Head<'a> {
    out: &'a mut [u8; PART],
    len: usize,
}

impl Write for Head<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len + text.len();
        let place = self.out.get_mut(self.len..end).ok_or(fmt::Error)?;
        place.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// How many bytes of the log a part has room for, below its first line.
pub const LINES: usize = PART - "Panic#1 Part99\n".len();

/// The parts of `text`, the last one first. Each has whole lines, unless one
/// is longer than a part.
pub fn parts(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = text;
    core::iter::from_fn(move || {
        let least = rest.len().saturating_sub(LINES);
        let start = match least {
            0 => 0,
            // A line may begin right there.
            _ => {
                let window = &rest[least - 1..rest.len() - 1];
                let end = window.iter().position(|&byte| byte == b'\n');
                end.map_or(least, |end| least + end)
            }
        };
        let part = &rest[start..];
        rest = &rest[..start];
        (!part.is_empty()).then_some(part)
    })
}

/// The text of `record`, whose variable holds `data`. Fails with the data if
/// it is compressed and damaged.
#[cfg(feature = "alloc")]
pub fn text(record: &Record, data: Vec<u8>) -> Result<Vec<u8>, Vec<u8>> {
    /// More than Linux puts into one variable.
    const MOST: usize = 64 << 10;
    if !record.is_compressed {
        return Ok(data);
    }
    crate::inflate::inflate(&data, MOST).ok_or(data)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn names_are_those_of_linux() {
        let record = Record::new(2, 1_767_180_000);
        let mut name = [1; NAME];
        record.write_name(&mut name);
        let text = units("dump-type0-2-1-1767180000-D");
        assert_eq!(name[..text.len()], text);
        assert!(name[text.len()..].iter().all(|&unit| unit == 0));
        assert_eq!(Record::parse(&text), Some(record));
        assert_eq!(record.file_name(false), "dmesg-efi_pstore-176718000002001");
    }

    #[test]
    fn every_name_that_linux_ever_gave_is_read() {
        let read = |name| Record::parse(&units(name)).unwrap();
        let compressed = read("dump-type0-1-3-1700000000-C");
        assert!(compressed.is_compressed);
        assert_eq!(compressed.id(), 170_000_000_001_003);
        assert_eq!(read("dump-type0-1-3-1700000000").id(), compressed.id());
        let oldest = read("dump-type1-1-1700000000");
        assert_eq!(oldest.id(), 170_000_000_001_000);
        assert_eq!(oldest.file_name(false), "mce-efi_pstore-170000000001000");
        let unknown = read("dump-type77-1-1700000000");
        let name = "unknown-efi_pstore-170000000001000.enc.z";
        assert_eq!(unknown.file_name(true), name);
    }

    #[test]
    fn other_names_are_no_record() {
        for name in [
            "",
            "Boot0001",
            "dump-type",
            "dump-type0",
            "dump-type0-1",
            "dump-type0--1-1700000000-D",
            "dump-type0-1-1-+5-D",
            "dump-type0-1-1-1700000000-D-1",
            "dump-type0-1-1-99999999999999999999-D",
            "dump-type\u{100}-1-1-1-D",
        ] {
            assert_eq!(Record::parse(&units(name)), None, "{name}");
        }
        assert_eq!(Record::parse(&[b'd'.into(); NAME + 1]), None);
    }

    #[test]
    fn the_longest_name_has_its_zero() {
        let record = Record {
            kind: u32::MAX,
            part: u32::MAX,
            count: u32::MAX,
            time: u64::MAX,
            is_compressed: true,
        };
        let mut name = [1; NAME];
        record.write_name(&mut name);
        let end = name.iter().position(|&unit| unit == 0).unwrap();
        // Past what the units have room for, the name just ends.
        assert!(end < NAME);
    }

    #[test]
    fn parts_have_whole_lines_and_lose_none() {
        let line = |number: usize| format!("<6>[{number:5}.000000] line {number}\n");
        let text: String = (0..200).map(line).collect();
        let all: Vec<&[u8]> = parts(text.as_bytes()).collect();
        assert!(all.len() > 4);
        for part in &all {
            assert!(part.len() <= LINES && part.starts_with(b"<6>["));
            assert!(part.ends_with(b"\n"));
        }
        // Only the oldest may have room for more.
        assert!(all[..all.len() - 1]
            .iter()
            .all(|part| part.len() > LINES - 40));
        let together: Vec<u8> = all.iter().rev().copied().flatten().copied().collect();
        assert_eq!(together, text.as_bytes());
    }

    #[test]
    fn a_part_that_fits_to_the_byte_is_full() {
        let mut text = vec![b'x'; LINES + 5];
        text[4] = b'\n';
        *text.last_mut().unwrap() = b'\n';
        let lens: Vec<usize> = parts(&text).map(<[u8]>::len).collect();
        assert_eq!(lens, [LINES, 5]);
    }

    #[test]
    fn a_line_that_is_too_long_is_cut() {
        let text = vec![b'x'; 2 * LINES + 7];
        let lens: Vec<usize> = parts(&text).map(<[u8]>::len).collect();
        assert_eq!(lens, [LINES, LINES, 7]);
        assert_eq!(parts(b"").count(), 0);
    }

    #[test]
    fn a_part_says_which_it_is() {
        let mut out = [0; PART];
        let len = fill(3, b"<6>[    0.000000] text\n", &mut out);
        let expected = b"Panic#1 Part3\n<6>[    0.000000] text\n";
        assert_eq!(&out[..len], expected);
        assert_eq!(fill(99, &[b'x'; LINES], &mut out), PART);
        assert_eq!(fill(99, &[b'x'; 2 * PART], &mut out), PART);
    }

    #[test]
    fn half_of_the_store_stays_free() {
        assert_eq!(room(64 << 10, 64 << 10, 32 << 10), 25);
        assert_eq!(room(64 << 10, (32 << 10) + 1284, 32 << 10), 1);
        assert_eq!(room(64 << 10, (32 << 10) + 1283, 32 << 10), 0);
        assert_eq!(room(64 << 10, 1 << 10, 32 << 10), 0);
        assert_eq!(room(64 << 10, 64 << 10, 1 << 10), 0);
        assert_eq!(room(0, 0, 0), 0);
        assert_eq!(room(0, u64::MAX, u64::MAX), u32::MAX);
    }

    #[test]
    fn what_cannot_be_unpacked_stays_as_it_is() {
        let plain = Record::new(1, 1);
        assert_eq!(text(&plain, vec![7]), Ok(vec![7]));
        let packed = Record {
            is_compressed: true,
            ..plain
        };
        // One block without compression, and one that ends too soon.
        let stored = vec![1, 2, 0, 0xfd, 0xff, b'o', b'k'];
        assert_eq!(text(&packed, stored.clone()), Ok(b"ok".to_vec()));
        assert_eq!(
            text(&packed, stored[..6].to_vec()),
            Err(stored[..6].to_vec())
        );
    }
}
