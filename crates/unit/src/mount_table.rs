//! What changed in the kernel's table of mounts, `/proc/self/mountinfo`.

use std::collections::HashMap;
use std::io;
use std::mem;

/// A mount in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mounted {
    /// The major and the minor number of the device. The major one is 0 for a
    /// filesystem that is on no single disk.
    pub number: (u32, u32),
    pub place: String,
    pub what: String,
    pub kind: String,
    pub options: String,
}

/// The lines that came into the table and went from it. A mount whose line
/// has another text, as after a remount, did both. Where a line stands says
/// nothing, so one that only moved in the table did neither.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// Whether `came` has all lines there are, whatever was known before.
    pub whole: bool,
    pub came: Vec<Mounted>,
    pub gone: Vec<Mounted>,
}

/// Up to this size a text keeps its memory however little it needs.
const SMALL: usize = 64 << 10;

/// The table as it was last read.
#[derive(Debug, Default)]
pub struct Table {
    text: Vec<u8>,
    /// Memory for the next text, which is that of the one before.
    spare: Vec<u8>,
}

impl Table {
    /// Has `read` append the table to an empty text, and compares that with
    /// the last one, which stays if it fails.
    pub fn update<T>(
        &mut self,
        read: impl FnOnce(&mut Vec<u8>) -> io::Result<T>,
    ) -> io::Result<Changes> {
        self.spare.clear();
        read(&mut self.spare)?;
        let (gone, came) = differences(&self.text, &self.spare);
        let changes = Changes {
            whole: false,
            came: came.into_iter().filter_map(mount).collect(),
            gone: gone.into_iter().filter_map(mount).collect(),
        };
        mem::swap(&mut self.text, &mut self.spare);
        // A table that was long once does not cost its memory for good.
        let enough = SMALL.max(4 * self.text.len());
        if self.text.capacity() > enough {
            self.text.shrink_to_fit();
        }
        if self.spare.capacity() > enough {
            self.spare = Vec::new();
        }
        Ok(changes)
    }

    /// All there is in the table as it was last read.
    pub fn whole(&self) -> Changes {
        Changes {
            whole: true,
            came: lines(&self.text).filter_map(mount).collect(),
            gone: Vec::new(),
        }
    }
}

fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
}

/// The lines that only `old` has and those that only `new` has. Of equal ones
/// each counts.
fn differences<'a>(old: &'a [u8], new: &'a [u8]) -> (Vec<&'a [u8]>, Vec<&'a [u8]>) {
    // Most changes are of a few lines beside each other, so what is around
    // them needs no look at its lines.
    let same = common(old.chunks(BLOCK), new.chunks(BLOCK), |a, b| {
        a.iter().zip(b).take_while(|(a, b)| a == b).count()
    });
    let start = old[..same].iter().rposition(|&byte| byte == b'\n');
    let start = start.map_or(0, |end| end + 1);
    let (old, new) = (&old[start..], &new[start..]);
    let same = common(old.rchunks(BLOCK), new.rchunks(BLOCK), |a, b| {
        let pairs = a.iter().rev().zip(b.iter().rev());
        pairs.take_while(|(a, b)| a == b).count()
    });
    let end = old[old.len() - same..]
        .iter()
        .position(|&byte| byte == b'\n');
    let same = end.map_or(0, |end| same - end - 1);
    let (old, new) = (&old[..old.len() - same], &new[..new.len() - same]);

    let mut left: HashMap<&[u8], usize> = HashMap::new();
    for line in lines(old) {
        *left.entry(line).or_default() += 1;
    }
    let mut take = |line: &'a [u8]| match left.get_mut(line) {
        Some(count) if *count > 0 => {
            *count -= 1;
            true
        }
        _ => false,
    };
    let came = lines(new).filter(|&line| !take(line)).collect();
    let gone = lines(old).filter(|&line| take(line)).collect();
    (gone, came)
}

const BLOCK: usize = 256;

/// How many bytes are equal from where both begin, a block at a time.
/// `within` counts them in the first two blocks that differ.
fn common<'a>(
    old: impl Iterator<Item = &'a [u8]>,
    new: impl Iterator<Item = &'a [u8]>,
    within: impl Fn(&[u8], &[u8]) -> usize,
) -> usize {
    let mut same = 0;
    for (a, b) in old.zip(new) {
        if a != b {
            return same + within(a, b);
        }
        same += a.len();
    }
    same
}

/// Every mount in the table `text`, also the automounts.
pub fn all(text: &[u8]) -> impl Iterator<Item = Mounted> + '_ {
    lines(text).filter_map(parse)
}

/// Whether nothing is mounted at `place` but an autofs, by the table `text`.
pub fn only_waits(text: &[u8], place: &str) -> bool {
    let here = all(text).filter(|it| it.place == place);
    let mut waits = here.map(|mounted| mounted.is_autofs()).peekable();
    waits.peek().is_some() && waits.all(|it| it)
}

impl Mounted {
    /// It is no mount of its own, but waits for one.
    pub fn is_autofs(&self) -> bool {
        self.kind == "autofs"
    }
}

/// A line of the table that is a mount.
fn mount(line: &[u8]) -> Option<Mounted> {
    parse(line).filter(|mounted| !mounted.is_autofs())
}

/// Parses `id parent major:minor root place options tags... - type source
/// options`.
fn parse(line: &[u8]) -> Option<Mounted> {
    let line = String::from_utf8_lossy(line);
    let (mount, filesystem) = line.split_once(" - ")?;
    let mut mount = mount.split(' ').skip(2);
    let (major, minor) = mount.next()?.split_once(':')?;
    let mut mount = mount.skip(1);
    let mut filesystem = filesystem.split(' ');
    Some(Mounted {
        number: (major.parse().ok()?, minor.parse().ok()?),
        place: unescape(mount.next()?),
        options: mount.next()?.to_string(),
        kind: filesystem.next()?.to_string(),
        what: unescape(filesystem.next()?),
    })
}

/// A field of the kernel's tables without its octal escapes.
pub fn unescape(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let [byte, tail @ ..] = rest {
        let code = tail
            .get(..3)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok())
            .filter(|_| *byte == b'\\');
        bytes.push(code.unwrap_or(*byte));
        rest = if code.is_some() { &tail[3..] } else { tail };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(id: usize, place: &str, options: &str) -> String {
        format!("{id} 1 0:{id} / {place} {options} shared:{id} - tmpfs none rw\n")
    }

    /// The places of the lines that came and those that went.
    fn update(table: &mut Table, text: &str) -> (Vec<String>, Vec<String>) {
        let read = |to: &mut Vec<u8>| {
            to.extend(text.as_bytes());
            Ok(())
        };
        let changes = table.update(read).unwrap();
        assert!(!changes.whole);
        let places = |mounts: Vec<Mounted>| mounts.into_iter().map(|it| it.place).collect();
        (places(changes.came), places(changes.gone))
    }

    fn many(ids: impl Iterator<Item = usize>) -> String {
        ids.map(|id| line(id, &format!("/{id}"), "rw")).collect()
    }

    fn names(ids: &[usize]) -> Vec<String> {
        ids.iter().map(|id| format!("/{id}")).collect()
    }

    #[test]
    fn only_lines_that_changed_come_and_go() {
        let mut table = Table::default();
        assert_eq!(update(&mut table, ""), (vec![], vec![]));
        let first = update(&mut table, &many(1..=100));
        assert_eq!(first, (names(&(1..=100).collect::<Vec<_>>()), vec![]));
        assert_eq!(update(&mut table, &many(1..=100)), (vec![], vec![]));
        let without = |gone: &'static [usize]| many((1..=101).filter(|id| !gone.contains(id)));
        for (gone, came_now, gone_now) in [
            (&[1][..], &[101][..], &[1][..]),
            (&[50], &[1], &[50]),
            (&[2, 99], &[50], &[2, 99]),
            (&[101], &[2, 99], &[101]),
            (&[], &[101], &[]),
        ] {
            let changed = update(&mut table, &without(gone));
            assert_eq!(changed, (names(came_now), names(gone_now)));
        }
        assert_eq!(table.whole().came.len(), 101);
        let (came, gone) = update(&mut table, &many(1001..=1100));
        assert_eq!((came.len(), gone.len()), (100, 101));
        assert_eq!(update(&mut table, "").1.len(), 100);
    }

    #[test]
    fn a_line_elsewhere_in_the_table_is_no_change() {
        let mut table = Table::default();
        update(&mut table, &many(1..=100));
        let moved = many((2..=70).chain([1]).chain(71..=100));
        assert_eq!(update(&mut table, &moved), (vec![], vec![]));
        assert_eq!(update(&mut table, &many((1..=100).rev())), (vec![], vec![]));
    }

    #[test]
    fn each_of_equal_lines_counts() {
        let mut table = Table::default();
        let (one, other) = (line(1, "/a", "rw"), line(2, "/b", "rw"));
        let twice = format!("{one}{other}{one}");
        let came = update(&mut table, &twice).0;
        assert_eq!(came, ["/a", "/b", "/a"]);
        let once = format!("{other}{one}");
        assert_eq!(update(&mut table, &once), (vec![], vec!["/a".into()]));
        assert_eq!(update(&mut table, &twice), (vec!["/a".into()], vec![]));
    }

    #[test]
    fn a_remount_comes_and_goes() {
        let mut table = Table::default();
        let of =
            |options: &str| line(1, "/", "rw") + &line(2, "/a", options) + &line(3, "/b", "rw");
        update(&mut table, &of("rw"));
        let both = (vec!["/a".to_string()], vec!["/a".to_string()]);
        assert_eq!(update(&mut table, &of("rw,nosuid")), both);
        assert_eq!(table.whole().came[1].options, "rw,nosuid");
        assert_eq!(update(&mut table, &of("rw")), both);
    }

    #[test]
    fn an_automount_is_no_mount() {
        let mut table = Table::default();
        let waits = "2 1 0:2 / /a rw - autofs systemd-1 rw,fd=9\n";
        let nothing = (vec![], vec![]);
        assert_eq!(update(&mut table, waits), nothing);
        let both = waits.to_string() + &line(3, "/a", "rw");
        let mounted = (vec!["/a".to_string()], vec![]);
        assert_eq!(update(&mut table, &both), mounted);
        assert_eq!(update(&mut table, waits), (vec![], vec!["/a".to_string()]));
        assert_eq!(update(&mut table, ""), nothing);
        update(&mut table, &both);
        assert_eq!(table.whole().came.len(), 1);
        for (text, is_alone) in [(waits, true), (&both, false), ("", false)] {
            assert_eq!(only_waits(text.as_bytes(), "/a"), is_alone, "{text}");
            assert!(!only_waits(text.as_bytes(), "/b"));
        }
    }

    #[test]
    fn a_name_may_have_any_byte() {
        let mut table = Table::default();
        let text = b"1 0 0:1 / /a\\040b\\134\xff rw - tmpfs a\\040b rw\n";
        let read = |to: &mut Vec<u8>| {
            to.extend(text);
            Ok(())
        };
        let came = table.update(read).unwrap().came;
        assert_eq!(came[0].place, "/a b\\\u{fffd}");
        assert_eq!(came[0].what, "a b");
        assert_eq!(came[0].number, (0, 1));
    }

    #[test]
    fn a_read_that_fails_changes_nothing() {
        let mut table = Table::default();
        update(&mut table, &many(1..=3));
        let read = |to: &mut Vec<u8>| {
            to.extend(b"1 0 0:1 / /half");
            Err::<(), _>(io::ErrorKind::Other.into())
        };
        assert!(table.update(read).is_err());
        assert_eq!(table.whole().came.len(), 3);
        assert_eq!(update(&mut table, &many(1..=3)), (vec![], vec![]));
    }

    #[test]
    fn the_memory_is_used_again_and_given_back() {
        let mut table = Table::default();
        let (long, short) = (many(1..=5000), many(1..=10));
        update(&mut table, &long);
        update(&mut table, &long);
        let places = |table: &Table| [table.text.as_ptr(), table.spare.as_ptr()];
        let before = places(&table);
        update(&mut table, &long);
        assert_eq!(places(&table), [before[1], before[0]]);
        update(&mut table, &short);
        assert!(table.text.capacity() + table.spare.capacity() <= 2 * SMALL);
        assert_eq!(update(&mut table, &short), (vec![], vec![]));
    }

    /// Compares with a plain count of the lines, for many small tables.
    #[test]
    fn it_finds_what_a_count_of_all_lines_does() {
        let mut state = 1_u64;
        let mut random = |below: u64| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 33) % below
        };
        let mut table = Table::default();
        let mut last: Vec<usize> = Vec::new();
        for _ in 0..5000 {
            let mut next = last.clone();
            for _ in 0..random(4) {
                let at = random(next.len() as u64 + 1) as usize;
                match random(3) {
                    0 if at < next.len() => drop(next.remove(at)),
                    1 if at < next.len() => {
                        let line = next.remove(at);
                        next.push(line);
                    }
                    _ => next.insert(at, random(12) as usize),
                }
            }
            next.truncate(40);
            let (mut came, mut gone) = update(&mut table, &many(next.iter().copied()));
            let mut left = last.clone();
            let mut new = Vec::new();
            for &line in &next {
                match left.iter().position(|&old| old == line) {
                    Some(at) => drop(left.remove(at)),
                    None => new.push(line),
                }
            }
            let sorted = |mut lines: Vec<String>| {
                lines.sort();
                lines
            };
            (came, gone) = (sorted(came), sorted(gone));
            assert_eq!((came, gone), (sorted(names(&new)), sorted(names(&left))));
            last = next;
        }
    }
}
