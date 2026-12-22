//! What `READDIR` and `READDIRPLUS` answer: records with a name each.

use abi::Errno;

use crate::{
    answer::Entry,
    proto::{Dirent, EntryOut, Wire},
    NAME_MAX,
};

/// What a record says of the node that its name leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    None,
    /// A lookup of the node, counted as any other.
    Node(Entry),
    /// A lookup of a node with attributes that no file has. The node is to
    /// be forgotten.
    Bad(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub ino: u64,
    /// Where the listing goes on after this record.
    pub next: u64,
    /// Of the `DT_` constants, if the server is right.
    pub kind: u8,
    pub name: &'a [u8],
    pub link: Link,
}

/// The records of an answer, in order. One that is cut off at the end is
/// left out: the server is asked for it again. After an error there are no
/// more.
pub struct Entries<'a> {
    rest: &'a [u8],
    plus: bool,
}

impl<'a> Entries<'a> {
    pub fn new(answer: &'a [u8], plus: bool) -> Entries<'a> {
        Entries { rest: answer, plus }
    }

    fn record(&mut self) -> Result<Option<Record<'a>>, Errno> {
        let mut rest = self.rest;
        let entry = if self.plus {
            match EntryOut::take(&mut rest) {
                Some(entry) => Some(entry),
                None => return Ok(None),
            }
        } else {
            None
        };
        let Some(dirent) = Dirent::take(&mut rest) else {
            return Ok(None);
        };
        let len = dirent.namelen as usize;
        if len == 0 || len > NAME_MAX {
            return Err(Errno::EIO);
        }
        // Records are padded to eight bytes, and one without its padding is
        // cut off too.
        let Some((padded, after)) = rest.split_at_checked(len.next_multiple_of(8)) else {
            return Ok(None);
        };
        let name = &padded[..len];
        if name.contains(&b'/') {
            return Err(Errno::EIO);
        }
        self.rest = after;
        Ok(Some(Record {
            ino: dirent.ino,
            next: dirent.off,
            kind: dirent.kind as u8 & 0xf,
            name,
            link: entry.map_or(Link::None, |entry| link(&entry, name)),
        }))
    }
}

fn link(entry: &EntryOut, name: &[u8]) -> Link {
    // The two names that every directory has are never lookups.
    if entry.nodeid == 0 || name == b"." || name == b".." {
        return Link::None;
    }
    match Entry::new(entry) {
        Ok(entry) => Link::Node(entry),
        Err(_) => Link::Bad(entry.nodeid),
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = Result<Record<'a>, Errno>;

    fn next(&mut self) -> Option<Self::Item> {
        let record = self.record();
        if !matches!(record, Ok(Some(_))) {
            self.rest = &[];
        }
        record.transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{noise::Noise, proto::Attr};

    fn record(name: &[u8], next: u64) -> Vec<u8> {
        let mut bytes = Dirent {
            ino: 5,
            off: next,
            namelen: name.len() as u32,
            kind: 8,
        }
        .to_bytes();
        bytes.extend_from_slice(name);
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes
    }

    fn plus(nodeid: u64, mode: u32, name: &[u8]) -> Vec<u8> {
        let entry = EntryOut {
            nodeid,
            attr: Attr {
                mode,
                ..Attr::default()
            },
            ..EntryOut::default()
        };
        [entry.to_bytes(), record(name, 1)].concat()
    }

    fn names(bytes: &[u8]) -> Vec<Result<Vec<u8>, Errno>> {
        Entries::new(bytes, false)
            .map(|record| record.map(|record| record.name.to_vec()))
            .collect()
    }

    #[test]
    fn a_listing() {
        let bytes = [record(b".", 1), record(b"longer-name", u64::MAX)].concat();
        let records: Vec<_> = Entries::new(&bytes, false).map(Result::unwrap).collect();
        assert_eq!(records[1].name, b"longer-name");
        assert_eq!((records[1].next, records[1].kind), (u64::MAX, 8));
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn a_record_that_is_cut_off_ends_the_listing() {
        let bytes = [record(b"a", 1), record(b"abcdefghi", 2)].concat();
        for cut in 33..bytes.len() {
            assert_eq!(names(&bytes[..cut]), [Ok(b"a".to_vec())], "{cut}");
        }
    }

    #[test]
    fn names_that_no_file_has() {
        let bad = |name: &[u8]| {
            let bytes = [record(b"a", 1), record(name, 2), record(b"b", 3)].concat();
            assert_eq!(names(&bytes), [Ok(b"a".to_vec()), Err(Errno::EIO)]);
        };
        bad(b"");
        bad(b"x/y");
        bad(&[b'x'; NAME_MAX + 1]);
        assert_eq!(names(&record(&[b'x'; NAME_MAX], 1)).len(), 1);
    }

    #[test]
    fn lookups_with_the_listing() {
        let bytes = [
            plus(9, 0o100644, b"file"),
            plus(8, 0o40755, b".."),
            plus(0, 0, b"unknown"),
            plus(7, 0, b"bad"),
            plus(1, 0o40755, b"root"),
        ]
        .concat();
        let links: Vec<_> = Entries::new(&bytes, true)
            .map(|record| record.unwrap().link)
            .collect();
        assert!(matches!(links[0], Link::Node(Entry { node: 9, .. })));
        assert_eq!(
            links[1..],
            [Link::None, Link::None, Link::Bad(7), Link::Bad(1)]
        );
    }

    #[test]
    fn noise_ends() {
        let mut noise = Noise::new(4);
        let good = [
            [record(b"a", 1), record(b"longer-name", 2), record(b"b", 3)].concat(),
            [plus(9, 0o100644, b"file"), plus(8, 0o40755, b"directory")].concat(),
        ];
        for round in 0..300_000 {
            let bytes = match round % 3 {
                0 => noise.bytes(1000),
                kind => noise.damage(&good[kind - 1]),
            };
            for plus in [false, true] {
                let mut used = 0;
                for record in Entries::new(&bytes, plus).map_while(Result::ok) {
                    assert!(!record.name.is_empty() && !record.name.contains(&b'/'));
                    used += Dirent::SIZE + record.name.len();
                }
                assert!(used <= bytes.len());
            }
        }
    }
}
