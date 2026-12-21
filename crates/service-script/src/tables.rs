//! Fills tables of nf_tables which do not exist yet, or leaves them alone.
//!
//! Only the kernel can tell for certain that a table was missing. So the
//! shell makes the tables itself, empty and all at once, and the kernel
//! refuses that if anything changed since the shell looked. The generation
//! of the ruleset, which counts its changes, tells this. It also tells
//! whether anyone else had a hand in the tables when they have to go again.
use super::{sys, Failure, Step as _, EXEC};
use std::collections::BTreeMap;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use unit::config::program::{Table, Tables};

trait Kernel {
    fn generation(&mut self) -> io::Result<u32>;
    /// The tables of all families, with the number of chains and other
    /// things in each.
    fn tables(&mut self) -> io::Result<BTreeMap<Table, u32>>;
    /// Makes or removes all these tables if the ruleset still has the
    /// generation. Otherwise it changes nothing.
    fn change(&mut self, generation: u32, make: bool, tables: &[Table]) -> io::Result<bool>;
}

/// Whether the tables were missing and `run` filled them. If it could not,
/// they are missing again.
pub(super) fn fill(
    tables: &Tables,
    run: impl FnOnce() -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    match Netlink::open() {
        Ok(mut kernel) => fill_in(&mut kernel, tables, run),
        Err(_) => Ok(false),
    }
}

fn fill_in(
    kernel: &mut impl Kernel,
    wanted: &Tables,
    run: impl FnOnce() -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    // The commands themselves report a kernel which does not answer.
    let Ok(before) = kernel.generation() else {
        return Ok(false);
    };
    let Ok(tables) = kernel.tables() else {
        return Ok(false);
    };
    let mut names = wanted.created.iter().chain(&wanted.missing);
    if names.any(|table| tables.contains_key(table)) {
        return Ok(false);
    }
    if wanted.created.is_empty() {
        return Ok(kernel.generation().is_ok_and(|now| now == before));
    }
    let made = kernel.change(before, true, &wanted.created);
    if !made.step(EXEC, || "make iptables tables".into())? {
        return Ok(false);
    }
    let result = run();
    if result == Ok(true) {
        return result;
    }
    let removed = remove(kernel, before.wrapping_add(1), &wanted.created);
    let applied = result?;
    removed.step(EXEC, || "remove iptables tables".into())?;
    Ok(applied)
}

/// Removes the tables that were empty at a generation.
fn remove(kernel: &mut impl Kernel, empty: u32, created: &[Table]) -> io::Result<()> {
    let now = kernel.generation()?;
    let tables = kernel.tables()?;
    // One change fills a table.
    let filled = created
        .iter()
        .filter(|table| tables.get(table).is_some_and(|used| *used > 0));
    let ours = empty.wrapping_add(filled.count() as u32) == now;
    match ours && kernel.change(now, false, created)? {
        true => Ok(()),
        false => Err(io::Error::other("something else changed the rules")),
    }
}

const AF_NETLINK: libc::c_int = 16;
const NETLINK_NETFILTER: libc::c_int = 12;

/// Kinds of messages. Those of nf_tables carry the number of its subsystem.
const ERROR: u16 = 2;
const DONE: u16 = 3;
const BATCH_BEGIN: u16 = 16;
const BATCH_END: u16 = 17;
const NF_TABLES: u8 = 10;
const NEW_TABLE: u16 = nf_tables(0);
const GET_TABLE: u16 = nf_tables(1);
const DELETE_TABLE: u16 = nf_tables(2);
const NEW_GENERATION: u16 = nf_tables(15);
const GET_GENERATION: u16 = nf_tables(16);

const REQUEST: u16 = 1;
const ACK: u16 = 4;
/// The tables changed while the kernel listed them.
const INTERRUPTED: u16 = 0x10;
const DUMP: u16 = 0x300;
const EXCLUSIVE: u16 = 0x200;
const CREATE: u16 = 0x400;

/// Attributes. The generation has the same number at the start of a batch
/// and in an answer.
const GENERATION: u16 = 1;
const TABLE_NAME: u16 = 1;
const TABLE_USE: u16 = 3;

/// The sizes of the header of any message and of the one of netfilter.
const HEADER: usize = 16;
const GENERIC: usize = 4;

const fn nf_tables(message: u16) -> u16 {
    (NF_TABLES as u16) << 8 | message
}

/// Adds a message with one attribute at most to a request.
fn write(to: &mut Vec<u8>, head: [u16; 2], seq: u32, family: u8, value: Option<(u16, &[u8])>) {
    let start = to.len();
    let subsystem = if head[0] < 256 { NF_TABLES } else { 0 };
    to.extend([0; 4]);
    to.extend(head.map(u16::to_ne_bytes).concat());
    to.extend(seq.to_ne_bytes());
    to.extend([0; 4]);
    to.extend([family, 0, 0, subsystem]);
    if let Some((kind, bytes)) = value {
        to.extend((4 + bytes.len() as u16).to_ne_bytes());
        to.extend(kind.to_ne_bytes());
        to.extend(bytes);
        to.resize(to.len().next_multiple_of(4), 0);
    }
    let length = (to.len() - start) as u32;
    to[start..start + 4].copy_from_slice(&length.to_ne_bytes());
}

struct Message<'a> {
    kind: u16,
    flags: u16,
    seq: u32,
    body: &'a [u8],
}

fn native<const N: usize>(bytes: &[u8], at: usize) -> io::Result<[u8; N]> {
    bytes
        .get(at..at + N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn messages(mut data: &[u8]) -> io::Result<Vec<Message<'_>>> {
    let mut result = Vec::new();
    while !data.is_empty() {
        let length = u32::from_ne_bytes(native(data, 0)?) as usize;
        let body = data.get(HEADER..length).ok_or(io::ErrorKind::InvalidData)?;
        result.push(Message {
            kind: u16::from_ne_bytes(native(data, 4)?),
            flags: u16::from_ne_bytes(native(data, 6)?),
            seq: u32::from_ne_bytes(native(data, 8)?),
            body,
        });
        data = data.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(result)
}

impl Message<'_> {
    /// The error in the answer to a request, or at the end of a list.
    fn error(&self) -> io::Result<()> {
        match i32::from_ne_bytes(native(self.body, 0)?) {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code.wrapping_neg())),
        }
    }

    fn attribute(&self, wanted: u16) -> io::Result<&[u8]> {
        let mut rest = self.body.get(GENERIC..).unwrap_or_default();
        loop {
            let length = u16::from_ne_bytes(native(rest, 0)?) as usize;
            let kind = u16::from_ne_bytes(native(rest, 2)?);
            let value = rest.get(4..length).ok_or(io::ErrorKind::InvalidData)?;
            if kind == wanted {
                return Ok(value);
            }
            rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
    }

    fn number(&self, wanted: u16) -> io::Result<u32> {
        native(self.attribute(wanted)?, 0).map(u32::from_be_bytes)
    }

    fn table(&self) -> io::Result<(Table, u32)> {
        let name = self.attribute(TABLE_NAME)?;
        let name = name.strip_suffix(b"\0").unwrap_or(name);
        let table = Table {
            family: *self.body.first().ok_or(io::ErrorKind::InvalidData)?,
            name: String::from_utf8_lossy(name).into(),
        };
        Ok((table, self.number(TABLE_USE)?))
    }
}

/// The messages which change all the tables at once. The first one has the
/// sequence number zero.
fn batch(generation: u32, make: bool, tables: &[Table]) -> Vec<u8> {
    let mut data = Vec::new();
    let expected = generation.to_be_bytes();
    let begin = [BATCH_BEGIN, REQUEST];
    write(&mut data, begin, 0, 0, Some((GENERATION, &expected)));
    let head = match make {
        true => [NEW_TABLE, REQUEST | ACK | CREATE | EXCLUSIVE],
        false => [DELETE_TABLE, REQUEST | ACK],
    };
    let mut seq = 0;
    for table in tables {
        seq += 1;
        let name = [table.name.as_bytes(), b"\0"].concat();
        write(
            &mut data,
            head,
            seq,
            table.family,
            Some((TABLE_NAME, &name)),
        );
    }
    write(&mut data, [BATCH_END, REQUEST], seq + 1, 0, None);
    data
}

struct Netlink {
    socket: OwnedFd,
    buffer: Vec<u8>,
}

impl Netlink {
    fn open() -> io::Result<Self> {
        if !cfg!(target_os = "linux") {
            return Err(io::ErrorKind::Unsupported.into());
        }
        // SAFETY: the call takes no pointers.
        let socket = unsafe { libc::socket(AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        let socket = sys::owned(socket)?;
        sys::set_cloexec(socket.as_raw_fd(), true)?;
        Ok(Self {
            socket,
            buffer: vec![0; 1 << 16],
        })
    }

    fn send(&self, data: &[u8]) -> io::Result<()> {
        // SAFETY: the pointer and length are those of `data`. An unbound
        // socket without a peer talks to the kernel.
        let sent =
            unsafe { libc::send(self.socket.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
        match usize::try_from(sent) {
            Ok(count) if count == data.len() => Ok(()),
            Ok(_) => Err(io::ErrorKind::WriteZero.into()),
            Err(_) => Err(io::Error::last_os_error()),
        }
    }

    /// The kernel answers before a request returns, so there is nothing to
    /// wait for.
    fn receive(&mut self) -> io::Result<Vec<Message<'_>>> {
        // SAFETY: the kernel writes at most the length of the buffer.
        let count = unsafe {
            libc::recv(
                self.socket.as_raw_fd(),
                self.buffer.as_mut_ptr().cast(),
                self.buffer.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        let count = usize::try_from(count).map_err(|_| io::Error::last_os_error())?;
        messages(self.buffer.get(..count).ok_or(io::ErrorKind::InvalidData)?)
    }
}

impl Kernel for Netlink {
    fn generation(&mut self) -> io::Result<u32> {
        let mut data = Vec::new();
        write(&mut data, [GET_GENERATION, REQUEST], 0, 0, None);
        self.send(&data)?;
        for message in self.receive()? {
            match message.kind {
                NEW_GENERATION => return message.number(GENERATION),
                ERROR => message.error()?,
                _ => {}
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }

    fn tables(&mut self) -> io::Result<BTreeMap<Table, u32>> {
        let mut data = Vec::new();
        write(&mut data, [GET_TABLE, REQUEST | DUMP], 0, 0, None);
        self.send(&data)?;
        let mut tables = BTreeMap::new();
        loop {
            for message in self.receive()? {
                if message.flags & INTERRUPTED != 0 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                match message.kind {
                    NEW_TABLE => tables.extend([message.table()?]),
                    DONE => return message.error().map(|()| tables),
                    ERROR => message.error()?,
                    _ => {}
                }
            }
        }
    }

    fn change(&mut self, generation: u32, make: bool, tables: &[Table]) -> io::Result<bool> {
        self.send(&batch(generation, make, tables))?;
        let mut left = tables.len();
        while left > 0 {
            for message in self.receive()? {
                if message.kind != ERROR {
                    continue;
                }
                // One refused message refuses all of them. A list of errors
                // may end early, so there is no use in reading on.
                if message.error().is_err() {
                    return Ok(false);
                }
                left -= usize::from(message.seq > 0);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Ruleset {
        generation: u32,
        tables: BTreeMap<Table, u32>,
        /// Another process makes a table after so many looks at the
        /// generation.
        other: Option<u32>,
    }

    impl Kernel for Ruleset {
        fn generation(&mut self) -> io::Result<u32> {
            let seen = self.generation;
            match self.other {
                Some(0) => {
                    self.other = None;
                    self.generation += 1;
                    self.tables.insert(table("other"), 1);
                }
                Some(ref mut left) => *left -= 1,
                None => {}
            }
            Ok(seen)
        }

        fn tables(&mut self) -> io::Result<BTreeMap<Table, u32>> {
            Ok(self.tables.clone())
        }

        fn change(&mut self, generation: u32, make: bool, tables: &[Table]) -> io::Result<bool> {
            if generation != self.generation
                || tables.iter().any(|t| self.tables.contains_key(t) == make)
            {
                return Ok(false);
            }
            for table in tables {
                match make {
                    true => self.tables.insert(table.clone(), 0),
                    false => self.tables.remove(table),
                };
            }
            self.generation += 1;
            Ok(true)
        }
    }

    fn table(name: &str) -> Table {
        Table {
            family: 2,
            name: name.into(),
        }
    }

    fn wanted(created: &[&str], missing: &[&str]) -> Tables {
        Tables {
            created: created.iter().map(|name| table(name)).collect(),
            missing: missing.iter().map(|name| table(name)).collect(),
            inputs: Vec::new(),
        }
    }

    fn failure() -> Failure {
        Failure {
            status: 1,
            problem: "fork".into(),
        }
    }

    #[test]
    fn only_missing_tables() {
        let tables = wanted(&["nat", "raw"], &["mangle"]);
        for (present, expected) in [("filter", true), ("nat", false), ("mangle", false)] {
            let mut kernel = Ruleset::default();
            kernel.tables.insert(table(present), 1);
            let mut ran = false;
            let result = fill_in(&mut kernel, &tables, || {
                ran = true;
                Ok(true)
            });
            assert_eq!(result, Ok(expected), "{present}");
            assert_eq!(ran, expected);
            assert_eq!(kernel.tables.len(), if expected { 3 } else { 1 });
        }
        let mut kernel = Ruleset::default();
        let none = wanted(&[], &["mangle"]);
        assert_eq!(fill_in(&mut kernel, &none, || unreachable!()), Ok(true));
        assert_eq!(kernel.generation, 0);
    }

    #[test]
    fn another_process_changes_the_rules() {
        for tables in [wanted(&["nat"], &[]), wanted(&[], &["nat"])] {
            let mut kernel = Ruleset {
                other: Some(0),
                ..Ruleset::default()
            };
            let result = fill_in(&mut kernel, &tables, || unreachable!());
            assert_eq!(result, Ok(false));
            assert_eq!(kernel.tables.len(), 1);
        }
    }

    #[test]
    fn refused_rules_leave_nothing() {
        use std::cell::RefCell;
        struct Shared<'a>(&'a RefCell<Ruleset>);
        impl Kernel for Shared<'_> {
            fn generation(&mut self) -> io::Result<u32> {
                self.0.borrow_mut().generation()
            }
            fn tables(&mut self) -> io::Result<BTreeMap<Table, u32>> {
                self.0.borrow_mut().tables()
            }
            fn change(&mut self, now: u32, make: bool, tables: &[Table]) -> io::Result<bool> {
                self.0.borrow_mut().change(now, make, tables)
            }
        }
        // How many changes fill one table, and what another process does.
        for (changes, other, expected) in [
            (0, None, Ok(false)),
            (1, None, Ok(false)),
            (2, None, Err(())),
            (1, Some(1), Err(())),
        ] {
            for run in [Ok(false), Err(failure())] {
                let ruleset = RefCell::new(Ruleset {
                    generation: 7,
                    other,
                    ..Ruleset::default()
                });
                let tables = wanted(&["nat", "raw"], &[]);
                let result = fill_in(&mut Shared(&ruleset), &tables, || {
                    let mut ruleset = ruleset.borrow_mut();
                    ruleset.generation += changes;
                    ruleset.tables.insert(table("raw"), changes);
                    run.clone()
                });
                let left = ruleset.borrow().tables.contains_key(&table("raw"));
                assert_eq!(left, expected.is_err());
                match run {
                    Ok(_) => assert_eq!(result.map_err(drop), expected),
                    Err(_) => assert_eq!(result, run),
                }
            }
        }
    }

    #[test]
    fn netlink_messages() {
        let tables = [
            table("nat"),
            Table {
                family: 10,
                name: "filter".into(),
            },
        ];
        let data = batch(0x0102_0304, true, &tables);
        let parsed = messages(&data).unwrap();
        let heads: Vec<_> = parsed.iter().map(|m| (m.kind, m.flags, m.seq)).collect();
        assert_eq!(
            heads,
            [(16, 1, 0), (0xa00, 0x605, 1), (0xa00, 0x605, 2), (17, 1, 3)]
        );
        assert_eq!(parsed[0].body[..4], [0, 0, 0, 10]);
        assert_eq!(parsed[0].number(GENERATION).unwrap(), 0x0102_0304);
        assert_eq!(parsed[2].body[..4], [10, 0, 0, 0]);
        assert_eq!(parsed[2].attribute(TABLE_NAME).unwrap(), b"filter\0");
        assert!(parsed[2].table().is_err());
        assert!(messages(&data[..data.len() - 1]).is_err());
        assert!(messages(&[0; 16]).is_err());
        let refused = Message {
            kind: ERROR,
            flags: 0,
            seq: 0,
            body: &(-libc::EPERM).to_ne_bytes(),
        };
        let error = refused.error().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    }
}
