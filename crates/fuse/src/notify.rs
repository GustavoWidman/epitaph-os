//! What a server tells the kernel without having been asked.

use alloc::{vec, vec::Vec};

use abi::Errno;

use crate::proto::{
    Delete, InvalEntry, InvalInode, PollWakeup, Prune, Retrieve, Store, Wire, EXPIRE_ONLY,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The events of the open file with this number may have changed.
    Poll(u64),
    /// The attributes of a node are stale, and its pages from `offset` on:
    /// all for a `len` that is not positive, none for a negative `offset`.
    Inode { node: u64, offset: i64, len: i64 },
    /// A name is stale. If it only `expires`, what is mounted or open below
    /// it stays.
    Entry {
        dir: u64,
        name: Vec<u8>,
        expires: bool,
    },
    /// A name of a node is gone.
    Deleted { dir: u64, node: u64, name: Vec<u8> },
    /// Bytes for the page cache of a node, which follow in the message.
    Store { node: u64, offset: u64, size: u32 },
    /// The server wants what the page cache of a node has.
    Retrieve(Retrieve),
    /// The server lost the requests it has read, and wants them again.
    Resend,
    /// All names are stale.
    Epoch,
    /// Nodes that the kernel should let go of if nothing uses them. Their
    /// numbers follow in the message.
    Prune { count: u32 },
}

/// Reads the head of a notification with `len` bytes after the header.
/// `fill` copies the next bytes of the message; what follows the head of
/// [`Notice::Store`] and [`Notice::Prune`] is left to the caller, and is as
/// long as the head says.
pub fn read(
    code: i32,
    len: usize,
    name_max: usize,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), Errno>,
) -> Result<Notice, Errno> {
    let fill = &mut fill;
    Ok(match code {
        1 => Notice::Poll(whole::<PollWakeup>(len, fill)?.kh),
        2 => {
            let out: InvalInode = whole(len, fill)?;
            Notice::Inode {
                node: out.ino,
                offset: out.off,
                len: out.len,
            }
        }
        3 => {
            let out: InvalEntry = head(len, fill)?;
            Notice::Entry {
                dir: out.parent,
                name: name(len - InvalEntry::SIZE, out.namelen, name_max, fill)?,
                expires: out.flags & EXPIRE_ONLY != 0,
            }
        }
        4 => {
            let out: Store = head(len, fill)?;
            let end = out.offset.checked_add(u64::from(out.size));
            let fits = end.is_some_and(|end| end <= i64::MAX as u64);
            if len - Store::SIZE != out.size as usize || !fits {
                return Err(Errno::EINVAL);
            }
            Notice::Store {
                node: out.nodeid,
                offset: out.offset,
                size: out.size,
            }
        }
        5 => Notice::Retrieve(whole(len, fill)?),
        6 => {
            let out: Delete = head(len, fill)?;
            Notice::Deleted {
                dir: out.parent,
                node: out.child,
                name: name(len - Delete::SIZE, out.namelen, name_max, fill)?,
            }
        }
        7 => Notice::Resend,
        8 => Notice::Epoch,
        9 => {
            let out: Prune = head(len, fill)?;
            if Some(len - Prune::SIZE) != (out.count as usize).checked_mul(u64::SIZE) {
                return Err(Errno::EINVAL);
            }
            Notice::Prune { count: out.count }
        }
        _ => return Err(Errno::EINVAL),
    })
}

type Fill<'a> = &'a mut dyn FnMut(&mut [u8]) -> Result<(), Errno>;

/// The structure that the message starts with.
fn head<T: Wire>(len: usize, fill: Fill) -> Result<T, Errno> {
    if len < T::SIZE {
        return Err(Errno::EINVAL);
    }
    let mut bytes = [0; 64];
    let bytes = &mut bytes[..T::SIZE];
    fill(bytes)?;
    T::read(bytes).ok_or(Errno::EINVAL)
}

/// The structure that is all of the message.
fn whole<T: Wire>(len: usize, fill: Fill) -> Result<T, Errno> {
    if len != T::SIZE {
        return Err(Errno::EINVAL);
    }
    head(len, fill)
}

/// The name that takes the `rest` of the message, with a zero after it.
fn name(rest: usize, len: u32, most: usize, fill: Fill) -> Result<Vec<u8>, Errno> {
    let len = len as usize;
    if len > most {
        return Err(Errno::ENAMETOOLONG);
    }
    if rest != len + 1 {
        return Err(Errno::EINVAL);
    }
    let mut name = vec![0; rest];
    fill(&mut name)?;
    name.truncate(len);
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::Noise;

    /// Reads a message, and gives what is left of it.
    fn parse(code: i32, message: &[u8]) -> (Result<Notice, Errno>, usize) {
        let mut rest = message;
        let notice = read(code, message.len(), 1024, |to| {
            let (now, later) = rest.split_at_checked(to.len()).expect("reads too far");
            to.copy_from_slice(now);
            rest = later;
            Ok(())
        });
        (notice, rest.len())
    }

    fn stale(namelen: u32, name: &[u8]) -> Vec<u8> {
        let head = InvalEntry {
            parent: 2,
            namelen,
            flags: 1,
        };
        [&head.to_bytes(), name].concat()
    }

    #[test]
    fn names() {
        let entry = Notice::Entry {
            dir: 2,
            name: b"abc".to_vec(),
            expires: true,
        };
        assert_eq!(parse(3, &stale(3, b"abc\0")), (Ok(entry), 0));
        assert_eq!(parse(3, &stale(3, b"abc")).0, Err(Errno::EINVAL));
        assert_eq!(parse(3, &stale(3, b"abcd\0")).0, Err(Errno::EINVAL));
        let long = parse(3, &stale(u32::MAX, b"abc\0")).0;
        assert_eq!(long, Err(Errno::ENAMETOOLONG));
        assert_eq!(parse(3, &[0; 15]).0, Err(Errno::EINVAL));
    }

    #[test]
    fn stores() {
        let store = |offset, size, data: usize| {
            let head = Store {
                nodeid: 2,
                offset,
                size,
                padding: 0,
            };
            let mut bytes = head.to_bytes();
            bytes.resize(bytes.len() + data, 0);
            parse(4, &bytes)
        };
        let (notice, left) = store(5, 10, 10);
        assert!(notice.is_ok());
        assert_eq!(left, 10);
        assert_eq!(store(5, 10, 9).0, Err(Errno::EINVAL));
        assert_eq!(store(5, u32::MAX, 9).0, Err(Errno::EINVAL));
        assert_eq!(store(i64::MAX as u64, 1, 1).0, Err(Errno::EINVAL));
        assert_eq!(store(u64::MAX, 1, 1).0, Err(Errno::EINVAL));
    }

    #[test]
    fn prunes() {
        let prune = |count, nodes: usize| {
            let head = Prune {
                count,
                ..Prune::default()
            };
            let mut bytes = head.to_bytes();
            bytes.resize(bytes.len() + nodes * 8, 0);
            parse(9, &bytes)
        };
        assert_eq!(prune(2, 2), (Ok(Notice::Prune { count: 2 }), 16));
        assert_eq!(prune(1 << 29, 0).0, Err(Errno::EINVAL));
    }

    #[test]
    fn a_failed_copy_is_the_error() {
        let read = read(1, 8, 1024, |_| Err(Errno::EFAULT));
        assert_eq!(read, Err(Errno::EFAULT));
    }

    #[test]
    fn noise_never_reads_too_far() {
        let mut noise = Noise::new(5);
        for round in 0..1_000_000 {
            let bytes = match round % 2 {
                0 => noise.bytes(80),
                _ => noise.damage(&stale(3, b"abc\0")),
            };
            let code = noise.below(12) as i32 - 1;
            let (notice, left) = parse(code, &bytes);
            match notice {
                Ok(Notice::Store { size, .. }) => assert_eq!(left, size as usize),
                Ok(Notice::Prune { count }) => assert_eq!(left, count as usize * 8),
                Ok(Notice::Resend | Notice::Epoch) | Err(_) => {}
                Ok(_) => assert_eq!(left, 0),
            }
        }
    }
}
