//! What is in the handle of a file. It has the form that Linux gives it, as
//! `rpc.mountd` compares the part that names the export: a version, the kind
//! of that name and of the file's, and then both names.

use core::hash::{Hash, Hasher};

use nfs::handle::Handle;

use crate::{Outcome, Status};

const VERSION: u8 = 1;
/// In the place of the kind of a file: the root of the export.
const ROOT: u8 = 0;

/// The kinds of names of exports that are made here (`enum nfsd_fsid`).
const NUMBER: u8 = 1;
const DEVICE: u8 = 3;
const UUID: u8 = 6;
const UUID_AND_INODE: u8 = 7;

/// What `rpc.mountd` knows an export by.
#[derive(Clone, Copy, Debug)]
pub struct Fsid {
    kind: u8,
    len: u8,
    /// Zeros behind the first `len`.
    bytes: [u8; 24],
}

/// The length of a name of this kind. `None` if there is no such kind.
fn len_of(kind: u8) -> Option<u8> {
    Some(match kind {
        1 => 4,
        0 | 3 | 4 | 5 => 8,
        2 => 12,
        6 => 16,
        7 => 24,
        _ => return None,
    })
}

impl Fsid {
    /// `None` if there is no such kind, or names of it have another length.
    pub fn new(kind: u8, name: &[u8]) -> Option<Fsid> {
        let len = len_of(kind).filter(|&len| usize::from(len) == name.len())?;
        let mut bytes = [0; 24];
        bytes.get_mut(..name.len())?.copy_from_slice(name);
        Some(Fsid { kind, len, bytes })
    }

    /// The number that the export was given with `fsid=`.
    pub fn of_number(number: u32) -> Fsid {
        Fsid::filled(NUMBER, 4, [&number.to_ne_bytes(), &[], &[]])
    }

    /// The filesystem with this UUID, all of which is exported.
    pub fn of_filesystem(uuid: [u8; 16]) -> Fsid {
        Fsid::filled(UUID, 16, [&uuid, &[], &[]])
    }

    /// The directory with this number in the filesystem.
    pub fn of_directory(uuid: [u8; 16], inode: u64) -> Fsid {
        Fsid::filled(UUID_AND_INODE, 24, [&inode.to_ne_bytes(), &uuid, &[]])
    }

    /// The directory with this number on the device. For a filesystem that has
    /// no other name.
    pub fn of_device(device: u32, inode: u64) -> Fsid {
        let inode = inode.to_le_bytes();
        let low = inode.first_chunk::<4>().copied().unwrap_or_default();
        let low = u32::from_le_bytes(low).to_ne_bytes();
        Fsid::filled(DEVICE, 8, [&device.to_ne_bytes(), &low, &[]])
    }

    fn filled(kind: u8, len: u8, parts: [&[u8]; 3]) -> Fsid {
        let mut bytes = [0; 24];
        let from = parts.into_iter().flatten();
        bytes
            .iter_mut()
            .zip(from)
            .for_each(|(byte, from)| *byte = *from);
        Fsid { kind, len, bytes }
    }

    pub fn kind(&self) -> u8 {
        self.kind
    }

    pub fn name(&self) -> &[u8] {
        self.bytes.get(..self.len.into()).unwrap_or_default()
    }
}

impl PartialEq for Fsid {
    fn eq(&self, other: &Fsid) -> bool {
        (self.kind, self.name()) == (other.kind, other.name())
    }
}

impl Eq for Fsid {}

impl Hash for Fsid {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.kind, self.name()).hash(state);
    }
}

/// Which file of an export it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum File<'a> {
    /// What is exported.
    Root,
    /// One that the filesystem finds by this. The kind is not 0.
    Node { kind: u8, name: &'a [u8] },
}

/// Puts a handle together. `None` if the filesystem's name for the file is too
/// long for one.
pub fn compose(export: &Fsid, file: File<'_>) -> Option<Handle> {
    let (kind, name) = match file {
        File::Root => (ROOT, &[][..]),
        File::Node { kind: ROOT, .. } => return None,
        File::Node { kind, name } => (kind, name),
    };
    let mut bytes = [0; nfs::handle::MOST];
    let mut len = 0_usize;
    for part in [&[VERSION, 0, export.kind, kind], export.name(), name] {
        let end = len.checked_add(part.len())?;
        bytes.get_mut(len..end)?.copy_from_slice(part);
        len = end;
    }
    Handle::new(bytes.get(..len)?)
}

/// Takes a handle apart that a client sent.
pub fn parse(handle: &Handle) -> Outcome<(Fsid, File<'_>)> {
    let bad = Status::BADHANDLE;
    let (head, rest) = handle.as_slice().split_first_chunk::<4>().ok_or(bad)?;
    let &[VERSION, 0, kind, file] = head else {
        return Err(bad);
    };
    let len = len_of(kind).ok_or(bad)?;
    let (name, rest) = rest.split_at_checked(len.into()).ok_or(bad)?;
    let export = Fsid::new(kind, name).ok_or(bad)?;
    let file = match (file, rest) {
        (ROOT, []) => File::Root,
        (ROOT, _) => return Err(bad),
        (kind, name) => File::Node { kind, name },
    };
    Ok((export, file))
}
