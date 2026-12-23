//! What a volume knows of an object besides its names and content.

use super::*;

/// The permission bits of a mode, with set-user-ID, set-group-ID and sticky.
const PERM: u16 = 0o7777;
/// The largest size of a file.
pub const MAX_SIZE: usize = i64::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Directory,
    File,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl Kind {
    pub(super) fn decode(tag: u8) -> Result<Self> {
        Ok(match tag {
            0 => Self::Directory,
            1 => Self::File,
            2 => Self::Symlink,
            3 => Self::CharDevice,
            4 => Self::BlockDevice,
            5 => Self::Fifo,
            6 => Self::Socket,
            _ => return Err(Error::Corrupt),
        })
    }

    /// Whether the object has content of its own.
    pub(super) fn holds_data(self) -> bool {
        matches!(self, Self::File | Self::Symlink)
    }
}

/// Times are nanoseconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inode {
    pub kind: Kind,
    /// Permissions, set-user-ID, set-group-ID and sticky.
    pub perm: u16,
    /// Flags of `FS_IOC_SETFLAGS`, which the volume keeps and never reads.
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    /// The device behind a device node, as Linux encodes it in 32 bits.
    pub rdev: u32,
    /// Names. A directory has one, however many directories are in it.
    pub links: u32,
    pub size: usize,
    /// The log record or checkpoint that last changed it.
    pub generation: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub birth: i64,
}

/// What a new object starts with.
#[derive(Clone, Copy, Debug)]
pub struct New<'a> {
    pub kind: Kind,
    pub perm: u16,
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    /// Extended attributes, with different names.
    pub attributes: &'a [(&'a [u8], &'a [u8])],
}

impl New<'_> {
    /// An object of the superuser's with the permissions `perm`.
    pub fn of(kind: Kind, perm: u16) -> Self {
        Self {
            kind,
            perm,
            flags: 0,
            uid: 0,
            gid: 0,
            rdev: 0,
            attributes: &[],
        }
    }

    pub(super) fn inode(&self, links: u32, size: usize, now: i64) -> Inode {
        Inode {
            kind: self.kind,
            perm: self.perm & PERM,
            flags: self.flags,
            uid: self.uid,
            gid: self.gid,
            rdev: self.rdev,
            links,
            size,
            generation: 0,
            atime: now,
            mtime: now,
            ctime: now,
            birth: now,
        }
    }
}

impl Inode {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(71);
        v.push(self.kind as u8);
        v.extend(self.perm.to_le_bytes());
        for field in [self.flags, self.uid, self.gid, self.rdev, self.links] {
            v.extend(field.to_le_bytes());
        }
        v.extend((self.size as u64).to_le_bytes());
        v.extend(self.generation.to_le_bytes());
        for time in [self.atime, self.mtime, self.ctime, self.birth] {
            v.extend(time.to_le_bytes());
        }
        v
    }

    pub(super) fn decode(mut v: &[u8]) -> Result<Self> {
        let v = &mut v;
        let time = |v: &mut &[u8]| Ok(u64le(v)? as i64);
        let inode = Self {
            kind: Kind::decode(take(v, 1)?[0])?,
            perm: u16::from_le_bytes(take(v, 2)?.try_into().unwrap()),
            flags: u32le(v)?,
            uid: u32le(v)?,
            gid: u32le(v)?,
            rdev: u32le(v)?,
            links: u32le(v)?,
            size: usize::try_from(u64le(v)?).map_err(|_| Error::Corrupt)?,
            generation: u64le(v)?,
            atime: time(v)?,
            mtime: time(v)?,
            ctime: time(v)?,
            birth: time(v)?,
        };
        if !v.is_empty() || inode.perm > PERM || inode.size > MAX_SIZE {
            return Err(Error::Corrupt);
        }
        Ok(inode)
    }
}

impl<D: Device> Volume<D> {
    pub fn inode(&self, id: u64) -> Result<Inode> {
        Inode::decode(self.tree.get(Key(id, INODE, 0))?.ok_or(Error::Missing)?)
    }

    pub(super) fn inode_change(&self, id: u64, mut inode: Inode) -> Result<Item> {
        inode.generation = self.next_generation()?;
        Ok((Key(id, INODE, 0), Some(inode.encode())))
    }

    /// Changes the owner, permissions, flags and times of an object. What
    /// else `change` sets has no effect.
    pub fn update(&mut self, id: u64, change: impl FnOnce(&mut Inode)) -> Result<()> {
        self.writable()?;
        let old = self.look(|fs| fs.inode(id))?;
        let mut inode = old;
        change(&mut inode);
        let inode = Inode {
            perm: inode.perm & PERM,
            flags: inode.flags,
            uid: inode.uid,
            gid: inode.gid,
            atime: inode.atime,
            mtime: inode.mtime,
            ctime: inode.ctime,
            ..old
        };
        if inode == old {
            return Ok(());
        }
        self.reserve(Needs::IN_PLACE)?;
        let change = self.inode_change(id, inode)?;
        self.record([change].into())
    }
}
