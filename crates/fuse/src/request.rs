//! The requests that the kernel sends, and how long their answers may be.

use alloc::vec::Vec;

use abi::Errno;

use crate::{
    answer::{attr_size, entry_size, statfs_size},
    init::Session,
    proto::*,
    PAGE_SIZE,
};

/// How many bytes an answer has after its header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Size {
    pub least: usize,
    pub most: usize,
}

impl Size {
    pub const NONE: Size = Size { least: 0, most: 0 };

    const fn exactly(size: usize) -> Size {
        Size {
            least: size,
            most: size,
        }
    }

    const fn up_to(most: usize) -> Size {
        Size { least: 0, most }
    }

    pub fn allows(&self, len: usize) -> bool {
        (self.least..=self.most).contains(&len)
    }
}

/// A request without the header, which the queue makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub opcode: Opcode,
    pub node: u64,
    /// What follows the header.
    pub args: Vec<u8>,
    /// How many bytes follow `args`. The caller has them.
    pub payload: usize,
    pub answer: Size,
    /// How many units of eight bytes at the end of `args` are extensions.
    pub extensions: u16,
}

/// What a server that does not know a request makes of the call behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Without {
    /// The call goes on as if the server had agreed.
    Fine,
    Fails(Errno),
    /// Another request, or the kernel alone, does the same.
    Instead,
}

impl Opcode {
    /// What becomes of a call whose request failed with `ENOSYS`. The
    /// server is not asked again. `None` for a request that every server
    /// has to know, whose error is one like others.
    pub fn without(self) -> Option<Without> {
        Some(match self {
            Opcode::Flush | Opcode::Fsync | Opcode::Fsyncdir | Opcode::Access | Opcode::Syncfs => {
                Without::Fine
            }
            Opcode::Getxattr
            | Opcode::Setxattr
            | Opcode::Listxattr
            | Opcode::Removexattr
            | Opcode::Fallocate
            | Opcode::Tmpfile
            | Opcode::CopyFileRange => Without::Fails(Errno::EOPNOTSUPP),
            Opcode::Rename2 => Without::Fails(Errno::EINVAL),
            Opcode::Link => Without::Fails(Errno::EPERM),
            Opcode::Ioctl => Without::Fails(Errno::ENOTTY),
            Opcode::Open
            | Opcode::Opendir
            | Opcode::Create
            | Opcode::Statx
            | Opcode::Lseek
            | Opcode::Poll
            | Opcode::CopyFileRange64 => Without::Instead,
            _ => return None,
        })
    }
}

impl Request {
    fn new(opcode: Opcode, node: u64) -> Request {
        Request {
            opcode,
            node,
            args: Vec::new(),
            payload: 0,
            answer: Size::NONE,
            extensions: 0,
        }
    }

    fn with<T: Wire>(mut self, args: &T) -> Request {
        args.put(&mut self.args);
        self
    }

    /// Adds the first `len` bytes of `args`, all that an old server takes.
    fn with_start<T: Wire>(mut self, args: &T, len: usize) -> Request {
        self.args.extend_from_slice(&args.to_bytes()[..len]);
        self
    }

    fn text(mut self, text: &[u8]) -> Result<Request, Errno> {
        if text.contains(&0) {
            return Err(Errno::EINVAL);
        }
        let grown = self.args.try_reserve_exact(text.len() + 1);
        grown.map_err(|_| Errno::ENOMEM)?;
        self.args.extend_from_slice(text);
        self.args.push(0);
        Ok(self)
    }

    fn name(self, session: &Session, name: &[u8]) -> Result<Request, Errno> {
        if name.len() > session.name_max() {
            return Err(Errno::ENAMETOOLONG);
        }
        self.text(name)
    }

    fn answered(mut self, answer: Size) -> Request {
        self.answer = answer;
        self
    }

    /// Tells the server of the one supplementary group of the caller that
    /// is the group of the directory.
    fn group(mut self, session: &Session, group: Option<u32>) -> Request {
        let Some(group) = group.filter(|_| session.has(flags::CREATE_SUPP_GROUP)) else {
            return self;
        };
        let size = ExtHeader::SIZE + 2 * u32::SIZE;
        self.extensions = (size / 8) as u16;
        let header = ExtHeader {
            size: size as u32,
            kind: EXT_GROUPS,
        };
        self.with(&header).with(&[1, group])
    }

    /// Whether the server answers at all.
    pub fn is_answered(&self) -> bool {
        self.opcode != Opcode::NotifyReply
    }

    /// The bytes that follow the header.
    pub fn len(&self) -> usize {
        self.args.len() + self.payload
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn init(offer: &InitIn) -> Request {
        let (least, most) = Session::ANSWER;
        Request::new(Opcode::Init, 0)
            .with(offer)
            .answered(Size { least, most })
    }

    /// The last request to the server of a block device.
    pub fn destroy() -> Request {
        Request::new(Opcode::Destroy, 0)
    }

    pub fn lookup(session: &Session, dir: u64, name: &[u8]) -> Result<Request, Errno> {
        let request = Request::new(Opcode::Lookup, dir).name(session, name)?;
        Ok(request.answered(Size::exactly(entry_size(session.minor))))
    }

    /// `handle` is that of the open file the call is about.
    pub fn getattr(session: &Session, node: u64, handle: Option<u64>) -> Request {
        Request::new(Opcode::Getattr, node)
            .with(&GetattrIn {
                flags: handle.map_or(0, |_| GETATTR_FH),
                fh: handle.unwrap_or(0),
                ..GetattrIn::default()
            })
            .answered(Size::exactly(attr_size(session.minor)))
    }

    pub fn statx(node: u64, handle: Option<u64>, mask: u32) -> Request {
        Request::new(Opcode::Statx, node)
            .with(&StatxIn {
                getattr_flags: handle.map_or(0, |_| GETATTR_FH),
                fh: handle.unwrap_or(0),
                sx_mask: mask,
                ..StatxIn::default()
            })
            .answered(Size::exactly(StatxOut::SIZE))
    }

    pub fn setattr(session: &Session, node: u64, change: &SetattrIn) -> Request {
        Request::new(Opcode::Setattr, node)
            .with(change)
            .answered(Size::exactly(attr_size(session.minor)))
    }

    pub fn readlink(node: u64) -> Request {
        Request::new(Opcode::Readlink, node).answered(Size::up_to(PAGE_SIZE - 1))
    }

    fn makes_node(self, session: &Session, group: Option<u32>) -> Request {
        self.group(session, group)
            .answered(Size::exactly(entry_size(session.minor)))
    }

    pub fn symlink(
        session: &Session,
        dir: u64,
        name: &[u8],
        target: &[u8],
        group: Option<u32>,
    ) -> Result<Request, Errno> {
        let request = Request::new(Opcode::Symlink, dir)
            .name(session, name)?
            .text(target)?;
        Ok(request.makes_node(session, group))
    }

    pub fn mknod(
        session: &Session,
        dir: u64,
        name: &[u8],
        node: MknodIn,
        group: Option<u32>,
    ) -> Result<Request, Errno> {
        let len = if session.minor < 12 {
            OLD_MAKE
        } else {
            MknodIn::SIZE
        };
        let request = Request::new(Opcode::Mknod, dir)
            .with_start(&node, len)
            .name(session, name)?;
        Ok(request.makes_node(session, group))
    }

    pub fn mkdir(
        session: &Session,
        dir: u64,
        name: &[u8],
        node: MkdirIn,
        group: Option<u32>,
    ) -> Result<Request, Errno> {
        let request = Request::new(Opcode::Mkdir, dir)
            .with(&node)
            .name(session, name)?;
        Ok(request.makes_node(session, group))
    }

    pub fn link(session: &Session, node: u64, dir: u64, name: &[u8]) -> Result<Request, Errno> {
        let request = Request::new(Opcode::Link, dir)
            .with(&LinkIn { oldnodeid: node })
            .name(session, name)?;
        Ok(request.makes_node(session, None))
    }

    /// Creates a file and opens it.
    pub fn create(
        session: &Session,
        dir: u64,
        name: &[u8],
        create: CreateIn,
        group: Option<u32>,
    ) -> Result<Request, Errno> {
        Request::make_open(Opcode::Create, session, dir, name, create, group)
    }

    /// Opens a file without a name, for which `name` is a stand-in.
    pub fn tmpfile(
        session: &Session,
        dir: u64,
        name: &[u8],
        create: CreateIn,
        group: Option<u32>,
    ) -> Result<Request, Errno> {
        Request::make_open(Opcode::Tmpfile, session, dir, name, create, group)
    }

    fn make_open(
        opcode: Opcode,
        session: &Session,
        dir: u64,
        name: &[u8],
        create: CreateIn,
        group: Option<u32>,
    ) -> Result<Request, Errno> {
        let len = if session.minor < 12 {
            OLD_MAKE
        } else {
            CreateIn::SIZE
        };
        let answer = Size::exactly(entry_size(session.minor) + OpenOut::SIZE);
        let request = Request::new(opcode, dir)
            .with_start(&create, len)
            .name(session, name)?;
        Ok(request.group(session, group).answered(answer))
    }

    pub fn unlink(session: &Session, dir: u64, name: &[u8]) -> Result<Request, Errno> {
        Request::new(Opcode::Unlink, dir).name(session, name)
    }

    pub fn rmdir(session: &Session, dir: u64, name: &[u8]) -> Result<Request, Errno> {
        Request::new(Opcode::Rmdir, dir).name(session, name)
    }

    /// Moves the name `from` of one directory to the name `to` of another.
    /// Only servers from 7.23 on know `flags`, those of `renameat2`.
    pub fn rename(
        session: &Session,
        from: (u64, &[u8]),
        to: (u64, &[u8]),
        flags: u32,
    ) -> Result<Request, Errno> {
        let request = if flags == 0 {
            Request::new(Opcode::Rename, from.0).with(&RenameIn { newdir: to.0 })
        } else if session.minor < 23 {
            return Err(Errno::EINVAL);
        } else {
            Request::new(Opcode::Rename2, from.0).with(&Rename2In {
                newdir: to.0,
                flags,
                padding: 0,
            })
        };
        request.name(session, from.1)?.name(session, to.1)
    }

    pub fn open(node: u64, dir: bool, open: OpenIn) -> Request {
        let opcode = if dir { Opcode::Opendir } else { Opcode::Open };
        Request::new(opcode, node)
            .with(&open)
            .answered(Size::exactly(OpenOut::SIZE))
    }

    pub fn release(node: u64, dir: bool, release: ReleaseIn) -> Request {
        let opcode = if dir {
            Opcode::Releasedir
        } else {
            Opcode::Release
        };
        Request::new(opcode, node).with(&release)
    }

    /// Sent for every descriptor that closes.
    pub fn flush(node: u64, handle: u64, lock_owner: u64) -> Request {
        Request::new(Opcode::Flush, node).with(&FlushIn {
            fh: handle,
            lock_owner,
            ..FlushIn::default()
        })
    }

    pub fn fsync(node: u64, dir: bool, handle: u64, data_only: bool) -> Request {
        let opcode = if dir { Opcode::Fsyncdir } else { Opcode::Fsync };
        Request::new(opcode, node).with(&FsyncIn {
            fh: handle,
            flags: if data_only { FSYNC_FDATASYNC } else { 0 },
            padding: 0,
        })
    }

    pub fn read(node: u64, read: ReadIn) -> Request {
        Request::new(Opcode::Read, node)
            .with(&read)
            .answered(Size::up_to(read.size as usize))
    }

    /// Lists a directory. With `plus`, every name comes with a lookup.
    pub fn read_dir(plus: bool, node: u64, read: ReadIn) -> Request {
        let opcode = if plus {
            Opcode::Readdirplus
        } else {
            Opcode::Readdir
        };
        Request::new(opcode, node)
            .with(&read)
            .answered(Size::up_to(read.size as usize))
    }

    /// Writes the `write.size` bytes that follow.
    pub fn write(session: &Session, node: u64, write: WriteIn) -> Request {
        let len = if session.minor < 9 {
            OLD_WRITE
        } else {
            WriteIn::SIZE
        };
        let mut request = Request::new(Opcode::Write, node)
            .with_start(&write, len)
            .answered(Size::exactly(WriteOut::SIZE));
        request.payload = write.size as usize;
        request
    }

    pub fn statfs(session: &Session, node: u64) -> Request {
        Request::new(Opcode::Statfs, node).answered(Size::exactly(statfs_size(session.minor)))
    }

    pub fn syncfs() -> Request {
        Request::new(Opcode::Syncfs, ROOT).with(&SyncfsIn::default())
    }

    /// Sets an extended attribute to the `set.size` bytes that follow.
    pub fn setxattr(
        session: &Session,
        node: u64,
        name: &[u8],
        set: SetxattrIn,
    ) -> Result<Request, Errno> {
        let len = if session.has(flags::SETXATTR_EXT) {
            SetxattrIn::SIZE
        } else {
            OLD_SETXATTR
        };
        let mut request = Request::new(Opcode::Setxattr, node)
            .with_start(&set, len)
            .text(name)?;
        request.payload = set.size as usize;
        Ok(request)
    }

    /// Asks for the value of an extended attribute, or without `room` for
    /// its size.
    pub fn getxattr(node: u64, name: &[u8], room: usize) -> Result<Request, Errno> {
        let request = Request::new(Opcode::Getxattr, node)
            .with(&xattr_room(room))
            .text(name)?;
        Ok(request.answered(xattr_answer(room)))
    }

    /// Asks for the names of the extended attributes, or without `room` for
    /// their size.
    pub fn listxattr(node: u64, room: usize) -> Request {
        Request::new(Opcode::Listxattr, node)
            .with(&xattr_room(room))
            .answered(xattr_answer(room))
    }

    pub fn removexattr(node: u64, name: &[u8]) -> Result<Request, Errno> {
        Request::new(Opcode::Removexattr, node).text(name)
    }

    pub fn access(node: u64, mask: u32) -> Request {
        Request::new(Opcode::Access, node).with(&AccessIn { mask, padding: 0 })
    }

    pub fn get_lock(node: u64, lock: LkIn) -> Request {
        Request::new(Opcode::Getlk, node)
            .with(&lock)
            .answered(Size::exactly(LkOut::SIZE))
    }

    pub fn set_lock(node: u64, lock: LkIn, waits: bool) -> Request {
        let opcode = if waits { Opcode::Setlkw } else { Opcode::Setlk };
        Request::new(opcode, node).with(&lock)
    }

    /// An `ioctl` whose number says how many bytes follow and how many come
    /// back.
    pub fn ioctl(node: u64, ioctl: IoctlIn) -> Request {
        let mut request = Request::new(Opcode::Ioctl, node)
            .with(&ioctl)
            .answered(Size {
                least: IoctlOut::SIZE,
                most: IoctlOut::SIZE + ioctl.out_size as usize,
            });
        request.payload = ioctl.in_size as usize;
        request
    }

    pub fn poll(node: u64, poll: PollIn) -> Request {
        Request::new(Opcode::Poll, node)
            .with(&poll)
            .answered(Size::exactly(PollOut::SIZE))
    }

    pub fn fallocate(node: u64, range: FallocateIn) -> Request {
        Request::new(Opcode::Fallocate, node).with(&range)
    }

    pub fn lseek(node: u64, seek: LseekIn) -> Request {
        Request::new(Opcode::Lseek, node)
            .with(&seek)
            .answered(Size::exactly(LseekOut::SIZE))
    }

    /// Copies between two files. Without `wide`, for servers that do not
    /// know that form, less than 4 GiB.
    pub fn copy(node: u64, mut copy: CopyIn, wide: bool) -> Request {
        let (opcode, size) = if wide {
            (Opcode::CopyFileRange64, CopyOut::SIZE)
        } else {
            let most = u64::from(u32::MAX) & !(PAGE_SIZE as u64 - 1);
            copy.len = copy.len.min(most);
            (Opcode::CopyFileRange, WriteOut::SIZE)
        };
        Request::new(opcode, node)
            .with(&copy)
            .answered(Size::exactly(size))
    }

    /// Hands over the `size` bytes that follow from the page cache, which
    /// the server asked for.
    pub fn retrieved(node: u64, offset: u64, size: u32) -> Request {
        let mut request = Request::new(Opcode::NotifyReply, node).with(&RetrieveIn {
            offset,
            size,
            ..RetrieveIn::default()
        });
        request.payload = size as usize;
        request
    }
}

fn xattr_room(room: usize) -> GetxattrIn {
    GetxattrIn {
        size: room as u32,
        padding: 0,
    }
}

fn xattr_answer(room: usize) -> Size {
    if room == 0 {
        Size::exactly(GetxattrOut::SIZE)
    } else {
        Size::up_to(room)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(minor: u32, flags: u64) -> Session {
        Session {
            minor,
            flags,
            ..Session::default()
        }
    }

    #[test]
    fn names_end_with_a_zero() {
        let new = session(45, 0);
        let lookup = Request::lookup(&new, 3, b"abc").unwrap();
        assert_eq!((lookup.node, &lookup.args[..]), (3, &b"abc\0"[..]));
        assert_eq!(lookup.answer, Size::exactly(128));
        assert_eq!(Request::lookup(&new, 3, b"a\0b"), Err(Errno::EINVAL));
        let long = [b'x'; 1025];
        assert_eq!(Request::lookup(&new, 3, &long), Err(Errno::ENAMETOOLONG));
        let moved = Request::rename(&new, (3, b"a"), (4, b"b"), 0).unwrap();
        assert_eq!(moved.args, [&4u64.to_ne_bytes()[..], b"a\0b\0"].concat());
    }

    #[test]
    fn old_servers_get_what_they_know() {
        let old = session(8, 0);
        assert_eq!(Request::lookup(&old, 1, b"a").unwrap().answer.most, 120);
        assert_eq!(Request::getattr(&old, 1, None).answer.most, 96);
        let write = WriteIn {
            size: 10,
            ..WriteIn::default()
        };
        let write = Request::write(&old, 1, write);
        assert_eq!((write.args.len(), write.len()), (24, 34));
        let made = Request::mknod(&old, 1, b"a", MknodIn::default(), None).unwrap();
        assert_eq!(made.args.len(), 10);
        let moved = Request::rename(&session(22, 0), (1, b"a"), (1, b"b"), 1);
        assert_eq!(moved, Err(Errno::EINVAL));
        assert_eq!(Request::statfs(&session(3, 0), 1).answer.most, 48);
    }

    #[test]
    fn extensions_follow_the_names() {
        let group = session(45, flags::CREATE_SUPP_GROUP);
        let made = Request::mkdir(&group, 1, b"a", MkdirIn::default(), Some(9)).unwrap();
        assert_eq!((made.args.len(), made.extensions), (8 + 2 + 16, 2));
        assert_eq!(made.args[made.args.len() - 4..], 9u32.to_ne_bytes());
        let none = Request::mkdir(&session(45, 0), 1, b"a", MkdirIn::default(), Some(9));
        assert_eq!(none.unwrap().extensions, 0);
    }

    #[test]
    fn copies_to_old_servers_are_shorter() {
        let copy = CopyIn {
            len: 1 << 40,
            ..CopyIn::default()
        };
        let old = Request::copy(1, copy, false);
        assert_eq!(CopyIn::read(&old.args).unwrap().len, 0xffff_f000);
        assert_eq!(old.answer, Size::exactly(8));
    }

    #[test]
    fn answers_have_bounds() {
        let list = Request::listxattr(1, 100);
        assert!(list.answer.allows(0) && list.answer.allows(100));
        assert!(!list.answer.allows(101));
        assert!(!Request::listxattr(1, 0).answer.allows(4));
    }
}
