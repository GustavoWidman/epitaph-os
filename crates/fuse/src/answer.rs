//! What the answers to requests say. The queue has checked their length
//! against what the request allows; everything in them is checked here.

use abi::Errno;

use crate::{
    dirents::{Entries, Link},
    proto::{
        self, AttrOut, CopyOut, EntryOut, Forget, GetxattrOut, IoctlOut, LkOut, LseekOut, Opcode,
        OpenOut, OutHeader, PollOut, StatfsOut, StatxOut, Wire, WriteOut, IOCTL_RETRY, OLD_ATTR,
        OLD_ENTRY, OLD_STATFS, ROOT,
    },
    request::Request,
};

type Result<T> = core::result::Result<T, Errno>;

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
/// The most bytes that the names or the value of extended attributes take.
pub const XATTR_MAX: usize = 65536;
const NANOS: u64 = 1_000_000_000;
/// The lowest error number that never leaves a kernel.
const FIRST_INTERNAL: i32 = 512;

const STATX_TYPE: u32 = 1;
const STATX_SIZE: u32 = 0x200;
pub const STATX_BASIC_STATS: u32 = 0x7ff;
pub const STATX_BTIME: u32 = 0x800;

/// Whether the bits of `mode` for the type of a file name one.
pub fn is_file_type(mode: u32) -> bool {
    matches!(mode >> 12 & 0xf, 1 | 2 | 4 | 6 | 8 | 10 | 12)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Time {
    pub sec: i64,
    /// Below a second.
    pub nsec: u32,
}

impl Time {
    fn new(sec: u64, nsec: u32) -> Time {
        Time {
            sec: sec as i64,
            nsec: nsec.min(NANOS as u32 - 1),
        }
    }
}

/// The attributes of a file, with a type that exists and a size that a
/// signed number holds. The ids are those of the server's user namespace.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attributes {
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blocks: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    pub major: u32,
    pub minor: u32,
    /// A power of two, or zero if the server names none.
    pub block_size: u32,
}

impl Attributes {
    fn new(attr: &proto::Attr) -> Result<Attributes> {
        if !is_file_type(attr.mode) || attr.size > i64::MAX as u64 {
            return Err(Errno::EIO);
        }
        Ok(Attributes {
            ino: attr.ino,
            mode: attr.mode & (S_IFMT | 0o7777),
            nlink: attr.nlink,
            uid: attr.uid,
            gid: attr.gid,
            size: attr.size,
            blocks: attr.blocks,
            atime: Time::new(attr.atime, attr.atime_nsec),
            mtime: Time::new(attr.mtime, attr.mtime_nsec),
            ctime: Time::new(attr.ctime, attr.ctime_nsec),
            major: attr.rdev >> 8 & 0xfff,
            minor: attr.rdev & 0xff | attr.rdev >> 12 & 0xfff00,
            block_size: match attr.blksize {
                0 => 0,
                size => 1 << size.ilog2(),
            },
        })
    }

    pub fn same_type(&self, mode: u32) -> bool {
        (self.mode ^ mode) & S_IFMT == 0
    }
}

/// A node that the server named, counted as one lookup of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub node: u64,
    pub generation: u64,
    /// How long the name leads there, in nanoseconds.
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub attr: Attributes,
}

/// What a lookup found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Nothing, which holds for as many nanoseconds.
    Nothing(u64),
    Node(Entry),
}

/// A file that the server has open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    pub handle: u64,
    /// Of [`proto::fopen`].
    pub flags: u32,
}

/// A time that something holds, in nanoseconds. One that does not fit
/// holds for ever.
pub(crate) fn duration(sec: u64, nsec: u32) -> u64 {
    let nsec = u64::from(nsec).min(NANOS - 1);
    sec.saturating_mul(NANOS).saturating_add(nsec)
}

/// The structure that `bytes` starts with, with zeros for what an older
/// server left out.
fn padded<T: Wire>(bytes: &[u8]) -> Result<T> {
    let mut whole = [0; 288];
    let len = bytes.len().min(T::SIZE);
    whole[..len].copy_from_slice(&bytes[..len]);
    T::read(&whole).ok_or(Errno::EIO)
}

fn exact<T: Wire>(bytes: &[u8]) -> Result<T> {
    T::read(bytes).ok_or(Errno::EIO)
}

pub(crate) fn entry_size(minor: u32) -> usize {
    if minor < 9 {
        OLD_ENTRY
    } else {
        EntryOut::SIZE
    }
}

pub(crate) fn attr_size(minor: u32) -> usize {
    if minor < 9 {
        OLD_ATTR
    } else {
        AttrOut::SIZE
    }
}

pub(crate) fn statfs_size(minor: u32) -> usize {
    if minor < 4 {
        OLD_STATFS
    } else {
        StatfsOut::SIZE
    }
}

impl Entry {
    pub(crate) fn new(out: &EntryOut) -> Result<Entry> {
        if out.nodeid == 0 || out.nodeid == ROOT {
            return Err(Errno::EIO);
        }
        Ok(Entry {
            node: out.nodeid,
            generation: out.generation,
            entry_valid: duration(out.entry_valid, out.entry_valid_nsec),
            attr_valid: duration(out.attr_valid, out.attr_valid_nsec),
            attr: Attributes::new(&out.attr)?,
        })
    }
}

/// The answer to `LOOKUP`.
pub fn found(bytes: &[u8]) -> Result<Found> {
    let out: EntryOut = padded(bytes)?;
    if out.nodeid == 0 {
        let valid = duration(out.entry_valid, out.entry_valid_nsec);
        return Ok(Found::Nothing(valid));
    }
    Entry::new(&out).map(Found::Node)
}

/// The answer to what makes a file of the type that `mode` has.
pub fn made(bytes: &[u8], mode: u32) -> Result<Entry> {
    let entry = Entry::new(&padded(bytes)?)?;
    if !entry.attr.same_type(mode) {
        return Err(Errno::EIO);
    }
    Ok(entry)
}

/// The answer to `CREATE` and `TMPFILE`.
pub fn created(bytes: &[u8], minor: u32) -> Result<(Entry, Opened)> {
    let (entry, open) = bytes
        .split_at_checked(entry_size(minor))
        .ok_or(Errno::EIO)?;
    Ok((made(entry, S_IFREG)?, opened(open)?))
}

/// The answer to `OPEN` and `OPENDIR`.
pub fn opened(bytes: &[u8]) -> Result<Opened> {
    let out: OpenOut = exact(bytes)?;
    Ok(Opened {
        handle: out.fh,
        flags: out.open_flags,
    })
}

/// The answer to `GETATTR` and `SETATTR` for a file of the type that `mode`
/// has, with the nanoseconds it holds.
pub fn attributes(bytes: &[u8], mode: u32) -> Result<(Attributes, u64)> {
    let out: AttrOut = padded(bytes)?;
    let attr = Attributes::new(&out.attr)?;
    if !attr.same_type(mode) {
        return Err(Errno::EIO);
    }
    Ok((attr, duration(out.valid, out.valid_nsec)))
}

/// The answer to `STATX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extended {
    /// Which fields the server filled in.
    pub mask: u32,
    pub attr: Attributes,
    pub birth: Option<Time>,
    pub valid: u64,
}

impl Extended {
    /// Whether the attributes are whole, so that they can be kept.
    pub fn is_whole(&self) -> bool {
        self.mask & STATX_BASIC_STATS == STATX_BASIC_STATS
    }
}

/// The answer to `STATX` for a file of the type that `mode` has.
pub fn extended(bytes: &[u8], mode: u32) -> Result<Extended> {
    let out: StatxOut = exact(bytes)?;
    let stat = &out.stat;
    let time = |time: &proto::SxTime| Time::new(time.sec as u64, time.nsec);
    let typed = stat.mask & STATX_TYPE != 0;
    let kind = if typed { u32::from(stat.mode) } else { mode } & S_IFMT;
    let sized = stat.mask & STATX_SIZE != 0;
    let mut attr = Attributes::new(&proto::Attr {
        ino: stat.ino,
        size: if sized { stat.size } else { 0 },
        blocks: stat.blocks,
        mode: kind | u32::from(stat.mode) & 0o7777,
        nlink: stat.nlink,
        uid: stat.uid,
        gid: stat.gid,
        blksize: stat.blksize,
        ..proto::Attr::default()
    })?;
    if !attr.same_type(mode) {
        return Err(Errno::EIO);
    }
    attr.atime = time(&stat.atime);
    attr.mtime = time(&stat.mtime);
    attr.ctime = time(&stat.ctime);
    attr.major = stat.rdev_major & 0xfff;
    attr.minor = stat.rdev_minor & 0xfffff;
    Ok(Extended {
        mask: stat.mask & (STATX_BASIC_STATS | STATX_BTIME),
        attr,
        birth: (stat.mask & STATX_BTIME != 0).then(|| time(&stat.btime)),
        valid: duration(out.valid, out.valid_nsec),
    })
}

/// The answer to `WRITE` and `COPY_FILE_RANGE` of `count` bytes: how many
/// the server took.
pub fn written(bytes: &[u8], count: usize) -> Result<usize> {
    let out: WriteOut = exact(bytes)?;
    at_most(u64::from(out.size), count)
}

/// The answer to `COPY_FILE_RANGE_64` of `count` bytes.
pub fn copied(bytes: &[u8], count: usize) -> Result<usize> {
    let out: CopyOut = exact(bytes)?;
    at_most(out.copied, count)
}

fn at_most(size: u64, count: usize) -> Result<usize> {
    match usize::try_from(size) {
        Ok(size) if size <= count => Ok(size),
        _ => Err(Errno::EIO),
    }
}

/// The answer to `LSEEK`.
pub fn offset(bytes: &[u8]) -> Result<u64> {
    let out: LseekOut = exact(bytes)?;
    if out.offset > i64::MAX as u64 {
        return Err(Errno::EINVAL);
    }
    Ok(out.offset)
}

pub fn statfs(bytes: &[u8]) -> Result<StatfsOut> {
    padded(bytes)
}

/// The answer to a request for the size of an extended attribute, or of the
/// names of all.
pub fn xattr_size(bytes: &[u8]) -> Result<usize> {
    let out: GetxattrOut = exact(bytes)?;
    Ok((out.size as usize).min(XATTR_MAX))
}

/// The names of extended attributes: each of at least a byte, and with a
/// zero after it.
pub fn xattr_names(bytes: &[u8]) -> Result<&[u8]> {
    let ends = bytes.last().is_none_or(|&last| last == 0);
    let empty = bytes.first() == Some(&0) || bytes.windows(2).any(|pair| pair == [0, 0]);
    if !ends || empty {
        return Err(Errno::EIO);
    }
    Ok(bytes)
}

/// The answer to `READLINK`, up to its first zero.
pub fn target(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&byte| byte == 0);
    &bytes[..end.unwrap_or(bytes.len())]
}

/// A lock that is in the way of another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub exclusive: bool,
    pub start: u64,
    /// The last byte, `i64::MAX` for all of the file.
    pub end: u64,
    /// The process that has it, in the PID namespace of the mount.
    pub pid: u32,
}

/// The answer to `GETLK`: the lock in the way, if there is one.
pub fn lock(bytes: &[u8]) -> Result<Option<Lock>> {
    const F_RDLCK: u32 = 0;
    const F_WRLCK: u32 = 1;
    const F_UNLCK: u32 = 2;
    let LkOut { lock } = exact(bytes)?;
    match lock.kind {
        F_UNLCK => Ok(None),
        F_RDLCK | F_WRLCK if lock.start <= lock.end && lock.end <= i64::MAX as u64 => {
            Ok(Some(Lock {
                exclusive: lock.kind == F_WRLCK,
                start: lock.start,
                end: lock.end,
                pid: lock.pid,
            }))
        }
        _ => Err(Errno::EIO),
    }
}

/// The answer to `IOCTL` with room for `room` bytes: what the call returns,
/// and the data that goes to the caller before.
pub fn ioctl(bytes: &[u8], room: usize) -> Result<(Result<u32>, &[u8])> {
    let out: IoctlOut = exact(bytes)?;
    let data = &bytes[IoctlOut::SIZE..];
    // Only a server that may read all of the caller's memory can ask for
    // another round, and there is none.
    if out.flags & IOCTL_RETRY != 0 || data.len() > room {
        return Err(Errno::EIO);
    }
    let result = u32::try_from(out.result).map_err(|_| errno(out.result));
    Ok((result, data))
}

/// The answer to `POLL`: the events that are there.
pub fn events(bytes: &[u8]) -> Result<u32> {
    let out: PollOut = exact(bytes)?;
    Ok(out.revents)
}

/// The error with the number `-raw`.
fn errno(raw: i32) -> Errno {
    u16::try_from(raw.unsigned_abs())
        .ok()
        .and_then(Errno::from_raw)
        .unwrap_or(Errno::EIO)
}

impl OutHeader {
    /// Whether this starts a notification, whose code is the error.
    pub fn is_notification(&self) -> bool {
        self.unique == 0
    }

    /// What the server says became of the request.
    pub fn outcome(&self) -> Result<Result<()>> {
        match self.error {
            0 => Ok(Ok(())),
            error if error > 0 || error <= -FIRST_INTERNAL => Err(Errno::EINVAL),
            error => Ok(Err(errno(error))),
        }
    }
}

/// Tells what the server counts as held by the kernel because it answered
/// `request` with `bytes`, which nobody waits for any more. Hands each lookup
/// of a node to `give_back`, as there can be very many, and returns what it
/// opened: the node, the handle and whether it is a directory.
pub fn leftovers(
    request: &Request,
    bytes: &[u8],
    mut give_back: impl FnMut(Forget),
) -> Option<(u64, u64, bool)> {
    let mut opened = None;
    let mut forget = |node: u64| {
        if node != 0 && node != ROOT {
            give_back(Forget {
                nodeid: node,
                nlookup: 1,
            });
        }
    };
    let open = |bytes: &[u8]| OpenOut::read(bytes).map(|open| open.fh);
    match request.opcode {
        Opcode::Lookup | Opcode::Mknod | Opcode::Mkdir | Opcode::Symlink | Opcode::Link => {
            if let Ok(out) = padded::<EntryOut>(bytes) {
                forget(out.nodeid);
            }
        }
        Opcode::Create | Opcode::Tmpfile => {
            // The structure of an old server is the shorter one, so what is
            // left of the answer's size tells where the second one starts.
            let size = request.answer.most.saturating_sub(OpenOut::SIZE);
            if let Some((entry, rest)) = bytes.split_at_checked(size) {
                if let Ok(out) = padded::<EntryOut>(entry) {
                    forget(out.nodeid);
                    opened = open(rest).map(|handle| (out.nodeid, handle, false));
                }
            }
        }
        Opcode::Open | Opcode::Opendir => {
            let dir = request.opcode == Opcode::Opendir;
            opened = open(bytes).map(|handle| (request.node, handle, dir));
        }
        Opcode::Readdirplus => {
            for entry in Entries::new(bytes, true).map_while(Result::ok) {
                match entry.link {
                    Link::None => {}
                    Link::Node(entry) => forget(entry.node),
                    Link::Bad(node) => forget(node),
                }
            }
        }
        _ => {}
    }
    opened
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;
    use crate::{
        init::Session,
        noise::Noise,
        proto::{Attr, FileLock, OpenIn},
    };

    fn file() -> Attr {
        Attr {
            ino: 7,
            mode: 0o100644,
            nlink: 1,
            ..Attr::default()
        }
    }

    fn entry(nodeid: u64, attr: Attr) -> Vec<u8> {
        EntryOut {
            nodeid,
            entry_valid: 1,
            attr_valid_nsec: 5,
            attr,
            ..EntryOut::default()
        }
        .to_bytes()
    }

    #[test]
    fn lookups() {
        let Ok(Found::Node(there)) = found(&entry(9, file())) else {
            panic!("not found");
        };
        assert_eq!((there.node, there.attr.ino), (9, 7));
        assert_eq!((there.entry_valid, there.attr_valid), (NANOS, 5));
        let absent = found(&entry(0, Attr::default()));
        assert_eq!(absent, Ok(Found::Nothing(NANOS)));
        assert_eq!(found(&entry(ROOT, file())), Err(Errno::EIO));
    }

    #[test]
    fn attributes_that_no_file_has() {
        for mode in [0, 0o644, 0o30000, 0o170000] {
            let attr = Attr { mode, ..file() };
            assert_eq!(found(&entry(9, attr)), Err(Errno::EIO), "{mode:o}");
        }
        let huge = Attr {
            size: 1 << 63,
            ..file()
        };
        assert_eq!(found(&entry(9, huge)), Err(Errno::EIO));
        assert_eq!(made(&entry(9, file()), 0o40000), Err(Errno::EIO));

        let odd = Attr {
            atime: u64::MAX,
            atime_nsec: u32::MAX,
            blksize: 5000,
            rdev: 0x1230_0145,
            ..file()
        };
        let attr = made(&entry(9, odd), S_IFREG).unwrap().attr;
        let atime = Time {
            sec: -1,
            nsec: 999_999_999,
        };
        assert_eq!((attr.atime, attr.block_size), (atime, 4096));
        assert_eq!((attr.major, attr.minor), (1, 0x12345));
    }

    #[test]
    fn timeouts_saturate() {
        assert_eq!(duration(u64::MAX, u32::MAX), u64::MAX);
        assert_eq!(duration(0, u32::MAX), NANOS - 1);
    }

    #[test]
    fn the_shorter_structures_of_old_servers() {
        let open = OpenOut {
            fh: 3,
            ..OpenOut::default()
        }
        .to_bytes();
        let bytes = entry(9, file());
        let old = [&bytes[..OLD_ENTRY], &open].concat();
        assert_eq!(created(&old, 8).unwrap().1.handle, 3);
        let new = [&bytes[..], &open].concat();
        assert_eq!(created(&new, 9).unwrap().1.handle, 3);
        assert_eq!(created(&bytes, 9), Err(Errno::EIO));
    }

    #[test]
    fn counts_that_grow_fail() {
        let out = |size| WriteOut { size, padding: 0 }.to_bytes();
        assert_eq!(written(&out(10), 10), Ok(10));
        assert_eq!(written(&out(11), 10), Err(Errno::EIO));
        let out = |copied| CopyOut { copied }.to_bytes();
        assert_eq!(copied(&out(u64::MAX), 10), Err(Errno::EIO));
        let out = |offset| LseekOut { offset }.to_bytes();
        assert_eq!(offset(&out(1 << 63)), Err(Errno::EINVAL));
    }

    #[test]
    fn names_of_attributes() {
        assert_eq!(xattr_names(b""), Ok(&b""[..]));
        assert_eq!(xattr_names(b"user.a\0b\0"), Ok(&b"user.a\0b\0"[..]));
        for bad in [&b"a"[..], b"\0", b"a\0\0", b"\0a\0", b"a\0b"] {
            assert_eq!(xattr_names(bad), Err(Errno::EIO), "{bad:?}");
        }
        assert_eq!(target(b"a/b\0c"), b"a/b");
        assert_eq!(target(b""), b"");
    }

    #[test]
    fn locks() {
        let out = |kind, start, end| {
            let lock = FileLock {
                start,
                end,
                kind,
                pid: 4,
            };
            lock.to_bytes()
        };
        assert_eq!(lock(&out(2, 9, 1)), Ok(None));
        assert!(
            lock(&out(1, 0, i64::MAX as u64))
                .unwrap()
                .unwrap()
                .exclusive
        );
        for bad in [out(0, 2, 1), out(0, 0, 1 << 63), out(3, 0, 1)] {
            assert_eq!(lock(&bad), Err(Errno::EIO));
        }
    }

    #[test]
    fn ioctls() {
        let out = |result, flags| {
            let mut bytes = IoctlOut {
                result,
                flags,
                ..IoctlOut::default()
            }
            .to_bytes();
            bytes.extend_from_slice(b"data");
            bytes
        };
        assert_eq!(ioctl(&out(5, 0), 4), Ok((Ok(5), &b"data"[..])));
        assert_eq!(ioctl(&out(-25, 0), 4).unwrap().0, Err(Errno::ENOTTY));
        assert_eq!(ioctl(&out(i32::MIN, 0), 4).unwrap().0, Err(Errno::EIO));
        assert_eq!(ioctl(&out(0, 0), 3), Err(Errno::EIO));
        assert_eq!(ioctl(&out(0, IOCTL_RETRY), 4), Err(Errno::EIO));
    }

    #[test]
    fn errors() {
        let header = |error| OutHeader {
            error,
            ..OutHeader::default()
        };
        assert_eq!(header(0).outcome(), Ok(Ok(())));
        assert_eq!(header(-2).outcome(), Ok(Err(Errno::ENOENT)));
        assert_eq!(header(-511).outcome(), Ok(Err(Errno::EIO)));
        for bad in [1, -512, i32::MIN, i32::MAX] {
            assert_eq!(header(bad).outcome(), Err(Errno::EINVAL), "{bad}");
        }
    }

    #[test]
    fn what_an_orphan_leaves() {
        let leftovers = |request: &Request, bytes: &[u8]| {
            let mut forgets = Vec::new();
            let opened = leftovers(request, bytes, |forget| forgets.push(forget));
            (forgets, opened)
        };
        let once = |nodeid| Forget { nodeid, nlookup: 1 };
        let session = Session::default();
        let lookup = Request::lookup(&session, 1, b"a").unwrap();
        let left = leftovers(&lookup, &entry(9, file()));
        assert_eq!(left, (vec![once(9)], None));
        assert_eq!(leftovers(&lookup, &entry(0, file())), (vec![], None));

        let open = OpenOut {
            fh: 3,
            ..OpenOut::default()
        }
        .to_bytes();
        let opendir = Request::open(5, true, OpenIn::default());
        assert_eq!(leftovers(&opendir, &open), (vec![], Some((5, 3, true))));

        let create = Request::create(&session, 1, b"a", Default::default(), None).unwrap();
        let both = [entry(9, file()), open].concat();
        let left = leftovers(&create, &both);
        assert_eq!(left, (vec![once(9)], Some((9, 3, false))));
        assert_eq!(leftovers(&create, &both[..100]), (vec![], None));
    }

    #[test]
    fn noise_never_panics() {
        let mut noise = Noise::new(3);
        let session = Session::default();
        let requests = [
            Request::lookup(&session, 1, b"a").unwrap(),
            Request::create(&session, 1, b"a", Default::default(), None).unwrap(),
            Request::open(1, false, OpenIn::default()),
            Request::read_dir(true, 1, Default::default()),
        ];
        let open = OpenOut::default().to_bytes();
        let list = proto::Dirent {
            namelen: 4,
            ..Default::default()
        };
        let good = [
            [entry(9, file()), open].concat(),
            [&entry(9, file())[..], &list.to_bytes(), b"name\0\0\0\0"].concat(),
        ];
        for round in 0..300_000 {
            let bytes = match round % 3 {
                0 => noise.bytes(400),
                kind => noise.damage(&good[kind - 1]),
            };
            let count = noise.below(1 << 20);
            if let Ok(Found::Node(entry)) = found(&bytes) {
                assert!(entry.node > ROOT && is_file_type(entry.attr.mode));
                assert!(entry.attr.size <= i64::MAX as u64);
            }
            let _ = made(&bytes, S_IFREG);
            let _ = created(&bytes, count as u32 % 20);
            let _ = opened(&bytes);
            let _ = attributes(&bytes, S_IFREG);
            let _ = extended(&bytes, S_IFREG);
            if let Ok(size) = written(&bytes, count) {
                assert!(size <= count);
            }
            let _ = copied(&bytes, count);
            let _ = offset(&bytes);
            let _ = statfs(&bytes);
            let _ = xattr_size(&bytes);
            let _ = xattr_names(&bytes);
            let _ = target(&bytes);
            let _ = lock(&bytes);
            let _ = ioctl(&bytes, count);
            let _ = events(&bytes);
            if let Some(header) = OutHeader::read(&bytes) {
                let _ = header.outcome();
            }
            for request in &requests {
                let _ = leftovers(request, &bytes, |_| {});
            }
        }
    }
}
