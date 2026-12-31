//! Attributes of files and of filesystems (RFC 8881, section 5). A list of
//! them is a bitmap that says which it has, and their values in the order of
//! the bits, without anything between them.

use crate::{
    handle::Handle,
    status::Status,
    xdr::{padding, Reader, View, Writer, UNIT},
    Error, Result,
};

/// Words of a bitmap that have a bit with a meaning here.
const WORDS: usize = 3;
/// Most words of a bitmap from a server. The attributes that exist take three.
const MOST_WORDS: usize = 16;
/// The longest name of an owner that is read.
const MOST_OWNER: usize = 1024;

/// The number of an attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribute(pub u32);

macro_rules! attributes {
    ($($name:ident = $number:literal,)*) => {
        impl Attribute {
            $(pub const $name: Attribute = Attribute($number);)*
        }
    };
}

attributes! {
    SUPPORTED = 0,
    TYPE = 1,
    FH_EXPIRE_TYPE = 2,
    CHANGE = 3,
    SIZE = 4,
    LINK_SUPPORT = 5,
    SYMLINK_SUPPORT = 6,
    NAMED_ATTR = 7,
    FSID = 8,
    UNIQUE_HANDLES = 9,
    LEASE_TIME = 10,
    RDATTR_ERROR = 11,
    ACL = 12,
    ACL_SUPPORT = 13,
    CASE_INSENSITIVE = 16,
    CASE_PRESERVING = 17,
    FILEHANDLE = 19,
    FILEID = 20,
    FILES_AVAIL = 21,
    FILES_FREE = 22,
    FILES_TOTAL = 23,
    MAX_FILE_SIZE = 27,
    MAX_LINK = 28,
    MAX_NAME = 29,
    MAX_READ = 30,
    MAX_WRITE = 31,
    MODE = 33,
    NUM_LINKS = 35,
    OWNER = 36,
    OWNER_GROUP = 37,
    RAWDEV = 41,
    SPACE_AVAIL = 42,
    SPACE_FREE = 43,
    SPACE_TOTAL = 44,
    SPACE_USED = 45,
    TIME_ACCESS = 47,
    TIME_ACCESS_SET = 48,
    TIME_CREATE = 50,
    TIME_DELTA = 51,
    TIME_METADATA = 52,
    TIME_MODIFY = 53,
    TIME_MODIFY_SET = 54,
    MOUNTED_ON_FILEID = 55,
    SUPPATTR_EXCLCREAT = 75,
    CLONE_BLKSIZE = 77,
    CHANGE_ATTR_TYPE = 79,
    // RFC 8275.
    MODE_UMASK = 81,
    // RFC 8276.
    XATTR_SUPPORT = 82,
}

/// A set of attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bitmap([u32; WORDS]);

impl Bitmap {
    pub const fn of(attributes: &[Attribute]) -> Bitmap {
        let mut map = Bitmap([0; WORDS]);
        let mut at = 0;
        while at < attributes.len() {
            map = map.with(attributes[at]);
            at += 1;
        }
        map
    }

    pub const fn with(mut self, attribute: Attribute) -> Bitmap {
        self.0[attribute.0 as usize / 32] |= 1 << (attribute.0 % 32);
        self
    }

    pub fn has(&self, attribute: Attribute) -> bool {
        let word = self.0.get(attribute.0 as usize / 32);
        word.is_some_and(|word| word & 1 << (attribute.0 % 32) != 0)
    }

    pub fn is_empty(&self) -> bool {
        self.0 == [0; WORDS]
    }

    /// The words that it goes over the wire as.
    pub const fn words(self) -> [u32; WORDS] {
        self.0
    }

    pub const fn of_words(words: [u32; WORDS]) -> Bitmap {
        Bitmap(words)
    }

    /// Those that are in both.
    pub fn and(mut self, other: Bitmap) -> Bitmap {
        for (word, other) in self.0.iter_mut().zip(other.0) {
            *word &= other;
        }
        self
    }

    /// Those that are in this and not in `other`.
    pub fn without(mut self, other: Bitmap) -> Bitmap {
        for (word, other) in self.0.iter_mut().zip(other.0) {
            *word &= !other;
        }
        self
    }

    pub fn iter(self) -> impl Iterator<Item = Attribute> {
        let all = (0..WORDS as u32 * 32).map(Attribute);
        all.filter(move |&attribute| self.has(attribute))
    }

    /// Takes the first one out.
    fn pop(&mut self) -> Option<Attribute> {
        let at = self.0.iter().position(|&word| word != 0)?;
        let bit = self.0[at].trailing_zeros();
        self.0[at] &= self.0[at] - 1;
        Some(Attribute(at as u32 * 32 + bit))
    }

    /// Without the words at the end that say nothing.
    pub fn write(&self, writer: &mut Writer) {
        let count = self.0.iter().rposition(|&word| word != 0);
        let words = &self.0[..count.map_or(0, |last| last + 1)];
        writer.length(words.len());
        words.iter().for_each(|&word| writer.u32(word));
    }

    /// The bitmap, and whether it has bits that mean nothing here.
    pub fn read_all(reader: &mut Reader<'_>) -> Result<(Bitmap, bool)> {
        let count = reader.count(4)?;
        if count > MOST_WORDS {
            return Err(Error::Garbled);
        }
        let (mut map, mut has_more) = (Bitmap::default(), false);
        for at in 0..count {
            let word = reader.u32()?;
            match map.0.get_mut(at) {
                Some(place) => *place = word,
                None => has_more |= word != 0,
            }
        }
        Ok((map, has_more))
    }

    /// Leaves out the bits that mean nothing here.
    pub fn read(reader: &mut Reader<'_>) -> Result<Bitmap> {
        Bitmap::read_all(reader).map(|(map, _)| map)
    }
}

/// What kind of file it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Regular = 1,
    Directory = 2,
    BlockDevice = 3,
    CharacterDevice = 4,
    Link = 5,
    Socket = 6,
    Fifo = 7,
    /// The directory of the named attributes of a file, and one of those.
    AttributeDirectory = 8,
    NamedAttribute = 9,
}

impl Kind {
    /// The one with this number (`nfs_ftype4`).
    pub const fn with_number(number: u32) -> Option<Kind> {
        Some(match number {
            1 => Kind::Regular,
            2 => Kind::Directory,
            3 => Kind::BlockDevice,
            4 => Kind::CharacterDevice,
            5 => Kind::Link,
            6 => Kind::Socket,
            7 => Kind::Fifo,
            8 => Kind::AttributeDirectory,
            9 => Kind::NamedAttribute,
            _ => return None,
        })
    }

    fn read(reader: &mut Reader<'_>) -> Result<Kind> {
        Kind::with_number(reader.u32()?).ok_or(Error::Garbled)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    pub seconds: i64,
    /// Less than a second.
    pub nanoseconds: u32,
}

impl Time {
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Time> {
        let time = Time {
            seconds: reader.i64()?,
            nanoseconds: reader.u32()?,
        };
        match time.nanoseconds < 1_000_000_000 {
            true => Ok(time),
            false => Err(Error::Garbled),
        }
    }

    fn write(&self, writer: &mut Writer) {
        writer.i64(self.seconds);
        writer.u32(self.nanoseconds);
    }
}

/// A user or a group. With `sec=sys` both sides write the number as a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Number(u32),
    /// A name that is no number.
    Named,
}

impl Owner {
    fn write(self, writer: &mut Writer) {
        match self {
            Owner::Number(number) => write_number(writer, number),
            Owner::Named => writer.opaque(b"nobody"),
        }
    }

    fn read(reader: &mut Reader<'_>) -> Result<Owner> {
        let name = reader.opaque(MOST_OWNER)?;
        Ok(number(name).map_or(Owner::Named, Owner::Number))
    }
}

/// The number that `name` is in decimal digits, without zeros in front.
fn number(name: View<'_>) -> Option<u32> {
    let mut value = None;
    for &byte in name.slices().flatten() {
        let digit = char::from(byte).to_digit(10)?;
        value = match value {
            None => Some(digit),
            Some(0) => return None,
            Some(value) => Some(u32::checked_mul(value, 10)?.checked_add(digit)?),
        };
    }
    value
}

/// Writes `number` as a name.
fn write_number(writer: &mut Writer, number: u32) {
    let mut digits = [0; 10];
    let mut at = digits.len();
    let mut left = number;
    loop {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            return writer.opaque(&digits[at..]);
        }
    }
}

/// What tells one filesystem of a server from its others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fsid {
    pub major: u64,
    pub minor: u64,
}

/// One attribute with its value. It is small, as the stack has several of them
/// at once while a list is read.
#[derive(Clone, Copy, Debug)]
enum Value<'a> {
    Map(Bitmap),
    Kind(Kind),
    Short(u32),
    Long(u64),
    Flag(bool),
    Fsid(Fsid),
    /// The bytes of a [`Handle`], which is large.
    Handle(View<'a>),
    /// One that is to be written.
    OwnHandle(&'a Handle),
    Owner(Owner),
    Device(u32, u32),
    Time(Time),
}

impl<'a> Value<'a> {
    fn read(attribute: Attribute, reader: &mut Reader<'a>) -> Result<Value<'a>> {
        Ok(match attribute {
            Attribute::SUPPORTED | Attribute::SUPPATTR_EXCLCREAT => {
                Value::Map(Bitmap::read(reader)?)
            }
            Attribute::TYPE => Value::Kind(Kind::read(reader)?),
            Attribute::FH_EXPIRE_TYPE
            | Attribute::LEASE_TIME
            | Attribute::RDATTR_ERROR
            | Attribute::ACL_SUPPORT
            | Attribute::MAX_LINK
            | Attribute::MAX_NAME
            | Attribute::MODE
            | Attribute::NUM_LINKS
            | Attribute::CLONE_BLKSIZE
            | Attribute::CHANGE_ATTR_TYPE => Value::Short(reader.u32()?),
            Attribute::CHANGE
            | Attribute::SIZE
            | Attribute::FILEID
            | Attribute::FILES_AVAIL
            | Attribute::FILES_FREE
            | Attribute::FILES_TOTAL
            | Attribute::MAX_FILE_SIZE
            | Attribute::MAX_READ
            | Attribute::MAX_WRITE
            | Attribute::SPACE_AVAIL
            | Attribute::SPACE_FREE
            | Attribute::SPACE_TOTAL
            | Attribute::SPACE_USED
            | Attribute::MOUNTED_ON_FILEID => Value::Long(reader.u64()?),
            Attribute::LINK_SUPPORT
            | Attribute::SYMLINK_SUPPORT
            | Attribute::NAMED_ATTR
            | Attribute::UNIQUE_HANDLES
            | Attribute::CASE_INSENSITIVE
            | Attribute::CASE_PRESERVING
            | Attribute::XATTR_SUPPORT => Value::Flag(reader.bool()?),
            Attribute::FSID => Value::Fsid(Fsid {
                major: reader.u64()?,
                minor: reader.u64()?,
            }),
            Attribute::FILEHANDLE => Value::Handle(Handle::view(reader)?),
            Attribute::OWNER | Attribute::OWNER_GROUP => Value::Owner(Owner::read(reader)?),
            Attribute::RAWDEV => Value::Device(reader.u32()?, reader.u32()?),
            Attribute::TIME_ACCESS
            | Attribute::TIME_CREATE
            | Attribute::TIME_DELTA
            | Attribute::TIME_METADATA
            | Attribute::TIME_MODIFY => Value::Time(Time::read(reader)?),
            // Nobody asked for it, and there is no way to pass over it.
            _ => return Err(Error::Garbled),
        })
    }
}

impl Value<'_> {
    fn write(&self, writer: &mut Writer) {
        match self {
            Value::Map(map) => map.write(writer),
            Value::Kind(kind) => writer.u32(*kind as u32),
            Value::Short(value) => writer.u32(*value),
            Value::Long(value) => writer.u64(*value),
            Value::Flag(value) => writer.bool(*value),
            Value::Fsid(fsid) => {
                writer.u64(fsid.major);
                writer.u64(fsid.minor);
            }
            Value::Handle(bytes) => {
                writer.length(bytes.len());
                bytes.slices().for_each(|slice| writer.raw(slice));
                writer.raw(&[0; UNIT][..padding(bytes.len())]);
            }
            Value::OwnHandle(handle) => handle.write(writer),
            Value::Owner(owner) => owner.write(writer),
            Value::Device(major, minor) => {
                writer.u32(*major);
                writer.u32(*minor);
            }
            Value::Time(time) => time.write(writer),
        }
    }
}

/// Writes those of `wanted` that `file` or `filesystem` has.
pub fn write_list(writer: &mut Writer, wanted: Bitmap, file: &Attributes, filesystem: &Filesystem) {
    let mut had = Bitmap::default();
    for attribute in wanted.iter() {
        let value = file.value(attribute).or(filesystem.value(attribute));
        if value.is_some() {
            had = had.with(attribute);
        }
    }
    had.write(writer);
    let len = writer.later();
    let start = writer.len();
    for attribute in had.iter() {
        if let Some(value) = file.value(attribute).or(filesystem.value(attribute)) {
            value.write(writer);
        }
    }
    let bytes = writer.len() - start;
    writer.fill(len, bytes as u32);
}

/// Reads a list of attributes, and hands each to `take`. Returns which it had.
fn read_list(
    reader: &mut Reader<'_>,
    mut take: impl FnMut(Attribute, Value<'_>),
) -> Result<Bitmap> {
    let (map, has_more) = Bitmap::read_all(reader)?;
    if has_more {
        return Err(Error::Garbled);
    }
    let mut values = Reader::from(reader.opaque(usize::MAX)?);
    let mut left = map;
    while let Some(attribute) = left.pop() {
        take(attribute, Value::read(attribute, &mut values)?);
    }
    values.finish()?;
    Ok(map)
}

/// What a server says of a file. Only what [`has`](Self::has) says it has
/// means something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attributes {
    pub has: Bitmap,
    pub kind: Kind,
    pub change: u64,
    pub size: u64,
    pub fsid: Fsid,
    /// Why the others of an entry in a directory are missing.
    pub error: u32,
    pub handle: Handle,
    pub fileid: u64,
    pub mode: u32,
    pub links: u32,
    pub owner: Owner,
    pub group: Owner,
    /// Major and minor number of a device.
    pub device: (u32, u32),
    pub space_used: u64,
    pub accessed: Time,
    pub created: Time,
    pub changed: Time,
    pub modified: Time,
    /// The number of the directory that this filesystem is mounted on.
    pub mounted_on: u64,
}

impl Attributes {
    /// All that a file can have.
    pub const ALL: Bitmap = Bitmap::of(&[
        Attribute::TYPE,
        Attribute::CHANGE,
        Attribute::SIZE,
        Attribute::FSID,
        Attribute::FILEID,
        Attribute::MODE,
        Attribute::NUM_LINKS,
        Attribute::OWNER,
        Attribute::OWNER_GROUP,
        Attribute::RAWDEV,
        Attribute::SPACE_USED,
        Attribute::TIME_ACCESS,
        Attribute::TIME_CREATE,
        Attribute::TIME_METADATA,
        Attribute::TIME_MODIFY,
        Attribute::MOUNTED_ON_FILEID,
    ]);

    /// Those of a file of which nothing is known.
    pub const NONE: Attributes = Attributes {
        has: Bitmap([0; WORDS]),
        kind: Kind::Regular,
        change: 0,
        size: 0,
        fsid: Fsid { major: 0, minor: 0 },
        error: 0,
        handle: Handle::NONE,
        fileid: 0,
        mode: 0,
        links: 0,
        owner: Owner::Named,
        group: Owner::Named,
        device: (0, 0),
        space_used: 0,
        accessed: Time {
            seconds: 0,
            nanoseconds: 0,
        },
        created: Time {
            seconds: 0,
            nanoseconds: 0,
        },
        changed: Time {
            seconds: 0,
            nanoseconds: 0,
        },
        modified: Time {
            seconds: 0,
            nanoseconds: 0,
        },
        mounted_on: 0,
    };

    pub fn read(reader: &mut Reader<'_>) -> Result<Attributes> {
        let mut out = Attributes::NONE;
        out.has = read_list(reader, |attribute, value| match (attribute, value) {
            (_, Value::Kind(kind)) => out.kind = kind,
            (_, Value::Fsid(fsid)) => out.fsid = fsid,
            (_, Value::Handle(handle)) => out.handle.fill(handle),
            (_, Value::Device(major, minor)) => out.device = (major, minor),
            (Attribute::CHANGE, Value::Long(change)) => out.change = change,
            (Attribute::SIZE, Value::Long(size)) => out.size = size,
            (Attribute::FILEID, Value::Long(fileid)) => out.fileid = fileid,
            (Attribute::SPACE_USED, Value::Long(used)) => out.space_used = used,
            (Attribute::MOUNTED_ON_FILEID, Value::Long(fileid)) => out.mounted_on = fileid,
            (Attribute::RDATTR_ERROR, Value::Short(error)) => out.error = error,
            (Attribute::MODE, Value::Short(mode)) => out.mode = mode & 0o7777,
            (Attribute::NUM_LINKS, Value::Short(links)) => out.links = links,
            (Attribute::OWNER, Value::Owner(owner)) => out.owner = owner,
            (Attribute::OWNER_GROUP, Value::Owner(group)) => out.group = group,
            (Attribute::TIME_ACCESS, Value::Time(time)) => out.accessed = time,
            (Attribute::TIME_CREATE, Value::Time(time)) => out.created = time,
            (Attribute::TIME_METADATA, Value::Time(time)) => out.changed = time,
            (Attribute::TIME_MODIFY, Value::Time(time)) => out.modified = time,
            _ => {}
        })?;
        Ok(out)
    }

    fn value(&self, attribute: Attribute) -> Option<Value<'_>> {
        let value = match attribute {
            Attribute::TYPE => Value::Kind(self.kind),
            Attribute::CHANGE => Value::Long(self.change),
            Attribute::SIZE => Value::Long(self.size),
            Attribute::FSID => Value::Fsid(self.fsid),
            Attribute::RDATTR_ERROR => Value::Short(self.error),
            Attribute::FILEHANDLE => Value::OwnHandle(&self.handle),
            Attribute::FILEID => Value::Long(self.fileid),
            Attribute::MODE => Value::Short(self.mode),
            Attribute::NUM_LINKS => Value::Short(self.links),
            Attribute::OWNER => Value::Owner(self.owner),
            Attribute::OWNER_GROUP => Value::Owner(self.group),
            Attribute::RAWDEV => Value::Device(self.device.0, self.device.1),
            Attribute::SPACE_USED => Value::Long(self.space_used),
            Attribute::TIME_ACCESS => Value::Time(self.accessed),
            Attribute::TIME_CREATE => Value::Time(self.created),
            Attribute::TIME_METADATA => Value::Time(self.changed),
            Attribute::TIME_MODIFY => Value::Time(self.modified),
            Attribute::MOUNTED_ON_FILEID => Value::Long(self.mounted_on),
            _ => return None,
        };
        self.has.has(attribute).then_some(value)
    }
}

/// What a server says of a filesystem: what it can do, its limits and how full
/// it is. What it does not say is zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Filesystem {
    pub has: Bitmap,
    pub supported: Bitmap,
    /// What may be set while a file is made for its maker alone.
    pub exclusive: Bitmap,
    pub handles_expire: u32,
    pub has_links: bool,
    pub has_symlinks: bool,
    pub has_xattrs: bool,
    pub ignores_case: bool,
    pub acl_support: u32,
    /// In seconds.
    pub lease: u32,
    pub most_file_size: u64,
    pub most_links: u32,
    pub most_name: u32,
    pub most_read: u64,
    pub most_write: u64,
    pub files_total: u64,
    pub files_free: u64,
    pub files_available: u64,
    pub space_total: u64,
    pub space_free: u64,
    pub space_available: u64,
    /// The smallest step between two times.
    pub time_step: Time,
    pub clone_block: u32,
}

impl Filesystem {
    /// What does not change while it is mounted.
    pub const LIMITS: Bitmap = Bitmap::of(&[
        Attribute::SUPPORTED,
        Attribute::FH_EXPIRE_TYPE,
        Attribute::LINK_SUPPORT,
        Attribute::SYMLINK_SUPPORT,
        Attribute::LEASE_TIME,
        Attribute::ACL_SUPPORT,
        Attribute::CASE_INSENSITIVE,
        Attribute::MAX_FILE_SIZE,
        Attribute::MAX_LINK,
        Attribute::MAX_NAME,
        Attribute::MAX_READ,
        Attribute::MAX_WRITE,
        Attribute::TIME_DELTA,
        Attribute::SUPPATTR_EXCLCREAT,
        Attribute::CLONE_BLKSIZE,
        Attribute::XATTR_SUPPORT,
    ]);

    /// How full it is.
    pub const ROOM: Bitmap = Bitmap::of(&[
        Attribute::FILES_AVAIL,
        Attribute::FILES_FREE,
        Attribute::FILES_TOTAL,
        Attribute::SPACE_AVAIL,
        Attribute::SPACE_FREE,
        Attribute::SPACE_TOTAL,
    ]);

    pub fn read(reader: &mut Reader<'_>) -> Result<Filesystem> {
        let mut out = Filesystem::default();
        out.has = read_list(reader, |attribute, value| match (attribute, value) {
            (Attribute::SUPPORTED, Value::Map(map)) => out.supported = map,
            (Attribute::SUPPATTR_EXCLCREAT, Value::Map(map)) => out.exclusive = map,
            (Attribute::FH_EXPIRE_TYPE, Value::Short(how)) => out.handles_expire = how,
            (Attribute::LINK_SUPPORT, Value::Flag(has)) => out.has_links = has,
            (Attribute::SYMLINK_SUPPORT, Value::Flag(has)) => out.has_symlinks = has,
            (Attribute::XATTR_SUPPORT, Value::Flag(has)) => out.has_xattrs = has,
            (Attribute::CASE_INSENSITIVE, Value::Flag(ignores)) => out.ignores_case = ignores,
            (Attribute::ACL_SUPPORT, Value::Short(support)) => out.acl_support = support,
            (Attribute::LEASE_TIME, Value::Short(lease)) => out.lease = lease,
            (Attribute::MAX_FILE_SIZE, Value::Long(most)) => out.most_file_size = most,
            (Attribute::MAX_LINK, Value::Short(most)) => out.most_links = most,
            (Attribute::MAX_NAME, Value::Short(most)) => out.most_name = most,
            (Attribute::MAX_READ, Value::Long(most)) => out.most_read = most,
            (Attribute::MAX_WRITE, Value::Long(most)) => out.most_write = most,
            (Attribute::FILES_TOTAL, Value::Long(count)) => out.files_total = count,
            (Attribute::FILES_FREE, Value::Long(count)) => out.files_free = count,
            (Attribute::FILES_AVAIL, Value::Long(count)) => out.files_available = count,
            (Attribute::SPACE_TOTAL, Value::Long(bytes)) => out.space_total = bytes,
            (Attribute::SPACE_FREE, Value::Long(bytes)) => out.space_free = bytes,
            (Attribute::SPACE_AVAIL, Value::Long(bytes)) => out.space_available = bytes,
            (Attribute::TIME_DELTA, Value::Time(step)) => out.time_step = step,
            (Attribute::CLONE_BLKSIZE, Value::Short(size)) => out.clone_block = size,
            _ => {}
        })?;
        Ok(out)
    }

    fn value(&self, attribute: Attribute) -> Option<Value<'_>> {
        let value = match attribute {
            Attribute::SUPPORTED => Value::Map(self.supported),
            Attribute::SUPPATTR_EXCLCREAT => Value::Map(self.exclusive),
            Attribute::FH_EXPIRE_TYPE => Value::Short(self.handles_expire),
            Attribute::LINK_SUPPORT => Value::Flag(self.has_links),
            Attribute::SYMLINK_SUPPORT => Value::Flag(self.has_symlinks),
            // Named attributes are files of their own, which xattrs are not.
            Attribute::NAMED_ATTR => Value::Flag(false),
            // A file in two exports has a handle for each.
            Attribute::UNIQUE_HANDLES => Value::Flag(false),
            Attribute::XATTR_SUPPORT => Value::Flag(self.has_xattrs),
            Attribute::CASE_INSENSITIVE => Value::Flag(self.ignores_case),
            Attribute::CASE_PRESERVING => Value::Flag(true),
            Attribute::ACL_SUPPORT => Value::Short(self.acl_support),
            Attribute::LEASE_TIME => Value::Short(self.lease),
            Attribute::MAX_FILE_SIZE => Value::Long(self.most_file_size),
            Attribute::MAX_LINK => Value::Short(self.most_links),
            Attribute::MAX_NAME => Value::Short(self.most_name),
            Attribute::MAX_READ => Value::Long(self.most_read),
            Attribute::MAX_WRITE => Value::Long(self.most_write),
            Attribute::FILES_TOTAL => Value::Long(self.files_total),
            Attribute::FILES_FREE => Value::Long(self.files_free),
            Attribute::FILES_AVAIL => Value::Long(self.files_available),
            Attribute::SPACE_TOTAL => Value::Long(self.space_total),
            Attribute::SPACE_FREE => Value::Long(self.space_free),
            Attribute::SPACE_AVAIL => Value::Long(self.space_available),
            Attribute::TIME_DELTA => Value::Time(self.time_step),
            Attribute::CLONE_BLKSIZE => Value::Short(self.clone_block),
            _ => return None,
        };
        self.has.has(attribute).then_some(value)
    }
}

/// A time that a file gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewTime {
    /// That of the server's clock.
    Now,
    At(Time),
}

impl NewTime {
    fn read(reader: &mut Reader<'_>) -> Result<NewTime> {
        match reader.u32()? {
            0 => Ok(NewTime::Now),
            1 => Time::read(reader).map(NewTime::At),
            _ => Err(Error::Garbled),
        }
    }
}

/// What a file gets, or is made with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub size: Option<u64>,
    pub mode: Option<u32>,
    /// The mode of a new file, and what the server takes out of it where the
    /// directory has no default access list. In the place of `mode`.
    pub mode_and_umask: Option<(u32, u32)>,
    pub owner: Option<u32>,
    pub group: Option<u32>,
    pub accessed: Option<NewTime>,
    pub modified: Option<NewTime>,
}

impl Changes {
    /// All that there can be.
    const ALL: Bitmap = Bitmap::of(&[
        Attribute::SIZE,
        Attribute::MODE,
        Attribute::OWNER,
        Attribute::OWNER_GROUP,
        Attribute::TIME_ACCESS_SET,
        Attribute::TIME_MODIFY_SET,
        Attribute::MODE_UMASK,
    ]);

    /// What a client wants to have changed, or what to tell it if it wants
    /// something that nobody can have.
    pub fn read(reader: &mut Reader<'_>) -> Result<core::result::Result<Changes, Status>> {
        let (wanted, has_more) = Bitmap::read_all(reader)?;
        let mut values = Reader::from(reader.opaque(usize::MAX)?);
        if let Err(status) = Changes::check(wanted, has_more) {
            return Ok(Err(status));
        }
        let mut out = Changes::default();
        let mut has_name = false;
        for attribute in wanted.iter() {
            let mut owner = || -> Result<Option<u32>> {
                let owner = Owner::read(&mut values)?;
                // The last number stands for nobody.
                let number = match owner {
                    Owner::Number(number) if number != u32::MAX => Some(number),
                    _ => None,
                };
                has_name |= number.is_none();
                Ok(number)
            };
            match attribute {
                Attribute::OWNER => out.owner = owner()?,
                Attribute::OWNER_GROUP => out.group = owner()?,
                Attribute::SIZE => out.size = Some(values.u64()?),
                Attribute::MODE => out.mode = Some(values.u32()? & 0o7777),
                Attribute::TIME_ACCESS_SET => out.accessed = Some(NewTime::read(&mut values)?),
                Attribute::TIME_MODIFY_SET => out.modified = Some(NewTime::read(&mut values)?),
                _ => {
                    let mode = values.u32()? & 0o7777;
                    out.mode_and_umask = Some((mode, values.u32()? & 0o777));
                }
            }
        }
        values.finish()?;
        Ok(match has_name {
            true => Err(Status::BADOWNER),
            false => Ok(out),
        })
    }

    fn check(wanted: Bitmap, has_more: bool) -> core::result::Result<(), Status> {
        let only_read = [Attributes::ALL, Filesystem::LIMITS, Filesystem::ROOM];
        let unknown = only_read
            .into_iter()
            .fold(wanted.without(Changes::ALL), Bitmap::without);
        if has_more || !unknown.is_empty() {
            return Err(Status::ATTRNOTSUPP);
        }
        let has_both = wanted.has(Attribute::MODE) && wanted.has(Attribute::MODE_UMASK);
        match has_both || !wanted.without(Changes::ALL).is_empty() {
            true => Err(Status::INVAL),
            false => Ok(()),
        }
    }

    pub fn bitmap(&self) -> Bitmap {
        let all = [
            (Attribute::SIZE, self.size.is_some()),
            (Attribute::MODE, self.mode.is_some()),
            (Attribute::OWNER, self.owner.is_some()),
            (Attribute::OWNER_GROUP, self.group.is_some()),
            (Attribute::TIME_ACCESS_SET, self.accessed.is_some()),
            (Attribute::TIME_MODIFY_SET, self.modified.is_some()),
            (Attribute::MODE_UMASK, self.mode_and_umask.is_some()),
        ];
        let has = all.into_iter().filter(|&(_, has)| has);
        has.fold(Bitmap::default(), |map, (attribute, _)| map.with(attribute))
    }

    pub fn write(&self, writer: &mut Writer) {
        self.bitmap().write(writer);
        let len = writer.later();
        let start = writer.len();
        if let Some(size) = self.size {
            writer.u64(size);
        }
        if let Some(mode) = self.mode {
            writer.u32(mode);
        }
        for number in [self.owner, self.group].into_iter().flatten() {
            write_number(writer, number);
        }
        for time in [self.accessed, self.modified].into_iter().flatten() {
            match time {
                NewTime::Now => writer.u32(0),
                NewTime::At(time) => {
                    writer.u32(1);
                    time.write(writer);
                }
            }
        }
        if let Some((mode, umask)) = self.mode_and_umask {
            writer.u32(mode);
            writer.u32(umask);
        }
        let bytes = writer.len() - start;
        writer.fill(len, bytes as u32);
    }
}
