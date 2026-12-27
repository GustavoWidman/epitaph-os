//! What an overlay writes down about the files of its layers: the extended
//! attributes under a prefix of its own, and the handles in them.

use alloc::vec::Vec;

use vfs::Handle;

use crate::options::Config;

/// The attributes of an overlay, each named by what comes after the prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// `y`: the directory hides what the layers below have of its name. `x`:
    /// files in it may be whiteouts by their [`Mark::Whiteout`].
    Opaque,
    /// The name the file has in the layers below, from the root of a layer
    /// if it starts with a slash, else in the same directory.
    Redirect,
    /// The [`Origin`] of the file it was copied up from.
    Origin,
    /// `y`: the directory may have entries that were copied up, or moved
    /// there after that.
    Impure,
    /// How many more names the file has in the overlay than in its layer.
    Nlink,
    /// The [`Origin`] of the directory in the upper layer, in the index.
    Upper,
    Uuid,
    /// The file has no data: what is below has it.
    Metacopy,
    /// File flags that the upper layer must not have itself.
    Protattr,
    /// A regular file that stands for the absence of its name.
    Whiteout,
}

impl Mark {
    const fn suffix(self) -> &'static str {
        match self {
            Mark::Opaque => "opaque",
            Mark::Redirect => "redirect",
            Mark::Origin => "origin",
            Mark::Impure => "impure",
            Mark::Nlink => "nlink",
            Mark::Upper => "upper",
            Mark::Uuid => "uuid",
            Mark::Metacopy => "metacopy",
            Mark::Protattr => "protattr",
            Mark::Whiteout => "whiteout",
        }
    }

    pub fn name(self, prefix: Prefix) -> Vec<u8> {
        [prefix.text(), self.suffix().as_bytes()].concat()
    }
}

/// Where an overlay keeps its attributes: where only the administrator
/// writes them, or where any owner of a file does, with `userxattr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefix {
    Trusted,
    User,
}

/// What an attribute of a file in a layer is to the overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// An attribute of the file, by this name.
    As(Vec<u8>),
    /// One of the overlay's own, which the overlay does not show.
    Hidden,
}

impl Prefix {
    pub fn of(config: &Config) -> Prefix {
        match config.userxattr {
            true => Prefix::User,
            false => Prefix::Trusted,
        }
    }

    const fn text(self) -> &'static [u8] {
        match self {
            Prefix::Trusted => b"trusted.overlay.",
            Prefix::User => b"user.overlay.",
        }
    }

    /// The prefix before the name, without its own, of an attribute that an
    /// overlay on this one calls its own.
    const ESCAPE: &'static [u8] = b"overlay.";

    /// The name that attribute `name` of a file has in the layers. Those an
    /// overlay would take for its own get another, so that the layers of one
    /// overlay can be made within another.
    pub fn stored(self, name: &[u8]) -> Vec<u8> {
        match name.strip_prefix(self.text()) {
            Some(rest) => [self.text(), Prefix::ESCAPE, rest].concat(),
            None => name.to_vec(),
        }
    }

    /// What attribute `name` of a file in a layer is.
    pub fn seen(self, name: &[u8]) -> Seen {
        let Some(rest) = name.strip_prefix(self.text()) else {
            return Seen::As(name.to_vec());
        };
        match rest.strip_prefix(Prefix::ESCAPE) {
            Some(rest) => Seen::As([self.text(), rest].concat()),
            None => Seen::Hidden,
        }
    }
}

/// What names a file of any filesystem: its handle in one, and which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub uuid: [u8; 16],
    pub file: Handle,
}

const VERSION: u8 = 0;
const MAGIC: u8 = 0xfb;
const BIG_ENDIAN: u8 = 1;
const ANY_ENDIAN: u8 = 2;
const PATH_UPPER: u8 = 4;
const KNOWN_FLAGS: u8 = BIG_ENDIAN | ANY_ENDIAN | PATH_UPPER;
/// The version, the magic number, the length, the flags and the kind, then
/// the number of the filesystem.
const HEADER: usize = 5 + 16;
/// The longest `name_to_handle_at` gives, `MAX_HANDLE_SZ`.
const MAX_ID: usize = 128;

impl Origin {
    /// The bytes that [`Mark::Origin`] holds.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HEADER + self.file.bytes.len());
        let len = (HEADER + self.file.bytes.len()) as u8;
        bytes.extend_from_slice(&[VERSION, MAGIC, len, 0, self.file.kind as u8]);
        bytes.extend_from_slice(&self.uuid);
        bytes.extend_from_slice(&self.file.bytes);
        bytes
    }

    /// The handle in `bytes`; `None` for one that is malformed, or of
    /// another version or byte order, whose file nobody knows.
    pub fn decode(bytes: &[u8]) -> Option<Origin> {
        let header = bytes.get(..HEADER)?;
        let &[version, magic, len, flags, kind] = header.first_chunk()?;
        let id = bytes.get(HEADER..usize::from(len))?;
        let foreign = flags & ANY_ENDIAN == 0 && flags & BIG_ENDIAN != 0;
        if version != VERSION
            || magic != MAGIC
            || flags & !KNOWN_FLAGS != 0
            || foreign
            || id.len() > MAX_ID
        {
            return None;
        }
        Some(Origin {
            uuid: header[5..].try_into().ok()?,
            file: Handle {
                kind: kind.into(),
                bytes: id.to_vec(),
            },
        })
    }

    /// The name of the file in the index: the handle in hexadecimal.
    pub fn index_name(&self) -> Vec<u8> {
        let digit = |nibble: u8| b"0123456789abcdef"[usize::from(nibble)];
        let bytes = self.encode();
        bytes
            .iter()
            .flat_map(|byte| [digit(byte >> 4), digit(byte & 15)])
            .collect()
    }
}

/// How many more names a file of the index has in the overlay than in the
/// layer `L`, the one below, or `U`, the upper one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extra {
    OfLower(i32),
    OfUpper(i32),
}

impl Extra {
    pub fn encode(self) -> Vec<u8> {
        let (layer, count) = match self {
            Extra::OfLower(count) => ('L', count),
            Extra::OfUpper(count) => ('U', count),
        };
        alloc::format!("{layer}{count:+}").into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Option<Extra> {
        let (layer, count) = bytes.split_first()?;
        if !matches!(count.first(), Some(b'+' | b'-')) {
            return None;
        }
        let count = core::str::from_utf8(count).ok()?.parse().ok()?;
        match layer {
            b'L' => Some(Extra::OfLower(count)),
            b'U' => Some(Extra::OfUpper(count)),
            _ => None,
        }
    }
}
