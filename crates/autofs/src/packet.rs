//! What the kernel writes into the pipe of the daemon.

/// The size of `struct autofs_v5_packet` where 64-bit numbers are aligned
/// to as many bits.
pub const SIZE: usize = 304;

/// What the daemon has to know of a [`Packet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    pub kind: Kind,
    pub token: u32,
    /// The process that made the kernel ask, or 0 if the daemon cannot see it.
    pub tgid: u32,
}

impl Asked {
    /// `None` for a packet of another protocol or of an indirect autofs.
    pub fn decode(bytes: &[u8; SIZE]) -> Option<Asked> {
        let words = bytes.as_chunks().0;
        let word = |at: usize| u32::from_ne_bytes(words[at]);
        let mut kinds = [Kind::Missing, Kind::Expire].into_iter();
        let kind = kinds.find(|kind| kind.number(false) == word(1))?;
        (word(0) == crate::PROTOCOL).then(|| Asked {
            kind,
            token: word(2),
            tgid: word(9),
        })
    }
}

/// The most bytes of a name, which a zero follows.
const NAME_MAX: usize = 255;

/// What the daemon is asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// To mount something.
    Missing,
    /// To unmount it.
    Expire,
}

impl Kind {
    /// `autofs_ptype_missing_*` or `autofs_ptype_expire_*`.
    const fn number(self, is_indirect: bool) -> u32 {
        match (self, is_indirect) {
            (Kind::Missing, true) => 3,
            (Kind::Expire, true) => 4,
            (Kind::Missing, false) => 5,
            (Kind::Expire, false) => 6,
        }
    }
}

/// Who made the kernel ask, with the numbers that the daemon knows them by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Requester {
    pub uid: u32,
    pub gid: u32,
    /// The thread, and its process.
    pub pid: u32,
    pub tgid: u32,
}

/// One request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub kind: Kind,
    /// Of an indirect autofs.
    pub is_indirect: bool,
    /// Names the request in the answer. Never 0.
    pub token: u32,
    /// The device number of the autofs, and the inode number of its root.
    pub dev: u32,
    pub ino: u64,
    pub requester: Requester,
    /// The name in an indirect autofs. For another it tells the directory
    /// from others of the same daemon. A longer one is cut off.
    pub name: &'a [u8],
}

impl Packet<'_> {
    pub fn encode(&self) -> [u8; SIZE] {
        let name = &self.name[..self.name.len().min(NAME_MAX)];
        let Requester {
            uid,
            gid,
            pid,
            tgid,
        } = self.requester;
        let ino = self.ino.to_ne_bytes();
        let [ino_first, ino_last] = [&ino[..4], &ino[4..]]
            .map(|half| u32::from_ne_bytes(half.try_into().expect("half of eight bytes")));
        let words = [
            crate::PROTOCOL,
            self.kind.number(self.is_indirect),
            self.token,
            self.dev,
            ino_first,
            ino_last,
            uid,
            gid,
            pid,
            tgid,
            name.len() as u32,
        ];
        let mut bytes = [0; SIZE];
        for (at, word) in bytes.as_chunks_mut().0.iter_mut().zip(words) {
            *at = word.to_ne_bytes();
        }
        bytes[4 * words.len()..][..name.len()].copy_from_slice(name);
        bytes
    }
}
