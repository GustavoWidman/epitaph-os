//! What `rpc.mountd` is asked, and what it answers: which clients an address
//! belongs to, which groups a user is in, how a path is exported to some
//! clients, and which path a [name in a handle](Fsid) stands for.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

use crate::{
    address::Address,
    handle::Fsid,
    line::{Line, Words},
    Outcome, Status,
};

/// What an export is like (`NFSEXP_*`).
pub mod flag {
    pub const READ_ONLY: u32 = 0x1;
    /// Ports that every program may use are fine.
    pub const ANY_PORT: u32 = 0x2;
    /// User 0 is nobody.
    pub const SQUASHES_ROOT: u32 = 0x4;
    /// Everybody is nobody.
    pub const SQUASHES_ALL: u32 = 0x8;
    /// Changes need not be safe before the answer.
    pub const ASYNC: u32 = 0x10;
    /// Clients see what is mounted here from the export around it.
    pub const NOT_HIDDEN: u32 = 0x200;
    /// Whether a file is below what is exported is not looked at.
    pub const NO_SUBTREE_CHECK: u32 = 0x400;
    /// It has a number.
    pub const NUMBERED: u32 = 0x2000;
    /// Clients see what is mounted below.
    pub const CROSSES_MOUNTS: u32 = 0x4000;
    /// It is there for the way to other exports.
    pub const ROOT: u32 = 0x1_0000;
    /// All that `nfs-utils` may ask for. Those without a name here say how
    /// writes are gathered, that listings are kept without attributes, what
    /// NLM and pNFS do, and that files have labels, or mean nothing.
    pub const ALL: u32 = 0x3_feff;
    /// What `rpc.mountd` has to hear of to export the way to other exports.
    pub const FEATURES: u32 = ALL;
    /// Those that may be another for each kind of credential.
    pub const BY_FLAVOR: u32 = READ_ONLY | ANY_PORT | SQUASHES_ROOT | SQUASHES_ALL;
}

/// Kinds of credentials of an export.
pub const MOST_FLAVORS: usize = 8;
/// Groups of a user.
pub const MOST_GROUPS: u32 = 8192;

/// A connection without TLS is fine.
const PLAIN: u32 = 1;
const MOST_TRANSPORTS: u32 = 3;
/// Other servers that have the same files.
const MOST_LOCATIONS: u32 = 256;

/// How a path is exported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Export {
    /// See [`flag`].
    pub flags: u32,
    /// Who nobody is.
    pub anonymous: (u32, u32),
    /// Means something if it is [numbered](flag::NUMBERED).
    pub number: u32,
    pub uuid: Option<[u8; 16]>,
    /// Kinds of credentials with their flags. Zeros behind the first `count`.
    flavors: [(u32, u32); MOST_FLAVORS],
    count: usize,
    /// Only for connections with TLS.
    pub needs_tls: bool,
}

impl Export {
    pub fn has(&self, flags: u32) -> bool {
        self.flags & flags == flags
    }

    /// The kinds of credentials that it takes. Empty for all.
    pub fn flavors(&self) -> &[(u32, u32)] {
        self.flavors.get(..self.count).unwrap_or_default()
    }

    /// Its flags for a client with this kind of credential. `None` if it does
    /// not take that.
    pub fn flags_for(&self, flavor: u32) -> Option<u32> {
        if self.count == 0 {
            return Some(self.flags);
        }
        let mut flavors = self.flavors().iter();
        flavors
            .find(|(known, _)| *known == flavor)
            .map(|&(_, flags)| flags)
    }

    fn read_flavors(&mut self, words: &mut Words<'_>) -> Outcome<()> {
        let count = usize::try_from(words.count()?).unwrap_or(usize::MAX);
        if self.count != 0 {
            return Err(Status::INVAL);
        }
        for place in self.flavors.get_mut(..count).ok_or(Status::INVAL)? {
            let (flavor, flags) = (words.count()?, words.count()?);
            if (flags ^ self.flags) & !flag::BY_FLAVOR != 0 {
                return Err(Status::INVAL);
            }
            *place = (flavor, flags);
        }
        self.count = count;
        Ok(())
    }

    fn read_transports(&mut self, words: &mut Words<'_>) -> Outcome<()> {
        let count = words.count()?;
        if count > MOST_TRANSPORTS {
            return Err(Status::INVAL);
        }
        self.needs_tls = true;
        for _ in 0..count {
            self.needs_tls &= words.count()? & PLAIN == 0;
        }
        Ok(())
    }

    fn read_uuid(&mut self, words: &mut Words<'_>) -> Outcome<()> {
        let uuid = words.needed()?;
        let uuid = uuid.try_into().map_err(|_| Status::INVAL)?;
        match self.uuid.replace(uuid) {
            None => Ok(()),
            Some(_) => Err(Status::INVAL),
        }
    }

    /// Everything behind the numbers. What nobody knows ends it, as in Linux:
    /// a newer `rpc.mountd` may say more.
    fn read_words(&mut self, words: &mut Words<'_>) -> Outcome<()> {
        while let Some(word) = words.word()? {
            match word.as_slice() {
                b"uuid" => self.read_uuid(words)?,
                b"secinfo" => self.read_flavors(words)?,
                b"xprtsec" => self.read_transports(words)?,
                b"fsloc" => skip_locations(words)?,
                _ => break,
            }
        }
        Ok(())
    }
}

/// The servers that have the files besides this one, with their paths, and
/// whether they are only there. Clients are not told of them.
fn skip_locations(words: &mut Words<'_>) -> Outcome<()> {
    let count = words.count()?;
    if count > MOST_LOCATIONS {
        return Err(Status::INVAL);
    }
    for _ in 0..count {
        words.needed()?;
        words.needed()?;
    }
    match words.count()? {
        0 => Ok(()),
        // The files are not here.
        _ => Err(Status::NOTSUPP),
    }
}

/// An answer. The key says what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told<K, V> {
    pub key: K,
    /// Up to when it holds, in seconds since 1970.
    pub until: i64,
    /// `None` if there is no such thing.
    pub value: Option<V>,
}

/// The clients that an address belongs to. Exports are to such.
pub type Domain = Vec<u8>;

/// A path that is exported to some clients, or may be.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PathKey {
    pub domain: Domain,
    pub path: Vec<u8>,
}

/// The name of an export in a handle that one of these clients sent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FsidKey {
    pub domain: Domain,
    pub fsid: Fsid,
}

/// The class of the addresses.
const CLASS: &[u8] = b"nfsd";

fn until(words: &mut Words<'_>) -> Outcome<i64> {
    words.number()?.ok_or(Status::INVAL)
}

/// `nfsd ADDRESS`
pub fn ask_domain(address: &Address) -> Outcome<Vec<u8>> {
    let mut line = Line::new();
    line.word(CLASS);
    line.plain(ip_address(address));
    line.finish()
}

fn ip_address(address: &Address) -> IpAddr {
    match address.as_v4() {
        Some(bytes) => IpAddr::from(bytes),
        None => IpAddr::from(address.0),
    }
}

/// `nfsd ADDRESS UNTIL [DOMAIN]`
pub fn told_domain(line: &[u8]) -> Outcome<Told<Address, Domain>> {
    let mut words = Words::new(line).ok_or(Status::INVAL)?;
    if words.needed()? != CLASS {
        return Err(Status::INVAL);
    }
    let address = words.needed()?;
    let address = core::str::from_utf8(&address).ok();
    let address = address.and_then(|text| text.parse().ok());
    let address = match address.ok_or(Status::INVAL)? {
        IpAddr::V4(address) => Address::v4(address.octets()),
        IpAddr::V6(address) => Address(Ipv6Addr::octets(&address)),
    };
    Ok(Told {
        key: address,
        until: until(&mut words)?,
        value: words.word()?,
    })
}

/// `UID`
pub fn ask_groups(uid: u32) -> Outcome<Vec<u8>> {
    let mut line = Line::new();
    line.plain(uid);
    line.finish()
}

/// `UID UNTIL COUNT GROUP...`
pub fn told_groups(line: &[u8]) -> Outcome<Told<u32, Vec<u32>>> {
    let mut words = Words::new(line).ok_or(Status::INVAL)?;
    let uid = words.owner()?.ok_or(Status::INVAL)?;
    let until = until(&mut words)?;
    let count = words.count()?;
    if count > MOST_GROUPS {
        return Err(Status::INVAL);
    }
    let mut groups = Vec::new();
    for _ in 0..count {
        let group = words.owner()?.ok_or(Status::INVAL)?;
        groups.try_reserve(1).map_err(|_| Status::DELAY)?;
        groups.push(group);
    }
    Ok(Told {
        key: uid,
        until,
        value: Some(groups),
    })
}

/// `DOMAIN PATH`
pub fn ask_export(key: &PathKey) -> Outcome<Vec<u8>> {
    let mut line = Line::new();
    line.word(&key.domain);
    line.word(&key.path);
    line.finish()
}

/// `DOMAIN PATH UNTIL [FLAGS UID GID NUMBER [WORDS...]]`
///
/// The user and the group may be nobody at all, which is an error only if the
/// answer holds: `exportfs` tries whether a path can be exported with an answer
/// that does not. So that is left to [`check_anonymous`].
pub fn told_export(line: &[u8]) -> Outcome<Told<PathKey, Export>> {
    let mut words = Words::new(line).ok_or(Status::INVAL)?;
    let key = PathKey {
        domain: words.needed()?,
        path: words.needed()?,
    };
    let until = until(&mut words)?;
    let value = match words.number()? {
        None => None,
        Some(flags) => Some(read_export(flags, &mut words)?),
    };
    Ok(Told { key, until, value })
}

fn read_export(flags: i64, words: &mut Words<'_>) -> Outcome<Export> {
    let mut flags = u32::try_from(flags).map_err(|_| Status::INVAL)?;
    if flags & !flag::ALL != 0 {
        return Err(Status::NOTSUPP);
    }
    // The way to other exports is not one to write to.
    if flags & flag::ROOT != 0 {
        flags |= flag::READ_ONLY;
    }
    let owner = |words: &mut Words<'_>| words.owner().map(|id| id.unwrap_or(u32::MAX));
    let anonymous = (owner(words)?, owner(words)?);
    let mut export = Export {
        flags,
        anonymous,
        // Written as if it had a sign.
        number: owner(words)?,
        uuid: None,
        flavors: [(0, 0); MOST_FLAVORS],
        count: 0,
        needs_tls: false,
    };
    export.read_words(words)?;
    Ok(export)
}

/// Whether an export says who nobody is.
pub fn check_anonymous(export: &Export) -> Outcome<()> {
    match export.anonymous {
        (u32::MAX, _) | (_, u32::MAX) => Err(Status::INVAL),
        _ => Ok(()),
    }
}

/// `DOMAIN KIND NAME`
pub fn ask_path(key: &FsidKey) -> Outcome<Vec<u8>> {
    let mut line = Line::new();
    line.word(&key.domain);
    line.plain(key.fsid.kind());
    line.hex(key.fsid.name());
    line.finish()
}

/// `DOMAIN KIND NAME UNTIL [PATH]`
pub fn told_path(line: &[u8]) -> Outcome<Told<FsidKey, Vec<u8>>> {
    let mut words = Words::new(line).ok_or(Status::INVAL)?;
    let domain = words.needed()?;
    let kind = u8::try_from(words.count()?).map_err(|_| Status::INVAL)?;
    let name = words.needed()?;
    let fsid = Fsid::new(kind, &name).ok_or(Status::INVAL)?;
    Ok(Told {
        key: FsidKey { domain, fsid },
        until: until(&mut words)?,
        value: words.word()?,
    })
}
