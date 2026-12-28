//! Extended attributes of a filesystem that keeps them in memory.

use alloc::{collections::BTreeMap, vec::Vec};
use core::ffi::CStr;

use crate::{Errno, Result, SleepyMutex, XATTR_CREATE, XATTR_REPLACE};

/// What one inode may hold: that many attributes, whose values have that
/// many bytes between them.
const MAX_COUNT: usize = 128;
const MAX_BYTES: usize = 128 << 10;

/// What an attribute takes besides its name and its value, by the estimate
/// that Linux counts with.
const OVERHEAD: usize = 40;

/// The bytes that an attribute counts for.
pub(crate) fn room(name: &[u8], value: &[u8]) -> u64 {
    (OVERHEAD + name.len() + value.len()) as u64
}

/// `ENOSPC` if one with a value of `more` bytes has no room beside `count` others,
/// whose values have so many `bytes`.
fn check_room(count: usize, bytes: usize, more: usize) -> Result<()> {
    match count >= MAX_COUNT || bytes + more > MAX_BYTES {
        true => Err(Errno::ENOSPC),
        false => Ok(()),
    }
}

/// Whether an inode can have `all` of these, by name and value. `check` says
/// which names it takes.
fn check_all<'a>(
    all: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    check: fn(&[u8]) -> Result<()>,
) -> Result<()> {
    let (mut count, mut bytes) = (0, 0);
    for (name, value) in all {
        check(name)?;
        check_room(count, bytes, value.len())?;
        (count, bytes) = (count + 1, bytes + value.len());
    }
    Ok(())
}

/// The attributes of one inode, in the `user.`, `trusted.` and `security.`
/// namespaces; any other is refused with `EOPNOTSUPP`. The methods return
/// what those of [`Inode`](crate::Inode) do.
#[derive(Debug, Default)]
pub struct Xattrs(BTreeMap<Vec<u8>, Vec<u8>>);

impl Xattrs {
    pub const fn new() -> Xattrs {
        Xattrs(BTreeMap::new())
    }

    /// Whether an inode can have `all` of these, by name and value. This takes
    /// no memory.
    pub fn check<'a>(all: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<()> {
        check_all(all, check_namespace)
    }

    /// The bytes that all of them count for.
    pub(crate) fn room(&self) -> u64 {
        self.0.iter().map(|(name, value)| room(name, value)).sum()
    }

    /// Each with its value, in the order of their names.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.0.iter().map(|(name, value)| (&name[..], &value[..]))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, name: &[u8]) -> bool {
        self.0.contains_key(name)
    }

    pub fn get(&self, name: &[u8]) -> Result<Vec<u8>> {
        check_namespace(name)?;
        self.0.get(name).cloned().ok_or(Errno::ENODATA)
    }

    pub fn list(&self) -> Vec<u8> {
        let mut names = Vec::new();
        for name in self.0.keys() {
            names.extend_from_slice(name);
            names.push(0);
        }
        names
    }

    pub fn set(&mut self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        check_namespace(name)?;
        let exists = self.contains(name);
        if exists && flags & XATTR_CREATE != 0 {
            return Err(Errno::EEXIST);
        }
        if !exists && flags & XATTR_REPLACE != 0 {
            return Err(Errno::ENODATA);
        }
        let others = self.0.iter().filter(|(other, _)| *other != name);
        let (count, bytes) = others.fold((0, 0), |(count, bytes), (_, value)| {
            (count + 1, bytes + value.len())
        });
        check_room(count, bytes, value.len())?;
        self.0.insert(name.to_vec(), value.to_vec());
        Ok(())
    }

    pub fn remove(&mut self, name: &[u8]) -> Result<()> {
        check_namespace(name)?;
        self.0.remove(name).map(drop).ok_or(Errno::ENODATA)
    }
}

/// `EOPNOTSUPP` for a name outside of the three namespaces.
pub(crate) fn check_namespace(name: &[u8]) -> Result<()> {
    let namespaces: [&[u8]; 3] = [b"user.", b"trusted.", b"security."];
    if namespaces.iter().any(|prefix| name.starts_with(prefix)) {
        Ok(())
    } else {
        Err(Errno::EOPNOTSUPP)
    }
}

type Entry = (Vec<u8>, Vec<u8>);

/// Sockfs lists user attributes in insertion order, then the read-only
/// protocol name. Only the user attributes count against the limits.
pub struct SocketXattrs {
    protocol: &'static CStr,
    entries: SleepyMutex<Vec<Entry>>,
}

impl SocketXattrs {
    const PROTOCOL: &'static CStr = c"system.sockprotoname";

    pub(crate) fn new(protocol: &'static CStr) -> Self {
        Self {
            protocol,
            entries: SleepyMutex::new(Vec::new()),
        }
    }

    pub fn get(&self, name: &[u8]) -> Result<Vec<u8>> {
        if name == Self::PROTOCOL.to_bytes() {
            return Ok(self.protocol.to_bytes_with_nul().to_vec());
        }
        if !name.starts_with(b"user.") {
            return Err(Errno::EOPNOTSUPP);
        }
        self.entries
            .lock()
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .ok_or(Errno::ENODATA)
    }

    /// Whether a program set some.
    pub fn has_more(&self) -> bool {
        !self.entries.lock().is_empty()
    }

    pub fn list(&self) -> Vec<u8> {
        let mut names = Vec::new();
        for (name, _) in self.entries.lock().iter() {
            names.extend_from_slice(name);
            names.push(0);
        }
        names.extend_from_slice(Self::PROTOCOL.to_bytes_with_nul());
        names
    }

    /// [`Xattrs::check`] for a socket.
    pub fn check<'a>(all: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<()> {
        check_all(all, Self::check_name)
    }

    /// `EOPNOTSUPP` for the name of an attribute that a program cannot set.
    fn check_name(name: &[u8]) -> Result<()> {
        match name.starts_with(b"user.") {
            true => Ok(()),
            false => Err(Errno::EOPNOTSUPP),
        }
    }

    pub fn set(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        Self::check_name(name)?;
        let mut entries = self.entries.lock();
        // Linux charges the new value before looking up the old one,
        // even for a replacement or a failing CREATE.
        let bytes: usize = entries.iter().map(|(_, value)| value.len()).sum();
        check_room(entries.len(), bytes, value.len())?;
        match entries.iter_mut().find(|(key, _)| key == name) {
            Some(_) if flags & XATTR_CREATE != 0 => return Err(Errno::EEXIST),
            Some((_, old)) => *old = value.to_vec(),
            None if flags & XATTR_REPLACE != 0 => return Err(Errno::ENODATA),
            None => entries.push((name.to_vec(), value.to_vec())),
        }
        Ok(())
    }

    /// Those that programs gave it, with their values.
    /// `ENOMEM` if there is no memory for a copy of them.
    pub fn all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let copy = |bytes: &[u8]| {
            let mut copy = crate::room(bytes.len())?;
            copy.extend_from_slice(bytes);
            Ok(copy)
        };
        let entries = self.entries.lock();
        let mut all = crate::room(entries.len())?;
        for (name, value) in entries.iter() {
            all.push((copy(name)?, copy(value)?));
        }
        Ok(all)
    }

    pub fn remove(&self, name: &[u8]) -> Result<()> {
        if !name.starts_with(b"user.") {
            return Err(Errno::EOPNOTSUPP);
        }
        let mut entries = self.entries.lock();
        let index = entries
            .iter()
            .position(|(key, _)| key == name)
            .ok_or(Errno::ENODATA)?;
        entries.remove(index);
        Ok(())
    }
}
