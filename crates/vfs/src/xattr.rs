//! Extended attributes of a filesystem that keeps them in memory.

use alloc::{collections::BTreeMap, vec::Vec};

use crate::{Errno, Result, XATTR_CREATE, XATTR_REPLACE};

/// What one inode may hold: that many attributes, whose values have that
/// many bytes between them.
const MAX_COUNT: usize = 128;
const MAX_BYTES: usize = 128 << 10;

/// The attributes of one inode, in the `user.`, `trusted.` and `security.`
/// namespaces, and its access control lists, which nothing here follows; any
/// other is refused with `EOPNOTSUPP`. The methods return what those of [`Inode`](crate::Inode)
/// do.
#[derive(Debug, Default)]
pub struct Xattrs(BTreeMap<Vec<u8>, Vec<u8>>);

impl Xattrs {
    pub const fn new() -> Xattrs {
        Xattrs(BTreeMap::new())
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
        if count >= MAX_COUNT || bytes + value.len() > MAX_BYTES {
            return Err(Errno::ENOSPC);
        }
        self.0.insert(name.to_vec(), value.to_vec());
        Ok(())
    }

    pub fn remove(&mut self, name: &[u8]) -> Result<()> {
        check_namespace(name)?;
        self.0.remove(name).map(drop).ok_or(Errno::ENODATA)
    }
}

fn check_namespace(name: &[u8]) -> Result<()> {
    let namespaces: [&[u8]; 3] = [b"user.", b"trusted.", b"security."];
    let lists: [&[u8]; 2] = [b"system.posix_acl_access", b"system.posix_acl_default"];
    if namespaces.iter().any(|prefix| name.starts_with(prefix)) || lists.contains(&name) {
        Ok(())
    } else {
        Err(Errno::EOPNOTSUPP)
    }
}
