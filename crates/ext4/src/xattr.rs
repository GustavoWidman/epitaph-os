//! Extended attributes, in the inode and in an attribute block.

use alloc::vec::Vec;

use crate::crc::crc32c;
use crate::inode::Inode;
use crate::{le16, le32, BlockSource, Error, Filesystem};

pub(crate) const MAGIC: u32 = 0xEA02_0000;
/// The attribute block header: magic, refcount, blocks, hash, checksum and
/// reserved words.
pub(crate) const BLOCK_HEADER_LEN: usize = 32;
pub(crate) const BLOCK_CHECKSUM_AT: usize = 16;
/// An entry's fixed part, before its name.
pub(crate) const ENTRY_LEN: usize = 16;
pub(crate) const INDEX_POSIX_ACL_ACCESS: u8 = 2;
pub(crate) const INDEX_POSIX_ACL_DEFAULT: u8 = 3;
pub(crate) const INDEX_SYSTEM: u8 = 7;
/// The name, under `system.`, of the attribute that continues inline data.
pub(crate) const INLINE_DATA_NAME: &[u8] = b"data";

/// One extended attribute, with its full name (`user.x`, `security.x`,
/// `system.posix_acl_access`...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

/// The prefix that attribute name index `index` stands for.
pub(crate) fn prefix(index: u8) -> Option<&'static [u8]> {
    Some(match index {
        1 => b"user.",
        INDEX_POSIX_ACL_ACCESS => b"system.posix_acl_access",
        INDEX_POSIX_ACL_DEFAULT => b"system.posix_acl_default",
        4 => b"trusted.",
        6 => b"security.",
        INDEX_SYSTEM => b"system.",
        8 => b"system.richacl",
        _ => return None,
    })
}

/// Whether the in-inode area after `i_extra_isize` holds attributes.
pub(crate) fn has_ibody(area: &[u8]) -> bool {
    area.len() >= 4 && le32(area, 0) == MAGIC
}

/// The bytes of an entry with a `name_len`-byte name, padded to 4.
pub(crate) fn entry_len(name_len: usize) -> usize {
    (ENTRY_LEN + name_len + 3) & !3
}

/// One raw entry: name index, name without prefix, value.
struct Raw<'a> {
    index: u8,
    name: &'a [u8],
    value: &'a [u8],
}

/// Calls `f` for each entry of `area` from byte `first` until the four zero
/// bytes that end the list; values are at `e_value_offs` from `value_base`.
fn walk<'a>(
    area: &'a [u8],
    first: usize,
    value_base: usize,
    mut f: impl FnMut(Raw<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut at = first;
    loop {
        let Some(head) = area.get(at..at + 4) else {
            return Err(Error::Corrupt("xattr entries"));
        };
        if le32(head, 0) == 0 {
            return Ok(());
        }
        let Some(head) = area.get(at..at + ENTRY_LEN) else {
            return Err(Error::Corrupt("xattr entries"));
        };
        let name_len = head[0] as usize;
        let value_offset = le16(head, 2) as usize;
        let value_inode = le32(head, 4);
        let value_len = le32(head, 8) as usize;
        if value_inode != 0 {
            return Err(Error::Unsupported("ea_inode"));
        }
        let name = area
            .get(at + ENTRY_LEN..at + ENTRY_LEN + name_len)
            .ok_or(Error::Corrupt("xattr name"))?;
        let value_start = value_base + value_offset;
        let value = value_start
            .checked_add(value_len)
            .and_then(|end| area.get(value_start..end))
            .ok_or(Error::Corrupt("xattr value"))?;
        f(Raw {
            index: head[1],
            name,
            value,
        })?;
        at += entry_len(name_len);
    }
}

/// The `system.data` value that continues `inode`'s inline data, empty when
/// the inode has none.
pub(crate) fn inline_tail(inode: &Inode) -> Result<&[u8], Error> {
    let mut tail: &[u8] = &[];
    if !inode.ibody.is_empty() {
        walk(&inode.ibody, 4, 4, |raw| {
            if raw.index == INDEX_SYSTEM && raw.name == INLINE_DATA_NAME {
                tail = raw.value;
            }
            Ok(())
        })?;
    }
    Ok(tail)
}

/// The checksum of attribute block `block` stored at filesystem block
/// `number`, its checksum field taken as zero.
pub(crate) fn block_checksum(fs_seed: u32, number: u64, block: &[u8]) -> u32 {
    let crc = crc32c(
        crc32c(fs_seed, &number.to_le_bytes()),
        &block[..BLOCK_CHECKSUM_AT],
    );
    crc32c(crc32c(crc, &[0; 4]), &block[BLOCK_CHECKSUM_AT + 4..])
}

impl<S: BlockSource> Filesystem<S> {
    /// Every extended attribute of `inode`, in-inode ones first, then those
    /// in its attribute block (checksum verified), except `system.data`,
    /// which holds inline data. POSIX ACLs come in the `posix_acl_xattr`
    /// format `getxattr` returns, not ext4's on-disk one. Attributes with a
    /// name index this reader does not know are left out.
    pub fn xattrs(&self, inode: &Inode) -> Result<Vec<Xattr>, Error> {
        let mut out = Vec::new();
        let mut push = |raw: Raw<'_>| {
            let Some(prefix) = prefix(raw.index) else {
                return Ok(());
            };
            if raw.index == INDEX_SYSTEM && raw.name == INLINE_DATA_NAME {
                return Ok(());
            }
            let value = match raw.index {
                INDEX_POSIX_ACL_ACCESS | INDEX_POSIX_ACL_DEFAULT => posix_acl(raw.value)?,
                _ => raw.value.to_vec(),
            };
            out.push(Xattr {
                name: [prefix, raw.name].concat(),
                value,
            });
            Ok(())
        };
        if !inode.ibody.is_empty() {
            walk(&inode.ibody, 4, 4, &mut push)?;
        }
        if inode.file_acl != 0 {
            let number = inode.file_acl;
            if number <= self.sb.first_data_block as u64 {
                return Err(Error::Corrupt("xattr block location"));
            }
            let block = self.read_block(number)?;
            if le32(&block, 0) != MAGIC || le32(&block, 8) != 1 {
                return Err(Error::Corrupt("xattr block header"));
            }
            if let Some(seed) = self.sb.csum_seed {
                if block_checksum(seed, number, &block) != le32(&block, BLOCK_CHECKSUM_AT) {
                    return Err(Error::Checksum("xattr block"));
                }
            }
            walk(&block, BLOCK_HEADER_LEN, 0, &mut push)?;
        }
        Ok(out)
    }
}

/// Converts an ACL from ext4's format (version 1, with 4-byte entries for
/// the owner, group, mask and other, and 8-byte ones with an id for named
/// users and groups) to the `posix_acl_xattr` one (version 2, every entry 8
/// bytes, `u32::MAX` as the id of those without one).
fn posix_acl(stored: &[u8]) -> Result<Vec<u8>, Error> {
    const USER: u16 = 0x02;
    const GROUP: u16 = 0x08;
    if stored.len() < 4 || le32(stored, 0) != 1 {
        return Err(Error::Corrupt("acl"));
    }
    let mut out = Vec::with_capacity(2 * stored.len());
    out.extend_from_slice(&2u32.to_le_bytes());
    let mut at = 4;
    while at < stored.len() {
        let entry = stored.get(at..at + 4).ok_or(Error::Corrupt("acl"))?;
        let tag = le16(entry, 0);
        let id = if tag == USER || tag == GROUP {
            let id = stored.get(at + 4..at + 8).ok_or(Error::Corrupt("acl"))?;
            at += 8;
            le32(id, 0)
        } else {
            at += 4;
            u32::MAX
        };
        out.extend_from_slice(entry);
        out.extend_from_slice(&id.to_le_bytes());
    }
    Ok(out)
}
