//! Setting and removing extended attributes.
//!
//! A change reads every attribute of the inode, applies itself to the
//! list, and lays the list out again: in the inode while there is room,
//! `system.data` first, the rest in an attribute block of the inode's own.
//! A block shared with other inodes is left to them, with its reference
//! count lowered, and the inode gets a copy.

use alloc::vec::Vec;

use super::XattrSet;
use crate::inode::{has_crtime, Inode};
use crate::xattr::{
    block_checksum, entry_len, BLOCK_CHECKSUM_AT, BLOCK_HEADER_LEN, ENTRY_LEN,
    INDEX_POSIX_ACL_ACCESS, INDEX_POSIX_ACL_DEFAULT, INDEX_SYSTEM, INLINE_DATA_NAME, MAGIC,
};
use crate::{le16, le32, set16, set32, BlockSource, Error, Filesystem};

/// One attribute as stored: name index, name after the prefix, value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub index: u8,
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Stored {
    /// Whether it is the end of a file kept in its inode, where it stays.
    fn is_inline_data(&self) -> bool {
        self.index == INDEX_SYSTEM && self.name == INLINE_DATA_NAME
    }
}

/// The name index and the rest of a full attribute name; `None` for a
/// namespace ext4 does not store.
fn split_name(name: &[u8]) -> Option<(u8, &[u8])> {
    const PREFIXES: [(&[u8], u8); 6] = [
        (b"system.posix_acl_access", INDEX_POSIX_ACL_ACCESS),
        (b"system.posix_acl_default", INDEX_POSIX_ACL_DEFAULT),
        (b"user.", 1),
        (b"trusted.", 4),
        (b"security.", 6),
        (b"system.richacl", 8),
    ];
    for (prefix, index) in PREFIXES {
        if let Some(rest) = name.strip_prefix(prefix) {
            let exact =
                index == INDEX_POSIX_ACL_ACCESS || index == INDEX_POSIX_ACL_DEFAULT || index == 8;
            if exact && !rest.is_empty() {
                return None;
            }
            if !exact && rest.is_empty() {
                return None;
            }
            return Some((index, rest));
        }
    }
    None
}

/// An entry's hash, as e2fsck checks it: the name, then the value's words.
fn entry_hash(name: &[u8], value: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for &byte in name {
        hash = (hash << 5) ^ (hash >> 27) ^ byte as u32;
    }
    for chunk in value.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        hash = (hash << 16) ^ (hash >> 16) ^ u32::from_le_bytes(word);
    }
    hash
}

/// The value bytes rounded up to the 4-byte padding values take.
fn value_space(len: usize) -> usize {
    (len + 3) & !3
}

/// Converts an ACL from the `posix_acl_xattr` format `setxattr` takes
/// (version 2, 8-byte entries) to ext4's (version 1, 4-byte entries
/// without an id but for named users and groups).
fn ext4_acl(value: &[u8]) -> Result<Vec<u8>, Error> {
    const USER: u16 = 0x02;
    const GROUP: u16 = 0x08;
    if value.len() < 4 || le32(value, 0) != 2 || !(value.len() - 4).is_multiple_of(8) {
        return Err(Error::Invalid);
    }
    let mut out = Vec::with_capacity(value.len());
    out.extend_from_slice(&1u32.to_le_bytes());
    for entry in value[4..].chunks(8) {
        let tag = le16(entry, 0);
        out.extend_from_slice(&entry[..4]);
        if tag == USER || tag == GROUP {
            out.extend_from_slice(&entry[4..8]);
        }
    }
    Ok(out)
}

/// Lays `attrs` out in `area` from byte `first`, with values from the end
/// of `area` and offsets from `base`: entries, a zero word, then values.
/// `None` when they do not fit. No entry has a hash.
fn lay_out(area: &mut [u8], first: usize, base: usize, attrs: &[&Stored]) -> Option<()> {
    let mut at = first;
    let mut values_end = area.len();
    for attr in attrs {
        let entry = entry_len(attr.name.len());
        let space = value_space(attr.value.len());
        if at + entry + 4 > values_end.checked_sub(space)? {
            return None;
        }
        values_end -= space;
        let e = &mut area[at..at + entry];
        e.fill(0);
        e[0] = attr.name.len() as u8;
        e[1] = attr.index;
        let offset = if attr.value.is_empty() {
            0
        } else {
            values_end - base
        };
        set16(e, 2, offset as u16);
        set32(e, 8, attr.value.len() as u32);
        e[ENTRY_LEN..ENTRY_LEN + attr.name.len()].copy_from_slice(&attr.name);
        area[values_end..values_end + attr.value.len()].copy_from_slice(&attr.value);
        area[values_end + attr.value.len()..values_end + space].fill(0);
        at += entry;
    }
    area[at..at + 4].fill(0);
    Some(())
}

/// Parses the entries of `area` from `first`, values at offsets from
/// `base`.
fn parse(area: &[u8], first: usize, base: usize) -> Result<Vec<Stored>, Error> {
    let mut out = Vec::new();
    let mut at = first;
    loop {
        let head = area
            .get(at..at + 4)
            .ok_or(Error::Corrupt("xattr entries"))?;
        if le32(head, 0) == 0 {
            return Ok(out);
        }
        let head = area
            .get(at..at + ENTRY_LEN)
            .ok_or(Error::Corrupt("xattr entries"))?;
        let name_len = head[0] as usize;
        if le32(head, 4) != 0 {
            return Err(Error::Unsupported("ea_inode"));
        }
        let offset = le16(head, 2) as usize;
        let len = le32(head, 8) as usize;
        let name = area
            .get(at + ENTRY_LEN..at + ENTRY_LEN + name_len)
            .ok_or(Error::Corrupt("xattr name"))?;
        let value = (base + offset)
            .checked_add(len)
            .and_then(|end| area.get(base + offset..end))
            .ok_or(Error::Corrupt("xattr value"))?;
        out.push(Stored {
            index: head[1],
            name: name.to_vec(),
            value: value.to_vec(),
        });
        at += entry_len(name_len);
    }
}

impl<S: BlockSource> Filesystem<S> {
    /// The attributes stored in `inode` itself.
    pub(crate) fn ibody_attrs(&self, inode: &Inode) -> Result<Vec<Stored>, Error> {
        if inode.ibody.is_empty() {
            return Ok(Vec::new());
        }
        parse(&inode.ibody, 4, 4)
    }

    /// Stores `attrs` in `inode` itself, or fails with `NoSpace`.
    pub(crate) fn put_ibody(&self, inode: &mut Inode, attrs: &[Stored]) -> Result<(), Error> {
        if attrs.is_empty() {
            inode.ibody = Vec::new();
            return Ok(());
        }
        let len = self.ibody_len(inode);
        if len < 8 {
            return Err(Error::NoSpace);
        }
        let mut area = alloc::vec![0u8; len];
        set32(&mut area, 0, MAGIC);
        // The entries go without a hash, as on Linux, which leaves the hash of
        // an inline directory as it is when it changes a name in place.
        // e2fsck ends at an inode whose hash is wrong.
        let refs: Vec<&Stored> = attrs.iter().collect();
        let base = 4;
        let entries = &mut area[base..];
        lay_out(entries, 0, 0, &refs).ok_or(Error::NoSpace)?;
        inode.ibody = area;
        Ok(())
    }

    /// The attributes in `inode`'s attribute block, and its reference count.
    fn block_attrs(&self, inode: &Inode) -> Result<(Vec<Stored>, u32), Error> {
        if inode.file_acl == 0 {
            return Ok((Vec::new(), 0));
        }
        let number = inode.file_acl;
        if number <= self.sb.first_data_block as u64 || number >= self.sb.blocks_count {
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
        Ok((parse(&block, BLOCK_HEADER_LEN, 0)?, le32(&block, 4)))
    }

    /// Lets go of `inode`'s attribute block: frees it if `inode` was its
    /// last user, else lowers its reference count. Updates `i_blocks`.
    pub(crate) fn release_xattr_block(&mut self, inode: &mut Inode) -> Result<(), Error> {
        if inode.file_acl == 0 {
            return Ok(());
        }
        let number = inode.file_acl;
        let (_, refcount) = self.block_attrs(inode)?;
        if refcount <= 1 {
            self.free_blocks(number, 1)?;
        } else {
            let seed = self.sb.csum_seed;
            let block = self.block_mut(number)?;
            set32(block, 4, refcount - 1);
            if let Some(seed) = seed {
                let sum = block_checksum(seed, number, block);
                set32(block, BLOCK_CHECKSUM_AT, sum);
            }
        }
        inode.file_acl = 0;
        inode.blocks = inode.blocks.saturating_sub(self.sectors_per_block());
        Ok(())
    }

    /// Writes `attrs` as `inode`'s attribute block, in a block of its own.
    fn put_block_attrs(&mut self, inode: &mut Inode, mut attrs: Vec<Stored>) -> Result<(), Error> {
        if attrs.is_empty() {
            return self.release_xattr_block(inode);
        }
        // Linux finds block entries by a sorted search.
        attrs.sort_unstable_by(|a, b| {
            (a.index, a.name.len(), &a.name).cmp(&(b.index, b.name.len(), &b.name))
        });
        let bs = self.sb.block_size as usize;
        let mut block = alloc::vec![0u8; bs];
        let refs: Vec<&Stored> = attrs.iter().collect();
        lay_out(&mut block, BLOCK_HEADER_LEN, 0, &refs).ok_or(Error::NoSpace)?;
        set32(&mut block, 0, MAGIC);
        set32(&mut block, 4, 1);
        set32(&mut block, 8, 1);
        let mut hash: u32 = 0;
        let mut at = BLOCK_HEADER_LEN;
        for attr in &attrs {
            let entry = entry_hash(&attr.name, &attr.value);
            set32(&mut block, at + 12, entry);
            hash = (hash << 16) ^ (hash >> 16) ^ entry;
            at += entry_len(attr.name.len());
        }
        set32(&mut block, 12, hash);
        let shared = inode.file_acl != 0 && self.block_attrs(inode)?.1 > 1;
        let number = if inode.file_acl != 0 && !shared {
            inode.file_acl
        } else {
            if shared {
                // Before the allocation, so that nothing fails after it.
                self.block_mut(inode.file_acl)?;
            }
            let goal = self.inode_goal(inode.ino);
            let (number, _) = self.alloc_blocks(goal, 1)?;
            self.release_xattr_block(inode)?;
            inode.blocks += self.sectors_per_block();
            inode.file_acl = number;
            number
        };
        if let Some(seed) = self.sb.csum_seed {
            let sum = block_checksum(seed, number, &block);
            set32(&mut block, BLOCK_CHECKSUM_AT, sum);
        }
        self.block_new(number)?.copy_from_slice(&block);
        Ok(())
    }

    /// Gives `inode`, whose block is in the transaction, the bytes for fields
    /// that the superblock asks for if it has fewer, and writes it then. Its
    /// attributes move behind them, and those that find no room there go to
    /// its attribute block. If that has no room either, the inode gets the
    /// fewest bytes that the superblock allows, or stays as it is. Fails only
    /// with `WouldWait`.
    pub(crate) fn enlarge(&mut self, inode: &mut Inode) -> Result<(), Error> {
        for extra in [self.sb.want_extra_isize, self.sb.min_extra_isize] {
            if inode.extra_isize >= extra {
                break;
            }
            let mut larger = inode.clone();
            larger.extra_isize = extra;
            if has_crtime(extra) {
                larger.crtime.get_or_insert_default();
            }
            match self.make_room(inode, &mut larger) {
                Ok(()) => {
                    *inode = larger;
                    return self.write_inode(inode);
                }
                Err(Error::WouldWait) => return Err(Error::WouldWait),
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// Lays the attributes of `inode` out in `larger`, a copy of it with more
    /// fields. Changes nothing but `larger` when it fails.
    fn make_room(&mut self, inode: &Inode, larger: &mut Inode) -> Result<(), Error> {
        let space = |attr: &Stored| entry_len(attr.name.len()) + value_space(attr.value.len());
        let mut inside = self.ibody_attrs(inode)?;
        let mut moved = Vec::new();
        while self.put_ibody(larger, &inside).is_err() {
            // The smallest that makes enough room, or else the largest.
            let taken = 8 + inside.iter().map(space).sum::<usize>();
            let lacks = taken.saturating_sub(self.ibody_len(larger));
            let movable = inside.iter().enumerate();
            let movable = movable.filter(|(_, attr)| !attr.is_inline_data());
            let (at, _) = movable
                .min_by_key(|(_, attr)| match space(attr) {
                    enough if enough >= lacks => (false, enough),
                    less => (true, usize::MAX - less),
                })
                .ok_or(Error::NoSpace)?;
            moved.push(inside.remove(at));
        }
        if moved.is_empty() {
            return Ok(());
        }
        let (mut in_block, _) = self.block_attrs(inode)?;
        in_block.append(&mut moved);
        self.put_block_attrs(larger, in_block)
    }

    /// Sets `name` to `value` on `inode`, or removes it when `value` is
    /// `None`. Updates the inode's attribute area, block and `i_blocks`;
    /// the caller writes the inode, whose block is in the transaction, or
    /// drops it when this fails, which changes nothing else.
    pub(crate) fn change_xattr(
        &mut self,
        inode: &mut Inode,
        name: &[u8],
        value: Option<&[u8]>,
        how: XattrSet,
    ) -> Result<(), Error> {
        let (index, rest) = split_name(name).ok_or(Error::Unsupported("xattr namespace"))?;
        if rest.len() > 255 {
            return Err(Error::NameTooLong);
        }
        let value = match (index, value) {
            (INDEX_POSIX_ACL_ACCESS | INDEX_POSIX_ACL_DEFAULT, Some(value)) => {
                Some(ext4_acl(value)?)
            }
            (_, value) => value.map(<[u8]>::to_vec),
        };
        let inline = self.ibody_attrs(inode)?;
        let (in_block, _) = self.block_attrs(inode)?;
        let mut all: Vec<Stored> = inline.into_iter().chain(in_block).collect();
        let at = all
            .iter()
            .position(|attr| attr.index == index && attr.name == rest);
        match (at, how, &value) {
            (Some(_), XattrSet::Create, Some(_)) => return Err(Error::Exists),
            (None, XattrSet::Replace, _) | (None, _, None) => return Err(Error::NotFound),
            _ => {}
        }
        match (at, value) {
            (Some(at), Some(value)) => all[at].value = value,
            (Some(at), None) => {
                all.remove(at);
            }
            (None, Some(value)) => all.push(Stored {
                index,
                name: rest.to_vec(),
                value,
            }),
            (None, None) => unreachable!("refused above"),
        }
        if all
            .iter()
            .any(|attr| attr.value.len() > self.sb.block_size as usize)
        {
            return Err(Error::NoSpace);
        }
        // `system.data` stays in the inode; then as many as fit there.
        all.sort_by_key(|attr| !attr.is_inline_data());
        let mut inode_attrs: Vec<Stored> = Vec::new();
        let mut block_attrs: Vec<Stored> = Vec::new();
        for attr in all {
            let mut trial = inode_attrs.clone();
            trial.push(attr.clone());
            let mut probe = inode.clone();
            if block_attrs.is_empty() && self.put_ibody(&mut probe, &trial).is_ok() {
                inode_attrs = trial;
            } else {
                block_attrs.push(attr);
            }
        }
        self.ready_inode(inode.ino)?;
        self.put_ibody(inode, &inode_attrs)?;
        self.put_block_attrs(inode, block_attrs)
    }
}
