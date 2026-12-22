//! Extended attributes, inode flags and POSIX ACLs of held inodes.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

use unit::tmpfiles::{self, Item};
use unit::words;

use super::{gather, links_are_protected, problem, Held};
use crate::sys::check;
use crate::users;

/// Applies an item to a file, and with an upper case letter to all below it.
pub(super) fn apply(item: &Item, held: Held, letter: char) -> io::Result<()> {
    let mut outcome = apply_one(item, &held, letter);
    if letter.is_ascii_uppercase() && held.metadata()?.is_dir() {
        gather(
            &mut outcome,
            held.each_below(|file| apply_one(item, file, letter)),
        );
    }
    outcome
}

fn apply_one(item: &Item, held: &Held, letter: char) -> io::Result<()> {
    let found = held.metadata()?;
    let arg = item.argument.as_deref().unwrap_or_default();
    let path = CString::new(held.path().as_os_str().as_bytes())?;
    if !found.is_symlink() {
        match letter.to_ascii_lowercase() {
            't' => {
                for word in words::split(arg).map_err(|e| problem(e.to_string()))? {
                    let (name, value) =
                        word.split_once('=').ok_or_else(|| problem(word.clone()))?;
                    set(&path, name, value.as_bytes())?;
                }
            }
            'h' if found.is_file() || found.is_dir() => {
                let file = File::open(held.path())?;
                if let Err(error) = flags(&file, found.is_dir(), arg) {
                    eprintln!("<4>{}: cannot set file flags: {error}", item.path);
                }
            }
            'a' => {
                if !found.is_dir() && found.nlink() > 1 && !links_are_protected() {
                    return Err(problem("the file has other names".to_string()));
                }
                for default in [false, true] {
                    if default && !found.is_dir() {
                        continue;
                    }
                    if let Err(error) = acl(&path, &found, default, arg, item.force) {
                        if error.raw_os_error() != Some(libc::EOPNOTSUPP) {
                            return Err(error);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn set(path: &CString, name: &str, value: &[u8]) -> io::Result<()> {
    let name = CString::new(name)?;
    // SAFETY: path and name are terminated and value covers its byte count.
    check(unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    })
    .map(drop)
}

/// Flag bits from linux/fs.h. '=' replaces just those tmpfiles understands.
pub(super) fn flags(file: &File, directory: bool, arg: &str) -> io::Result<()> {
    const FLAGS: [(char, u32); 15] = [
        ('s', 1),
        ('u', 2),
        ('c', 4),
        ('S', 8),
        ('i', 16),
        ('a', 32),
        ('d', 64),
        ('A', 128),
        ('j', 0x4000),
        ('t', 0x8000),
        ('D', 0x10000),
        ('T', 0x20000),
        ('e', 0x80000),
        ('C', 0x800000),
        ('P', 0x20000000),
    ];
    let mut bits = 0;
    for c in arg.strip_prefix(['+', '-', '=']).unwrap_or(arg).chars() {
        bits |= FLAGS
            .iter()
            .find(|(key, _)| *key == c)
            .ok_or_else(|| problem(format!("unknown flag {c}")))?
            .1;
    }
    let mask = if arg.starts_with('=') {
        FLAGS.iter().fold(0, |all, (_, bit)| all | bit)
    } else {
        bits
    };
    if arg.starts_with('-') {
        bits = 0;
    }
    if !directory {
        bits &= !0x10000;
    }
    let mut old = 0u32;
    // SAFETY: both ioctls take the address of a 32-bit flags word.
    check(unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut old) })?;
    let new = (old & !mask) | bits;
    let change = |value: u32| {
        // SAFETY: the flags word lives through the ioctl.
        check(unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &value) }).map(drop)
    };
    if old != new && change(new).is_err() {
        // Filesystems may reject a subset, e.g. no-COW on ext4.
        for bit in FLAGS.map(|(_, bit)| bit) {
            if (old ^ new) & bit != 0 {
                match change(old ^ bit) {
                    Ok(()) => old ^= bit,
                    Err(error) => eprintln!("<4>cannot change inode flag {bit:#x}: {error}"),
                }
            }
        }
    }
    Ok(())
}

// Linux's POSIX ACL xattr stores entries ordered by tag, then by ID.
type Entries = BTreeMap<(u16, u32), u16>;
const USER_OBJ: u16 = 1;
const USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const GROUP: u16 = 8;
const MASK: u16 = 16;
const OTHER: u16 = 32;
const NONE: u32 = u32::MAX;

fn read_acl(path: &CString, name: &str) -> io::Result<Entries> {
    let name = CString::new(name)?;
    let mut bytes = vec![0u8; 65536];
    // SAFETY: both strings are terminated and bytes has the given length.
    let n = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENODATA) => Ok(Entries::new()),
            _ => Err(error),
        };
    }
    let mut entries = Entries::new();
    for entry in bytes[..n as usize]
        .get(4..)
        .unwrap_or_default()
        .as_chunks::<8>()
        .0
    {
        let tag = u16::from_le_bytes([entry[0], entry[1]]);
        let bits = u16::from_le_bytes([entry[2], entry[3]]);
        let id = u32::from_le_bytes(entry[4..].try_into().unwrap());
        entries.insert((tag, id), bits);
    }
    Ok(entries)
}

fn base(entries: &mut Entries, mode: u32) {
    for (tag, shift) in [(USER_OBJ, 6), (GROUP_OBJ, 3), (OTHER, 0)] {
        entries
            .entry((tag, NONE))
            .or_insert(((mode >> shift) & 7) as u16);
    }
}

fn acl(
    path: &CString,
    found: &std::fs::Metadata,
    default: bool,
    arg: &str,
    merge: bool,
) -> io::Result<()> {
    let name = if default {
        "system.posix_acl_default"
    } else {
        "system.posix_acl_access"
    };
    let mut rules = Vec::new();
    for rule in arg.split(',') {
        let fields: Vec<_> = rule.trim().split(':').collect();
        match fields.as_slice() {
            ["default" | "d", tag, id, perms] if default => rules.push((*tag, *id, *perms)),
            [tag, id, perms] if !default => rules.push((*tag, *id, *perms)),
            _ => {}
        }
    }
    if rules.is_empty() {
        return Ok(());
    }
    let mut entries = if merge {
        read_acl(path, name)?
    } else {
        Entries::new()
    };
    if merge && !default && entries.is_empty() {
        base(&mut entries, found.mode());
    }
    let execute = default
        || found.is_dir()
        || found.mode() & 0o111 != 0
        || rules.iter().any(|(_, _, p)| p.contains('x'));
    for (tag, id, perms) in rules {
        let invalid = || problem(format!("invalid ACL: {arg}"));
        let key = match (tag, id) {
            ("user" | "u", "") => (USER_OBJ, NONE),
            ("group" | "g", "") => (GROUP_OBJ, NONE),
            ("mask" | "m", "") => (MASK, NONE),
            ("other" | "o", "") => (OTHER, NONE),
            ("user" | "u", id) => (
                USER,
                tmpfiles::numeric_id(id)
                    .or_else(|| users::user(id).map(|u| u.uid))
                    .ok_or_else(invalid)?,
            ),
            ("group" | "g", id) => (
                GROUP,
                tmpfiles::numeric_id(id)
                    .or_else(|| users::group(id))
                    .ok_or_else(invalid)?,
            ),
            _ => return Err(invalid()),
        };
        let mut bits = 0;
        for c in perms.chars() {
            bits |= match c {
                'r' => 4,
                'w' => 2,
                'x' => 1,
                'X' => u16::from(execute),
                '-' => 0,
                _ => return Err(invalid()),
            };
        }
        entries.insert(key, bits);
    }
    if entries.keys().any(|(tag, _)| matches!(*tag, USER | GROUP)) {
        let mask = entries
            .iter()
            .filter(|((tag, _), _)| matches!(*tag, USER | GROUP_OBJ | GROUP))
            .fold(0, |bits, (_, perm)| bits | perm);
        entries.entry((MASK, NONE)).or_insert(mask);
    }
    base(&mut entries, found.mode());
    let mut bytes = 2u32.to_le_bytes().to_vec();
    for ((tag, id), bits) in entries {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(bits.to_le_bytes());
        bytes.extend(id.to_le_bytes());
    }
    set(path, name, &bytes)
}
