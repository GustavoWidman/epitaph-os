//! The options of `mount`, and how the tables of mounts show them.

use alloc::{format, string::String};

use abi::Errno;

use crate::PROTOCOL;

/// The oldest protocol that Linux has.
const OLDEST: u32 = 3;

/// What a mount is asked to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// The end of the daemon's pipe to write to.
    pub fd: i32,
    /// The process group of the daemon. `None` for that of who mounts.
    pub pgrp: Option<i32>,
    /// The owner of the directory. `None` for who mounts.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub shown: Shown,
}

/// The part of the options that is only there to be shown, but for `strict`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    oldest: u32,
    newest: u32,
    /// `offset` instead of `direct`.
    is_offset: bool,
    /// Only what makes the daemon mount something counts as a use, and not
    /// each walk into the mount.
    pub is_strict: bool,
    /// Tools leave the mount out of what they show.
    is_ignored: bool,
}

/// The options as they are given, of which some may be missing.
#[derive(Default)]
struct Given {
    fd: Option<i32>,
    pgrp: Option<i32>,
    uid: Option<u32>,
    gid: Option<u32>,
    oldest: Option<u32>,
    newest: Option<u32>,
    is_offset: Option<bool>,
    is_strict: bool,
    is_ignored: bool,
}

impl Given {
    fn parse(text: &[u8]) -> Result<Given, Errno> {
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        let mut given = Given::default();
        for option in text.split(',').filter(|option| !option.is_empty()) {
            match option.split_once('=') {
                Some(("fd", value)) => given.fd = Some(number(value)?),
                Some(("pgrp", value)) => given.pgrp = Some(number(value)?),
                Some(("uid", value)) => given.uid = Some(number(value)?),
                Some(("gid", value)) => given.gid = Some(number(value)?),
                Some(("minproto", value)) => given.oldest = Some(number(value)?),
                Some(("maxproto", value)) => given.newest = Some(number(value)?),
                None if option == "direct" => given.is_offset = Some(false),
                None if option == "offset" => given.is_offset = Some(true),
                None if option == "indirect" => given.is_offset = None,
                None if option == "strictexpire" => given.is_strict = true,
                None if option == "ignore" => given.is_ignored = true,
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(given)
    }
}

/// `EINVAL` if one of the options in `text` is none of an autofs. Others may
/// be missing.
pub fn check(text: &[u8]) -> Result<(), Errno> {
    Given::parse(text).map(drop)
}

impl Options {
    /// `EINVAL` for an option that autofs does not have, for a daemon that
    /// does not speak protocol 5, and for an indirect autofs, which is what
    /// one without `direct` or `offset` is.
    pub fn parse(text: &[u8]) -> Result<Options, Errno> {
        let given = Given::parse(text)?;
        let oldest = given.oldest.unwrap_or(OLDEST);
        let newest = given.newest.unwrap_or(PROTOCOL);
        if oldest > PROTOCOL || newest < PROTOCOL {
            return Err(Errno::EINVAL);
        }
        Ok(Options {
            fd: given.fd.ok_or(Errno::EINVAL)?,
            pgrp: given.pgrp,
            uid: given.uid,
            gid: given.gid,
            shown: Shown {
                oldest,
                newest,
                is_offset: given.is_offset.ok_or(Errno::EINVAL)?,
                is_strict: given.is_strict,
                is_ignored: given.is_ignored,
            },
        })
    }
}

/// A number as `fs_parse` takes it: decimal, octal or hexadecimal by how it
/// begins.
fn number<T: TryFrom<u64>>(text: &str) -> Result<T, Errno> {
    let (digits, radix) = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(digits) => (digits, 16),
        None if text.len() > 1 && text.starts_with('0') => (&text[1..], 8),
        None => (text, 10),
    };
    let is_plain = digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    let number = u64::from_str_radix(digits, radix).ok();
    let number = number.filter(|_| is_plain);
    number
        .and_then(|number| T::try_from(number).ok())
        .ok_or(Errno::EINVAL)
}

/// What changes while the autofs is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Current {
    /// The number that the pipe had in the daemon, and its inode number.
    /// `None` without a daemon.
    pub pipe: Option<(i32, u64)>,
    pub pgrp: i32,
    /// The owner, as far as it is not root.
    pub uid: u32,
    pub gid: u32,
    /// In seconds.
    pub timeout: u64,
}

impl Shown {
    /// `AUTOFS_TYPE_DIRECT` or `AUTOFS_TYPE_OFFSET`.
    pub fn kind(&self) -> u32 {
        match self.is_offset {
            true => 4,
            false => 2,
        }
    }

    /// The options as `/proc/mounts` shows them, each after a comma.
    pub fn text(&self, now: &Current) -> String {
        let (fd, ino) = match now.pipe {
            Some((fd, ino)) => (fd, ino as i64),
            None => (-1, -1),
        };
        let mut text = format!(",fd={fd}");
        for (name, id) in [("uid", now.uid), ("gid", now.gid)] {
            if id != 0 {
                text += &format!(",{name}={id}");
            }
        }
        text += &format!(
            ",pgrp={},timeout={},minproto={},maxproto={},{}",
            now.pgrp,
            now.timeout,
            self.oldest,
            self.newest,
            if self.is_offset { "offset" } else { "direct" }
        );
        if self.is_strict {
            text += ",strictexpire";
        }
        if self.is_ignored {
            text += ",ignore";
        }
        text += &format!(",pipe_ino={ino}");
        text
    }
}
