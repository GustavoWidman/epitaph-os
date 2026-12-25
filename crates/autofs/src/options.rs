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
    kind: Type,
    /// Only what makes the daemon mount something counts as a use, and not
    /// each walk into the mount.
    pub is_strict: bool,
    /// Tools leave the mount out of what they show.
    is_ignored: bool,
}

/// Where in an autofs something is mounted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Type {
    /// On the names in its root.
    #[default]
    Indirect,
    /// On its root.
    Direct,
    /// The same, for an autofs within what is mounted on another.
    Offset,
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
    kind: Type,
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
                None if option == "direct" => given.kind = Type::Direct,
                None if option == "offset" => given.kind = Type::Offset,
                None if option == "indirect" => given.kind = Type::Indirect,
                None if option == "strictexpire" => given.is_strict = true,
                None if option == "ignore" => given.is_ignored = true,
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(given)
    }

    /// `EINVAL` for a daemon that does not speak protocol 5.
    fn shown(&self) -> Result<Shown, Errno> {
        let oldest = self.oldest.unwrap_or(OLDEST);
        let newest = self.newest.unwrap_or(PROTOCOL);
        match oldest <= PROTOCOL && newest >= PROTOCOL {
            true => Ok(Shown {
                oldest,
                newest,
                kind: self.kind,
                is_strict: self.is_strict,
                is_ignored: self.is_ignored,
            }),
            false => Err(Errno::EINVAL),
        }
    }
}

/// `EINVAL` if one of the options in `text` is none of an autofs. Others may
/// be missing.
pub fn check(text: &[u8]) -> Result<(), Errno> {
    Given::parse(text).map(drop)
}

impl Options {
    /// `EINVAL` for an option that autofs does not have, and for a daemon
    /// that does not speak protocol 5.
    pub fn parse(text: &[u8]) -> Result<Options, Errno> {
        let given = Given::parse(text)?;
        let shown = given.shown()?;
        Ok(Options {
            fd: given.fd.ok_or(Errno::EINVAL)?,
            pgrp: given.pgrp,
            uid: given.uid,
            gid: given.gid,
            shown,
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
    /// The number that `AUTOFS_TYPE_*` has for its type.
    pub fn kind(&self) -> u32 {
        match self.kind {
            Type::Indirect => 1,
            Type::Direct => 2,
            Type::Offset => 4,
        }
    }

    pub fn is_indirect(&self) -> bool {
        self.kind == Type::Indirect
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
            ",pgrp={},timeout={},{},pipe_ino={ino}",
            now.pgrp,
            now.timeout,
            self.settings()
        );
        text
    }

    /// Those of the options that stay as they are, in the form that `mount`
    /// takes.
    pub fn settings(&self) -> String {
        let mut text = format!(
            "minproto={},maxproto={},{}",
            self.oldest,
            self.newest,
            match self.kind {
                Type::Indirect => "indirect",
                Type::Direct => "direct",
                Type::Offset => "offset",
            }
        );
        if self.is_strict {
            text += ",strictexpire";
        }
        if self.is_ignored {
            text += ",ignore";
        }
        text
    }

    /// From what [`Shown::settings`] returns.
    pub fn parse(text: &[u8]) -> Result<Shown, Errno> {
        Given::parse(text)?.shown()
    }
}
