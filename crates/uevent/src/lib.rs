//! The events by which the kernel tells programs such as udev of its devices,
//! as Linux writes them, and the requests for one that a program writes to
//! the `uevent` file of a device.

#![no_std]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};

use abi::Errno;

/// The most bytes the keys of an event take, and one that a program sends.
pub const MESSAGE_MAX: usize = 2048;
/// The length of a UUID as text.
const UUID: usize = 36;

/// What happened to a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Add,
    Remove,
    Change,
    /// It has another name or place.
    Move,
    Online,
    Offline,
    /// A driver took it on, or let go of it.
    Bind,
    Unbind,
}

impl Action {
    pub const ALL: [Action; 8] = [
        Action::Add,
        Action::Remove,
        Action::Change,
        Action::Move,
        Action::Online,
        Action::Offline,
        Action::Bind,
        Action::Unbind,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Action::Add => "add",
            Action::Remove => "remove",
            Action::Change => "change",
            Action::Move => "move",
            Action::Online => "online",
            Action::Offline => "offline",
            Action::Bind => "bind",
            Action::Unbind => "unbind",
        }
    }
}

/// An event about one device.
#[derive(Clone, Copy, Debug)]
pub struct Event<'a> {
    pub action: Action,
    /// The directory of the device, from the root of sysfs, without a slash
    /// before it.
    pub path: &'a str,
    pub subsystem: &'a str,
    /// What goes before the keys of the device: those of its [`Request`], or
    /// of what happened.
    pub first: &'a [String],
    /// The keys of the device, a line each, as its `uevent` file has them.
    pub keys: &'a str,
}

impl Event<'_> {
    /// The message that tells of it as event `number`: its keys, each with a
    /// zero after it. `ENOMEM` if they are more than an event holds.
    pub fn message(&self, number: u64) -> Result<Vec<u8>, Errno> {
        let (action, path) = (self.action.name(), self.path);
        let mut message = format!("{action}@/{path}\0").into_bytes();
        let head = message.len();
        let mut add = |key: &str| {
            message.extend(key.as_bytes());
            message.push(0);
        };
        add(&format!("ACTION={action}"));
        add(&format!("DEVPATH=/{path}"));
        add(&format!("SUBSYSTEM={}", self.subsystem));
        self.first.iter().for_each(|key| add(key));
        // Nobody is to load the driver that just let go of the device.
        let stays = |key: &&str| self.action != Action::Unbind || !key.starts_with("MODALIAS=");
        self.keys.lines().filter(stays).for_each(&mut add);
        add(&format!("SEQNUM={number}"));
        match message.len() - head > MESSAGE_MAX {
            true => Err(Errno::ENOMEM),
            false => Ok(message),
        }
    }
}

/// A program asks for an event: it wrote
/// `<action> [<uuid> [<key>=<value> ...]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub action: Action,
    /// What tells the event from those of the kernel: `SYNTH_UUID`, which is
    /// zero if the program gave none, and its keys as `SYNTH_ARG_<key>`.
    pub keys: Vec<String>,
}

impl Request {
    pub fn parse(text: &[u8]) -> Result<Request, Errno> {
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        let text = text.strip_suffix(b"\0").unwrap_or(text);
        let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
        let (name, rest) = match text.split_once(' ') {
            Some((name, rest)) => (name, Some(rest)),
            None => (text, None),
        };
        let mut actions = Action::ALL.into_iter();
        let action = actions.find(|action| action.name() == name);
        let action = action.ok_or(Errno::EINVAL)?;
        let keys = match rest {
            Some(rest) => keys(rest).ok_or(Errno::EINVAL)?,
            None => Vec::from(["SYNTH_UUID=0".into()]),
        };
        Ok(Request { action, keys })
    }
}

/// The keys `<uuid> [<key>=<value> ...]` stand for.
fn keys(text: &str) -> Option<Vec<String>> {
    let mut words = text.split(' ');
    let uuid = words.next().filter(|uuid| is_uuid(uuid))?;
    let mut keys = Vec::from([format!("SYNTH_UUID={uuid}")]);
    for word in words {
        let (key, value) = word.split_once('=')?;
        let plain =
            |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric());
        if !plain(key) || !plain(value) {
            return None;
        }
        keys.push(format!("SYNTH_ARG_{key}={value}"));
    }
    Some(keys)
}

fn is_uuid(text: &str) -> bool {
    let fits = |(at, byte): (usize, u8)| match at {
        8 | 13 | 18 | 23 => byte == b'-',
        _ => byte.is_ascii_hexdigit(),
    };
    text.len() == UUID && text.bytes().enumerate().all(fits)
}
