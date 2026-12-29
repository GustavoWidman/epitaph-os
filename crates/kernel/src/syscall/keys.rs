//! `add_key`, `request_key` and `keyctl`.

use alloc::vec::Vec;
use core::mem::size_of;

use ::random::Secret;
use abi::Errno;
use cred::IdKind;
use keys::{Desk, Held, KeyType, Keys, CAPABILITIES, DESCRIPTION_MAX, PAYLOAD_MAX};

use super::Result;
use crate::{
    mm::PAGE_SIZE,
    process::{self, current, Thread},
    procfs::Lines,
    random, time, uaccess,
};

/// Every key of the system.
pub static ALL: Keys = Keys::new();

/// The longest name of a type of keys, with its NUL.
const TYPE_MAX: usize = 32;

const KEYCTL_GET_KEYRING_ID: i32 = 0;
const KEYCTL_JOIN_SESSION_KEYRING: i32 = 1;
const KEYCTL_UPDATE: i32 = 2;
const KEYCTL_REVOKE: i32 = 3;
const KEYCTL_CHOWN: i32 = 4;
const KEYCTL_SETPERM: i32 = 5;
const KEYCTL_DESCRIBE: i32 = 6;
const KEYCTL_CLEAR: i32 = 7;
const KEYCTL_LINK: i32 = 8;
const KEYCTL_UNLINK: i32 = 9;
const KEYCTL_SEARCH: i32 = 10;
const KEYCTL_READ: i32 = 11;
const KEYCTL_INSTANTIATE: i32 = 12;
const KEYCTL_NEGATE: i32 = 13;
const KEYCTL_SET_REQKEY_KEYRING: i32 = 14;
const KEYCTL_SET_TIMEOUT: i32 = 15;
const KEYCTL_ASSUME_AUTHORITY: i32 = 16;
const KEYCTL_GET_SECURITY: i32 = 17;
const KEYCTL_SESSION_TO_PARENT: i32 = 18;
const KEYCTL_REJECT: i32 = 19;
const KEYCTL_INSTANTIATE_IOV: i32 = 20;
const KEYCTL_INVALIDATE: i32 = 21;
const KEYCTL_RESTRICT_KEYRING: i32 = 29;
const KEYCTL_MOVE: i32 = 30;
const KEYCTL_CAPABILITIES: i32 = 31;

/// A number for a new key.
fn serial() -> u32 {
    let mut bytes = [0; 4];
    random::fill(&mut bytes);
    u32::from_ne_bytes(bytes)
}

fn now() -> i64 {
    time::realtime().as_secs() as i64
}

/// The keyrings a new thread of the process of `thread` starts with.
pub fn for_thread(thread: &Thread) -> Held {
    let held = thread.keyrings().lock();
    ALL.for_thread(&thread.cred(), &held, now(), serial)
}

/// Does `work` on the keys for the calling thread.
fn with_keys<R>(work: impl FnOnce(Desk) -> R) -> R {
    let current = current();
    let thread = current.thread();
    let cred = thread.cred();
    let mut held = thread.keyrings().lock();
    work(ALL.enter(&cred, &mut held, now(), serial))
}

/// The payload of the key `name` of the type `kind` in the calling thread's
/// keyrings, for the kernel to use and not to show: `ENOKEY` if they have
/// none.
pub fn payload(kind: &str, name: &str) -> Result<Secret> {
    let payload = with_keys(|mut keys| keys.payload(kind.as_bytes(), name.as_bytes()));
    payload.map(Secret::new)
}

/// `/proc/keys`.
pub fn table(out: &mut Lines) {
    with_keys(|mut keys| keys.table(out));
}

/// The string at `address`, of less than `max` bytes.
fn string(address: u64, max: usize) -> Result<Vec<u8>> {
    uaccess::read_c_string(address, max).map_err(|err| match err {
        Errno::ENAMETOOLONG => Errno::EINVAL,
        err => err,
    })
}

/// The name of a type of keys. Those with a dot are the kernel's own.
fn kind(address: u64) -> Result<Vec<u8>> {
    let name = string(address, TYPE_MAX)?;
    match name.first() {
        None => Err(Errno::EINVAL),
        Some(b'.') => Err(Errno::EPERM),
        Some(_) => Ok(name),
    }
}

/// A keyring to put a key in, if one is named.
fn destination(ring: i32) -> Option<i32> {
    (ring != 0).then_some(ring)
}

pub fn add_key(type_: u64, description: u64, payload: u64, len: u64, ring: i32) -> Result {
    const LONGEST: u64 = 1024 * 1024 - 1;
    if len > LONGEST {
        return Err(Errno::EINVAL);
    }
    let kind = kind(type_)?;
    let description = match description {
        0 => None,
        address => Some(string(address, DESCRIPTION_MAX)?),
    };
    let description = description.filter(|description| !description.is_empty());
    if kind.starts_with(b"keyring") && description.as_ref().is_some_and(|it| it[0] == b'.') {
        return Err(Errno::EPERM);
    }
    // One byte more than any key takes is as wrong as all of them.
    let payload = uaccess::read_vec(payload, (len as usize).min(PAYLOAD_MAX + 1))?;
    let key = with_keys(|mut keys| keys.add(&kind, description.as_deref(), payload, ring))?;
    Ok(key as u64)
}

/// `request_key`. No program is started that would make a key that is not
/// there from the text at `callout`, as on a Linux without
/// `/sbin/request-key`.
pub fn request_key(type_: u64, description: u64, callout: u64, ring: i32) -> Result {
    let kind = kind(type_)?;
    let description = string(description, DESCRIPTION_MAX)?;
    if callout != 0 {
        string(callout, PAGE_SIZE)?;
    }
    let (to, makes) = (destination(ring), callout != 0);
    let key = with_keys(|mut keys| keys.request(&kind, &description, to, makes))?;
    Ok(key as u64)
}

/// `keyctl`. Those that make a key on request fail, as none is asked to;
/// keyrings that outlive a user's sessions, key agreement and public keys
/// are not there.
pub fn keyctl(operation: i32, [a1, a2, a3, a4]: [u64; 4]) -> Result {
    let id = a1 as i32;
    let done = |()| 0;
    match operation {
        KEYCTL_GET_KEYRING_ID => {
            with_keys(|mut keys| keys.id(id, a2 as i32 != 0)).map(|id| id as u64)
        }
        KEYCTL_JOIN_SESSION_KEYRING => {
            let name = match a1 {
                0 => None,
                address => Some(string(address, DESCRIPTION_MAX)?),
            };
            with_keys(|mut keys| keys.join(name.as_deref())).map(|id| id as u64)
        }
        KEYCTL_UPDATE => {
            if a3 > PAGE_SIZE as u64 {
                return Err(Errno::EINVAL);
            }
            let payload = uaccess::read_vec(a2, a3 as usize)?;
            with_keys(|mut keys| keys.update(id, payload)).map(done)
        }
        KEYCTL_REVOKE => with_keys(|mut keys| keys.revoke(id)).map(done),
        KEYCTL_CHOWN => chown(id, a2 as u32, a3 as u32),
        KEYCTL_SETPERM => with_keys(|mut keys| keys.set_permissions(id, a2 as u32)).map(done),
        KEYCTL_DESCRIBE => {
            let text = with_keys(|mut keys| keys.describe(id))?;
            give(&text, a2, a3 as u32 as u64)
        }
        KEYCTL_CLEAR => with_keys(|mut keys| keys.clear(id)).map(done),
        KEYCTL_LINK => with_keys(|mut keys| keys.link_to(id, a2 as i32)).map(done),
        KEYCTL_UNLINK => with_keys(|mut keys| keys.unlink_from(id, a2 as i32)).map(done),
        KEYCTL_SEARCH => {
            let (kind, name) = (kind(a2)?, string(a3, DESCRIPTION_MAX)?);
            let to = destination(a4 as i32);
            with_keys(|mut keys| keys.search_in(id, &kind, &name, to)).map(|id| id as u64)
        }
        KEYCTL_READ => read(id, a2, a3),
        KEYCTL_SET_REQKEY_KEYRING => {
            with_keys(|mut keys| keys.set_default(id)).map(|old| old as u64)
        }
        KEYCTL_SET_TIMEOUT => with_keys(|mut keys| keys.set_timeout(id, a2 as u32)).map(done),
        KEYCTL_ASSUME_AUTHORITY => match id {
            ..0 => Err(Errno::EINVAL),
            0 => Ok(0),
            _ => Err(Errno::ENOKEY),
        },
        KEYCTL_INSTANTIATE | KEYCTL_INSTANTIATE_IOV | KEYCTL_NEGATE | KEYCTL_REJECT => {
            Err(Errno::EPERM)
        }
        KEYCTL_GET_SECURITY => {
            with_keys(|mut keys| keys.may_view(id))?;
            give(&[0], a2, a3)
        }
        KEYCTL_SESSION_TO_PARENT => session_to_parent(),
        KEYCTL_INVALIDATE => with_keys(|mut keys| keys.invalidate(id)).map(done),
        KEYCTL_RESTRICT_KEYRING => {
            let by = match (a2, a3) {
                (0, 0) => None,
                (0, _) | (_, 0) => return Err(Errno::EINVAL),
                (by, how) => {
                    string(how, PAGE_SIZE)?;
                    Some(kind(by)?)
                }
            };
            with_keys(|mut keys| keys.restrict(id, by.as_deref())).map(done)
        }
        KEYCTL_MOVE => {
            let moved = |mut keys: Desk| keys.move_to(id, a2 as i32, a3 as i32, a4 as u32);
            with_keys(moved).map(done)
        }
        KEYCTL_CAPABILITIES => {
            let given = CAPABILITIES.len().min(a2 as usize);
            uaccess::copy_to_user(a1, &CAPABILITIES[..given])?;
            let mut at = given as u64;
            while at < a2 {
                let zeros = [0; 256];
                let more = zeros.len().min((a2 - at) as usize);
                uaccess::copy_to_user(a1.wrapping_add(at), &zeros[..more])?;
                at += more as u64;
            }
            Ok(CAPABILITIES.len() as u64)
        }
        _ => Err(Errno::EOPNOTSUPP),
    }
}

/// Copies `data` to the `len` bytes at `to` if it fits, and returns how long
/// it is.
fn give(data: &[u8], to: u64, len: u64) -> Result {
    if to != 0 && data.len() as u64 <= len {
        uaccess::copy_to_user(to, data)?;
    }
    Ok(data.len() as u64)
}

fn read(id: i32, to: u64, len: u64) -> Result {
    let (kind, data) = with_keys(|mut keys| keys.read(id))?;
    let odd = !len.is_multiple_of(size_of::<i32>() as u64);
    if kind == KeyType::Keyring && to != 0 && odd && len <= PAGE_SIZE as u64 {
        return Err(Errno::EINVAL);
    }
    give(&data, to, len)
}

fn chown(id: i32, uid: u32, gid: u32) -> Result {
    let ns = process::user_ns();
    let named = |kind, id: u32| match id {
        u32::MAX => Ok(None),
        id => ns.global(kind, id).map(Some).ok_or(Errno::EINVAL),
    };
    let (uid, gid) = (named(IdKind::User, uid)?, named(IdKind::Group, gid)?);
    with_keys(|mut keys| keys.chown(id, uid, gid)).map(|()| 0)
}

/// Gives the caller's session keyring to its parent, a shell for example. A
/// parent with several threads, and init, take none.
fn session_to_parent() -> Result {
    let ring = with_keys(|mut keys| keys.session_to_give())?;
    let cred = process::cred();
    let parent = current().process().parent().ok_or(Errno::EPERM)?;
    let only = parent.with_threads(|threads| match threads.len() {
        1 => threads.first().cloned(),
        _ => None,
    });
    let only = only.filter(|_| parent.pid() > 1).ok_or(Errno::EPERM)?;
    let thread = only.user().ok_or(Errno::EPERM)?;
    let mut held = thread.keyrings().lock();
    if held.is_session(&ring) {
        return Ok(0);
    }
    if !held.takes_session(&thread.cred(), &ring, &cred) {
        return Err(Errno::EPERM);
    }
    held.set_session(ring);
    Ok(0)
}
