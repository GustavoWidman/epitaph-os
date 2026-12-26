//! The calls for keys: `add_key`, `request_key` and `keyctl`.

use crate::identity::{expect, must};
use crate::raw::*;

pub const THREAD: i32 = -1;
pub const PROCESS: i32 = -2;
pub const SESSION: i32 = -3;
pub const USER: i32 = -4;
pub const USER_SESSION: i32 = -5;

pub const GET_KEYRING_ID: u64 = 0;
pub const JOIN_SESSION: u64 = 1;
pub const UPDATE: u64 = 2;
pub const REVOKE: u64 = 3;
pub const CHOWN: u64 = 4;
pub const SETPERM: u64 = 5;
pub const DESCRIBE: u64 = 6;
pub const CLEAR: u64 = 7;
pub const LINK: u64 = 8;
pub const UNLINK: u64 = 9;
pub const SEARCH: u64 = 10;
pub const READ: u64 = 11;
pub const INSTANTIATE: u64 = 12;
pub const SET_REQKEY_KEYRING: u64 = 14;
pub const SET_TIMEOUT: u64 = 15;
pub const ASSUME_AUTHORITY: u64 = 16;
pub const GET_SECURITY: u64 = 17;
pub const SESSION_TO_PARENT: u64 = 18;
pub const INVALIDATE: u64 = 21;
pub const RESTRICT: u64 = 29;
pub const MOVE: u64 = 30;
pub const CAPABILITIES: u64 = 31;

pub type Key = Result<i32, i32>;

pub fn ctl(operation: u64, args: [i64; 4]) -> Key {
    let [a, b, c, d] = args.map(|arg| arg as u64);
    call(Sys::keyctl, [operation, a, b, c, d]).map(|value| value as i32)
}

pub fn one(operation: u64, key: i32) -> Key {
    ctl(operation, [key.into(), 0, 0, 0])
}

pub fn two(operation: u64, key: i32, other: i32) -> Key {
    ctl(operation, [key.into(), other.into(), 0, 0])
}

pub fn join(name: &str) -> Key {
    let name = text(name);
    ctl(JOIN_SESSION, [at(&name) as i64, 0, 0, 0])
}

pub fn add(kind: &str, name: &str, payload: &str, ring: i32) -> Key {
    let (kind, name) = (text(kind), text(name));
    let data = payload.as_ptr() as u64;
    let len = payload.len() as u64;
    let args = [at(&kind), at(&name), data, len, ring as u64];
    call(Sys::add_key, args).map(|key| key as i32)
}

pub fn request(kind: &str, name: &str, ring: i32) -> Key {
    let (kind, name) = (text(kind), text(name));
    let args = [at(&kind), at(&name), 0, ring as u64];
    call(Sys::request_key, args).map(|key| key as i32)
}

/// [`request`] for one to be made, which takes `/sbin/request-key`.
pub fn request_anew(kind: &str, name: &str, ring: i32) -> Key {
    let (kind, name, callout) = (text(kind), text(name), text("how"));
    let args = [at(&kind), at(&name), at(&callout), ring as u64];
    call(Sys::request_key, args).map(|key| key as i32)
}

/// The keys in a keyring.
pub fn listed(ring: i32) -> Vec<i32> {
    let serials = must(bytes(READ, ring), "read a keyring");
    let (serials, _) = serials.as_chunks::<4>();
    serials.iter().copied().map(i32::from_ne_bytes).collect()
}

pub fn bytes(operation: u64, key: i32) -> Result<Vec<u8>, i32> {
    let len = ctl(operation, [key.into(), 0, 0, 0])?;
    let mut data = vec![0u8; len as usize];
    let to = data.as_mut_ptr() as i64;
    expect(
        ctl(operation, [key.into(), to, len.into(), 0]),
        Ok(len),
        "the length again",
    );
    Ok(data)
}

pub fn described(key: i32) -> String {
    let mut data = must(bytes(DESCRIBE, key), "describe");
    expect(data.pop(), Some(0), "the end of a description");
    String::from_utf8(data).unwrap_or_default()
}

pub fn data(key: i32) -> Result<String, i32> {
    bytes(READ, key).map(|data| String::from_utf8(data).unwrap_or_default())
}
