//! Keys and keyrings: sessions joined by name as container runtimes do,
//! who may see and change a key, what a fork and an exec leave, and the
//! files in `/proc`.

use std::fs;

use cases::identity::{become_user, expect, isolated, must};
use cases::namespaces::{map_to_root, turns, unshare, CLONE_NEWUSER};
use cases::raw::*;
use cases::{fail, sys};

const THREAD: i32 = -1;
const PROCESS: i32 = -2;
const SESSION: i32 = -3;
const USER: i32 = -4;
const USER_SESSION: i32 = -5;

const GET_KEYRING_ID: u64 = 0;
const JOIN_SESSION: u64 = 1;
const UPDATE: u64 = 2;
const REVOKE: u64 = 3;
const CHOWN: u64 = 4;
const SETPERM: u64 = 5;
const DESCRIBE: u64 = 6;
const CLEAR: u64 = 7;
const LINK: u64 = 8;
const UNLINK: u64 = 9;
const SEARCH: u64 = 10;
const READ: u64 = 11;
const INSTANTIATE: u64 = 12;
const SET_REQKEY_KEYRING: u64 = 14;
const SET_TIMEOUT: u64 = 15;
const ASSUME_AUTHORITY: u64 = 16;
const GET_SECURITY: u64 = 17;
const SESSION_TO_PARENT: u64 = 18;
const INVALIDATE: u64 = 21;
const RESTRICT: u64 = 29;
const MOVE: u64 = 30;
const CAPABILITIES: u64 = 31;

type Key = Result<i32, i32>;

fn ctl(operation: u64, args: [i64; 4]) -> Key {
    let [a, b, c, d] = args.map(|arg| arg as u64);
    call(Sys::keyctl, [operation, a, b, c, d]).map(|value| value as i32)
}

fn one(operation: u64, key: i32) -> Key {
    ctl(operation, [key.into(), 0, 0, 0])
}

fn two(operation: u64, key: i32, other: i32) -> Key {
    ctl(operation, [key.into(), other.into(), 0, 0])
}

fn join(name: &str) -> Key {
    let name = text(name);
    ctl(JOIN_SESSION, [at(&name) as i64, 0, 0, 0])
}

fn add(kind: &str, name: &str, payload: &str, ring: i32) -> Key {
    let (kind, name) = (text(kind), text(name));
    let data = payload.as_ptr() as u64;
    let len = payload.len() as u64;
    let args = [at(&kind), at(&name), data, len, ring as u64];
    call(Sys::add_key, args).map(|key| key as i32)
}

fn request(kind: &str, name: &str, ring: i32) -> Key {
    let (kind, name) = (text(kind), text(name));
    let args = [at(&kind), at(&name), 0, ring as u64];
    call(Sys::request_key, args).map(|key| key as i32)
}

/// [`request`] for one to be made, which takes `/sbin/request-key`.
fn request_anew(kind: &str, name: &str, ring: i32) -> Key {
    let (kind, name, callout) = (text(kind), text(name), text("how"));
    let args = [at(&kind), at(&name), at(&callout), ring as u64];
    call(Sys::request_key, args).map(|key| key as i32)
}

/// The keys in a keyring.
fn listed(ring: i32) -> Vec<i32> {
    let serials = must(bytes(READ, ring), "read a keyring");
    let (serials, _) = serials.as_chunks::<4>();
    serials.iter().copied().map(i32::from_ne_bytes).collect()
}

fn bytes(operation: u64, key: i32) -> Result<Vec<u8>, i32> {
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

fn described(key: i32) -> String {
    let mut data = must(bytes(DESCRIBE, key), "describe");
    expect(data.pop(), Some(0), "the end of a description");
    String::from_utf8(data).unwrap_or_default()
}

fn data(key: i32) -> Result<String, i32> {
    bytes(READ, key).map(|data| String::from_utf8(data).unwrap_or_default())
}

/// What `runc` does: a session keyring with the container's name, which
/// gets the permission to be searched.
fn containers() {
    let name = format!("_ses.{}", std::process::id());
    let ring = must(join(&name), "join");
    expect(
        described(ring),
        format!("keyring;0;0;3f130000;{name}"),
        "the keyring",
    );
    expect(one(GET_KEYRING_ID, SESSION), Ok(ring), "the session's");
    must(two(SETPERM, ring, 0x3f1b_0000), "setperm");
    expect(join(&name), Ok(0), "joining it again");
    let key = must(add("user", "token", "secret", SESSION), "add_key");
    isolated(|| {
        expect(data(key).as_deref(), Ok("secret"), "a child's look");
        must(one(JOIN_SESSION, 0), "a new session");
        expect(request("user", "token", 0), Err(ENOKEY), "there");
        expect(join(&name), Ok(ring), "the old one");
        expect(request("user", "token", 0), Ok(key), "its key");
        become_user(1000, 1000, &[]);
        expect(data(key).as_deref(), Ok("secret"), "through the session");
        must(one(JOIN_SESSION, 0), "a new session");
        expect(data(key), Err(EACCES), "another user's key");
        expect(join(&name).is_ok_and(|it| it != ring), true, "by name");
    });
    expect(join(".hidden"), Err(EPERM), "a name with a dot");
}

fn changed() {
    let ring = must(one(JOIN_SESSION, 0), "a session");
    expect(described(ring), "keyring;0;0;3f030000;_ses".into(), "it");
    let key = must(add("user", "k", "one", SESSION), "add_key");
    expect(described(key), "user;0;0;3f010000;k".into(), "a key");
    expect(add("user", "k", "two", SESSION), Ok(key), "the same");
    expect(data(key).as_deref(), Ok("two"), "its data");
    let new = "three";
    let args = [key.into(), new.as_ptr() as i64, 5, 0];
    expect(ctl(UPDATE, args), Ok(0), "update");
    expect(data(key).as_deref(), Ok("three"), "its data");
    let mut small = [0u8; 2];
    let args = [key.into(), small.as_mut_ptr() as i64, 2, 0];
    expect(ctl(READ, args), Ok(5), "a short read");
    expect(small, [0; 2], "what that gives");

    expect(add("user", "k", "", SESSION), Err(EINVAL), "no data");
    expect(add("user", "", "x", SESSION), Err(EINVAL), "no name");
    expect(add("nothing", "k", "x", SESSION), Err(ENODEV), "a type");
    expect(add(".user", "k", "x", SESSION), Err(EPERM), "a hidden type");
    expect(add("logon", "k", "x", SESSION), Err(EINVAL), "no service");
    expect(add("user", "k", "x", key), Err(ENOTDIR), "in a key");
    let logon = must(add("logon", "a:k", "x", SESSION), "a logon key");
    expect(data(logon), Err(EOPNOTSUPP), "reading it");
    expect(request("nothing", "k", 0), Err(ENOKEY), "another type");
    expect(one(INSTANTIATE, key), Err(EPERM), "making it");
    expect(one(ASSUME_AUTHORITY, key), Err(ENOKEY), "authority");
    // Empty, or what the security module of a Linux says.
    let label = must(bytes(GET_SECURITY, key), "its label");
    expect(label.last(), Some(&0), "the end of its label");
    expect(one(99, key), Err(EOPNOTSUPP), "another operation");

    must(one(REVOKE, key), "revoke");
    expect(data(key), Err(EKEYREVOKED), "reading a revoked key");
    expect(request("user", "k", 0), Err(EKEYREVOKED), "finding it");
    let key = must(add("user", "k", "x", SESSION), "a new one");
    must(two(SET_TIMEOUT, key, 1), "set_timeout");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    expect(data(key), Err(EKEYEXPIRED), "an expired key");
    let key = must(add("user", "i", "x", SESSION), "a key");
    must(one(INVALIDATE, key), "invalidate");
    expect(one(DESCRIBE, key), Err(ENOKEY), "an invalid key");
}

fn keyrings() {
    must(one(JOIN_SESSION, 0), "a session");
    let ring = |name: &str, within: i32| must(add("keyring", name, "", within), name);
    let (outer, inner) = (ring("outer", SESSION), ring("other", SESSION));
    must(two(LINK, inner, outer), "link");
    expect(two(LINK, outer, inner), Err(EDEADLK), "a circle");
    expect(two(LINK, outer, outer), Err(EDEADLK), "a keyring in itself");
    must(two(UNLINK, inner, SESSION), "unlink");
    expect(two(UNLINK, inner, SESSION), Err(ENOENT), "again");
    let key = must(add("user", "deep", "x", inner), "a key in both");
    expect(request("user", "deep", 0), Ok(key), "finding it");
    let (kind, name) = (text("user"), text("deep"));
    let search = |ring: i32, to: i32| {
        let (kind, name) = (at(&kind) as i64, at(&name) as i64);
        ctl(SEARCH, [ring.into(), kind, name, to.into()])
    };
    expect(search(outer, SESSION), Ok(key), "from outside");
    expect(two(UNLINK, key, SESSION), Ok(0), "where that put it");
    expect(bytes(READ, inner), Ok(key.to_ne_bytes().to_vec()), "a list");
    let moved = [key.into(), inner.into(), outer.into(), 0];
    expect(ctl(MOVE, moved), Ok(0), "move");
    expect(ctl(MOVE, moved), Err(ENOENT), "again");
    expect(bytes(READ, inner), Ok(Vec::new()), "what is left");
    must(one(RESTRICT, inner), "restrict");
    expect(add("user", "x", "x", inner), Err(EPERM), "in a closed one");
    must(one(CLEAR, outer), "clear");
    expect(request("user", "deep", 0), Err(ENOKEY), "what is gone");
}

/// The keyrings of a thread, a process and a user.
/// A key that nobody could make stands for that for a while.
fn negative() {
    must(one(JOIN_SESSION, 0), "a session");
    let made = request_anew("user", "wanted", PROCESS);
    expect(made, Err(ENOENT), "no program to make it");
    let negative = listed(PROCESS)[0];
    let name = described(negative);
    expect(name.ends_with(";wanted"), true, "what it is called");
    let used = [
        one(READ, negative),
        two(LINK, negative, SESSION),
        one(REVOKE, negative),
        one(INVALIDATE, negative),
    ];
    expect(used, [Err(ENOKEY); 4], "using it");
    let again = request_anew("user", "wanted", 0);
    expect(again, Err(ENOKEY), "asking again");
    expect(two(UNLINK, negative, PROCESS), Ok(0), "dropping it");
    let made = request_anew("user", "wanted", PROCESS);
    expect(made, Err(ENOENT), "asking once it is gone");
    let key = listed(PROCESS)[0];
    let added = add("user", "wanted", "here", PROCESS);
    expect(added, Ok(key), "adding what was wanted");
    expect(data(key), Ok("here".into()), "its payload");

    // The session's keyring is where it goes without another, if the caller
    // may write there.
    expect(listed(SESSION), vec![], "a new session");
    must(one(CLEAR, PROCESS), "clear the process's keyring");
    must(one(SET_REQKEY_KEYRING, 3), "to the session's keyring");
    let made = request_anew("user", "other", 0);
    expect(made, Err(ENOENT), "into the session's keyring");
    expect(listed(SESSION).len(), 1, "what is in it");
    must(two(SETPERM, SESSION, 0x0b00_0000), "take writing away");
    let made = request_anew("user", "third", 0);
    expect(made, Err(EACCES), "into a keyring it may not write to");
    expect(listed(SESSION).len(), 1, "what is in it still");
}

/// What a user's keys may take, to the byte.
fn quota() {
    become_user(2000, 2000, &[]);
    let used = || {
        let users = must(fs::read_to_string("/proc/key-users"), "the users");
        let line = users.lines().find(|line| line.starts_with(" 2000:"));
        let bytes = line.and_then(|line| line.split_whitespace().last());
        let (used, most) = bytes
            .and_then(|bytes| bytes.split_once('/'))
            .expect("bytes");
        let number = |text: &str| must(text.parse::<usize>(), "a number");
        (number(used), number(most))
    };
    must(add("user", "first", "x", THREAD), "the first key");
    let (before, most) = used();
    // The name has its NUL, and a link takes 4 bytes.
    let room = most - before - "name".len() - 1 - 4;
    let payload = "x".repeat(room + 1);
    expect(add("user", "name", &payload, THREAD), Err(EDQUOT), "a byte");
    expect(used(), (before, most), "what that left");
    must(add("user", "name", &payload[1..], THREAD), "all there is");
    expect(used(), (most, most), "what that took");
}

fn own() {
    for (which, name) in [(THREAD, "_tid"), (PROCESS, "_pid")] {
        expect(one(GET_KEYRING_ID, which), Err(ENOKEY), name);
        let made = must(two(GET_KEYRING_ID, which, 1), name);
        let want = format!("keyring;0;0;3f010000;{name}");
        expect(described(made), want, name);
    }
    let process = must(one(GET_KEYRING_ID, PROCESS), "the process's");
    must(add("user", "p", "x", PROCESS), "a key in it");
    let own = one(GET_KEYRING_ID, THREAD);
    let seen = std::thread::spawn(move || {
        let other = one(GET_KEYRING_ID, THREAD);
        expect(other.is_ok() && other != own, true, "another thread's");
        one(GET_KEYRING_ID, PROCESS)
    });
    expect(seen.join().ok(), Some(Ok(process)), "a thread's process");
    isolated(|| {
        expect(one(GET_KEYRING_ID, PROCESS), Err(ENOKEY), "a child's");
    });
    let of_user = must(one(GET_KEYRING_ID, USER), "the user's");
    let want = "keyring;0;65534;1f3f0000;_uid.0";
    expect(described(of_user), want.into(), "the user's");
    let sessions = must(one(GET_KEYRING_ID, USER_SESSION), "the other");
    let want = "keyring;0;65534;1f3f0000;_uid_ses.0";
    expect(described(sessions), want.into(), "the user's for sessions");
    let default = |to: i32| one(SET_REQKEY_KEYRING, to);
    expect(default(-1), Ok(0), "the default");
    expect(default(3), Ok(0), "another");
    expect(default(-1), Ok(3), "it");
    expect(default(6), Err(EINVAL), "a group's");
}

fn owners() {
    must(one(JOIN_SESSION, 0), "a session");
    let key = must(add("user", "k", "x", SESSION), "a key");
    let give = |uid: i64, gid: i64| ctl(CHOWN, [key.into(), uid, gid, 0]);
    must(give(1000, 100), "chown");
    expect(described(key), "user;1000;100;3f010000;k".into(), "it");
    isolated(|| {
        must(unshare(CLONE_NEWUSER), "unshare");
        map_to_root(0, 0);
        let want = "user;65534;65534;3f010000;k";
        expect(described(key), want.into(), "where they have no name");
        expect(give(1000, -1), Err(EINVAL), "to nobody");
    });
    become_user(1000, 1000, &[]);
    expect(give(1001, -1), Err(EACCES), "to another");
    expect(give(-1, 101), Err(EACCES), "another group");
    must(give(-1, 1000), "an own group");
    expect(two(SETPERM, key, 0x40), Err(EINVAL), "no permission");
    must(two(SETPERM, key, 0x0001_0000), "setperm");
    expect(data(key), Err(EACCES), "reading it");

    // A user has room for so many bytes.
    let big = "x".repeat(15_000);
    must(add("user", "big", &big, SESSION), "a big key");
    let more = add("user", "bigger", &big, SESSION);
    expect(more, Err(EDQUOT), "one more");
}

fn to_the_parent() {
    let (ours, theirs) = turns();
    let child = sys::spawn(|| {
        theirs.take();
        let ring = must(one(JOIN_SESSION, 0), "a session");
        must(add("user", "gift", "x", SESSION), "a key");
        must(one(SESSION_TO_PARENT, 0), "to the parent");
        expect(one(GET_KEYRING_ID, SESSION), Ok(ring), "its own");
        0
    });
    ours.give();
    expect(sys::wait(child), 0, "the child");
    expect(request("user", "gift", 0).is_ok(), true, "its key");
}

fn files() {
    let ring = must(one(JOIN_SESSION, 0), "a session");
    let key = must(add("user", "listed", "four", SESSION), "a key");
    let table = fs::read_to_string("/proc/keys").unwrap_or_default();
    let line = |id: i32| {
        let id = format!("{id:08x} ");
        let found = table.lines().find(|line| line.starts_with(&id));
        let line = found.unwrap_or_else(|| fail(format!("no {id}in {table}")));
        // How many uses a key has differs from kernel to kernel.
        let fields = line.split_whitespace().enumerate();
        let fields = fields.filter(|(index, _)| !matches!(index, 0 | 2));
        fields.map(|(_, field)| field).collect::<Vec<_>>().join(" ")
    };
    let want = "I--Q--- perm 3f010000 0 0 user listed: 4";
    expect(&*line(key), want, "the key");
    let want = "I--Q--- perm 3f030000 0 0 keyring _ses: 1";
    expect(&*line(ring), want, "the keyring");
    let users = fs::read_to_string("/proc/key-users").unwrap_or_default();
    let root = users.lines().find(|line| line.starts_with("    0: "));
    expect(root.is_some(), true, "a line for root");
    for (name, value) in [
        ("maxkeys", "200\n"),
        ("maxbytes", "20000\n"),
        ("root_maxkeys", "1000000\n"),
        ("root_maxbytes", "25000000\n"),
        ("gc_delay", "300\n"),
    ] {
        let path = format!("/proc/sys/kernel/keys/{name}");
        let got = fs::read_to_string(path).unwrap_or_default();
        expect(&*got, value, name);
    }
    let mut buf = [0xffu8; 8];
    let args = [buf.as_mut_ptr() as i64, 8, 0, 0];
    expect(ctl(CAPABILITIES, args), Ok(2), "capabilities");
    expect((buf[0] & 1, buf[2], buf[7]), (1, 0, 0), "what they are");
}

fn main() {
    let checks: [(&str, fn()); 9] = [
        ("containers", containers),
        ("changed", changed),
        ("keyrings", keyrings),
        ("negative", negative),
        ("quota", quota),
        ("own", own),
        ("owners", owners),
        ("to_the_parent", to_the_parent),
        ("files", files),
    ];
    for (name, check) in checks {
        println!("{name}");
        isolated(check);
    }
}
