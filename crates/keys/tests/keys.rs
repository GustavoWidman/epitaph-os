//! What the system calls do with keys: who may use which, where searches
//! find them, and what they count for.

use std::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;
use cred::{Cred, IdKind};
use keys::{Held, KeyType, Keys};
use random::Secret;

const THREAD: i32 = -1;
const PROCESS: i32 = -2;
const SESSION: i32 = -3;
const USER: i32 = -4;
const USER_SESSION: i32 = -5;

fn random() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(1000);
    NEXT.fetch_add(2, Ordering::Relaxed)
}

/// A thread, at a time of its own.
struct Thread<'a> {
    keys: &'a Keys,
    cred: Cred,
    held: Held,
    now: i64,
}

impl<'a> Thread<'a> {
    fn new(keys: &'a Keys, uid: u32) -> Thread<'a> {
        Thread {
            keys,
            cred: match uid {
                0 => Cred::root(),
                uid => Cred::user(uid, uid),
            },
            held: Held::default(),
            now: 1000,
        }
    }

    fn at(&mut self) -> keys::Desk<'_> {
        self.keys
            .enter(&self.cred, &mut self.held, self.now, random)
    }

    fn add(&mut self, name: &str, payload: &str, ring: i32) -> Result<i32, Errno> {
        let payload = Secret::new(payload.as_bytes().to_vec());
        self.at().add(b"user", Some(name.as_bytes()), payload, ring)
    }

    fn ring(&mut self, name: &str, ring: i32) -> i32 {
        let name = Some(name.as_bytes());
        self.at()
            .add(b"keyring", name, Secret::default(), ring)
            .unwrap()
    }

    fn read(&mut self, id: i32) -> Result<String, Errno> {
        let (_, data) = self.at().read(id)?;
        Ok(String::from_utf8(data.to_vec()).unwrap())
    }

    fn request(&mut self, name: &str) -> Result<i32, Errno> {
        self.at().request(b"user", name.as_bytes(), None, false)
    }

    fn describe(&mut self, id: i32) -> String {
        let text = self.at().describe(id).unwrap();
        String::from_utf8(text[..text.len() - 1].to_vec()).unwrap()
    }

    /// `/proc/keys` as the thread reads it.
    fn table(&mut self) -> String {
        let mut table = String::new();
        self.at().table(&mut table);
        table
    }

    /// The keys and bytes of user `uid` against the quota.
    fn used(&self, uid: u32) -> String {
        let mut all = String::new();
        self.keys.users(&self.cred.user_ns, &mut all);
        let start = format!("{uid:5}: ");
        let line = all.lines().find(|line| line.starts_with(&start));
        line.map_or(String::new(), |line| {
            line.split(' ').rev().take(2).collect::<Vec<_>>().join(" ")
        })
    }
}

#[test]
fn keys_are_added_found_and_changed() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let key = one.add("name", "secret", SESSION).unwrap();
    assert_eq!(one.read(key).as_deref(), Ok("secret"));
    assert_eq!(one.request("name"), Ok(key));
    assert_eq!(one.describe(key), "user;1000;1000;3f010000;name");
    assert_eq!(one.add("name", "other", SESSION), Ok(key));
    assert_eq!(one.read(key).as_deref(), Ok("other"));
    assert_eq!(one.request("no"), Err(Errno::ENOKEY));
    assert_eq!(one.add("name", "", SESSION), Err(Errno::EINVAL));
    let mut unknown = one.at();
    let made = unknown.add(b"rxrpc", Some(b"x"), Secret::new(vec![1]), SESSION);
    assert_eq!(made, Err(Errno::ENODEV));
    let made = unknown.add(b"logon", Some(b"x"), Secret::new(vec![1]), SESSION);
    assert_eq!(made, Err(Errno::EINVAL));
    let logon = unknown.add(b"logon", Some(b"x:y"), Secret::new(vec![1]), SESSION);
    drop(unknown);
    assert_eq!(one.read(logon.unwrap()), Err(Errno::EOPNOTSUPP));
    assert_eq!(one.add("x", "y", key), Err(Errno::ENOTDIR));

    // Nobody else sees it, and a child has the session's keys.
    let mut other = Thread::new(&keys, 1001);
    assert_eq!(other.read(key), Err(Errno::EACCES));
    assert_eq!(other.at().describe(key), Err(Errno::EACCES));
    let mut child = Thread::new(&keys, 1000);
    child.held = one.held.for_process();
    assert_eq!(child.read(key).as_deref(), Ok("other"));
}

/// The kernel gets what no program may read, but only for a thread that finds
/// the key.
#[test]
fn the_kernel_uses_the_keys_that_a_thread_finds() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    for kind in [&b"logon"[..], b"user"] {
        let secret = Secret::new(b"secret".to_vec());
        let mut at = one.at();
        at.add(kind, Some(b"disk:x"), secret, SESSION).unwrap();
        assert_eq!(at.payload(kind, b"disk:x").as_deref(), Ok(&b"secret"[..]));
        assert_eq!(at.payload(kind, b"disk:y"), Err(Errno::ENOKEY));
        drop(at);
        let mut other = Thread::new(&keys, 1001);
        assert_eq!(other.at().payload(kind, b"disk:x"), Err(Errno::ENOKEY));
    }
    for kind in [&b"keyring"[..], b"nothing"] {
        assert_eq!(one.at().payload(kind, b"disk:x"), Err(Errno::EINVAL));
    }
}

#[test]
fn threads_have_the_keyrings_they_ask_for() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    for none in [THREAD, PROCESS] {
        assert_eq!(one.at().id(none, false), Err(Errno::ENOKEY));
    }
    let process = one.at().id(PROCESS, true).unwrap();
    let thread = one.at().id(THREAD, true).unwrap();
    assert_eq!(one.describe(thread), "keyring;1000;1000;3f010000;_tid");
    let mut second = Thread::new(&keys, 1000);
    second.held = keys.for_thread(&one.cred, &one.held, one.now, random);
    assert_eq!(second.at().id(PROCESS, false), Ok(process));
    let own = second.at().id(THREAD, false);
    assert!(own.is_ok_and(|own| own != thread));
    one.held.exec();
    assert_eq!(one.at().id(PROCESS, false), Err(Errno::ENOKEY));

    // Without a session, the user's keyring stands for it until it changes.
    let of_user = one.at().id(USER_SESSION, false).unwrap();
    assert_eq!(one.at().id(SESSION, false), Ok(of_user));
    assert_eq!(
        one.describe(of_user),
        "keyring;1000;65534;1f3f0000;_uid_ses.1000"
    );
    let own = one.at().id(SESSION, true).unwrap();
    assert_ne!(own, of_user);
    assert_eq!(one.describe(own), "keyring;1000;1000;3f030000;_ses");
    for bad in [0, -6, -9] {
        assert_eq!(one.at().id(bad, true), Err(Errno::EINVAL));
    }
}

#[test]
fn sessions_are_joined_by_name() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let ring = one.at().join(Some(b"box")).unwrap();
    assert_eq!(one.describe(ring), "keyring;1000;1000;3f130000;box");
    // Its owner may not search it, so that nobody else finds it.
    let mut other = Thread::new(&keys, 1000);
    assert_ne!(other.at().join(Some(b"box")), Ok(ring));
    let perm = 0x3f1b_0000;
    one.at().set_permissions(SESSION, perm).unwrap();
    let mut third = Thread::new(&keys, 1000);
    assert_eq!(third.at().join(Some(b"box")), Ok(ring));
    assert_eq!(third.at().join(Some(b"box")), Ok(0));
    assert_eq!(third.at().join(Some(b".box")), Err(Errno::EPERM));

    // Nor does another user namespace.
    let mut inside = Thread::new(&keys, 1000);
    let root = Cred::root();
    inside.cred = inside.cred.enter_new_user_ns(5).unwrap();
    let map = |kind| inside.cred.user_ns.set_map(kind, b"0 1000 1", &root, &root);
    map(IdKind::User).unwrap();
    map(IdKind::Group).unwrap();
    let there = inside.at().join(Some(b"box")).unwrap();
    assert_ne!(there, ring);
    assert_eq!(inside.describe(there), "keyring;0;0;3f130000;box");
    let of_user = inside.at().id(USER, true).unwrap();
    assert_eq!(inside.describe(of_user), "keyring;0;65534;1f3f0000;_uid.0");
}

#[test]
fn searches_go_into_the_keyrings_they_may() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let outer = one.ring("outer", SESSION);
    let inner = one.ring("inner", outer);
    let key = one.add("deep", "x", inner).unwrap();
    assert_eq!(one.request("deep"), Ok(key));
    let found = one.at().search_in(outer, b"user", b"deep", Some(SESSION));
    assert_eq!(found, Ok(key));
    assert_eq!(one.at().unlink_from(key, SESSION), Ok(()));
    assert_eq!(one.at().unlink_from(key, SESSION), Err(Errno::ENOENT));
    // A keyring that may not be searched hides what it has.
    one.at().set_permissions(inner, 0x3700_0000).unwrap();
    assert_eq!(one.request("deep"), Err(Errno::ENOKEY));
    assert_eq!(one.read(key), Err(Errno::EACCES));
    assert_eq!(one.at().link_to(outer, inner), Err(Errno::EACCES));
}

#[test]
fn keyrings_hold_no_circles() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 0);
    let rings: Vec<i32> = (0..9).map(|n| one.ring(&format!("{n}"), SESSION)).collect();
    for pair in rings.windows(2).rev().take(6) {
        one.at().link_to(pair[1], pair[0]).unwrap();
    }
    assert_eq!(one.at().link_to(rings[2], rings[8]), Err(Errno::EDEADLK));
    assert_eq!(one.at().link_to(rings[2], rings[2]), Err(Errno::EDEADLK));
    one.at().link_to(rings[2], rings[1]).unwrap();
    assert_eq!(one.at().link_to(rings[1], rings[0]), Err(Errno::ELOOP));
}

/// Keyrings nest deeper than a stack has room for when each is empty as it
/// goes into the last one.
#[test]
fn a_long_chain_of_keyrings_goes_away() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 0);
    let mut last = one.ring("first", SESSION);
    one.at().link_to(last, THREAD).unwrap();
    for number in 0..50_000 {
        let next = one.ring(&format!("{number}"), SESSION);
        one.at().link_to(next, last).unwrap();
        one.at().unlink_from(last, SESSION).unwrap();
        last = next;
    }
    drop(std::mem::take(&mut one.held));
    one.now += 100;
    assert_eq!(one.at().describe(last), Err(Errno::ENOKEY));
}

#[test]
fn keys_die_in_three_ways() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let key = one.add("revoked", "x", SESSION).unwrap();
    one.at().revoke(key).unwrap();
    assert_eq!(one.read(key), Err(Errno::EKEYREVOKED));
    assert_eq!(one.request("revoked"), Err(Errno::EKEYREVOKED));
    // Another takes its place.
    let anew = one.add("revoked", "y", SESSION).unwrap();
    assert_ne!(anew, key);

    let brief = one.add("brief", "x", SESSION).unwrap();
    one.at().set_timeout(brief, 10).unwrap();
    one.now += 9;
    assert_eq!(one.read(brief).as_deref(), Ok("x"));
    one.now += 1;
    assert_eq!(one.read(brief), Err(Errno::EKEYEXPIRED));
    assert_eq!(one.request("brief"), Err(Errno::ENOKEY));
    one.now += 400;
    assert_eq!(one.at().describe(brief), Err(Errno::ENOKEY));

    one.at().invalidate(anew).unwrap();
    assert_eq!(one.at().describe(anew), Err(Errno::ENOKEY));
    assert_eq!(one.request("revoked"), Err(Errno::ENOKEY));
}

#[test]
fn keys_count_for_their_owner() {
    let keys = Keys::new();
    keys.limits.keys.store(4, Ordering::Relaxed);
    keys.limits.bytes.store(60, Ordering::Relaxed);
    let mut one = Thread::new(&keys, 1000);
    one.at().id(THREAD, true).unwrap();
    assert_eq!(one.used(1000), "5/60 1/4");
    let key = one.add("ab", "12345", THREAD).unwrap();
    assert_eq!(one.used(1000), "17/60 2/4");
    one.add("ab", "123", THREAD).unwrap();
    assert_eq!(one.used(1000), "15/60 2/4");
    let long = "x".repeat(50);
    assert_eq!(one.add("ab", &long, THREAD), Err(Errno::EDQUOT));
    assert_eq!(one.add("c", &long, THREAD), Err(Errno::EDQUOT));
    assert_eq!(one.read(key).as_deref(), Ok("123"));
    one.add("c", "1", THREAD).unwrap();
    one.add("d", "1", THREAD).unwrap();
    assert_eq!(one.add("e", "1", THREAD), Err(Errno::EDQUOT));
    assert_eq!(one.used(1000), "29/60 4/4");

    assert_eq!(one.at().chown(key, Some(1001), None), Err(Errno::EACCES));
    let mut root = Thread::new(&keys, 0);
    root.held = one.held.for_process();
    root.at().link_to(USER, SESSION).unwrap();
    one.at().set_permissions(key, 0x3f3f_3f3f).unwrap();
    root.at().chown(key, Some(1001), Some(5)).unwrap();
    assert_eq!(one.used(1000), "23/60 3/4");
    assert_eq!(one.used(1001), "6/60 1/4");
    one.held.exec();
    assert_eq!(
        (one.used(1000), one.used(1001)),
        (String::new(), String::new())
    );
}

#[test]
fn a_new_key_needs_room_for_its_link() {
    let keys = Keys::new();
    keys.limits.bytes.store(60, Ordering::Relaxed);
    let mut one = Thread::new(&keys, 1000);
    one.at().id(THREAD, true).unwrap();
    assert_eq!(one.used(1000), "5/60 1/200");
    // The name and its NUL take 3 bytes, the link 4.
    assert_eq!(one.add("ab", &"x".repeat(49), THREAD), Err(Errno::EDQUOT));
    assert_eq!(one.used(1000), "5/60 1/200");
    one.add("ab", &"x".repeat(48), THREAD).unwrap();
    assert_eq!(one.used(1000), "60/60 2/200");
}

#[test]
fn what_nobody_makes_leaves_a_negative_key() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let ring = one.ring("ring", SESSION);
    let ask = |one: &mut Thread, name: &str, to: Option<i32>| {
        one.at().request(b"user", name.as_bytes(), to, true)
    };
    let listed = |one: &mut Thread, ring: i32| {
        let (_, data) = one.at().read(ring).unwrap();
        let (serials, []) = data.as_chunks::<4>() else {
            panic!("a keyring lists whole numbers");
        };
        let serials = serials.iter().map(|&serial| i32::from_ne_bytes(serial));
        serials.collect::<Vec<i32>>()
    };
    assert_eq!(ask(&mut one, "new", Some(ring)), Err(Errno::ENOENT));
    let there = listed(&mut one, ring);
    let &[negative] = there.as_slice() else {
        panic!("the keyring has {there:?}");
    };
    assert_eq!(one.describe(negative), "user;1000;1000;3f010000;new");
    assert!(one.table().contains(&format!("{negative:08x} I--Q-N-")));
    assert_eq!(one.read(negative), Err(Errno::ENOKEY));
    let linked = one.at().link_to(negative, SESSION);
    assert_eq!(linked, Err(Errno::ENOKEY));
    // Who asks again hears of it at once, for a minute.
    assert_eq!(ask(&mut one, "new", None), Err(Errno::ENOKEY));
    one.now += 60;
    assert_eq!(ask(&mut one, "new", Some(ring)), Err(Errno::ENOENT));
    // A payload makes a key of it.
    let key = listed(&mut one, ring)[0];
    assert_ne!(key, negative);
    assert_eq!(one.add("new", "x", ring), Ok(key));
    one.now += 60;
    assert_eq!(one.read(key).as_deref(), Ok("x"));

    // It goes into the session's keyring by default, if the thread may
    // write there.
    let session = one.at().id(SESSION, false).unwrap();
    assert_eq!(ask(&mut one, "other", None), Err(Errno::ENOENT));
    assert_eq!(listed(&mut one, session).len(), 2);
    one.at().set_permissions(session, 0x0b00_0000).unwrap();
    assert_eq!(ask(&mut one, "third", None), Err(Errno::EACCES));
    assert_eq!(listed(&mut one, session).len(), 2);
}

#[test]
fn keyrings_close_and_keys_move() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let (from, to) = (one.ring("from", SESSION), one.ring("to", SESSION));
    let key = one.add("k", "x", from).unwrap();
    assert_eq!(one.at().move_to(key, to, from, 0), Err(Errno::ENOENT));
    one.at().move_to(key, from, to, 0).unwrap();
    let (kind, listed) = one.at().read(to).unwrap();
    assert_eq!(kind, KeyType::Keyring);
    assert_eq!(listed[..], key.to_ne_bytes());
    let other = one.add("k", "y", from).unwrap();
    assert_eq!(one.at().move_to(other, from, to, 1), Err(Errno::EEXIST));
    one.at().restrict(to, None).unwrap();
    assert_eq!(one.at().restrict(to, None), Err(Errno::EEXIST));
    assert_eq!(one.at().move_to(other, from, to, 0), Err(Errno::EPERM));
    assert_eq!(one.add("new", "y", to), Err(Errno::EPERM));
    one.at().clear(to).unwrap();
    assert_eq!(one.at().read(to), Ok((KeyType::Keyring, Secret::default())));
}

#[test]
fn the_table_shows_what_one_may_view() {
    let keys = Keys::new();
    let mut one = Thread::new(&keys, 1000);
    let key = one.add("seen", "data", SESSION).unwrap();
    one.at().set_timeout(key, 120).unwrap();
    let line = format!("{key:08x} I--Q---     1   2m 3f010000  1000  1000 user      seen: 4\n");
    let table = one.table();
    assert!(table.contains(&line), "{table}");
    let mut other = Thread::new(&keys, 1001);
    assert_eq!(other.table(), "");
}

#[test]
fn a_child_gives_its_parent_a_session() {
    let keys = Keys::new();
    let mut child = Thread::new(&keys, 1000);
    child.at().join(None).unwrap();
    let ring = child.at().session_to_give().unwrap();
    let parent = Thread::new(&keys, 1000);
    let takes = |parent: &Thread| parent.held.takes_session(&parent.cred, &ring, &child.cred);
    assert!(takes(&parent));
    assert!(!takes(&Thread::new(&keys, 1001)));
    let mut elsewhere = Thread::new(&keys, 0);
    elsewhere.at().join(None).unwrap();
    let mut parent = parent;
    parent.held = elsewhere.held.for_process();
    assert!(!takes(&parent));
}
