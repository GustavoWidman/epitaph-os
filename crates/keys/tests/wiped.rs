//! No memory goes back to the allocator with a payload in it, whatever comes
//! of the call that brought or took it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::slice;
use std::sync::atomic::Ordering;

use abi::Errno;
use cred::{Cred, UserNs};
use handover::parts::INITIAL;
use handover::Why;
use keys::record::Leaving;
use keys::{Held, Keys};
use random::Secret;

const SESSION: i32 = -3;

/// What every payload here is made of. A piece that is cut off at any byte
/// still has one of them.
const PIECE: [u8; 8] = [0xa7, 0x19, 0xd3, 0x5e, 0x82, 0xf4, 0x6b, 0xc9];

thread_local! {
    /// How many blocks this thread gave back with a piece in them.
    static LEFT: Cell<usize> = const { Cell::new(0) };
}

struct Watched;

// SAFETY: every block comes from the system's allocator and goes back there.
unsafe impl GlobalAlloc for Watched {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, as `dealloc` reads all of it.
        // SAFETY: as the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the block is the caller's, and has been written to its end.
        let bytes = unsafe { slice::from_raw_parts(block, layout.size()) };
        if bytes.windows(PIECE.len()).any(|bytes| bytes == PIECE) {
            LEFT.set(LEFT.get() + 1);
        }
        // SAFETY: as the caller's.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watched = Watched;

fn payload(pieces: usize) -> Secret {
    let mut bytes = Vec::with_capacity(pieces * PIECE.len());
    for _ in 0..pieces {
        bytes.extend(PIECE);
    }
    Secret::new(bytes)
}

fn serial() -> u32 {
    1000
}

#[test]
fn no_payload_stays_in_memory() {
    drop(payload(2).to_vec());
    assert_eq!(LEFT.replace(0), 1, "a copy that nobody wipes is found");

    let keys = Keys::new();
    keys.limits.bytes.store(200, Ordering::Relaxed);
    let (cred, mut held) = (Cred::user(1000, 1000), Held::default());
    let mut desk = keys.enter(&cred, &mut held, 1000, serial);
    let after = |what: &str| assert_eq!(LEFT.get(), 0, "{what}");
    let name = Some(&b"name"[..]);
    let key = desk.add(b"user", name, payload(2), SESSION).unwrap();
    after("a new key");
    assert_eq!(desk.add(b"user", name, payload(3), SESSION), Ok(key));
    after("another payload for it");

    for (kind, name, pieces, ring, why) in [
        (&b"user"[..], name, 2, 5, Errno::ENOKEY),
        (b"user", name, 2, key, Errno::ENOTDIR),
        (b"nothing", name, 2, SESSION, Errno::ENODEV),
        (b"user", None, 2, SESSION, Errno::EINVAL),
        (b"keyring", name, 2, SESSION, Errno::EINVAL),
        (b"user", name, 100, SESSION, Errno::EDQUOT),
        (b"user", Some(b"other"), 100, SESSION, Errno::EDQUOT),
    ] {
        assert_eq!(desk.add(kind, name, payload(pieces), ring), Err(why));
        after("a key that is not made");
    }

    let ring = desk.id(SESSION, false).unwrap();
    assert_eq!(desk.update(key, payload(1)), Ok(()));
    after("an update");
    assert_eq!(desk.update(5, payload(1)), Err(Errno::ENOKEY));
    assert_eq!(desk.update(ring, payload(1)), Err(Errno::EOPNOTSUPP));
    assert_eq!(desk.update(key, payload(100)), Err(Errno::EDQUOT));
    after("updates that fail");

    let (_, read) = desk.read(key).unwrap();
    assert_eq!(read[..], PIECE);
    drop(read);
    after("a look at it");
    drop(desk.payload(b"user", b"name").unwrap());
    after("a use of it");
    desk.revoke(key).unwrap();
    after("its end");

    let key = desk
        .add(b"user", Some(b"last"), payload(2), SESSION)
        .unwrap();
    drop(desk);
    keys.forget();
    after("the end of all");
    let mut desk = keys.enter(&cred, &mut held, 1000, serial);
    assert_eq!(desk.read(key).unwrap().1[..], [0; 16]);
    assert_eq!(desk.update(key, payload(1)), Err(Errno::EDQUOT));
    assert_eq!(
        desk.add(b"user", name, payload(1), SESSION),
        Err(Errno::EDQUOT)
    );
    after("what comes after it");
}

/// Neither has a kernel one that left its keys, nor the next one, even if that
/// takes only some of them.
#[test]
fn no_payload_stays_behind_a_record() {
    let old = Keys::new();
    let (cred, mut held) = (Cred::user(1000, 1000), Held::default());
    let mut desk = old.enter(&cred, &mut held, 1000, serial);
    desk.add(b"user", Some(b"name"), payload(9), SESSION)
        .unwrap();
    drop(desk);
    let number_of = &mut |_: &UserNs| Ok(INITIAL);
    let mut leaving = Leaving::of(1).unwrap();
    leaving.add(1, &held);
    let (keys, keyrings) = old.leave(leaving, number_of).unwrap();
    let keys: Vec<_> = keys
        .iter()
        .map(|key| key.recorded(number_of).unwrap())
        .collect();
    let after = |what: &str| assert_eq!(LEFT.get(), 0, "{what}");
    after("a key that is recorded");
    for last in 0..keys.len() {
        let found = Cell::new(0);
        let namespace = |_| match found.replace(found.get() + 1) {
            count if count == last => Err(Why::NoMemory),
            _ => Ok(UserNs::INITIAL),
        };
        assert!(Keys::new().arrive(&keys, &keyrings, namespace).is_err());
        after("a key without its namespace");
    }
    let new = Keys::new();
    let mut arrived = new
        .arrive(&keys, &keyrings, |_| Ok(UserNs::INITIAL))
        .unwrap();
    let mut held = arrived.take(1);
    let mut desk = new.enter(&cred, &mut held, 1000, serial);
    let read = desk.payload(b"user", b"name").unwrap();
    assert_eq!(read.len(), 9 * PIECE.len());
    assert!(read.chunks(PIECE.len()).all(|piece| piece == PIECE));
    drop((desk, read, keys));
    after("a key that arrived");
}
