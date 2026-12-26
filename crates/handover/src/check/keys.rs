//! Whether each key is one that a program could have made, and whoever has one
//! finds it.

use alloc::vec::Vec;

use super::{
    each, exists, find, list_of, namespaces::exists as is_there, rising, Checked, NO_THREAD,
};
use crate::{
    order::sort_by_key,
    parts::{Key, KeyKind, Keyrings, KEY_PERMISSIONS, LONGEST_KEY_NAME, LONGEST_PAYLOAD},
    section::Section,
    Error, Record, Why,
};

/// The highest `KEY_REQKEY_DEFL_*`.
const LAST_DEFAULT: i32 = 7;
/// That of the keyrings of groups, which nobody has.
const OF_GROUP: i32 = 6;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.keys, |key| key.serial)?;
    each(&record.keys, |key| check_key(record, key))?;
    let of_key = |why: Why| why.of(Key::NAME);
    check_order(record).map_err(of_key)?;
    check_circles(record).map_err(of_key)?;
    let place = |own: &Keyrings| match own {
        Keyrings::OfUser(own) => (1, own.namespace, own.user),
        Keyrings::OfThread(own) => (2, 0, own.thread as u32),
    };
    let is_sorted = record
        .keyrings
        .is_sorted_by(|one, next| place(one) < place(next));
    if !is_sorted {
        return Err(Why::Value("somebody twice, or out of order").of(Keyrings::NAME));
    }
    each(&record.keyrings, |own| check_keyrings(record, own))
}

fn find_key(record: &Record, serial: i32) -> Option<&Key> {
    find(&record.keys, |key| key.serial, serial)
}

/// What a keyring finds a key by.
fn index(key: &Key) -> (u8, &[u8]) {
    let kind = match key.kind {
        KeyKind::Keyring => 1,
        KeyKind::User => 2,
        KeyKind::Logon => 3,
    };
    (kind, &key.description.0)
}

fn check_key(record: &Record, key: &Key) -> Checked {
    let name = &key.description.0;
    let has_service = || name.iter().position(|&byte| byte == b':') > Some(0);
    let is_name = (1..=LONGEST_KEY_NAME).contains(&name.len())
        && !name.contains(&0)
        && (key.kind != KeyKind::Logon || has_service());
    if !is_name {
        return Err("no such description");
    }
    key.namespace.map_or(Ok(()), |own| is_there(record, own))?;
    if key.permissions & !KEY_PERMISSIONS != 0 {
        return Err("no such permissions");
    }
    let is_keyring = key.kind == KeyKind::Keyring;
    if !is_keyring && !key.links.is_empty() {
        return Err("keys in what is no keyring");
    }
    if key.payload.0.len() > if is_keyring { 0 } else { LONGEST_PAYLOAD } {
        return Err("a payload that is too long");
    }
    let mut last = None;
    for &serial in &key.links {
        let index = Some(index(find_key(record, serial).ok_or("no such key")?));
        if index <= last {
            return Err("keys out of order");
        }
        last = index;
    }
    Ok(())
}

/// No two were made at once, and there are numbers left for the next.
fn check_order(record: &Record) -> Result<(), Why> {
    let mut made = list_of(record.keys.len())?;
    made.extend(record.keys.iter().map(|key| key.made));
    sort_by_key(&mut made, |made| *made);
    match made.is_sorted_by(|one, next| one < next) && made.last() != Some(&u64::MAX) {
        true => Ok(()),
        false => Err(Why::Value("keys that were made at once")),
    }
}

/// Takes away keyrings that are in no other, until there are none.
fn check_circles(record: &Record) -> Result<(), Why> {
    let place = |serial| {
        let at = record.keys.binary_search_by_key(&serial, |key| key.serial);
        at.map_err(|_| Why::Value("no such key"))
    };
    let count = record.keys.len();
    // In how many each is.
    let mut within: Vec<usize> = list_of(count)?;
    within.resize(count, 0);
    for link in record.keys.iter().flat_map(|key| &key.links) {
        within[place(*link)?] += 1;
    }
    let mut free = list_of(count)?;
    free.extend((0..count).filter(|&at| within[at] == 0));
    let mut taken = 0;
    while let Some(at) = free.pop() {
        taken += 1;
        for link in &record.keys[at].links {
            let inner = place(*link)?;
            within[inner] -= 1;
            if within[inner] == 0 {
                free.push(inner);
            }
        }
    }
    match taken == count {
        true => Ok(()),
        false => Err(Why::Value("keyrings in a circle")),
    }
}

fn check_keyrings(record: &Record, own: &Keyrings) -> Checked {
    const NO_KEYRING: &str = "no such keyring";
    let keyring = |serial| {
        let key = find_key(record, serial);
        key.filter(|key| key.kind == KeyKind::Keyring)
            .ok_or(NO_KEYRING)
    };
    match own {
        Keyrings::OfUser(own) => {
            is_there(record, own.namespace)?;
            for serial in [own.own, own.session] {
                if !keyring(serial)?.is_of_user {
                    return Err("a keyring that is no user's");
                }
            }
        }
        Keyrings::OfThread(own) => {
            exists(&record.threads, |at| at.tid, own.thread, NO_THREAD)?;
            for serial in [own.own, own.process, own.session] {
                if serial != 0 {
                    keyring(serial)?;
                }
            }
            if !(0..=LAST_DEFAULT).contains(&own.default) || own.default == OF_GROUP {
                return Err("no such default");
            }
        }
    }
    Ok(())
}
