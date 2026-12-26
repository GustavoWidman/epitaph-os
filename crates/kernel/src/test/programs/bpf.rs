//! The maps of BPF programs.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::Errno;
use bpf::map::Map;
use handover::{
    parts::{BpfMap, BpfMapKind},
    Bytes, Why,
};

use crate::{
    syscall::bpf::maps::Table,
    test::{check, TestResult},
};

/// A map with keys of `key` bytes and values of `value` bytes.
fn map(kind: BpfMapKind, key: u32, value: u32, entries: Vec<u8>) -> BpfMap {
    BpfMap {
        number: 7,
        flags: u32::from(kind == BpfMapKind::Prefixes),
        kind,
        name: *b"a map\0\0\0\0\0\0\0\0\0\0\0",
        key,
        value,
        most_entries: 2,
        is_frozen: true,
        entries: Bytes(entries),
    }
}

/// `given` as one that arrived leaves it, which has to be the same.
fn come_back(given: &BpfMap) -> Result<Arc<Table>, &'static str> {
    let table = Table::arrived(given).map_err(|_| "a map did not come back")?;
    let again = table.recorded().map_err(|_| "it was refused")?;
    check(again == *given, "it came back as another one")?;
    Ok(table)
}

fn first_word(table: &Table, key: &[u8]) -> Option<u64> {
    let words = table.lookup(key)?;
    let word = words.words().first()?;
    Some(word.load(core::sync::atomic::Ordering::Relaxed))
}

/// The bytes of an entry with a value of one word.
fn entry(key: &[u8], value: u64) -> Vec<u8> {
    [key, &value.to_ne_bytes()].concat()
}

pub fn bpf_maps_come_back() -> TestResult {
    // The value has 12 bytes and room for 16.
    let array = map(BpfMapKind::Array, 4, 12, (0..32).collect());
    let table = come_back(&array)?;
    let second = u64::from_ne_bytes([16, 17, 18, 19, 20, 21, 22, 23]);
    let found = first_word(&table, &1u32.to_ne_bytes());
    check(found == Some(second), "an array has another value")?;

    let hash = [entry(b"one", 1), entry(b"two", 2)].concat();
    let table = come_back(&map(BpfMapKind::Hash, 3, 8, hash))?;
    check(first_word(&table, b"two") == Some(2), "an entry is lost")?;
    check(first_word(&table, b"six").is_none(), "an entry too many")?;

    let prefix = |bits: u32, address: [u8; 4]| [&bits.to_ne_bytes()[..], &address].concat();
    let (long, short) = (prefix(24, [10, 1, 2, 3]), prefix(8, [10, 1, 2, 3]));
    let prefixes = [entry(&long, 24), entry(&short, 8)].concat();
    let table = come_back(&map(BpfMapKind::Prefixes, 8, 8, prefixes))?;
    for (last, wanted) in [
        ([10, 1, 2, 9], Some(24)),
        ([10, 9, 9, 9], Some(8)),
        ([9; 4], None),
    ] {
        let found = first_word(&table, &prefix(32, last));
        check(found == wanted, "another prefix was found")?;
    }

    // Two addresses with the same first bits are one prefix.
    let other = prefix(24, [10, 1, 2, 4]);
    let wrong = [
        (BpfMapKind::Hash, 3, [entry(b"one", 1), entry(b"one", 2)]),
        (BpfMapKind::Hash, 3, [entry(b"two", 1), entry(b"one", 2)]),
        (BpfMapKind::Prefixes, 8, [entry(&long, 1), entry(&other, 2)]),
        (BpfMapKind::Prefixes, 8, [entry(&short, 1), entry(&long, 2)]),
    ];
    for (kind, key, entries) in wrong {
        let arrived = Table::arrived(&map(kind, key, 8, entries.concat()));
        let is_refused = matches!(
            arrived,
            Err(Why::Value("keys out of order, or one that is there twice"))
        );
        check(is_refused, "a map has a key twice")?;
    }
    let too_long = entry(&prefix(33, [10, 1, 2, 3]), 1);
    let arrived = Table::arrived(&map(BpfMapKind::Prefixes, 8, 8, too_long));
    check(arrived.is_err(), "a prefix is longer than an address")?;

    let mut large = map(BpfMapKind::Array, 4, 8, vec![0; 1 << 20]);
    large.most_entries = (large.entries.0.len() / 8) as u32;
    let table = Table::arrived(&large).map_err(|_| "a large map did not come back")?;
    check(table.is_too_large(), "a map is not too large")?;
    let is_refused = matches!(table.recorded(), Err(Errno::EIO));
    check(is_refused, "a map that is too large was not refused")
}
