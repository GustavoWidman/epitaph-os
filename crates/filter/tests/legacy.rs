//! The tables of `iptables-legacy`.
//!
//! `data/legacy/*.replace` are what the options of `iptables-legacy-restore`
//! 1.8.13 have in them for the `*.rules` beside: `struct ipt_replace` and the
//! entries, on a machine with 64 bits, with zero for the address of the
//! counters.

mod common;

use abi::Errno;
use common::World;
use filter::legacy::{self, Request, Table, Which, HEADER};

const FILTER: &[u8] = include_bytes!("data/legacy/filter.v4.replace");
const FILTER6: &[u8] = include_bytes!("data/legacy/filter.v6.replace");
const NAT: &[u8] = include_bytes!("data/legacy/nat.v4.replace");
const MANGLE: &[u8] = include_bytes!("data/legacy/mangle.v4.replace");

/// Fields of `struct ipt_replace`.
mod field {
    pub const HOOKS: usize = 32;
    pub const COUNT: usize = 36;
    pub const SIZE: usize = 40;
    /// Those of the hook for input.
    pub const START: usize = 48;
    pub const POLICY: usize = 68;
    pub const OLD_COUNT: usize = 84;
}

/// Fields of `struct ipt_entry` and of a target in it.
mod entry {
    pub const LENGTH: usize = 112;
    pub const FLAGS: usize = 82;
    pub const INVERTED: usize = 83;
    pub const TARGET: usize = 88;
    pub const NEXT: usize = 90;
    pub const FROM: usize = 92;
    /// Of an entry without matches.
    pub const VERDICT: usize = LENGTH + 32;
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]]).into()
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_ne_bytes());
}

/// Where each entry of a blob is.
fn places(blob: &[u8], next: usize) -> Vec<usize> {
    let mut places = vec![0];
    while let Some(&last) = places.last() {
        let end = last + u16_at(blob, last + next);
        if end == blob.len() {
            break;
        }
        places.push(end);
    }
    places
}

/// Sets a table to what an option of a program has in it.
fn replace(world: &mut World, v6: bool, option: &[u8]) -> Result<(), Errno> {
    let refused = |refused: filter::wire::Refused| refused.errno;
    let (header, entries) = option.split_at(HEADER);
    let header: &[u8; HEADER] = header.try_into().expect("the header");
    let request = Request::parse(header).map_err(refused)?;
    open(world, v6, request.which);
    let (host, limits) = (&world.machine, world.limits);
    let old = &world.ruleset;
    let new = legacy::replace(old, v6, &request, entries.to_vec(), host, limits);
    world.ruleset = new.map_err(refused)?;
    Ok(())
}

fn open(world: &mut World, v6: bool, which: Which) {
    let new = legacy::open(&world.ruleset, v6, which, &world.machine, world.limits);
    if let Some(new) = new.expect("a new table") {
        world.ruleset = new;
    }
}

fn with(v6: bool, option: &[u8]) -> World {
    let mut world = World::new();
    replace(&mut world, v6, option).expect("a good table");
    world
}

fn table(world: &World, v6: bool, which: Which) -> &Table {
    world.ruleset.legacy.get(v6, which).expect("a table")
}

#[test]
fn what_a_program_sets_comes_back() {
    for (v6, option) in [
        (false, FILTER),
        (true, FILTER6),
        (false, NAT),
        (false, MANGLE),
    ] {
        let world = with(v6, option);
        let (header, sent) = option.split_at(HEADER);
        let request = Request::parse(header.try_into().expect("the header")).expect("good");
        let table = table(&world, v6, request.which);
        let info = table.info();
        // The name and the hooks, then where those have their chains, the
        // number of entries and their size.
        assert_eq!(info[..36], header[..36]);
        let of_hooks = |bytes: &[u8], from: usize| -> Vec<u32> {
            let hooks = (0..5).filter(|hook| request.which.hooks() & 1 << hook != 0);
            hooks.map(|hook| u32_at(bytes, from + hook * 4)).collect()
        };
        assert_eq!(of_hooks(&info, 36), of_hooks(header, 44));
        assert_eq!(of_hooks(&info, 56), of_hooks(header, 64));
        assert_eq!(info[76..84], header[36..44]);
        let mut blob = table.blob().expect("the entries");
        let (next, from) = match v6 {
            true => (142, 144),
            false => (entry::NEXT, entry::FROM),
        };
        for place in places(sent, next) {
            // The kernel says from which hooks packets come.
            put(&mut blob, place + from, 0);
        }
        assert!(blob == sent, "{} is another one", request.which.name());
    }
}

#[test]
fn an_entry_says_from_which_hooks_packets_come() {
    let world = with(false, FILTER);
    let blob = table(&world, false, Which::Filter)
        .blob()
        .expect("the entries");
    let places = places(&blob, entry::NEXT).into_iter();
    let from: Vec<u32> = places.map(|at| u32_at(&blob, at + entry::FROM)).collect();
    let (input, forward, output) = (2, 4, 8);
    let mut wanted = [[input; 7].as_slice(), &[forward; 4], &[output; 3]].concat();
    // No packet comes to the start of a chain, which has its name, to the end of
    // KNOWN behind a rule that accepts everything, or to that of the table.
    wanted.extend([0, input, input, input, 0]);
    wanted.extend([0, input, input]);
    wanted.extend([0, input, input, input]);
    wanted.push(0);
    assert_eq!(from, wanted);
}

#[test]
fn a_new_table_accepts_everything() {
    for v6 in [false, true] {
        for which in Which::ALL {
            let mut world = World::new();
            open(&mut world, v6, which);
            let table = table(&world, v6, which);
            assert_eq!(table.count() as u32, which.hooks().count_ones() + 1);
            assert_eq!(world.ruleset.legacy.iter().count(), 1);
        }
    }
}

/// Why nobody takes the filter table once `change` was at it.
fn refusal(change: impl FnOnce(&mut [u8], &mut [u8])) -> Option<Errno> {
    let mut option = FILTER.to_vec();
    let (header, entries) = option.split_at_mut(HEADER);
    change(header, entries);
    let mut world = World::new();
    let error = replace(&mut world, false, &option).err();
    if error.is_some() {
        let count = world
            .ruleset
            .legacy
            .iter()
            .next()
            .map(|table| table.count());
        assert!(count.is_none_or(|count| count == 4), "the old one is gone");
    }
    error
}

#[test]
fn what_is_broken_is_refused() {
    let places = places(&FILTER[HEADER..], entry::NEXT);
    let at = |number: usize| places[number];
    let (policy, udp, multiport) = (at(6), at(5), at(23));
    let invalid = Some(Errno::EINVAL);
    let around = Some(Errno::ELOOP);
    assert_eq!(refusal(|_, _| {}), None);
    let of_header = |field: usize, value: u32| refusal(|header, _| put(header, field, value));
    let count = u32_at(FILTER, field::COUNT);
    let size = u32_at(FILTER, field::SIZE);

    assert_eq!(refusal(|header, _| header[0] = b'x'), Some(Errno::ENOENT));
    assert_eq!(of_header(field::HOOKS, 0xf), invalid, "a hook too many");
    assert_eq!(of_header(field::HOOKS, 6), invalid, "a hook too few");
    for wrong in [0, count - 1, count + 1, u32::MAX] {
        assert_eq!(of_header(field::COUNT, wrong), invalid, "{wrong} entries");
    }
    assert_eq!(of_header(field::SIZE, size - 8), invalid);
    assert_eq!(of_header(field::OLD_COUNT, 0), invalid);
    assert_eq!(of_header(field::OLD_COUNT, 5), Some(Errno::EAGAIN));
    for start in [4, 8, size, u32::MAX, at(7) as u32] {
        assert_eq!(
            of_header(field::START, start),
            invalid,
            "a chain at {start}"
        );
    }
    for start in [4, udp as u32, size, u32::MAX, at(10) as u32] {
        assert_eq!(
            of_header(field::POLICY, start),
            invalid,
            "a policy at {start}"
        );
    }

    let put16 = |place: usize, value: u16| {
        refusal(|_, entries| entries[place..place + 2].copy_from_slice(&value.to_ne_bytes()))
    };
    let length = u16_at(&FILTER[HEADER..], udp + entry::NEXT) as u16;
    for wrong in [0, 8, 111, 143, length - 8, length + 4, length + 8, u16::MAX] {
        assert_eq!(put16(udp + entry::NEXT, wrong), invalid, "{wrong} long");
    }
    for wrong in [0, 104, 113, 120, length - 8, length, u16::MAX] {
        assert_eq!(put16(udp + entry::TARGET, wrong), invalid, "target {wrong}");
    }
    let target = udp + entry::LENGTH;
    for wrong in [0, 31, 32, 41, 48, u16::MAX] {
        assert_eq!(put16(target, wrong), invalid, "a target {wrong} long");
    }
    let of_match = multiport + entry::LENGTH;
    for wrong in [0, 31, 32, 72, 79, 81, 88, u16::MAX] {
        assert_eq!(put16(of_match, wrong), invalid, "a match {wrong} long");
    }
    let set = |place: usize, value: u8| refusal(|_, entries| entries[place] = value);
    assert_eq!(set(udp + entry::FLAGS, 4), invalid);
    assert_eq!(set(udp + entry::INVERTED, 0x80), invalid);
    // Names: one without an end, one that nobody knows, and a revision.
    assert_eq!(
        refusal(|_, all| all[of_match + 2..of_match + 31].fill(b'x')),
        invalid
    );
    assert_eq!(set(of_match + 2, b'x'), Some(Errno::ENOENT));
    assert_eq!(set(of_match + 31, 9), Some(Errno::EPROTOTYPE));

    let verdict = |entry: usize, value: i32| {
        refusal(|_, entries| put(entries, entry + entry::VERDICT, value as u32))
    };
    for wrong in [0, -3, -6, -7, i32::MIN] {
        assert_eq!(verdict(udp, wrong), invalid, "the verdict {wrong}");
    }
    assert_eq!(verdict(udp, -4), None, "a queue");
    assert_eq!(verdict(policy, -5), invalid, "a policy that goes back");
    assert_eq!(
        verdict(policy, at(20) as i32),
        invalid,
        "a policy that jumps"
    );
    assert_eq!(set(policy, 1), invalid, "a policy with an address");
    for wrong in [1, at(20) as i32 + 8, size as i32, i32::MAX] {
        assert_eq!(verdict(udp, wrong), around, "a jump to {wrong}");
    }
    assert_eq!(verdict(udp, udp as i32), around, "to itself");
    assert_eq!(verdict(udp, 0x70), around, "into an entry");
    assert_eq!(verdict(udp, at(1) as i32), around, "back in its chain");
    assert_eq!(verdict(at(15), at(23) as i32), around, "back to who called");
    assert_eq!(verdict(at(15), at(20) as i32), None, "to another chain");
    // The end of a chain that lets packets run on into the next, and then over
    // the end of the table.
    let end = refusal(|_, entries| entries[at(25) + 80] = 6);
    assert_eq!(end, around);
}

#[test]
fn what_is_cut_off_is_refused() {
    for length in (0..FILTER.len() - HEADER).step_by(4) {
        let mut option = FILTER[..HEADER + length].to_vec();
        put(&mut option, field::SIZE, length as u32);
        let error = replace(&mut World::new(), false, &option).err();
        assert_eq!(error, Some(Errno::EINVAL), "{length} bytes");
    }
}

/// A filter table with chains below each other, each with `calls` calls of the
/// next one.
fn nested(chains: usize, calls: usize) -> Vec<u8> {
    let (accept, back) = (-2_i32, -5_i32);
    let mut blob = Vec::new();
    let mut count = 0;
    let mut add = |blob: &mut Vec<u8>, verdict: i32| {
        let start = blob.len();
        blob.resize(start + entry::LENGTH + 40, 0);
        let one = &mut blob[start..];
        one[entry::TARGET..][..2].copy_from_slice(&(entry::LENGTH as u16).to_ne_bytes());
        one[entry::NEXT..][..2].copy_from_slice(&(entry::LENGTH as u16 + 40).to_ne_bytes());
        one[entry::LENGTH] = 40;
        put(one, entry::VERDICT, verdict as u32);
        count += 1;
        start as u32
    };
    // The chain of a hook has its calls and the policy, and every other one its
    // calls and the way back.
    let each = (calls + 1) * (entry::LENGTH + 40);
    let mut hooks = Vec::new();
    for chain in 0..chains {
        let start = blob.len() as u32;
        for _ in 0..calls {
            // The policies of the other hooks are behind the first chain, and
            // the last one calls nobody.
            let next = (chain + 1) * each + 2 * (entry::LENGTH + 40);
            let verdict = if chain + 1 == chains {
                back
            } else {
                next as i32
            };
            add(&mut blob, verdict);
        }
        let end = add(&mut blob, if chain == 0 { accept } else { back });
        if chain == 0 {
            hooks.push((start, end));
            for _ in 0..2 {
                let policy = add(&mut blob, accept);
                hooks.push((policy, policy));
            }
        }
    }
    let mut option = FILTER[..HEADER].to_vec();
    put(&mut option, field::COUNT, count);
    put(&mut option, field::SIZE, blob.len() as u32);
    for (hook, (start, policy)) in hooks.into_iter().enumerate() {
        put(&mut option, field::START + hook * 4, start);
        put(&mut option, field::POLICY + hook * 4, policy);
    }
    option.extend(blob);
    option
}

#[test]
fn chains_are_only_so_deep() {
    for (chains, works) in [
        (2, true),
        (17, true),
        (129, true),
        (130, false),
        (5000, false),
    ] {
        let mut world = World::new();
        let error = replace(&mut world, false, &nested(chains, 1)).err();
        assert_eq!(error, (!works).then_some(Errno::ELOOP), "{chains} chains");
    }
}

#[test]
fn a_way_through_the_chains_has_a_bound() {
    let taken = |option: &[u8], steps: u64| {
        let mut world = World::new();
        world.limits.steps = steps;
        match replace(&mut world, false, option) {
            Ok(()) => true,
            Err(error) => {
                assert_eq!(error, Errno::ELOOP);
                false
            }
        }
    };
    // An entry is a step, and one that calls takes those of the chain as well.
    // The last chain ends with its first entry.
    let steps = (1..10).fold(1, |next, _| 2 * (1 + next) + 1);
    let doubling = nested(10, 2);
    assert!(taken(&doubling, steps) && !taken(&doubling, steps - 1));
    let most = common::LIMITS.steps;
    assert!(!taken(&nested(40, 2), most) && taken(&nested(40, 2), u64::MAX));
    assert!(taken(FILTER, most / 10_000), "a usual one is far from it");
}

#[test]
fn memory_has_a_bound_and_comes_back() {
    let mut world = World::new();
    world.limits.memory = 1 << 20;
    let large = nested(2, 3000);
    assert_eq!(replace(&mut world, false, &large), Err(Errno::ENOMEM));
    // Only the table that is there counts, however often it changes.
    for _ in 0..200 {
        let small = {
            let mut option = nested(2, 200);
            let count = table_count(&world);
            put(&mut option, field::OLD_COUNT, count);
            option
        };
        replace(&mut world, false, &small).expect("room for one");
    }
    // Memory that runs out in the middle leaves the old table.
    for left in 0..3 {
        let mut option = nested(2, 200);
        put(&mut option, field::OLD_COUNT, table_count(&world));
        common::UNTIL_REFUSED.set(Some(left));
        let refused = replace(&mut world, false, &option);
        common::UNTIL_REFUSED.set(None);
        assert!(matches!(refused, Ok(()) | Err(Errno::ENOMEM)));
        if left == 0 {
            assert_eq!(refused, Err(Errno::ENOMEM));
        }
        assert_eq!(table_count(&world), 2 * 201 + 2);
    }
}

fn table_count(world: &World) -> u32 {
    let table = world.ruleset.legacy.get(false, Which::Filter);
    table.map_or(4, |table| table.count() as u32)
}
