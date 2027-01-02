//! Which update AMD's files have for a CPU.

use microcode::{
    amd::choose,
    Refusal::{Damaged, Unknown},
};

/// Family 0x19, model 0x01, stepping 1, whose last weak revision is
/// 0x0a0011da.
const ZEN3: u32 = 0x00a0_0f11;
/// Family 0x15, from before the revisions say which CPU they are for.
const OLD: u32 = 0x0060_0f12;

fn update(revision: u32, number: u16, chipset: u32) -> Vec<u8> {
    let mut bytes = vec![0x5a; 128];
    bytes[4..8].copy_from_slice(&revision.to_le_bytes());
    bytes[16..20].copy_from_slice(&chipset.to_le_bytes());
    bytes[20..24].fill(0);
    bytes[24..26].copy_from_slice(&number.to_le_bytes());
    bytes
}

fn container(cpus: &[(u32, u16)], updates: &[Vec<u8>]) -> Vec<u8> {
    let words = |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
    let mut file = words(&[0x0041_4d44, 0, cpus.len() as u32 * 16]);
    for &(signature, number) in cpus {
        file.extend(words(&[signature, 0, 0, number.into()]));
    }
    for update in updates {
        file.extend(words(&[1, update.len() as u32]));
        file.extend(update);
    }
    file
}

fn chosen(file: &[u8], signature: u32, revision: u32) -> Option<u32> {
    let update = choose(file, signature, revision).unwrap()?;
    assert_eq!(update.start, 0);
    Some(update.revision)
}

#[test]
fn the_latest_update_for_the_cpu_is_taken_from_any_container() {
    let other = container(&[], &[update(0x0a20_1250, 0, 0)]);
    let own = [0x0a00_11e1, 0x0a00_11f0, 0x0a00_11e8, 0x0a00_12f8].map(|it| update(it, 0, 0));
    let file = [other, container(&[], &own)].concat();
    assert_eq!(chosen(&file, ZEN3, 0x0a00_11db), Some(0x0a00_11f0));
    assert_eq!(chosen(&file, ZEN3, 0x0a00_11f0), Some(0x0a00_11f0));
    assert_eq!(chosen(&file, ZEN3, 0x0a00_11f1), None);
    // Of family 6, which has no updates of this kind.
    assert_eq!(chosen(&file, 0x0000_0683, 0), None);
}

#[test]
fn cpus_before_zen_go_by_the_table_of_their_container() {
    let other = container(&[(0x0061_0f01, 0x6101)], &[update(0x0600_1119, 0x6101, 0)]);
    let own = [
        update(0x0600_063e, 0x6012, 0),
        update(0x0600_0700, 0x6012, 0x1022),
        update(0x0600_0800, 0x6101, 0),
    ];
    let file = [other, container(&[(OLD, 0x6012)], &own)].concat();
    assert_eq!(chosen(&file, OLD, 0x0600_0600), Some(0x0600_063e));
    assert_eq!(chosen(&file, 0x0063_0f01, 0), None);
}

#[test]
fn a_weak_check_gets_known_updates_alone() {
    let made_up = |revision| container(&[], &[update(revision, 0, 0)]);
    // One that is in the list, with other contents, and one that is not.
    for revision in [0x0a00_11d5, 0x0a00_11d6] {
        let file = made_up(revision);
        assert_eq!(choose(&file, ZEN3, 0x0a00_1101), Err(Unknown(revision)));
        assert_eq!(choose(&file, ZEN3, 0), Err(Unknown(revision)));
    }
    // Of a family that was weak, but no revision of the CPU is in the list.
    let file = made_up(0x0a30_1105);
    assert_eq!(choose(&file, 0x00a3_0f11, 1), Err(Unknown(0x0a30_1105)));
}

#[test]
fn an_update_is_for_one_side_of_the_last_weak_revision() {
    let file = container(&[], &[0x0a00_11d6, 0x0a00_11e1].map(|it| update(it, 0, 0)));
    assert_eq!(choose(&file, ZEN3, 0x0a00_11da), Ok(None));
    assert_eq!(choose(&file, ZEN3, 0x0a00_11d0), Err(Unknown(0x0a00_11d6)));
    assert_eq!(chosen(&file, ZEN3, 0x0a00_11db), Some(0x0a00_11e1));
}

#[test]
fn a_damaged_file_has_no_update() {
    let updates = [0x0a00_11e1, 0x0a00_11e8].map(|it| update(it, 0, 0));
    let file = container(&[(OLD, 1)], &updates);
    let whole = [12 + 16, 12 + 16 + 136, file.len()];
    for len in 1..=file.len() {
        let found = choose(&file[..len], ZEN3, 0x0a00_11db);
        assert_eq!(found.is_ok(), whole.contains(&len), "{len} bytes");
    }
    for at in 0..file.len() {
        for value in [0, 0x7f, 0xff] {
            let mut file = file.clone();
            file[at] = value;
            let _ = choose(&file, ZEN3, 0x0a00_11db);
            let _ = choose(&file, OLD, 0);
        }
    }
    assert_eq!(
        choose(b"rubbish that is long", ZEN3, 0),
        Err(Damaged("a table of CPUs"))
    );
}

#[test]
fn the_list_of_known_updates_can_be_read() {
    let lines = include_str!("../../src/digests.txt").lines();
    let revisions: Vec<u32> = lines
        .map(|line| {
            let (revision, digest) = line.split_once(' ').unwrap();
            assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
            u32::from_str_radix(revision, 16).unwrap()
        })
        .collect();
    assert!(revisions.is_sorted_by(|a, b| a < b));
}
