//! Checks of time namespaces, and of the vDSO that their members have.

use alloc::string::{String, ToString};

use super::sample;
use crate::{parts::*, Record};

/// What is wrong with it.
type Damage = fn(&mut Record);

const CLONE_NEWTIME: u64 = 0x80;

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

fn look(cases: &[(&str, Damage)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), *wanted, "case {at}");
    }
}

fn offsets(record: &mut Record) -> &mut Offsets {
    match &mut record.namespaces[7].kind {
        Kind::Time(offsets) => offsets,
        _ => panic!("no time namespace"),
    }
}

#[test]
fn clocks_are_those_of_a_namespace() {
    let jumps = "time of a view: somebody whose clocks may jump";
    let nowhere = "time of a view: no such namespace";
    look(&[
        ("fits", |record| record.view_times.clear()),
        ("fits", |record| record.view_times[0].for_children = 8),
        ("time of a view: no such view", |record| {
            record.view_times[0].view = 3
        }),
        ("time of a view: numbers out of order", |record| {
            let again = record.view_times[0].clone();
            record.view_times.push(again)
        }),
        (nowhere, |record| record.view_times[0].time = 7),
        (nowhere, |record| record.view_times[0].for_children = 9),
        (jumps, |record| offsets(record).is_entered = false),
        ("fits", |record| {
            offsets(record).is_entered = false;
            (record.view_times[0].time, record.view_times[0].for_children) = (INITIAL, 8)
        }),
        ("fits", |record| offsets(record).monotonic = i64::MAX),
        ("namespace: an offset that no clock has", |record| {
            offsets(record).monotonic = i64::MIN
        }),
        ("namespace: an offset that no clock has", |record| {
            offsets(record).boottime = i64::MIN
        }),
    ]);
}

#[test]
fn a_file_is_of_a_time_namespace() {
    fn lead(record: &mut Record, to: u32) {
        let mut files = record.files.iter_mut();
        let own = files.find_map(|file| match &mut file.to {
            To::Namespace(own) => Some(own),
            _ => None,
        });
        let own = own.expect("a file of a namespace");
        (own.kind, own.namespace) = (CLONE_NEWTIME, to);
    }
    look(&[
        ("fits", |record| lead(record, 8)),
        ("fits", |record| lead(record, INITIAL)),
        ("file: no such namespace", |record| lead(record, 7)),
    ]);
}

#[test]
fn a_copy_is_of_a_vdso() {
    let of_none = "object: a copy of what is no vDSO";
    look(&[
        ("object: no such object", |record| {
            record.objects[7].contents = Contents::VdsoInTime(99)
        }),
        (of_none, |record| {
            record.objects[7].contents = Contents::VdsoInTime(3)
        }),
        (of_none, |record| {
            record.objects[7].contents = Contents::VdsoInTime(8)
        }),
        (of_none, |record| record.objects[7].len = 0x1000),
        ("object: a copy with pages of its own", |record| {
            let mut runs = record.runs.iter_mut();
            let behind = runs.find(|runs| matches!(runs.owner, Owner::Object(9..)));
            behind.expect("the pages of an object").owner = Owner::Object(8)
        }),
    ]);
}

/// The next kernel needs memory for each copy.
#[test]
fn a_copy_counts() {
    let mut record = sample::x86();
    let with = needs(&record);
    record.objects[7].contents = Contents::Memory(false);
    assert_eq!(with, needs(&record) + 0x2000);
}

fn needs(record: &Record) -> u64 {
    record.bytes_to_go_on(&crate::need::Costs::of(|costs| costs.byte = 1))
}
