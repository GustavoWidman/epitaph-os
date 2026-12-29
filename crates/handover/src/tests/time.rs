//! Checks of the vDSO that members of a time namespace have.

use alloc::string::{String, ToString};

use super::sample;
use crate::{parts::*, Record};

/// What is wrong with it.
type Damage = fn(&mut Record);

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
            let own = runs.rfind(|runs| matches!(runs.owner, Owner::Object(_)));
            own.expect("the pages of an object").owner = Owner::Object(8)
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
