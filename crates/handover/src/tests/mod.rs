mod bitmap;
mod checks;
mod damage;
mod examples;
mod note;
mod order;
mod pages;
mod sample;

use alloc::vec::Vec;

use crate::{
    parts::Runs,
    section::{Sink, Sum, MOST_BYTES},
    Error, Record, Why,
};

/// Everything in one piece.
#[derive(Default)]
struct Whole(Vec<u8>);

impl Sink for Whole {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

fn written(record: &Record) -> (Vec<u8>, Sum) {
    let (whole, sum) = record.write(Whole::default()).unwrap();
    (whole.0, sum)
}

#[test]
fn a_record_comes_back_as_it_was() {
    for record in sample::both() {
        let (bytes, sum) = written(&record);
        assert_eq!(sum, Sum::of(&bytes));
        assert_eq!(Record::read(&bytes, sum), Ok(record));
    }
}

#[test]
fn a_record_that_changed_is_refused() {
    let (mut bytes, sum) = written(&sample::x86());
    let changed = Err(Error {
        part: "record",
        why: Why::Checksum,
    });
    bytes[100] ^= 1;
    assert_eq!(Record::read(&bytes, sum), changed);
    bytes[100] ^= 1;
    bytes.pop();
    assert_eq!(Record::read(&bytes, sum), changed);
}

/// Only what no program can notice says that it may be left out.
#[test]
fn an_unknown_section_may_be_left_out_if_it_says_so() {
    let (mut bytes, _) = written(&sample::x86());
    let len = bytes.len();
    bytes.extend([99, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(Record::parse(&bytes), Ok(sample::x86()));
    bytes[len + 6] = 1;
    let error = Record::parse(&bytes).unwrap_err();
    assert_eq!(error.to_string(), "a section's head: unknown kind 99");
}

#[test]
fn only_versions_in_reach_are_read() {
    let (mut bytes, _) = written(&sample::x86());
    for version in [0, 2] {
        bytes[4] = version;
        let error = Record::parse(&bytes).unwrap_err();
        assert_eq!(error.part, "machine");
        assert_eq!(error.why, Why::Version(version.into()));
    }
}

/// A sink that runs full gives its error, with the section that had no room.
#[test]
fn a_sink_may_run_full() {
    struct Small(usize);
    impl Sink for Small {
        fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
            self.0 = self.0.checked_sub(bytes.len()).ok_or(Why::NoMemory)?;
            Ok(())
        }
    }
    let error = sample::x86().write(Small(30)).err().unwrap();
    assert_eq!(error.to_string(), "machine: no memory");
}

/// A record whose first section of pages has `count` runs.
fn with_runs(count: usize) -> Record {
    let mut record = sample::x86();
    let runs = &mut record.runs[0].runs;
    *runs = alloc::vec![runs[0].clone(); count];
    record
}

#[test]
fn a_section_has_a_most() {
    let most = with_runs(Runs::MOST);
    let (bytes, sum) = written(&most);
    assert!(Record::read(&bytes, sum) == Ok(most));

    let error = with_runs(Runs::MOST + 1).write(Whole::default());
    let error = error.err().unwrap().to_string();
    assert_eq!(error, "pages: longer than a section may be");
}

/// Even if all of it is there.
#[test]
fn a_longer_section_is_not_read() {
    let head = |len: usize| {
        let mut bytes = alloc::vec![0; 16 + len];
        bytes[0] = 5;
        bytes[4] = 1;
        bytes[6] = 1;
        bytes[8..16].copy_from_slice(&(len as u64).to_le_bytes());
        Record::parse(&bytes).unwrap_err().to_string()
    };
    let longest = head(MOST_BYTES);
    assert_eq!(longest, "pages: unknown Owner");
    let longer = head(MOST_BYTES + 1);
    assert_eq!(longer, "a section's head: longer than a section may be");
}
