mod bitmap;
mod cairn;
mod checks;
mod damage;
mod disks;
mod examples;
mod filters;
mod fuse;
mod inodes;
mod layers;
mod links;
mod made;
mod multicast;
mod native;
mod netfilter;
mod nets;
mod nfs;
mod nfsd;
mod note;
mod order;
mod pages;
mod pci;
mod queues;
mod raw;
mod rings;
pub mod sample;
mod steps;
mod tcp;
mod time;
mod tun;
mod udp;
mod waiting;
mod wireguard;

use alloc::vec::Vec;
use core::iter;

use crate::{
    parts::{Machine, Runs, Space},
    section::{Section, Sink, Sum, MOST_BYTES},
    Error, Record, Why,
};

/// Takes what servers have from `record`, for who adds other files and mounts.
fn without_served(record: &mut Record) {
    fuse::take_away(record);
    nfs::take_away(record);
    nfsd::take_away(record);
}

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

fn read(bytes: &[u8], sum: Sum) -> Result<Record, Error> {
    Record::read(iter::once(bytes), sum)
}

fn parse(bytes: &[u8]) -> Result<Record, Error> {
    Record::parse(iter::once(bytes))
}

#[test]
fn a_record_comes_back_as_it_was() {
    for record in sample::both() {
        let (bytes, sum) = written(&record);
        assert_eq!(sum, Sum::of(&bytes));
        assert_eq!(record.length(), Ok(bytes.len() as u64));
        assert_eq!(read(&bytes, sum), Ok(record));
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
    assert_eq!(read(&bytes, sum), changed);
    bytes[100] ^= 1;
    bytes.pop();
    assert_eq!(read(&bytes, sum), changed);
}

/// The pages that it is in lie anywhere, so a section may begin in one and end
/// in another.
#[test]
fn a_record_may_be_in_pieces() {
    for record in sample::both() {
        let (bytes, sum) = written(&record);
        for len in [1, 7, 16, 100, bytes.len() - 1] {
            let pieces = || bytes.chunks(len).flat_map(|piece| [piece, &[]]);
            assert_eq!(Record::read(pieces(), sum).as_ref(), Ok(&record));
            let cut_off = bytes[..bytes.len() - 1].chunks(len);
            let error = Record::parse(cut_off).unwrap_err();
            assert_eq!(error.why, Why::CutOff);
        }
    }
}

/// Only what no program can notice says that it may be left out.
#[test]
fn an_unknown_section_may_be_left_out_if_it_says_so() {
    let (mut bytes, _) = written(&sample::x86());
    let len = bytes.len();
    bytes.extend([255, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5]);
    assert_eq!(parse(&bytes), Ok(sample::x86()));
    bytes[len + 6] = 1;
    let error = parse(&bytes).unwrap_err();
    assert_eq!(error.to_string(), "a section's head: unknown kind 255");
}

/// Whatever names another object comes after it, whichever kind has the lower
/// number.
#[test]
fn sections_have_an_order() {
    let (bytes, _) = written(&sample::x86());
    // The first two sections trade places.
    let len =
        |at: usize| 16 + u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
    let (first, second) = (len(0), len(len(0)));
    let mut changed = bytes[first..first + second].to_vec();
    changed.extend_from_slice(&bytes[..first]);
    changed.extend_from_slice(&bytes[first + second..]);
    let error = parse(&changed).unwrap_err().to_string();
    assert_eq!(error, "record: sections out of order");
}

#[test]
fn only_versions_in_reach_are_read() {
    let (mut bytes, _) = written(&sample::x86());
    for version in [Machine::VERSION - 1, Machine::VERSION + 1] {
        bytes[4] = version as u8;
        let error = parse(&bytes).unwrap_err();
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
    assert!(read(&bytes, sum) == Ok(most));

    let error = with_runs(Runs::MOST + 1).write(Whole::default());
    let error = error.err().unwrap().to_string();
    assert_eq!(error, "pages: longer than a section may be");
}

#[test]
fn a_space_has_room_for_so_many_mappings() {
    let mut record = sample::x86();
    let mappings = &mut record.spaces[0].mappings;
    let one = mappings[3].clone();
    mappings.resize(Space::MOST_MAPPINGS, one);
    assert!(record.write(Whole::default()).is_ok());
}

/// Even if all of it is there.
#[test]
fn a_longer_section_is_not_read() {
    let head = |len: usize| {
        let mut bytes = alloc::vec![0; 16 + len];
        bytes[0] = 5;
        bytes[4] = Runs::VERSION as u8;
        bytes[6] = 1;
        bytes[8..16].copy_from_slice(&(len as u64).to_le_bytes());
        parse(&bytes).unwrap_err().to_string()
    };
    let longest = head(MOST_BYTES);
    assert_eq!(longest, "pages: unknown Owner");
    let longer = head(MOST_BYTES + 1);
    assert_eq!(longer, "a section's head: longer than a section may be");
}
