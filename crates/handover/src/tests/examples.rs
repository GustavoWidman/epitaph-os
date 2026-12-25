//! `tests/records` has an example of each version of each section that this
//! kernel reads, as hexadecimal text.
//!
//! After a change to the bytes of a section, raise its version and run
//! `cargo test -p handover -- --ignored`, which writes the examples that are
//! not there. It leaves the others alone.

use std::{collections::BTreeMap, fs, iter, path::PathBuf};

use super::{sample, written};
use crate::{
    parts::READS,
    record::Parts,
    section::{Found, Reads, Source},
};

const LINE: usize = 32;

fn path(section: &Reads, version: u16) -> PathBuf {
    let name = section.name.replace(' ', "-");
    let file = format!("{name}-{version}.hex");
    [env!("CARGO_MANIFEST_DIR"), "tests/records", &file]
        .iter()
        .collect()
}

/// The first section of each kind in the samples, by its kind.
fn present() -> BTreeMap<u32, Vec<u8>> {
    let mut sections = BTreeMap::new();
    for record in sample::both() {
        let (bytes, _) = written(&record);
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let kind = u32::from_le_bytes(rest[..4].try_into().unwrap());
            let len = u64::from_le_bytes(rest[8..16].try_into().unwrap()) as usize;
            let (section, after) = rest.split_at(16 + len);
            sections.entry(kind).or_insert_with(|| section.to_vec());
            rest = after;
        }
    }
    sections
}

fn hex(bytes: &[u8]) -> String {
    let line = |line: &[u8]| {
        line.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            + "\n"
    };
    bytes.chunks(LINE).map(line).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u32> = text.chars().filter_map(|at| at.to_digit(16)).collect();
    let (pairs, _) = digits.as_chunks();
    pairs.iter().map(|[a, b]| (a << 4 | b) as u8).collect()
}

#[test]
fn every_version_in_reach_can_be_read() {
    for section in READS {
        for version in section.oldest..=section.newest {
            let text = fs::read_to_string(path(section, version))
                .unwrap_or_else(|err| panic!("no example of {section}, version {version}: {err}"));
            let bytes = unhex(&text);
            let mut source = Source::new(iter::once(&bytes[..]));
            let found = Found::next(&mut source).unwrap();
            assert_eq!(found.kind, section.kind);
            Parts::default().take(found).unwrap();
        }
    }
}

/// A section whose bytes change without a new version would be read wrongly
/// by every kernel that knows this one.
#[test]
fn the_present_versions_are_as_their_examples() {
    let present = present();
    assert_eq!(present.len(), READS.len());
    for section in READS {
        let text = fs::read_to_string(path(section, section.newest)).unwrap();
        assert_eq!(
            text,
            hex(&present[&section.kind]),
            "the bytes of {:?} changed, so its version has to",
            section.name
        );
    }
}

#[test]
#[ignore = "writes to the source tree"]
fn write_missing_examples() {
    let present = present();
    for section in READS {
        let path = path(section, section.newest);
        if !path.exists() {
            fs::write(path, hex(&present[&section.kind])).unwrap();
        }
    }
}
