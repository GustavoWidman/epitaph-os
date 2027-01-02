use crate::common;

use buffer::Bytes;
use common::{hex, pieces, Noise};
use nfs::{
    record::{self, Record, Records},
    xdr::Writer,
    Error,
};

const MOST: usize = 1 << 20;

fn contents(record: &Record) -> Vec<u8> {
    let bytes: Vec<u8> = record
        .pieces()
        .iter()
        .flat_map(|piece| piece.to_vec())
        .collect();
    assert_eq!(bytes.len(), record.len());
    bytes
}

/// All records in `pieces`, as a connection that brings them in this order has
/// them.
fn read(records: &mut Records, pieces: Vec<Bytes>, most: usize) -> nfs::Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for mut piece in pieces {
        while let Some(record) = records.take(&mut piece, most)? {
            out.push(contents(&record));
        }
        assert!(piece.is_empty());
    }
    Ok(out)
}

/// `record` in fragments of up to `most` bytes.
fn fragments(noise: &mut Noise, record: &[u8], most: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut left = record;
    loop {
        let (now, later) = left.split_at(noise.below(most + 1).min(left.len()));
        left = later;
        let last = if left.is_empty() { 1 << 31 } else { 0 };
        out.extend((now.len() as u32 | last).to_be_bytes());
        out.extend(now);
        if left.is_empty() {
            return out;
        }
    }
}

#[test]
fn a_message_goes_in_one_fragment() {
    let mut writer = Writer::new();
    let place = record::begin(&mut writer);
    writer.u32(9);
    writer.data(6);
    let written = record::end(writer, place).unwrap();
    assert_eq!(written.bytes, hex("80000010 00000009 00000006 0000"));
    assert_eq!(written.len(), 20);
}

/// As one is that had no memory for the first number.
#[test]
fn a_message_without_its_length_does_not_end() {
    let place = record::begin(&mut Writer::new());
    assert_eq!(record::end(Writer::new(), place), Err(Error::NoMemory));
}

#[test]
fn records_come_whole_however_they_are_cut() {
    let mut noise = Noise::new(3);
    for _ in 0..2_000 {
        let sent: Vec<Vec<u8>> = (0..noise.below(5)).map(|_| noise.bytes(300)).collect();
        let mut stream = Vec::new();
        for record in &sent {
            stream.extend(fragments(&mut noise, record, 90));
        }
        let most = 1 + noise.below(200);
        let mut records = Records::new();
        let cut = pieces(&mut noise, &stream, most);
        assert_eq!(read(&mut records, cut, MOST).as_ref(), Ok(&sent));
        assert!(!records.is_amid());
    }
}

#[test]
fn a_part_of_a_record_is_none() {
    let stream = hex("00000004 61626364 80000004 65666768");
    for len in 1..stream.len() {
        let mut records = Records::new();
        let part = vec![Bytes::copy_from(&stream[..len])];
        assert_eq!(read(&mut records, part, MOST), Ok(vec![]));
        assert!(records.is_amid());
        let lacks = match len {
            4..8 => 8 - len,
            12.. => 16 - len,
            _ => 1,
        };
        assert_eq!(records.lacks(), lacks);
    }
}

/// Another reader takes the place of one wherever that is in the stream.
#[test]
fn what_has_begun_goes_on_in_another_one() {
    let mut noise = Noise::new(7);
    for _ in 0..2_000 {
        let sent = [noise.bytes(200), noise.bytes(200)];
        let mut stream = Vec::new();
        for record in &sent {
            stream.extend(fragments(&mut noise, record, 60));
        }
        let (first, second) = stream.split_at(noise.below(stream.len() + 1));
        let mut before = Records::new();
        let mut all = read(&mut before, vec![Bytes::copy_from(first)], MOST).unwrap();
        let mut begun = Vec::new();
        before.begun(|bytes| begun.extend_from_slice(bytes));
        assert_eq!(begun.is_empty(), !before.is_amid());
        let mut after = Records::new();
        let cut = [&begun[..], second].map(Bytes::copy_from);
        all.extend(read(&mut after, cut.into(), MOST).unwrap());
        assert_eq!(all, sent);
        assert!(!after.is_amid());
    }
}

/// It is refused by its length, before any of it is there.
#[test]
fn a_record_that_is_too_long_is_an_error_at_once() {
    let begin = |stream: &str, most| {
        let mut records = Records::new();
        read(&mut records, vec![Bytes::from_vec(hex(stream))], most)
    };
    assert_eq!(begin("80000009", 8), Err(Error::Garbled));
    assert_eq!(begin("80000008", 8), Ok(vec![]));
    assert_eq!(begin("ffffffff", MOST), Err(Error::Garbled));
    assert_eq!(begin("00000004 61626364 80000005", 8), Err(Error::Garbled));
}

#[test]
fn empty_fragments_do_not_go_on_for_ever() {
    let mut records = Records::new();
    let empty = vec![Bytes::from_vec(vec![0; 4 * 1000])];
    assert_eq!(read(&mut records, empty.clone(), MOST), Ok(vec![]));
    assert_eq!(read(&mut records, empty, MOST), Err(Error::Garbled));
}

/// A server that sends a byte at a time has each in a buffer of its own. The
/// record keeps few of them.
#[test]
fn short_pieces_do_not_keep_their_buffers() {
    let sent: Vec<u8> = (0..100_000).map(|at| at as u8).collect();
    let mut stream = (sent.len() as u32 | 1 << 31).to_be_bytes().to_vec();
    stream.extend(&sent);
    let mut records = Records::new();
    let mut whole = None;
    for &byte in &stream {
        let mut buffer = buffer::Buffer::new(2048);
        buffer.extend(&[byte]);
        let mut piece = buffer.freeze();
        whole = records.take(&mut piece, MOST).unwrap();
    }
    let whole = whole.expect("a whole record");
    assert_eq!(contents(&whole), sent);
    let kept: usize = whole.pieces().iter().map(|piece| piece.capacity()).sum();
    assert!(kept < 3 * sent.len(), "{kept} for {}", sent.len());
}

/// Long pieces stay in the buffers that they came in.
#[test]
fn long_pieces_are_not_copied() {
    let mut stream = hex("80020000");
    stream.resize(4 + 0x2_0000, 7);
    let whole = Bytes::from_vec(stream);
    let mut records = Records::new();
    let mut found = None;
    for at in (0..whole.len()).step_by(1448) {
        let mut piece = whole.slice(at..whole.len().min(at + 1448));
        found = records.take(&mut piece, MOST).unwrap();
    }
    let found = found.expect("a whole record");
    let shared = found
        .pieces()
        .iter()
        .filter(|piece| piece.shares_with(&whole));
    // The last one is short.
    assert!(shared.count() >= found.pieces().len() - 1);
}

#[test]
fn a_fragment_says_its_length() {
    assert_eq!(record::last_fragment(3), None);
    assert_eq!(record::last_fragment(4), Some(1 << 31));
    assert_eq!(record::last_fragment(104), Some(1 << 31 | 100));
    assert_eq!(record::last_fragment(3 + (1 << 31)), Some(u32::MAX));
    assert_eq!(record::last_fragment(4 + (1 << 31)), None);
}

#[test]
fn noise_ends_or_is_refused() {
    let mut noise = Noise::new(5);
    let (mut whole, mut refused) = (0, 0);
    for _ in 0..20_000 {
        let bytes = match noise.below(2) {
            0 => noise.bytes(200),
            _ => {
                let record = noise.bytes(90);
                let stream = fragments(&mut noise, &record, 40);
                noise.damage(&stream)
            }
        };
        let cut = pieces(&mut noise, &bytes, 30);
        let mut records = Records::new();
        match read(&mut records, cut, 100) {
            Ok(found) => {
                assert!(found.iter().all(|record| record.len() <= 100));
                whole += found.iter().filter(|record| !record.is_empty()).count();
            }
            Err(_) => refused += 1,
        }
    }
    // Enough of it made sense.
    assert!(whole > 2_000 && refused > 2_000, "{whole} {refused}");
}
