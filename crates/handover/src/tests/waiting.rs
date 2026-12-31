use alloc::{string::ToString, vec, vec::Vec};

use super::{read, sample, tcp, udp, written};
use crate::{
    parts::*,
    waiting::{Writer, PART},
    Record, Why,
};

/// Bytes of which no two parts have the same.
fn stream(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at % 251) as u8).collect()
}

/// A record with two pipes, of which the first has `len` bytes, that came in
/// pieces of `piece` bytes. Nobody else has any.
fn with_waiting(len: usize, piece: usize) -> Record {
    let mut record = sample::x86();
    super::nfsd::take_away(&mut record);
    let mut parts = Vec::new();
    for (pipe, len) in record.pipes.iter_mut().zip([len, 3]) {
        let mut writer = Writer::new(&mut parts, Holder::pipe(pipe.number));
        for piece in stream(len).chunks(piece) {
            writer.add(piece).unwrap();
        }
        assert_eq!(writer.len(), len as u64);
        assert_eq!(writer.is_empty(), len == 0);
        pipe.size = 1 << 20;
        pipe.waiting = len as u64;
    }
    record.messages.clear();
    record.message_queues.clear();
    record.posix_queues.clear();
    record.files.retain(|file| !matches!(file.to, To::Queue(_)));
    let sockets = record.unix_sockets.iter_mut();
    sockets.for_each(|socket| socket.waiting = 0);
    record.waiting = parts;
    record.tcp_connections.iter_mut().for_each(tcp::empty);
    udp::empty(&mut record);
    record
}

fn said_of(record: &Record) -> alloc::string::String {
    match sample::check(record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn bytes_come_back_in_order() {
    for len in [0, 1, PART - 1, PART, PART + 1, 3 * PART, 3 * PART + 77] {
        for piece in [4096, 1000, PART, 5 * PART] {
            let record = with_waiting(len, piece);
            assert_eq!(said_of(&record), "fits");
            let (bytes, sum) = written(&record);
            let record = read(&bytes, sum).unwrap();

            let mut reader = record.waiting_in(&Holder::pipe(record.pipes[0].number));
            assert_eq!(reader.left(), len as u64);
            let mut back = vec![0; len];
            for page in back.chunks_mut(4096) {
                reader.take(page).unwrap();
            }
            assert_eq!(reader.left(), 0);
            assert!(back == stream(len), "{len} bytes in pieces of {piece}");
        }
    }
}

#[test]
fn nobody_reads_past_the_end() {
    let record = with_waiting(PART + 5, 4096);
    let mut reader = record.waiting_in(&Holder::pipe(record.pipes[0].number));
    reader.take(&mut vec![0; PART + 2]).unwrap();
    assert_eq!(reader.left(), 3);
    let error = reader.take(&mut [0; 4]).unwrap_err();
    assert_eq!(error, Why::Value("fewer bytes than their holder has"));

    let nobody = record.waiting_in(&Holder::pipe(99));
    assert_eq!(nobody.left(), 0);
}

#[test]
fn every_part_is_there_once() {
    type Damage = fn(&mut Vec<Waiting>);
    let missing = "waiting bytes: a part is missing";
    let misplaced = "waiting bytes: a part out of place";
    let of_nobody = "waiting bytes: bytes that nobody has";
    let cases: [(&str, Damage); 12] = [
        (misplaced, |parts| drop(parts.remove(0))),
        (misplaced, |parts| drop(parts.remove(1))),
        (missing, |parts| drop(parts.remove(2))),
        (missing, |parts| drop(parts.pop())),
        (missing, Vec::clear),
        (misplaced, |parts| parts.insert(1, parts[0].clone())),
        (misplaced, |parts| parts.insert(3, parts[2].clone())),
        (misplaced, |parts| parts.swap(0, 1)),
        (misplaced, |parts| parts[0].data.0.push(0)),
        (misplaced, |parts| parts[2].data.0.truncate(8)),
        (of_nobody, |parts| {
            parts.push(Waiting {
                holder: Holder::pipe(99),
                part: 0,
                data: Payload(vec![1]),
            })
        }),
        // The kind of no object that has bytes.
        (missing, |parts| parts[0].holder.kind = 1),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        let mut record = with_waiting(2 * PART + 9, 4096);
        assert_eq!(record.waiting.len(), 4);
        change(&mut record.waiting);
        assert_eq!(said_of(&record), wanted, "case {at}");
    }
}

/// One without bytes has no part, not even an empty one.
#[test]
fn an_empty_holder_has_no_part() {
    let mut record = with_waiting(0, 4096);
    assert_eq!(record.waiting.len(), 1);
    record.waiting.insert(
        0,
        Waiting {
            holder: Holder::pipe(record.pipes[0].number),
            part: 0,
            data: Payload::default(),
        },
    );
    assert_eq!(said_of(&record), "waiting bytes: a part out of place");
}

/// Whatever the pieces are, no kernel needs more memory in one piece than a
/// part has bytes.
#[test]
fn no_part_takes_more_room_than_it_may_need() {
    for piece in [1000, 5 << 10, 40 << 10, 63 << 10] {
        let mut parts = Vec::new();
        let mut writer = Writer::new(&mut parts, Holder::pipe(1));
        for piece in stream(2 * PART).chunks(piece) {
            writer.add(piece).unwrap();
        }
        let most = parts.iter().map(|part| part.data.0.capacity()).max();
        assert_eq!(most, Some(PART), "in pieces of {piece}");
    }
}

/// A record is told from one with other bytes, or with fewer or more of them.
#[test]
fn a_record_is_told_from_another() {
    let own = sample::x86();
    let (bytes, sum) = written(&own);
    let is_in = |change: fn(&mut Record)| {
        let mut other = own.clone();
        change(&mut other);
        other.is_in(bytes.chunks(100), sum).unwrap()
    };
    assert!(is_in(|_| ()));
    assert!(!is_in(|other| other.waiting[0].data.0[0] ^= 1));
    assert!(!is_in(|other| other.waiting.clear()));
    assert!(!is_in(|other| other.waiting.push(other.waiting[0].clone())));
    assert!(!is_in(|other| other.pipes[0].readers_ever += 1));
    // One kind less, and one more, at the end of the record and before it.
    assert!(!is_in(|other| other.pipes.clear()));
    assert!(!is_in(|other| other.gone.push(other.gone[0].clone())));
    let error = own.is_in(bytes[..bytes.len() - 1].chunks(100), sum);
    assert_eq!(error.unwrap_err().why, Why::Checksum);
    // Nobody could read it.
    let mut other = own.clone();
    other.next_numbers = None;
    let (bytes, sum) = written(&other);
    let error = other.is_in([&bytes[..]].into_iter(), sum).unwrap_err();
    assert_eq!(error.to_string(), "next numbers: not there once");
}
