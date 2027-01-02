use crate::common;

use buffer::Bytes;
use common::{hex, Noise};
use nfs::{
    callback::{self, BackChannel, Called, Demand, PROGRAM},
    handle::StateId,
    ops::SessionId,
    record::Records,
    rpc::{self, Credential, Message, Target},
    status::Status,
    xdr::{Reader, View, Writer, Written},
};

const SESSION: SessionId = *b"0123456789abcdef";
const STATE: StateId = StateId {
    sequence: 5,
    other: *b"abcdefghijkl",
};
/// The operation that wants a delegation back.
const RECALL: &str = "00000004 00000005 6162636465666768696a6b6c 00000000 00000001 61000000";

/// CB_SEQUENCE of a call in this slot.
fn sequence(sequence: u32, slot: u32) -> String {
    format!(
        "0000000b 30313233343536373839616263646566 {sequence:08x} {slot:08x} 00000000 00000001
        00000001 30313233343536373839616263646566 00000001 00000003 00000002"
    )
}

/// A call without the length of its record.
fn call(target: Target, arguments: &str) -> Vec<u8> {
    let mut writer = Writer::new();
    rpc::call(&mut writer, 9, target, Credential::None);
    writer.raw(&hex(arguments));
    writer.finish().unwrap().bytes
}

fn read(bytes: &[u8]) -> Called {
    let pieces = [Bytes::copy_from(bytes)];
    match Message::read(Reader::new(&pieces)) {
        Ok(Message::Call(call)) => callback::read(&call, 2),
        _ => panic!("no call"),
    }
}

const COMPOUND: Target = Target {
    program: PROGRAM,
    version: 1,
    procedure: 1,
};

fn compound(count: u32, operations: &str) -> Called {
    let arguments = format!("00000000 00000002 00000000 {count:08x} {operations}");
    read(&call(COMPOUND, &arguments))
}

/// The results of a reply that carried out its call.
fn results(written: Written) -> Vec<u8> {
    let mut bytes = Bytes::from_vec(written.bytes);
    let record = Records::new().take(&mut bytes, 4096).unwrap().unwrap();
    let message = Message::read(record.reader()).unwrap();
    let Message::Reply(reply) = message else {
        panic!("no reply");
    };
    assert_eq!(reply.xid, 9);
    let mut results = reply.outcome.expect("a reply that was carried out");
    let left = results.left();
    let view: View = results.raw(left).unwrap();
    view.to_vec().unwrap()
}

struct Fixture {
    back: BackChannel,
    demands: Vec<Demand>,
}

impl Fixture {
    fn new() -> Fixture {
        let mut back = BackChannel::default();
        back.open(2);
        Fixture {
            back,
            demands: Vec::new(),
        }
    }

    fn answer(&mut self, called: Called, status: Status) -> Vec<u8> {
        let demands = &mut self.demands;
        results(match called {
            Err(refused) => refused.write(9).unwrap(),
            Ok(callback) => {
                let answer = self.back.carry_out(callback, Some(SESSION), |demand| {
                    demands.push(*demand);
                    status
                });
                answer.write(9).unwrap()
            }
        })
    }
}

fn sequenced(sequence: u32, slot: u32) -> String {
    format!(
        "0000000b 00000000 30313233343536373839616263646566
        {sequence:08x} {slot:08x} 00000001 00000001"
    )
}

#[test]
fn a_delegation_is_wanted_back_once() {
    let mut fixture = Fixture::new();
    let first = sequence(1, 0) + RECALL;
    let wanted = format!(
        "00000000 00000000 00000002 {} 00000004 00000000",
        sequenced(1, 0)
    );
    for _ in 0..2 {
        // The second time the server did not get the reply.
        let answer = fixture.answer(compound(2, &first), Status::OK);
        assert_eq!(answer, hex(&wanted));
        assert!(matches!(fixture.demands[..], [Demand::Return { state, .. }] if state == STATE));
    }
    let second = sequence(2, 0) + RECALL;
    fixture.answer(compound(2, &second), Status::OK);
    assert_eq!(fixture.demands.len(), 2);
}

#[test]
fn nothing_is_done_after_a_failure() {
    let mut fixture = Fixture::new();
    let all = sequence(1, 1) + RECALL + RECALL;
    let answer = fixture.answer(compound(3, &all), Status::BAD_STATEID);
    let wanted = format!(
        "00002729 00000000 00000002 {} 00000004 00002729",
        sequenced(1, 1)
    );
    assert_eq!(answer, hex(&wanted));
    assert_eq!(fixture.demands.len(), 1);
}

#[test]
fn a_call_in_the_wrong_place_does_nothing() {
    let mut fixture = Fixture::new();
    for (sequence, wanted) in [
        (sequence(0, 0), Status::SEQ_MISORDERED),
        (sequence(2, 0), Status::SEQ_MISORDERED),
        (sequence(1, 2), Status::BADSLOT),
        (
            sequence(1, 0).replacen("3031", "3131", 1),
            Status::BADSESSION,
        ),
    ] {
        let answer = fixture.answer(compound(2, &(sequence + RECALL)), Status::OK);
        let wanted = wanted.0;
        let wanted = format!("{wanted:08x} 00000000 00000001 0000000b {wanted:08x}");
        assert_eq!(answer, hex(&wanted));
    }
    assert!(fixture.demands.is_empty());
}

#[test]
fn what_the_client_does_not_do_is_refused() {
    let mut fixture = Fixture::new();
    // CB_LAYOUTRECALL, and one that nobody knows.
    for (number, answered, status) in [
        ("00000005", "00000005", "00002714"),
        ("000000ff", "0000273c", "0000273c"),
    ] {
        let mut fixture = Fixture::new();
        let answer = fixture.answer(compound(2, &(sequence(1, 0) + number)), Status::OK);
        let wanted = format!(
            "{status} 00000000 00000002 {} {answered} {status}",
            sequenced(1, 0)
        );
        assert_eq!(answer, hex(&wanted));
    }
    // Not in a session, another minor version, too many operations.
    let answer = fixture.answer(compound(1, RECALL), Status::OK);
    assert_eq!(answer, hex("00002757 00000000 00000001 00000004 00002757"));
    let other = call(COMPOUND, "00000000 00000001 00000000 00000000");
    let answer = fixture.answer(read(&other), Status::OK);
    assert_eq!(answer, hex("00002725 00000000 00000000"));
    let many = sequence(1, 0) + &RECALL.repeat(4);
    let answer = fixture.answer(compound(5, &many), Status::OK);
    assert_eq!(answer, hex("00002756 00000000 00000001 0000000b 00002756"));
}

#[test]
fn a_call_to_nobody_is_refused() {
    let null = Target {
        procedure: 0,
        ..COMPOUND
    };
    assert!(results(match read(&call(null, "")) {
        Err(refused) => refused.write(9).unwrap(),
        called => panic!("{called:?}"),
    })
    .is_empty());
    for target in [
        Target {
            program: 7,
            ..COMPOUND
        },
        Target {
            version: 4,
            ..COMPOUND
        },
        Target {
            procedure: 2,
            ..COMPOUND
        },
    ] {
        let called = read(&call(target, ""));
        let refused = matches!(called, Err(callback::Refused::Call(_)));
        assert!(refused, "{called:?}");
    }
}

#[test]
fn noise_never_panics() {
    let mut noise = Noise::new(1);
    let whole = format!(
        "00000000 00000002 00000000 00000003 {} {RECALL}
        0000000d 00000001 61000000 0000000000000000 00000002 6d650000",
        sequence(1, 0)
    );
    let whole = call(COMPOUND, &whole);
    assert!(read(&whole).is_ok());
    let (mut good, mut bad) = (0, 0);
    for _ in 0..60_000 {
        // Behind what makes it a call.
        let (head, rest) = whole.split_at(40);
        let bytes = [head, &noise.damage(rest)].concat();
        let called = read(&bytes);
        match called {
            Ok(_) => good += 1,
            _ => bad += 1,
        }
        if let Ok(callback) = called {
            let mut back = BackChannel::default();
            back.open(4);
            let answer = back.carry_out(callback, Some(SESSION), |_| Status::OK);
            answer.write(1).unwrap();
        }
    }
    assert!(good > 10_000 && bad > 10_000, "{good} {bad}");
}
