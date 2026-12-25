mod common;

use buffer::Bytes;
use common::{hex, pieces, Noise};
use nfs::{
    rpc::{self, Credential, Identity, Message, Refusal, Target, AUTH_SYS},
    xdr::{Reader, Writer},
};

const COMPOUND: Target = Target {
    program: 100_003,
    version: 4,
    procedure: 1,
};

const IDENTITY: Identity = Identity {
    stamp: 5,
    machine: b"host1",
    uid: 1000,
    gid: 100,
    groups: &[10, 100],
};

const CALL: &str = "00000007 00000000 00000002 000186a3 00000004 00000001
    00000001 00000024 00000005 00000005 686f7374 31000000 000003e8 00000064
    00000002 0000000a 00000064
    00000000 00000000";

fn written(write: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut writer = Writer::new();
    write(&mut writer);
    writer.finish().unwrap().bytes
}

#[test]
fn a_call_is_laid_out_as_the_rfc_has_it() {
    let bytes = written(|writer| rpc::call(writer, 7, COMPOUND, Credential::Sys(IDENTITY)));
    assert_eq!(bytes, hex(CALL));
    let bytes = written(|writer| rpc::call(writer, 7, COMPOUND, Credential::None));
    let wanted = "00000007 00000000 00000002 000186a3 00000004 00000001
        00000000 00000000 00000000 00000000";
    assert_eq!(bytes, hex(wanted));
}

#[test]
fn a_call_is_read_as_it_was_written() {
    let mut bytes = hex(CALL);
    bytes.extend(hex("0000002a"));
    let pieces = [Bytes::from_vec(bytes)];
    let Ok(Message::Call(mut call)) = Message::read(Reader::new(&pieces)) else {
        panic!("not a call");
    };
    assert_eq!((call.xid, call.target), (7, COMPOUND));
    assert_eq!(call.credential.flavor, AUTH_SYS);
    assert_eq!(call.credential.body.len(), 0x24);
    assert_eq!(call.arguments.u32(), Ok(42));
    assert_eq!(call.arguments.finish(), Ok(()));
}

/// The server hears of no more than the protocol has room for.
#[test]
fn a_credential_has_room_for_16_groups() {
    let groups: Vec<u32> = (0..40).collect();
    let identity = Identity {
        machine: &[b'x'; 300],
        groups: &groups,
        ..IDENTITY
    };
    let bytes = written(|writer| rpc::call(writer, 7, COMPOUND, Credential::Sys(identity)));
    let pieces = [Bytes::from_vec(bytes)];
    let Ok(Message::Call(call)) = Message::read(Reader::new(&pieces)) else {
        panic!("not a call");
    };
    let mut body = Reader::from(call.credential.body);
    assert_eq!(body.u32(), Ok(5));
    assert_eq!(body.opaque(1000).unwrap().len(), 255);
    assert_eq!((body.u32(), body.u32()), (Ok(1000), Ok(100)));
    assert_eq!(body.count(4), Ok(16));
    assert_eq!(body.left(), 16 * 4);
}

fn outcome(bytes: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    let pieces = [Bytes::from_vec(bytes)];
    let Ok(Message::Reply(reply)) = Message::read(Reader::new(&pieces)) else {
        panic!("not a reply");
    };
    assert_eq!(reply.xid, 7);
    let mut results = reply.outcome?;
    Ok(results.raw(results.left()).unwrap().to_vec().unwrap())
}

#[test]
fn replies_say_what_became_of_the_call() {
    let accepted = "00000007 00000001 00000000 00000000 00000000";
    let denied = "00000007 00000001 00000001";
    let read = |begin: &str, rest: &str| outcome(hex(&format!("{begin}{rest}")));
    assert_eq!(read(accepted, "00000000 00000009"), Ok(hex("00000009")));
    assert_eq!(read(accepted, "00000001"), Err(Refusal::ProgramMissing));
    let versions = Refusal::ProgramMismatch { low: 2, high: 3 };
    assert_eq!(read(accepted, "00000002 00000002 00000003"), Err(versions));
    assert_eq!(read(accepted, "00000003"), Err(Refusal::ProcedureMissing));
    assert_eq!(read(accepted, "00000004"), Err(Refusal::GarbledArguments));
    assert_eq!(read(accepted, "00000005"), Err(Refusal::SystemError));
    let versions = Refusal::RpcMismatch { low: 2, high: 2 };
    assert_eq!(read(denied, "00000000 00000002 00000002"), Err(versions));
    assert_eq!(read(denied, "00000001 00000005"), Err(Refusal::Auth(5)));
}

#[test]
fn what_is_neither_a_call_nor_a_reply_is_refused() {
    for bytes in [
        "",
        "00000007",
        "00000007 00000002",
        // No such state of a reply, of an accepted one, of a denied one.
        "00000007 00000001 00000002",
        "00000007 00000001 00000000 00000000 00000000 00000006",
        "00000007 00000001 00000001 00000002",
        // Another version of RPC, and a credential that is too long.
        "00000007 00000000 00000003 000186a3 00000004 00000001 00000000 00000000 00000000 00000000",
        "00000007 00000001 00000000 00000000 00000191",
    ] {
        let mut bytes = hex(bytes);
        if bytes.ends_with(&[0x91]) {
            bytes.resize(bytes.len() + 0x194, 0);
        }
        let pieces = [Bytes::from_vec(bytes)];
        assert!(Message::read(Reader::new(&pieces)).is_err());
    }
}

#[test]
fn a_reply_to_the_server_is_read_as_it_was_written() {
    let refusals = [
        Refusal::ProgramMissing,
        Refusal::ProgramMismatch { low: 1, high: 1 },
        Refusal::ProcedureMissing,
        Refusal::GarbledArguments,
        Refusal::SystemError,
        Refusal::RpcMismatch { low: 2, high: 2 },
        Refusal::Auth(1),
    ];
    for refusal in refusals {
        let bytes = written(|writer| rpc::reply(writer, 7, Some(refusal)));
        assert_eq!(outcome(bytes), Err(refusal));
    }
    let bytes = written(|writer| {
        rpc::reply(writer, 7, None);
        writer.u32(3);
    });
    assert_eq!(outcome(bytes), Ok(hex("00000003")));
}

#[test]
fn noise_is_a_message_or_refused() {
    let mut noise = Noise::new(6);
    let reply = hex("00000007 00000001 00000000 00000000 00000000 00000002 00000001 00000004");
    let (mut calls, mut replies, mut refused) = (0, 0, 0);
    for _ in 0..50_000 {
        let bytes = match noise.below(3) {
            0 => noise.bytes(120),
            1 => noise.damage(&hex(CALL)),
            _ => noise.damage(&reply),
        };
        let cut = pieces(&mut noise, &bytes, 50);
        match Message::read(Reader::new(&cut)) {
            Ok(Message::Call(call)) => {
                calls += 1;
                assert!(call.arguments.left() < bytes.len());
            }
            Ok(Message::Reply(reply)) => {
                replies += 1;
                assert!(reply.outcome.map_or(0, |results| results.left()) < bytes.len());
            }
            Err(_) => refused += 1,
        }
    }
    let least = calls.min(replies).min(refused);
    assert!(least > 2_000, "{calls} {replies} {refused}");
}
