use crate::common;

use common::hex;
use nfs::{
    attr::{Attribute, Bitmap, Changes, NewTime, Time},
    handle::{Handle, StateId},
    locks::Span,
    ops::{
        access, share, Channel, Claim, ClientOwner, Compound, Delegated, Listing, Locker, Making,
        New, Open, Range, Request, Stable, Taking, Turn,
    },
    rpc::{Credential, Identity},
};

/// The length of the record, the call with nobody's credential, no tag, the
/// minor version and the number of operations.
const HEAD: usize = 56;

const STATE: StateId = StateId {
    sequence: 5,
    other: *b"abcdefghijkl",
};
const STATE_BYTES: &str = "00000005 6162636465666768696a6b6c";

fn alone(add: impl FnOnce(&mut Compound)) -> Request {
    let mut compound = Compound::alone(Credential::None, 2);
    add(&mut compound);
    compound.finish().unwrap()
}

/// Checks the bytes of one operation, its number included.
#[track_caller]
fn check(add: impl FnOnce(&mut Compound), wanted: &str) {
    let message = alone(add).into_message();
    assert_eq!(message.bytes[HEAD - 4..HEAD], hex("00000001"));
    assert_eq!(message.bytes[HEAD..], hex(wanted));
}

#[test]
fn a_request_begins_with_its_call() {
    let mut request = alone(|compound| compound.put_root());
    request.address(0x0a0b0c0d, None);
    let wanted = "8000 0038 0a0b0c0d 00000000 00000002 000186a3 00000004 00000001
        00000000 00000000 00000000 00000000 00000000 00000002 00000001 00000018";
    assert_eq!(request.message().bytes, hex(wanted));
}

#[test]
fn a_request_in_a_session_gets_its_turn_when_it_goes() {
    let identity = Identity {
        stamp: 0,
        machine: b"host",
        uid: 1000,
        gid: 100,
        groups: &[100, 7],
    };
    let mut compound = Compound::new(Credential::Sys(identity), 1);
    compound.put(&Handle::new(b"abcde").unwrap());
    let mut request = compound.finish().unwrap();
    let turn = Turn {
        session: *b"0123456789abcdef",
        sequence: 7,
        slot: 3,
        highest: 4,
    };
    request.address(1, Some(turn));
    let wanted = "80000088 00000001 00000000 00000002 000186a3 00000004 00000001
        00000001 00000020 00000000 00000004 686f7374 000003e8 00000064 00000002 00000064 00000007
        00000000 00000000 00000000 00000001 00000002
        00000035 30313233343536373839616263646566 00000007 00000003 00000004 00000000
        00000016 00000005 6162636465000000";
    assert_eq!(request.message().bytes, hex(wanted));
    assert!(!request.is_once());
    // The next one in the slot.
    let next = Turn {
        sequence: 8,
        ..turn
    };
    request.address(2, Some(next));
    assert_eq!(request.message().bytes[4..8], hex("00000002"));
    assert!(request
        .message()
        .bytes
        .windows(12)
        .any(|bytes| bytes == hex("00000008 00000003 00000004")));
}

/// Of a request nothing is lost without the answer if none of its operations
/// changes anything.
#[test]
fn a_request_says_whether_it_only_reads() {
    let reads = |add: &dyn Fn(&mut Compound)| {
        let mut compound = Compound::new(Credential::None, 2);
        compound.look_up(b"a");
        add(&mut compound);
        compound.attributes(Bitmap::default());
        compound.finish().unwrap().only_reads()
    };
    assert!(reads(&|compound| compound.read(STATE, 0, 1)));
    assert!(reads(&|compound| compound.access(1)));
    assert!(!reads(&|compound| compound.write(STATE, 0, Stable::No, 1)));
    assert!(!reads(&|compound| compound.commit(0, 0)));
    assert!(!reads(&|compound| compound.remove(b"a")));
    assert!(!reads(&|compound| compound.close(STATE)));
}

/// The server keeps the reply to a request that must not be carried out twice.
#[test]
fn a_request_says_whether_its_reply_is_kept() {
    let keeps = |add: &dyn Fn(&mut Compound)| {
        let mut compound = Compound::new(Credential::None, 2);
        let at = HEAD + 4 + 16 + 12;
        add(&mut compound);
        let request = compound.finish().unwrap();
        let says = request.message().bytes[at..at + 4] == hex("00000001");
        assert_eq!(says, request.is_once());
        says
    };
    assert!(!keeps(&|compound| compound.look_up(b"a")));
    assert!(!keeps(&|compound| compound.read(STATE, 0, 1)));
    assert!(!keeps(&|compound| compound.write(STATE, 0, Stable::No, 1)));
    assert!(!keeps(&|compound| compound.commit(0, 0)));
    let opens = |access, making, claim| {
        keeps(&|compound| {
            compound.open(&Open {
                access: access | share::NO_DELEGATION,
                owner: b"a",
                making,
                claim,
            });
            compound.read(StateId::CURRENT, 0, 1);
        })
    };
    assert!(!opens(share::READ, None, Claim::Current));
    assert!(opens(share::READ, None, Claim::Previous(None)));
    assert!(opens(share::WRITE, None, Claim::Current));
    assert!(opens(share::BOTH, None, Claim::Current));
    let nothing = Changes::default();
    let making = Some(Making::IfMissing(&nothing));
    assert!(opens(share::READ, making, Claim::Name(b"a")));
    assert!(keeps(&|compound| compound.remove(b"a")));
    assert!(keeps(&|compound| compound.rename(b"a", b"b")));
    assert!(keeps(&|compound| compound.close(STATE)));
    assert!(keeps(&|compound| {
        compound.unlock(Range { start: 0, len: 1 }, STATE);
        compound.attributes(Bitmap::default());
    }));
}

#[test]
fn operations_on_files() {
    check(|c| c.save(), "00000020");
    check(|c| c.restore(), "0000001f");
    check(|c| c.look_up(b"etc"), "0000000f 00000003 65746300");
    check(|c| c.look_up_parent(), "00000010");
    check(|c| c.handle(), "0000000a");
    check(|c| c.read_link(), "0000001b");
    check(
        |c| c.access(access::READ | access::EXECUTE),
        "00000003 00000021",
    );
    let wanted = Bitmap::of(&[Attribute::SIZE, Attribute::MODE]);
    check(
        |c| c.attributes(wanted),
        "00000009 00000002 00000010 00000002",
    );
    check(|c| c.attributes(Bitmap::default()), "00000009 00000000");
    check(|c| c.link(b"b"), "0000000b 00000001 62000000");
    check(|c| c.remove(b"b"), "0000001c 00000001 62000000");
    check(
        |c| c.rename(b"b", b"cd"),
        "0000001d 00000001 62000000 00000002 63640000",
    );
    check(
        |c| c.read(STATE, 1 << 32, 4096),
        &format!("00000019 {STATE_BYTES} 0000000100000000 00001000"),
    );
    check(|c| c.commit(9, 8), "00000005 0000000000000009 00000008");
    let listing = Listing {
        cookie: 3,
        verifier: *b"verifier",
        names: 512,
        most: 4096,
        attributes: Bitmap::of(&[Attribute::TYPE]),
    };
    check(
        |c| c.list(&listing),
        "0000001a 0000000000000003 7665726966696572 00000200 00001000 00000001 00000002",
    );
}

#[test]
fn a_write_leaves_room_for_its_data() {
    let request = alone(|c| c.write(STATE, 16, Stable::File, 5));
    let message = request.message();
    let (before, after) = message.around();
    let wanted = format!("00000026 {STATE_BYTES} 0000000000000010 00000002 00000005");
    assert_eq!(before[HEAD..], hex(&wanted));
    assert_eq!(after, [0; 3]);
    // The record is as long as it is with them.
    assert_eq!(
        before[..4],
        (1 << 31 | (message.len() - 4) as u32).to_be_bytes()
    );
    assert_eq!(message.len(), before.len() + 5 + 3);
}

#[test]
fn files_are_made() {
    let changes = Changes {
        mode: Some(0o755),
        ..Changes::default()
    };
    let mode = "00000002 00000000 00000002 00000004 000001ed";
    let made = |new, bytes: &str| {
        check(
            |c| c.create(new, b"n", &changes),
            &format!("00000006 {bytes} 00000001 6e000000 {mode}"),
        );
    };
    made(New::Directory, "00000002");
    made(New::BlockDevice(8, 1), "00000003 00000008 00000001");
    made(New::CharacterDevice(1, 3), "00000004 00000001 00000003");
    made(New::Link(b"to"), "00000005 00000002 746f0000");
    made(New::Socket, "00000006");
    made(New::Fifo, "00000007");
}

#[test]
fn changes_go_in_the_order_of_their_bits() {
    let changes = Changes {
        size: Some(9),
        mode: None,
        mode_and_umask: Some((0o666, 0o22)),
        owner: Some(1000),
        group: Some(0),
        accessed: Some(NewTime::Now),
        modified: Some(NewTime::At(Time {
            seconds: -1,
            nanoseconds: 5,
        })),
    };
    let wanted = format!(
        "00000022 {STATE_BYTES}
        00000003 00000010 00410030 00020000 00000034
        0000000000000009 00000004 31303030 00000001 30000000
        00000000 00000001 ffffffffffffffff 00000005 000001b6 00000012"
    );
    check(|c| c.set_attributes(STATE, &changes), &wanted);
    let nothing = format!("00000022 {} 00000000 00000000", "00000000 ".repeat(4));
    check(
        |c| c.set_attributes(StateId::ANONYMOUS, &Changes::default()),
        &nothing,
    );
}

#[test]
fn files_are_opened() {
    let changes = Changes {
        size: Some(0),
        ..Changes::default()
    };
    let size = "00000001 00000010 00000008 0000000000000000";
    let opened = |access, making, claim, bytes: &str| {
        let open = Open {
            access,
            owner: b"me",
            making,
            claim,
        };
        let head = format!("00000012 00000000 {access:08x} 00000000 0000000000000000");
        check(
            |c| c.open(&open),
            &format!("{head} 00000002 6d650000 {bytes}"),
        );
    };
    let name = "00000000 00000001 6e000000";
    opened(
        share::READ,
        None,
        Claim::Name(b"n"),
        &format!("00000000 {name}"),
    );
    opened(
        share::BOTH | share::NO_DELEGATION,
        Some(Making::IfMissing(&changes)),
        Claim::Name(b"n"),
        &format!("00000001 00000000 {size} {name}"),
    );
    opened(
        share::WRITE,
        Some(Making::New(&changes)),
        Claim::Name(b"n"),
        &format!("00000001 00000001 {size} {name}"),
    );
    opened(
        share::WRITE,
        Some(Making::Exclusive(*b"verifier", &changes)),
        Claim::Name(b"n"),
        &format!("00000001 00000003 7665726966696572 {size} {name}"),
    );
    opened(share::READ, None, Claim::Current, "00000000 00000004");
    opened(
        share::READ,
        None,
        Claim::Previous(None),
        "00000000 00000001 00000000",
    );
    opened(
        share::READ,
        None,
        Claim::Previous(Some(Delegated::Write)),
        "00000000 00000001 00000002",
    );
    opened(
        share::READ,
        None,
        Claim::Delegation(STATE),
        &format!("00000000 00000005 {STATE_BYTES}"),
    );
    check(
        |c| c.downgrade(STATE, share::READ),
        &format!("00000015 {STATE_BYTES} 00000000 00000001 00000000"),
    );
    check(
        |c| c.close(STATE),
        &format!("00000004 00000000 {STATE_BYTES}"),
    );
}

#[test]
fn locks_are_taken_and_left() {
    let range = Range {
        start: 1,
        len: Range::TO_END,
    };
    let read = Span {
        range,
        is_write: false,
    };
    let written = Span {
        range,
        is_write: true,
    };
    let bytes = "0000000000000001 ffffffffffffffff";
    let new = Locker::New {
        open: STATE,
        owner: b"me",
    };
    let owner = "0000000000000000 00000002 6d650000";
    check(
        |c| c.lock(written, Taking::Now, new),
        &format!(
            "0000000c 00000002 00000000 {bytes} 00000001
            00000000 {STATE_BYTES} 00000000 {owner}"
        ),
    );
    check(
        |c| c.lock(read, Taking::Waits, Locker::Known(STATE)),
        &format!("0000000c 00000003 00000000 {bytes} 00000000 {STATE_BYTES} 00000000"),
    );
    check(
        |c| c.lock(read, Taking::Back, Locker::Known(STATE)),
        &format!("0000000c 00000001 00000001 {bytes} 00000000 {STATE_BYTES} 00000000"),
    );
    check(
        |c| c.test_lock(range, true, b"me"),
        &format!("0000000d 00000002 {bytes} {owner}"),
    );
    check(
        |c| c.unlock(range, STATE),
        &format!("0000000e 00000001 00000000 {STATE_BYTES} {bytes}"),
    );
}

#[test]
fn states_are_given_back() {
    check(
        |c| c.return_delegation(STATE),
        &format!("00000008 {STATE_BYTES}"),
    );
    check(|c| c.free_state(STATE), &format!("0000002d {STATE_BYTES}"));
    check(
        |c| c.test_states(&[STATE, StateId::CURRENT]),
        &format!(
            "00000037 00000002 {STATE_BYTES} 00000001 {}",
            "00".repeat(12)
        ),
    );
    check(|c| c.reclaim_complete(), "0000003a 00000000");
}

#[test]
fn clients_and_sessions() {
    let owner = ClientOwner {
        verifier: *b"verifier",
        id: b"host",
    };
    check(
        |c| c.exchange_id(&owner, 0x10001),
        "0000002a 7665726966696572 00000004 686f7374 00010001 00000000 00000000",
    );
    let fore = Channel {
        most_request: 1,
        most_reply: 2,
        most_kept: 3,
        most_operations: 4,
        slots: 5,
    };
    let back = Channel { slots: 6, ..fore };
    check(
        |c| c.create_session(9, 8, 2, [&fore, &back], 0x4000_0000),
        "0000002b 0000000000000009 00000008 00000002
        00000000 00000001 00000002 00000003 00000004 00000005 00000000
        00000000 00000001 00000002 00000003 00000004 00000006 00000000
        40000000 00000001 00000000",
    );
    let session = *b"0123456789abcdef";
    let bytes = "30313233343536373839616263646566";
    check(
        |c| c.destroy_session(&session),
        &format!("0000002c {bytes}"),
    );
    check(|c| c.destroy_client(9), "00000039 0000000000000009");
    check(
        |c| c.bind_connection(&session, false),
        &format!("00000029 {bytes} 00000001 00000000"),
    );
    check(
        |c| c.bind_connection(&session, true),
        &format!("00000029 {bytes} 00000003 00000000"),
    );
}
