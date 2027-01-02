use crate::common;

use buffer::Bytes;
use common::{hex, pieces, Noise};
use nfs::{
    answer::{Answer, Answers, Locked, MOST_COOKIE},
    attr::Bitmap,
    handle::StateId,
    ops::{Delegated, Operation, Stable},
    status::{Failure, Status},
    Error,
};

const STATE: StateId = StateId {
    sequence: 5,
    other: *b"abcdefghijkl",
};
const STATE_BYTES: &str = "00000005 6162636465666768696a6b6c";
const CHANGE: &str = "00000001 0000000000000001 0000000000000002";

/// What `read` says of an answer with these results.
fn answer<T>(
    status: u32,
    count: u32,
    results: &str,
    read: impl FnOnce(&mut Answers) -> Answer<T>,
) -> Answer<T> {
    let pieces = [Bytes::from_vec(hex(&format!(
        "{status:08x} 00000000 {count:08x} {results}"
    )))];
    let mut reader = nfs::xdr::Reader::new(&pieces);
    let mut answers = Answers::read(reader.clone()).map_err(Failure::Error)?;
    let _ = reader.u32();
    read(&mut answers)
}

/// The same for one operation that went well.
fn one<T>(operation: u32, result: &str, read: impl FnOnce(&mut Answers) -> Answer<T>) -> T
where
    T: std::fmt::Debug,
{
    let results = format!("{operation:08x} 00000000 {result}");
    answer(0, 1, &results, read).unwrap()
}

const GARBLED: Failure = Failure::Error(Error::Garbled);

#[test]
fn results_come_in_the_order_of_the_request() {
    let results = "00000016 00000000 0000000f 00000000 0000000a 00000000 00000002 01020000";
    let handle = answer(0, 3, results, |answers| {
        answers.done(Operation::PUTFH)?;
        answers.done(Operation::LOOKUP)?;
        answers.handle()
    });
    assert_eq!(handle.unwrap().as_slice(), [1, 2]);
    let other = answer(0, 3, results, |answers| answers.done(Operation::LOOKUP));
    assert_eq!(other, Err(GARBLED));
}

#[test]
fn nothing_follows_an_operation_that_failed() {
    let results = "00000016 00000000 0000000f 00000002";
    answer(2, 2, results, |answers| {
        assert_eq!(answers.status(), Status::NOENT);
        answers.done(Operation::PUTFH)?;
        let failed = Err(Failure::Status(Status::NOENT));
        assert_eq!(answers.done(Operation::LOOKUP), failed);
        // Neither do those behind it have a result.
        assert_eq!(answers.handle().map(drop), failed);
        Ok(())
    })
    .unwrap();
    // The request failed before its first operation.
    let nothing = answer(10021, 0, "", |answers| answers.sequence());
    assert_eq!(nothing, Err(Failure::Status(Status::MINOR_VERS_MISMATCH)));
    // One that the server does not have.
    let illegal = answer(10044, 1, "0000273c 0000273c", |answers| answers.handle());
    assert_eq!(illegal, Err(Failure::Status(Status::OP_ILLEGAL)));
}

#[test]
fn a_status_has_to_fit_the_whole() {
    let lookup = |answers: &mut Answers| answers.done(Operation::LOOKUP);
    // It failed, but the request did not, or with something else.
    assert_eq!(answer(0, 1, "0000000f 00000002", lookup), Err(GARBLED));
    assert_eq!(answer(5, 1, "0000000f 00000002", lookup), Err(GARBLED));
    // Something comes after it.
    let results = "0000000f 00000002 0000000f 00000002";
    assert_eq!(answer(2, 2, results, lookup), Err(GARBLED));
    // Fewer results than operations, and more than there is room for.
    assert_eq!(answer(0, 0, "", lookup), Err(GARBLED));
    assert_eq!(answer(0, 9, "0000000f 00000000", lookup), Err(GARBLED));
}

#[test]
fn a_sequence() {
    let result = "30313233343536373839616263646566 00000001 00000002 00000003 00000004 00000100";
    let sequenced = one(53, result, |answers| answers.sequence());
    assert_eq!(&sequenced.session, b"0123456789abcdef");
    assert_eq!((sequenced.sequence, sequenced.slot), (1, 2));
    assert_eq!((sequenced.highest, sequenced.target), (3, 4));
    assert_eq!(sequenced.flags, nfs::answer::lost::RESTARTED);
}

#[test]
fn an_open_with_and_without_a_delegation() {
    let open = |delegation: &str| {
        let result = format!("{STATE_BYTES} {CHANGE} 00000004 00000001 00000010 {delegation}");
        let opened = one(18, &result, |answers| answers.open());
        assert_eq!(opened.state, STATE);
        assert_eq!((opened.directory.before, opened.directory.after), (1, 2));
        opened.delegation
    };
    assert_eq!(open("00000000"), None);
    assert_eq!(open("00000003 00000000"), None);
    assert_eq!(open("00000003 00000001 00000001"), None);
    let nobody = "00000000 00000000 00000000 00000000";
    let read = open(&format!("00000001 {STATE_BYTES} 00000000 {nobody}")).unwrap();
    assert_eq!((read.state, read.kind), (STATE, Delegated::Read));
    let limit = "00000001 0000000000001000";
    let write = format!("00000002 {STATE_BYTES} 00000001 {limit} {nobody}");
    let write = open(&write).unwrap();
    assert_eq!((write.kind, write.is_recalled), (Delegated::Write, true));
}

#[test]
fn data_is_no_more_than_was_asked_for() {
    let result = "00000019 00000000 00000001 00000003 61626300";
    let read = |count| {
        answer(0, 1, result, |answers| {
            let data = answers.data(count)?;
            Ok((data.is_end, data.bytes.to_vec()?))
        })
    };
    assert_eq!(read(4), Ok((true, b"abc".to_vec())));
    assert_eq!(read(2), Err(GARBLED));
    let result = "00000026 00000000 00000010 00000002 7665726966696572";
    let write = |count| answer(0, 1, result, |answers| answers.written(count));
    assert_eq!(write(15), Err(GARBLED));
    let stored = write(16).unwrap();
    assert_eq!((stored.count, stored.stable), (16, Stable::File));
    assert_eq!(&stored.verifier, b"verifier");
}

/// One entry of a directory without attributes.
fn entry(cookie: u64, name: &str) -> String {
    let bytes: String = name.bytes().map(|byte| format!("{byte:02x}")).collect();
    let zeros = "00".repeat(nfs::xdr::padding(name.len()));
    let len = name.len();
    format!("00000001 {cookie:016x} {len:08x} {bytes} {zeros} 00000000 00000000")
}

fn listed(entries: &str) -> Answer<(Vec<String>, bool)> {
    let results = format!("0000001a 00000000 7665726966696572 {entries}");
    answer(0, 1, &results, |answers| {
        let mut entries = answers.clone().list()?;
        let mut names = Vec::new();
        while let Some(entry) = entries.read()? {
            let name = String::from_utf8(entry.name.to_vec()?).unwrap();
            names.push(format!("{} {name}", entry.cookie));
        }
        assert_eq!(entries.read().unwrap().map(drop), None);
        Ok((names, entries.is_end()))
    })
}

#[test]
fn the_entries_of_a_directory() {
    let two = entry(3, "a") + &entry(9, "..b");
    let names = vec!["3 a".to_string(), "9 ..b".to_string()];
    assert_eq!(
        listed(&format!("{two} 00000000 00000000")),
        Ok((names.clone(), false))
    );
    assert_eq!(
        listed(&format!("{two} 00000000 00000001")),
        Ok((names, true))
    );
    assert_eq!(listed("00000000 00000001"), Ok((Vec::new(), true)));
    // Nothing, and not the end: asking again would go on for ever.
    assert_eq!(listed("00000000 00000000"), Err(GARBLED));
    let long = "n".repeat(256);
    for name in ["", ".", "..", "a/b", "/", "a\0", &long] {
        let entries = entry(3, name) + "00000000 00000001";
        assert_eq!(listed(&entries), Err(GARBLED), "{name:?}");
    }
    for (cookie, is_taken) in [
        (MOST_COOKIE, true),
        (MOST_COOKIE + 1, false),
        (u64::MAX, false),
    ] {
        let listed = listed(&(entry(cookie, "a") + "00000000 00000001"));
        assert_eq!(listed.is_ok(), is_taken, "{cookie:#x}");
    }
}

#[test]
fn a_lock_or_who_has_it() {
    let granted = one(12, STATE_BYTES, |answers| match answers.lock()? {
        Locked::Granted(state) => Ok(state),
        Locked::Denied(_) => panic!(),
    });
    assert_eq!(granted, STATE);
    let holder = "0000000000000001 0000000000000002 00000002 0000000000000009 00000002 6d650000";
    let denied = Status::DENIED.0;
    let results = format!("0000000c {denied:08x} {holder}");
    let holder = |answers: &mut Answers| match answers.lock()? {
        Locked::Granted(_) => panic!(),
        Locked::Denied(holder) => {
            assert!(holder.is_write);
            assert_eq!(holder.owner.to_vec()?, b"me");
            Ok((holder.range.start, holder.range.len, holder.client))
        }
    };
    assert_eq!(answer(denied, 1, &results, holder), Ok((1, 2, 9)));
    let results = results.replacen("0000000c", "0000000d", 1);
    let test = |answers: &mut Answers| Ok(answers.test_lock()?.is_some());
    assert_eq!(answer(denied, 1, &results, test), Ok(true));
    assert_eq!(answer(0, 1, "0000000d 00000000", test), Ok(false));
}

#[test]
fn a_server_and_a_session() {
    let result = "0000000000000009 00000001 80010000 00000000
        0000000000000002 00000001 6d000000 00000002 73630000
        00000001 00000001 64000000 00000001 6e000000 0000000000000000 00000000";
    one(42, result, |answers| {
        let server = answers.exchange_id()?;
        assert_eq!((server.client, server.sequence), (9, 1));
        assert_eq!((server.flags, server.minor_id), (0x8001_0000, 2));
        assert_eq!(server.major_id.to_vec()?, b"m");
        assert_eq!(server.scope.to_vec()?, b"sc");
        Ok(())
    });
    let channel =
        |slots: u32| format!("00000000 00001000 00002000 00000400 00000010 {slots:08x} 00000000");
    let id = "30313233343536373839616263646566";
    let session = |flags: u32, fore, back| {
        let (fore, back) = (channel(fore), channel(back));
        let result = format!("{id} 00000001 {flags:08x} {fore} {back}");
        let results = format!("0000002b 00000000 {result}");
        answer(0, 1, &results, |answers| answers.create_session())
    };
    let created = session(2, 64, 2).unwrap();
    assert_eq!((created.fore.slots, created.back.slots), (64, 2));
    assert_eq!(created.fore.most_request, 4096);
    assert_eq!(session(2, 0, 2), Err(GARBLED));
    // Only a server that calls back needs a way to do so.
    assert_eq!(session(2, 64, 0), Err(GARBLED));
    assert_eq!(session(0, 64, 0).unwrap().back.slots, 0);
    assert_eq!(session(0, 0, 0), Err(GARBLED));

    let bound = |direction: u32, id: &str| {
        let results = format!("00000029 00000000 {id} {direction:08x} 00000000");
        answer(0, 1, &results, |answers| {
            answers.bind_connection(b"0123456789abcdef")
        })
    };
    assert_eq!(bound(1, id), Ok(false));
    assert_eq!(bound(3, id), Ok(true));
    assert_eq!(bound(2, id), Err(GARBLED));
    assert_eq!(bound(3, &"00".repeat(16)), Err(GARBLED));
}

#[test]
fn what_became_of_states() {
    let results = "00000037 00000000 00000002 00000000 00002719";
    let read = |count| {
        answer(0, 1, results, |answers| {
            Ok(answers.test_states(count)?.collect::<Vec<_>>())
        })
    };
    assert_eq!(read(2), Ok(vec![Status::OK, Status(10009)]));
    assert_eq!(read(1), Err(GARBLED));
}

#[test]
fn the_others() {
    one(4, STATE_BYTES, |answers| answers.close());
    assert_eq!(one(21, STATE_BYTES, |answers| answers.downgrade()), STATE);
    assert_eq!(one(14, STATE_BYTES, |answers| answers.unlock()), STATE);
    assert_eq!(
        &one(5, "7665726966696572", |answers| answers.commit()),
        b"verifier"
    );
    assert!(one(28, CHANGE, |answers| answers.remove()).is_atomic);
    assert!(one(11, CHANGE, |answers| answers.link()).is_atomic);
    let renamed = one(29, &CHANGE.repeat(2), |answers| answers.rename());
    assert_eq!(renamed.0, renamed.1);
    let created = one(6, &format!("{CHANGE} 00000000"), |answers| answers.create());
    assert_eq!(created.1, Bitmap::default());
    let access = one(3, "0000003f 00000001", |answers| answers.access());
    assert_eq!((access.known, access.granted), (0x3f, 1));
    let target = one(27, "00000002 746f0000", |answers| {
        Ok(answers.read_link()?.to_vec()?)
    });
    assert_eq!(target, b"to");
    for target in ["00000000", "00000002 74000000"] {
        let results = format!("0000001b 00000000 {target}");
        let target = answer(0, 1, &results, |answers| answers.read_link().map(drop));
        assert_eq!(target, Err(GARBLED));
    }
    // What was set comes with a failure too.
    let failed = answer(1, 1, "00000022 00000001 00000001 00000010", |answers| {
        answers.set_attributes()
    });
    assert_eq!(failed, Err(Failure::Status(Status::PERM)));
}

/// Reads one operation of any kind, and says what came out.
fn any(answers: &mut Answers, kind: usize) -> String {
    match kind {
        0 => format!("{:?}", answers.sequence()),
        1 => format!("{:?}", answers.handle()),
        2 => format!("{:?}", answers.attributes()),
        3 => format!("{:?}", answers.filesystem()),
        4 => format!("{:?}", answers.open()),
        5 => {
            let data = answers.data(4096);
            format!("{:?}", data.map(|data| (data.is_end, data.bytes.to_vec())))
        }
        6 => {
            let mut entries = match answers.clone().list() {
                Ok(entries) => entries,
                Err(failure) => return format!("{failure:?}"),
            };
            let mut all = Vec::new();
            loop {
                match entries.read() {
                    Ok(Some(entry)) => all.push((entry.cookie, entry.name.to_vec())),
                    end => return format!("{all:?} {:?} {}", end.map(drop), entries.is_end()),
                }
            }
        }
        7 => {
            let locked = answers.lock();
            format!(
                "{:?}",
                locked.map(|locked| match locked {
                    Locked::Granted(state) => (state, 0),
                    Locked::Denied(holder) => (STATE, holder.owner.len()),
                })
            )
        }
        8 => format!(
            "{:?}",
            answers.exchange_id().map(|server| server.scope.to_vec())
        ),
        9 => format!("{:?}", answers.create_session()),
        10 => format!(
            "{:?}",
            answers
                .test_states(2)
                .map(|states| states.collect::<Vec<_>>())
        ),
        11 => format!("{:?}", answers.written(4096)),
        12 => format!("{:?}", answers.set_attributes()),
        _ => format!("{:?}", answers.read_link().map(|target| target.to_vec())),
    }
}

/// Whatever a server sends and however it is cut, reading it ends and says the
/// same.
#[test]
fn broken_answers_read_the_same_in_any_pieces() {
    let nobody = "00000000 00000000 00000000 00000000";
    let holder = "0000000000000001 0000000000000002 00000002 0000000000000009 00000002 6d650000";
    let session = "30313233343536373839616263646566 00000001 00000002";
    let channel = "00000000 00001000 00002000 00000400 00000010 00000002 00000000";
    let whole = [
        (0, 53, format!("{session} 00000003 00000004 00000100")),
        (1, 10, "00000005 0102030405000000".to_string()),
        (
            2,
            9,
            "00000002 00000018 00000032 00000024 0000000000000007 0000000000001000
            000001a4 00000001 3100000000000001 32000000"
                .to_string(),
        ),
        (
            3,
            9,
            "00000001 00000401 0000000c 00000001 00000010 0000005a".to_string(),
        ),
        (
            4,
            18,
            format!(
                "{STATE_BYTES} {CHANGE} 00000004 00000001 00000010
            00000002 {STATE_BYTES} 00000001 00000001 0000000000001000 {nobody}"
            ),
        ),
        (5, 25, "00000001 00000003 61626300".to_string()),
        (
            6,
            26,
            format!(
                "7665726966696572 {} {} 00000000 00000001",
                entry(3, "a"),
                entry(9, "name")
            ),
        ),
        (7, 12, holder.to_string()),
        (
            8,
            42,
            "0000000000000009 00000001 80010000 00000000 0000000000000002 00000001
            6d000000 00000002 73630000 00000000"
                .to_string(),
        ),
        (9, 43, format!("{session} {channel} {channel}")),
        (10, 55, "00000002 00000000 00002719".to_string()),
        (11, 38, "00000010 00000002 7665726966696572".to_string()),
        (12, 34, "00000001 00000010".to_string()),
        (13, 27, "00000002 746f0000".to_string()),
    ];
    let mut noise = Noise::new(3);
    let (mut good, mut bad) = (0, 0);
    for round in 0..60_000 {
        let (kind, operation, result) = &whole[round % whole.len()];
        let status = if *kind == 7 { Status::DENIED.0 } else { 0 };
        let bytes = noise.damage(&hex(&format!(
            "{status:08x} 00000000 00000001 {operation:08x} {status:08x} {result}"
        )));
        let one = [Bytes::copy_from(&bytes)];
        let cut = pieces(&mut noise, &bytes, 11);
        let read = |pieces: &[Bytes]| match Answers::read(nfs::xdr::Reader::new(pieces)) {
            Ok(mut answers) => any(&mut answers, *kind),
            Err(error) => format!("{error:?}"),
        };
        let said = read(&one);
        assert_eq!(said, read(&cut));
        match said.starts_with("Ok") {
            true => good += 1,
            false => bad += 1,
        }
    }
    assert!(good > 10_000 && bad > 10_000, "{good} {bad}");
}
