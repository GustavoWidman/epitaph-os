//! Lines, layouts and the data of ioctls, well formed and not.

use std::fmt::Write;

use abi::{
    device_mapper::{DmTargetSpec, DM_NAME_LIST_FLAG_HAS_UUID},
    Errno, Pod,
};
use mapper::*;

const HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn error<T>(result: Result<T, Errno>) -> Option<Errno> {
    result.err()
}

fn crypt(rest: &str) -> String {
    format!("aes-xts-plain64 {HEX}{HEX} {rest}")
}

fn written(crypt: &Crypt<'_>) -> String {
    let mut out = String::new();
    Crypt::write(
        &mut out,
        &crypt.key,
        crypt.first,
        crypt.device,
        crypt.start,
        &crypt.options,
    )
    .unwrap();
    out
}

#[test]
fn a_line_comes_back_as_it_went_in() {
    for line in [
        crypt("0 7:0 32768"),
        format!("aes-xts-plain64 {HEX} 8 254:16 0"),
        crypt("0 7:0 0 1 allow_discards"),
        crypt("0 7:0 0 2 sector_size:4096 iv_large_sectors"),
        crypt("0 7:0 0 7 allow_discards same_cpu_crypt high_priority submit_from_crypt_cpus no_read_workqueue no_write_workqueue sector_size:2048"),
        "aes-xts-plain64 :64:logon:cryptsetup:0d1e-d0 0 7:0 32768 1 sector_size:4096".into(),
    ] {
        let parsed = Crypt::parse(&line, 64).unwrap_or_else(|err| panic!("{line}: {err:?}"));
        assert_eq!(written(&parsed), line);
    }
}

#[test]
fn a_flakey_line_says_what_goes_wrong_and_when() {
    for (line, written) in [
        ("7:0 8 5 1", "5 1 2 error_reads error_writes"),
        ("7:0 8 5 1 0", "5 1 2 error_reads error_writes"),
        ("7:0 8 0 180 1 drop_writes", "0 180 1 drop_writes"),
        ("7:0 8 180 0 1 Error_Writes", "180 0 1 error_writes"),
        ("7:0 8 1 2 1 error_reads", "1 2 1 error_reads"),
        (
            "7:0 8 1 2 2 drop_writes error_reads",
            "1 2 2 error_reads drop_writes",
        ),
    ] {
        let flakey = Flakey::parse(line).unwrap_or_else(|err| panic!("{line}: {err:?}"));
        assert_eq!((flakey.device, flakey.start), ("7:0", 8));
        assert_eq!(flakey.faults.to_string(), written);
    }
    for bad in [
        "",
        "7:0",
        "7:0 0",
        "7:0 0 1",
        "7:0 0 0 0",
        "7:0 0 -1 1",
        "7:0 0 4294967296 1",
        "7:0 0 4294967295 1",
        "7:0 0 0 1 1",
        "7:0 0 0 1 x",
        "7:0 0 0 1 2 drop_writes",
        "7:0 0 0 1 1 drop_writes error_reads",
        "7:0 0 0 1 2 drop_writes drop_writes",
        "7:0 0 0 1 2 drop_writes error_writes",
        "7:0 0 0 1 2 error_reads error_reads",
        "7:0 0 0 1 5 corrupt_bio_byte 1 r 0 0",
        "7:0 0 0 1 2 random_read_corrupt 1",
        "7:0 0 0 1 18446744073709551615 drop_writes",
    ] {
        assert_eq!(error(Flakey::parse(bad)), Some(Errno::EINVAL), "{bad}");
    }
}

#[test]
fn a_flakey_disk_is_up_and_then_down() {
    let ends = |line: &str, is_read: bool| {
        let faults = Flakey::parse(line).unwrap().faults;
        [0, 1, 2, 3, 4, 5].map(|seconds| faults.end(seconds, is_read))
    };
    let (up, lost, bad) = (None, Some(true), Some(false));
    let both = [up, up, bad, up, up, bad];
    assert_eq!(ends("7:0 0 2 1", true), both);
    assert_eq!(ends("7:0 0 2 1", false), both);
    assert_eq!(ends("7:0 0 2 1 1 drop_writes", true), [up; 6]);
    assert_eq!(
        ends("7:0 0 2 1 1 drop_writes", false),
        [up, up, lost, up, up, lost]
    );
    assert_eq!(ends("7:0 0 0 180 1 error_writes", false), [bad; 6]);
    assert_eq!(ends("7:0 0 0 180 1 error_reads", false), [up; 6]);
    assert_eq!(ends("7:0 0 180 0", true), [up; 6]);
}

#[test]
fn a_key_is_its_bytes_or_where_they_are() {
    let line = crypt("0 7:0 0");
    let Key::Bytes(bytes) = Crypt::parse(&line, 8).unwrap().key else {
        panic!("a key written out");
    };
    assert_eq!(bytes.len(), 64);
    assert!(bytes
        .iter()
        .enumerate()
        .all(|(i, &byte)| byte as usize == i % 32));
    let Ok(Key::Ring { len, kind, name }) = Key::parse(":32:logon:a:b:c") else {
        panic!("a key in a ring");
    };
    assert_eq!((len, kind, name), (32, "logon", "a:b:c"));
    for bad in [
        "",
        "-",
        "00",
        ":",
        "::",
        ":64",
        ":64:logon",
        ":64:logon:",
        ":48:logon:a",
        ":x:logon:a",
        ":+64:logon:a",
        &HEX[1..],
        &format!("{}g0", &HEX[2..]),
        &format!("{HEX}00"),
        &format!("{}é", &HEX[2..]),
    ] {
        assert_eq!(error(Key::parse(bad)), Some(Errno::EINVAL), "{bad}");
    }
}

#[test]
fn a_line_that_makes_no_sense_is_refused() {
    assert_eq!(
        error(Crypt::parse(
            &format!("aes-cbc-essiv:sha256 {HEX} 0 7:0 0"),
            8
        )),
        Some(Errno::ENOENT)
    );
    for rest in [
        "",
        "0",
        "0 7:0",
        "x 7:0 0",
        "-1 7:0 0",
        "0 7:0 +1",
        "0 7:0 0 1",
        "0 7:0 0 0 allow_discards",
        "0 7:0 0 1 allow_discards same_cpu_crypt",
        "0 7:0 0 1 discards",
        "0 7:0 0 1 sector_size:8192",
        "0 7:0 0 1 sector_size:1000",
        "0 7:0 0 1 sector_size:256",
        "4 7:0 0 2 sector_size:4096 iv_large_sectors",
        "0 7:0 0 99999999999999999999",
        "0 7:0 0 18446744073709551615 allow_discards",
    ] {
        assert_eq!(
            error(Crypt::parse(&crypt(rest), 64)),
            Some(Errno::EINVAL),
            "{rest}"
        );
    }
    let large = crypt("0 7:0 0 1 sector_size:4096");
    assert_eq!(error(Crypt::parse(&large, 63)), Some(Errno::EINVAL));
    assert!(Crypt::parse(&large, 64).is_ok());
    for line in ["", "7:0", "7:0 x", "7:0 0 0"] {
        assert_eq!(error(Linear::parse(line)), Some(Errno::EINVAL), "{line}");
    }
    let linear = Linear::parse(" /dev/loop0  2048 ").unwrap();
    assert_eq!((linear.device, linear.start), ("/dev/loop0", 2048));
}

/// A key that is gone, as after `message ... key wipe`.
#[test]
fn a_wiped_key_is_a_dash() {
    let mut out = String::new();
    let key = Key::Bytes(random::Secret::new(Vec::new()));
    Crypt::write(&mut out, &key, 0, "7:0", 0, &Options::default()).unwrap();
    assert_eq!(out, "aes-xts-plain64 - 0 7:0 0");
}

#[test]
fn sectors_find_their_target() {
    let extent = |start, sectors| Extent { start, sectors };
    let mut layout = Layout::default();
    assert!(layout.is_empty() && layout.find(0).is_none());
    layout.push(extent(0, 8), 'a').unwrap();
    for bad in [
        extent(0, 8),
        extent(7, 1),
        extent(9, 1),
        extent(8, 0),
        extent(8, u64::MAX),
        extent(8, u64::MAX / 512),
    ] {
        assert_eq!(layout.push(bad, 'x'), Err(Errno::EINVAL), "{bad:?}");
    }
    layout.push(extent(8, 1), 'b').unwrap();
    layout.push(extent(9, 91), 'c').unwrap();
    assert_eq!((layout.len(), layout.sectors()), (3, 100));
    for (sector, found) in [
        (0, Some((extent(0, 8), &'a'))),
        (7, Some((extent(0, 8), &'a'))),
        (8, Some((extent(8, 1), &'b'))),
        (9, Some((extent(9, 91), &'c'))),
        (99, Some((extent(9, 91), &'c'))),
        (100, None),
    ] {
        assert_eq!(layout.find(sector), found, "{sector}");
    }
    let all: Vec<_> = layout
        .iter()
        .map(|(extent, target)| (extent.start, *target))
        .collect();
    assert_eq!(all, [(0, 'a'), (8, 'b'), (9, 'c')]);
}

fn spec(start: u64, sectors: u64, kind: &str, line: &str, next: u32) -> Vec<u8> {
    let mut spec = DmTargetSpec::zeroed();
    (spec.sector_start, spec.length, spec.next) = (start, sectors, next);
    spec.target_type[..kind.len()].copy_from_slice(kind.as_bytes());
    let mut bytes = spec.as_bytes().to_vec();
    bytes.extend(line.as_bytes());
    bytes.push(0);
    bytes
}

#[test]
fn the_targets_of_a_load_are_read() {
    let mut buffer = vec![0; DATA];
    let mut first = spec(0, 8, "linear", "7:0 0", 48);
    first.resize(48, 0);
    buffer.extend(first);
    buffer.extend(spec(8, 1, "error", "", 0));
    let read: Vec<_> = tables(&buffer, DATA as u32, 2)
        .map(Result::unwrap)
        .collect();
    assert_eq!((read[0].kind, read[0].line), ("linear", "7:0 0"));
    assert_eq!((read[1].kind, read[1].line), ("error", ""));
    assert_eq!(
        read[1].extent,
        Extent {
            start: 8,
            sectors: 1
        }
    );
    // One more than there are.
    let last = tables(&buffer, DATA as u32, 9).last().unwrap();
    assert_eq!(error(last), Some(Errno::EINVAL));
}

/// Data cut off anywhere, or that leads anywhere, is an error and no more.
#[test]
fn a_damaged_load_ends() {
    let mut whole = vec![0; DATA];
    whole.extend(spec(0, 8, "linear", "7:0 0", 0));
    for len in 0..whole.len() {
        let read: Vec<_> = tables(&whole[..len], DATA as u32, 1).collect();
        assert!(read.len() == 1 && read[0].is_err(), "{len}");
    }
    for start in [0, 304, whole.len() as u32, u32::MAX] {
        assert!(
            tables(&whole, start, 1).all(|table| table.is_err()),
            "{start}"
        );
    }
    for next in [0, 1, u32::MAX] {
        whole.truncate(DATA);
        whole.extend(spec(0, 8, "linear", "7:0 0", next));
        // As many as anyone may ask for, without as many steps.
        assert!(tables(&whole, DATA as u32, u32::MAX).count() < 8, "{next}");
    }
    whole.truncate(DATA);
    // The last byte of a name ends it whatever it is.
    whole.extend(spec(0, 8, "a-name-of-16-byt", "", 0));
    let read = tables(&whole, DATA as u32, 1).next().unwrap().unwrap();
    assert_eq!(read.kind, "a-name-of-16-by");
}

#[test]
fn names_and_messages_are_read() {
    let mut buffer = vec![0; DATA];
    buffer.extend(8u64.to_ne_bytes());
    buffer.extend(b"key wipe\0");
    assert_eq!(message(&buffer, DATA as u32), Ok((8, "key wipe")));
    assert_eq!(new_name(&buffer, DATA as u32 + 8, false), Ok("key wipe"));
    assert_eq!(new_name(&buffer, 0, false), Err(Errno::EINVAL));
    buffer.pop();
    assert_eq!(message(&buffer, DATA as u32), Err(Errno::EINVAL));
    assert_eq!(message(&buffer, u32::MAX), Err(Errno::EINVAL));
    assert_eq!(message(&buffer, DATA as u32 + 12), Err(Errno::EINVAL));
    let long = [&[b'a'; 128][..], &[0]].concat();
    assert_eq!(new_name(&long, 0, false), Err(Errno::EINVAL));
    assert!(new_name(&long, 0, true).is_ok());
    assert_eq!(name_in(&[b'a'; 4]), Ok("aaa"));
    assert_eq!(name_in(b"ab\0c"), Ok("ab"));
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::read_from(&bytes[at..]).unwrap()
}

#[test]
fn an_answer_is_laid_out_as_linux_does() {
    let mut reply = Reply::new(Vec::with_capacity(4096));
    for (start, line) in [(0, "7:0 0"), (8, "")] {
        reply.table(Extent { start, sectors: 8 }, "linear", |out| {
            out.write_str(line).unwrap();
        });
    }
    let bytes = reply.bytes();
    assert_eq!(u32_at(bytes, 20), 48);
    assert_eq!(&bytes[40..46], b"7:0 0\0");
    assert_eq!(u64::read_from(&bytes[48..]), Some(8));
    // From the first one, not from this one.
    assert_eq!(u32_at(bytes, 48 + 20) as usize, bytes.len());
    assert!(!reply.is_full());

    let mut reply = Reply::new(Vec::with_capacity(4096));
    for (name, uuid) in [("one", "CRYPT-1"), ("two", "")] {
        reply.device(&Listed {
            dev: 0xfd00,
            name,
            uuid,
            events: 5,
        });
    }
    let bytes = reply.bytes();
    assert_eq!(&bytes[12..16], b"one\0");
    assert_eq!(
        (u32_at(bytes, 16), u32_at(bytes, 20)),
        (5, DM_NAME_LIST_FLAG_HAS_UUID)
    );
    assert_eq!(&bytes[24..32], b"CRYPT-1\0");
    assert_eq!(u32_at(bytes, 8), 32);
    assert_eq!(u32_at(bytes, 32 + 8), 0);

    let mut reply = Reply::new(Vec::with_capacity(4096));
    for (name, version) in TARGETS {
        reply.target(name, version);
    }
    let bytes = reply.bytes();
    assert_eq!(u32_at(bytes, 0), 24);
    assert_eq!(&bytes[16..22], b"crypt\0");
}

/// What does not fit is left out and said so, and takes no more memory.
#[test]
fn an_answer_keeps_to_its_room() {
    for room in 0..120 {
        let mut reply = Reply::new(Vec::with_capacity(room));
        let at = reply.bytes().as_ptr();
        for start in [0, 8] {
            reply.table(Extent { start, sectors: 8 }, "linear", |out| {
                out.write_str("254:0 123").unwrap();
            });
        }
        assert_eq!(reply.is_full(), room < 112, "{room}");
        assert!(reply.bytes().len() <= room);
        assert_eq!(reply.bytes().as_ptr(), at);
    }
}
