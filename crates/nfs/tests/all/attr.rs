use crate::common;

use buffer::Bytes;
use common::hex;
use nfs::{
    attr::{
        self, Attribute, Attributes, Bitmap, Changes, Filesystem, Fsid, Kind, NewTime, Owner, Time,
    },
    handle::{Handle, StateId},
    status::Status,
    xdr::{Reader, Writer},
    Error, Result,
};

fn read<T>(bytes: &str, read: impl Fn(&mut Reader) -> Result<T>) -> Result<T> {
    let pieces = [Bytes::from_vec(hex(bytes))];
    let mut reader = Reader::new(&pieces);
    let value = read(&mut reader)?;
    assert_eq!(reader.finish(), Ok(()), "{bytes}");
    Ok(value)
}

#[test]
fn bitmaps_have_the_words_that_they_need() {
    let written = |map: Bitmap| {
        let mut writer = Writer::new();
        map.write(&mut writer);
        writer.finish().unwrap().bytes
    };
    assert_eq!(written(Bitmap::default()), hex("00000000"));
    let map = Bitmap::of(&[Attribute::MODE]);
    assert_eq!(written(map), hex("00000002 00000000 00000002"));
    let map = map.with(Attribute::MODE_UMASK);
    let bytes = "00000003 00000000 00000002 00020000";
    assert_eq!(written(map), hex(bytes));
    assert_eq!(read(bytes, Bitmap::read), Ok(map));
    let all: Vec<Attribute> = map.iter().collect();
    assert_eq!(all, [Attribute::MODE, Attribute::MODE_UMASK]);
    assert_eq!(map.without(Bitmap::of(&all)), Bitmap::default());
    assert_eq!(map.and(Bitmap::of(&all[..1])), Bitmap::of(&all[..1]));
    assert!(map.has(Attribute::MODE) && !map.has(Attribute(700)));
    // Later versions may have more.
    let more = "00000004 00000000 00000002 00020000 00000001";
    assert_eq!(read(more, Bitmap::read), Ok(map));
    let endless = format!("00000011 {}", "00000000".repeat(17));
    assert_eq!(read(&endless, Bitmap::read), Err(Error::Garbled));
}

/// The attributes of a file as a server sends them: in the order of the bits,
/// whatever the order of the request.
#[test]
fn attributes_of_a_file() {
    let bytes = "00000002 0010011a 00b0a23a 00000080
        00000001 0000000000000007 0000000000001000 00000000000000f0 0000000000000001
        00000000000004d2
        000081a4 00000002 00000004 31303030 00000003 6162 6300
        00000000 00000000 0000000000002000
        0000000000000010 00000001 0000000000000011 00000002 0000000000000012 00000003
        0000000000000005";
    let file = read(bytes, Attributes::read).unwrap();
    assert_eq!(file.has.without(Attributes::ALL), Bitmap::default());
    assert_eq!(file.kind, Kind::Regular);
    assert_eq!((file.change, file.size), (7, 4096));
    let fsid = Fsid {
        major: 240,
        minor: 1,
    };
    assert_eq!((file.fsid, file.fileid), (fsid, 1234));
    // Without the kind of file, which some servers leave in.
    assert_eq!((file.mode, file.links), (0o644, 2));
    assert_eq!(
        (file.owner, file.group),
        (Owner::Number(1000), Owner::Named)
    );
    assert_eq!((file.device, file.space_used), ((0, 0), 8192));
    let time = |seconds, nanoseconds| Time {
        seconds,
        nanoseconds,
    };
    assert_eq!(file.accessed, time(16, 1));
    assert_eq!(file.changed, time(17, 2));
    assert_eq!(file.modified, time(18, 3));
    assert_eq!(file.mounted_on, 5);
}

#[test]
fn a_filesystem() {
    let bytes = "00000003 c0000401 00001c00 00002000 0000003c
        00000002 00000010 00000002 0000005a 0000000000100000 0000000000200000
        0000000000000001 0000000000000002 0000000000000003 00001000";
    let filesystem = read(bytes, Filesystem::read).unwrap();
    let supported = Bitmap::of(&[Attribute::SIZE, Attribute::MODE]);
    assert_eq!(filesystem.supported, supported);
    assert_eq!(filesystem.lease, 90);
    assert_eq!(
        (filesystem.most_read, filesystem.most_write),
        (1 << 20, 2 << 20)
    );
    assert_eq!(filesystem.space_available, 1);
    assert_eq!((filesystem.space_free, filesystem.space_total), (2, 3));
    assert_eq!(filesystem.clone_block, 4096);
    assert_eq!(filesystem.most_name, 0);
}

/// What a server writes is what a client reads, and nothing that the server
/// does not have or was not asked for.
#[test]
fn a_list_is_written_as_it_is_read() {
    let time = |seconds, nanoseconds| Time {
        seconds,
        nanoseconds,
    };
    let all = Attributes::ALL
        .with(Attribute::RDATTR_ERROR)
        .with(Attribute::FILEHANDLE);
    let file = Attributes {
        has: all,
        kind: Kind::BlockDevice,
        change: 1,
        size: 2,
        fsid: Fsid { major: 3, minor: 4 },
        error: 5,
        handle: Handle::new(&[6; 9]).unwrap(),
        fileid: 7,
        mode: 0o755,
        links: 8,
        owner: Owner::Number(9),
        group: Owner::Named,
        device: (10, 11),
        space_used: 12,
        accessed: time(-1, 13),
        created: time(14, 15),
        changed: time(16, 17),
        modified: time(18, 19),
        mounted_on: 20,
    };
    let filesystem = Filesystem {
        has: Filesystem::LIMITS,
        supported: Attributes::ALL,
        exclusive: Bitmap::of(&[Attribute::MODE]),
        has_links: true,
        lease: 90,
        most_file_size: 1 << 40,
        most_name: 255,
        most_read: 1 << 20,
        time_step: time(0, 1),
        ..Filesystem::default()
    };
    let written = |wanted: Bitmap| {
        let mut writer = Writer::new();
        attr::write_list(&mut writer, wanted, &file, &filesystem);
        [Bytes::from_vec(writer.finish().unwrap().bytes)]
    };
    let pieces = written(all);
    let read = Attributes::read(&mut Reader::new(&pieces)).unwrap();
    assert_eq!(read, file);
    let pieces = written(Filesystem::LIMITS);
    let read = Filesystem::read(&mut Reader::new(&pieces)).unwrap();
    assert_eq!(read, filesystem);
    let wanted = Bitmap::of(&[Attribute::SIZE, Attribute::SPACE_FREE, Attribute(80)]);
    assert_eq!(
        &written(wanted)[0][..],
        hex("00000001 00000010 00000008 00000000 00000002")
    );
}

/// What a client writes is what a server reads, and it notices what is missing.
#[test]
fn changes_are_read_as_they_are_written() {
    let all = Changes {
        size: Some(1 << 40),
        mode: Some(0o4755),
        mode_and_umask: None,
        owner: Some(0),
        group: Some(1000),
        accessed: Some(NewTime::Now),
        modified: Some(NewTime::At(Time {
            seconds: -5,
            nanoseconds: 6,
        })),
    };
    let new = Changes {
        mode_and_umask: Some((0o666, 0o022)),
        ..Changes::default()
    };
    for changes in [all, new, Changes::default()] {
        let mut writer = Writer::new();
        changes.write(&mut writer);
        let bytes = writer.finish().unwrap().bytes;
        let read = |bytes: &[u8]| {
            let pieces = [Bytes::copy_from(bytes)];
            let mut reader = Reader::new(&pieces);
            let changes = Changes::read(&mut reader)?;
            reader.finish().map(|()| changes)
        };
        assert_eq!(read(&bytes), Ok(Ok(changes)));
        for len in 0..bytes.len() {
            assert_eq!(read(&bytes[..len]), Err(Error::Garbled), "{len}");
        }
    }
}

#[test]
fn changes_that_nobody_can_have_are_refused() {
    for (bytes, status) in [
        // The kind of a file, and how much room there is.
        ("00000001 00000002 00000004 00000001", Status::INVAL),
        ("00000002 00000000 00001000 00000000", Status::INVAL),
        // Two modes.
        (
            "00000003 00000000 00000002 00020000 00000000",
            Status::INVAL,
        ),
        // An access list, one that does not exist, and one behind all words.
        ("00000001 00001000 00000004 00000000", Status::ATTRNOTSUPP),
        (
            "00000003 00000000 00000000 80000000 00000000",
            Status::ATTRNOTSUPP,
        ),
        (
            "00000004 00000000 00000000 00000000 00000001 00000000",
            Status::ATTRNOTSUPP,
        ),
        // An owner that is a name, and the number that stands for nobody.
        (
            "00000002 00000000 00000010 00000008 00000001 61000000",
            Status::BADOWNER,
        ),
        (
            "00000002 00000000 00000020 00000010 0000000a 34323934393637323935 0000",
            Status::BADOWNER,
        ),
    ] {
        assert_eq!(read(bytes, Changes::read), Ok(Err(status)), "{bytes}");
    }
    for bytes in [
        // A time that is neither one.
        "00000002 00000000 00010000 00000004 00000002",
        // The values are longer than they say.
        "00000001 00000010 0000000c 000000000000000000000000",
    ] {
        assert_eq!(read(bytes, Changes::read), Err(Error::Garbled), "{bytes}");
    }
}

#[test]
fn owners_are_numbers_or_names() {
    let owner = |name: &str| {
        let mut writer = Writer::new();
        Bitmap::of(&[Attribute::OWNER]).write(&mut writer);
        let len = writer.later();
        let start = writer.len();
        writer.opaque(name.as_bytes());
        let bytes = writer.len() - start;
        writer.fill(len, bytes as u32);
        let pieces = [Bytes::from_vec(writer.finish().unwrap().bytes)];
        Attributes::read(&mut Reader::new(&pieces)).unwrap().owner
    };
    assert_eq!(owner("0"), Owner::Number(0));
    assert_eq!(owner("4294967295"), Owner::Number(u32::MAX));
    for name in [
        "",
        "4294967296",
        "01",
        "00",
        "-1",
        "+1",
        "1 ",
        "1@host",
        "root@host",
    ] {
        assert_eq!(owner(name), Owner::Named, "{name}");
    }
}

#[test]
fn what_makes_no_sense_is_refused() {
    for bytes in [
        // The values are shorter and longer than they say.
        "00000001 00000010 00000004 00000000",
        "00000001 00000010 0000000c 000000000000000000000000",
        // One that nobody asked for, in a word that is known and in another.
        "00000001 00001000 00000004 00000000",
        "00000004 00000000 00000000 00000000 00000001 00000004 00000000",
        // No such kind of file.
        "00000001 00000002 00000004 00000000",
        "00000001 00000002 00000004 0000000a",
        // More than a second.
        "00000002 00000000 00008000 0000000c 0000000000000000 3b9aca00",
        // A handle that is too long.
        "00000001 00080000 00000004 00000081",
    ] {
        assert_eq!(
            read(bytes, Attributes::read),
            Err(Error::Garbled),
            "{bytes}"
        );
    }
}

#[test]
fn handles() {
    assert_eq!(Handle::new(&[1; 129]), None);
    let handle = Handle::new(&[1; 128]).unwrap();
    assert_eq!(handle.as_slice(), [1; 128]);
    assert_ne!(Handle::new(&[0]).unwrap(), Handle::new(&[0, 0]).unwrap());
    assert_eq!(
        format!("{:?}", Handle::new(&[1, 0xab]).unwrap()),
        "Handle(01ab)"
    );
}

#[test]
fn the_later_of_two_states() {
    let state = |sequence| StateId {
        sequence,
        other: [1; 12],
    };
    assert!(state(2).is_after(&state(1)));
    assert!(!state(1).is_after(&state(1)));
    // After the last number comes the first.
    assert!(state(1).is_after(&state(u32::MAX)));
    assert!(!state(u32::MAX).is_after(&state(1)));
    assert!(!state(2).is_after(&StateId::CURRENT));
    assert_eq!(state(2).latest(), state(0));
}
