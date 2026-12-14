use cpio::{Device, Entry, Error, ErrorKind, FileType, Reader, Writer};

fn entry<'a>(name: &'a str, file_type: FileType, data: &'a [u8]) -> Entry<'a> {
    Entry {
        name: name.as_bytes(),
        file_type,
        permissions: 0o644,
        ino: 0,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        dev: Device::default(),
        rdev: Device::default(),
        data,
    }
}

fn write(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new());
    for entry in entries {
        writer.append(entry).unwrap();
    }
    writer.finish().unwrap()
}

fn read(archive: &[u8]) -> Result<Vec<Entry<'_>>, Error> {
    Reader::new(archive).collect()
}

fn sample() -> Vec<Entry<'static>> {
    vec![
        Entry {
            permissions: 0o755,
            nlink: 2,
            ino: 1,
            ..entry("bin", FileType::Directory, b"")
        },
        Entry {
            permissions: 0o755,
            ino: 2,
            uid: 1000,
            gid: 100,
            mtime: 1_700_000_000,
            dev: Device { major: 8, minor: 1 },
            ..entry("bin/busybox", FileType::Regular, b"\x7fELF payload")
        },
        Entry {
            permissions: 0o777,
            ino: 3,
            ..entry("bin/sh", FileType::Symlink, b"busybox")
        },
        Entry {
            permissions: 0o600,
            ino: 4,
            rdev: Device { major: 5, minor: 1 },
            ..entry("dev/console", FileType::CharDevice, b"")
        },
        Entry {
            permissions: 0o660,
            ino: 5,
            rdev: Device { major: 8, minor: 0 },
            ..entry("dev/sda", FileType::BlockDevice, b"")
        },
        Entry {
            ino: 6,
            ..entry("run/pipe", FileType::Fifo, b"")
        },
        Entry {
            ino: 7,
            ..entry("run/socket", FileType::Socket, b"")
        },
        Entry {
            permissions: 0o1777,
            ino: 8,
            nlink: 2,
            ..entry("tmp", FileType::Directory, b"")
        },
        Entry {
            ino: 9,
            ..entry("empty", FileType::Regular, b"")
        },
    ]
}

#[test]
fn round_trips_every_file_type() {
    let entries = sample();
    assert_eq!(read(&write(&entries)).unwrap(), entries);
}

#[test]
fn symlink_target_is_the_data_of_symlinks_only() {
    let archive = write(&sample());
    let entries = read(&archive).unwrap();
    let sh = entries.iter().find(|e| e.name == b"bin/sh").unwrap();
    assert_eq!(sh.symlink_target(), Some(&b"busybox"[..]));
    assert_eq!(sh.mode(), 0o120777);
    let busybox = entries.iter().find(|e| e.name == b"bin/busybox").unwrap();
    assert_eq!(busybox.symlink_target(), None);
    assert_eq!(busybox.mode(), 0o100755);
}

#[test]
fn hardlinks_share_an_inode_and_the_last_link_holds_the_data() {
    let entries = [
        Entry {
            ino: 7,
            nlink: 2,
            ..entry("a", FileType::Regular, b"")
        },
        Entry {
            ino: 7,
            nlink: 2,
            ..entry("b", FileType::Regular, b"shared")
        },
    ];
    let archive = write(&entries);
    let read_back = read(&archive).unwrap();
    assert_eq!(read_back, entries);
    assert_eq!(read_back[0].ino, read_back[1].ino);
}

#[test]
fn round_trips_every_name_and_data_length_modulo_four() {
    let names = [
        "a", "ab", "abc", "abcd", "abcde", "abcdef", "abcdefg", "abcdefgh",
    ];
    let datas: [&[u8]; 9] = [
        b"",
        b"1",
        b"12",
        b"123",
        b"1234",
        b"12345",
        b"123456",
        b"1234567",
        b"12345678",
    ];
    for name in names {
        for data in datas {
            let entries = [
                entry(name, FileType::Regular, data),
                entry("next", FileType::Regular, b"after"),
            ];
            let archive = write(&entries);
            assert_eq!(archive.len() % 4, 0);
            assert_eq!(
                read(&archive).unwrap(),
                entries,
                "name {name:?} data {data:?}"
            );
        }
    }
}

#[test]
fn reads_an_archive_from_another_writer() {
    // Encoded by hand in the layout GNU and BSD cpio write, padded to 512.
    let mut archive = Vec::new();
    archive.extend_from_slice(b"070701000000AB000081A4000003E8000003E8000000016553F10000000003000000080000000100000000000000000000000200000000f\0");
    archive.extend_from_slice(b"hi\n\0");
    archive.extend_from_slice(b"07070100000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000B00000000TRAILER!!!\0\0\0\0");
    archive.resize(512, 0);

    let entries = read(&archive).unwrap();
    assert_eq!(
        entries,
        [Entry {
            ino: 0xab,
            uid: 1000,
            gid: 1000,
            mtime: 0x6553_f100,
            dev: Device { major: 8, minor: 1 },
            ..entry("f", FileType::Regular, b"hi\n")
        }]
    );
}

#[test]
fn accepts_crc_magic_and_ignores_the_checksum() {
    let entries = sample();
    let mut archive = write(&entries);
    let mut offset = 0;
    while let Some(position) = find(&archive[offset..], b"070701") {
        let header = offset + position;
        archive[header + 5] = b'2';
        archive[header + 102..header + 110].copy_from_slice(b"DEADBEEF");
        offset = header + 110;
    }
    assert_eq!(read(&archive).unwrap(), entries);
}

#[test]
fn ignores_bytes_after_the_trailer() {
    let entries = sample();
    let mut archive = write(&entries);
    archive.extend_from_slice(&[0; 512]);
    archive.extend_from_slice(b"garbage");
    assert_eq!(read(&archive).unwrap(), entries);
}

#[test]
fn every_truncation_yields_a_prefix_then_an_error() {
    let entries = sample();
    let archive = write(&entries);
    // Only the trailer's padding may be cut without losing information.
    let trailer_name_end = archive.len() - 3;
    for len in 0..archive.len() {
        let mut results: Vec<_> = Reader::new(&archive[..len]).collect();
        if len < trailer_name_end {
            let last = results.pop().unwrap();
            assert_eq!(last.unwrap_err().kind, ErrorKind::Truncated, "len {len}");
        }
        let prefix: Vec<_> = results.into_iter().map(Result::unwrap).collect();
        assert_eq!(prefix, entries[..prefix.len()], "len {len}");
    }
}

#[test]
fn corrupting_any_byte_never_panics() {
    let archive = write(&sample());
    for index in 0..archive.len() {
        for value in [0, b'0', b'7', b'F', b'g', 0xff] {
            let mut corrupt = archive.clone();
            corrupt[index] = value;
            for result in Reader::new(&corrupt) {
                if result.is_err() {
                    break;
                }
            }
        }
    }
}

#[test]
fn rejects_a_misaligned_entry() {
    let first = entry("a", FileType::Regular, b"x");
    let mut archive = write(&[first, entry("b", FileType::Regular, b"y")]);
    let second = find(&archive[1..], b"070701").unwrap() + 1;
    archive.insert(second, 0);
    let results: Vec<_> = Reader::new(&archive).collect();
    assert_eq!(results[0], Ok(first));
    assert_eq!(
        results[1],
        Err(Error {
            offset: second,
            kind: ErrorKind::BadMagic
        })
    );
    assert_eq!(results.len(), 2);
}

#[test]
fn rejects_malformed_headers() {
    let archive = write(&[entry("abc", FileType::Regular, b"data")]);
    let field = |index: usize| 6 + index * 8..14 + index * 8;
    let cases: [(&[u8], std::ops::Range<usize>, ErrorKind); 6] = [
        (b"070707", 0..6, ErrorKind::BadMagic),
        (b"0000000G", field(0), ErrorKind::BadNumber),
        (b"0000 001", field(12), ErrorKind::BadNumber),
        (b"00000000", field(11), ErrorKind::BadName),
        (b"00000003", field(11), ErrorKind::BadName),
        (b"000F01A4", field(1), ErrorKind::BadFileType),
    ];
    for (bytes, range, kind) in cases {
        let mut corrupt = archive.clone();
        corrupt[range].copy_from_slice(bytes);
        assert_eq!(read(&corrupt), Err(Error { offset: 0, kind }), "{bytes:?}");
    }

    let mut huge = archive.clone();
    huge[field(6)].copy_from_slice(b"FFFFFFFF");
    assert_eq!(read(&huge).unwrap_err().kind, ErrorKind::Truncated);
}

#[test]
fn rejects_a_name_with_an_embedded_nul() {
    let mut archive = write(&[entry("abc", FileType::Regular, b"")]);
    archive[111] = 0;
    assert_eq!(read(&archive).unwrap_err().kind, ErrorKind::BadName);
}

#[test]
fn empty_input_is_truncated() {
    assert_eq!(
        read(&[]),
        Err(Error {
            offset: 0,
            kind: ErrorKind::Truncated
        })
    );
}

#[test]
fn writer_rejects_entries_it_cannot_encode() {
    for bad in [
        entry("", FileType::Regular, b""),
        entry("a\0b", FileType::Regular, b""),
        entry("TRAILER!!!", FileType::Regular, b""),
        Entry {
            permissions: 0o10000,
            ..entry("a", FileType::Regular, b"")
        },
    ] {
        let mut writer = Writer::new(Vec::new());
        assert!(writer.append(&bad).is_err(), "{bad:?}");
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
