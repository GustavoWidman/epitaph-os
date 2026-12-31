//! A filesystem of FUSE for the samples, and what the checks say of others.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::{
    format,
    time::{Duration, Instant},
};

use super::{layers, sample};
use crate::{parts::*, Bytes, Record};

/// The numbers of the filesystem and of its mount.
const FILESYSTEM: u32 = 39;
const MOUNTED: u32 = 39;
const MOUNT: u32 = 39;
/// Its connection, and one whose filesystem is gone.
const CONNECTION: u64 = 3;
const OVER: u64 = 5;
/// The files there. The server has another one for the name of the second.
const ROOT: u64 = 1;
const DATA: u64 = 4;
const STALE: u64 = 9;

const NOT_OPEN: &str = "a file that is not open at the server";

/// What is wrong with it.
type Damage = fn(&mut Record);

fn file(number: u64, id: u64, mode: u32) -> FuseFile {
    let time = |seconds| FileTime { seconds, nanos: 9 };
    FuseFile {
        number,
        id,
        generation: number,
        lookups: 2,
        attributes: FuseAttributes {
            number: 100 + id,
            mode,
            links: 1,
            user: 1000,
            group: 100,
            size: 5000,
            blocks: 16,
            accessed: time(3),
            modified: time(1),
            changed: time(2),
            node: [0, 0],
            block_size: 4096,
        },
        owes_times: false,
        is_stale: false,
        is_removed: false,
        lost: 0,
    }
}

fn connection() -> FuseConnection {
    FuseConnection {
        number: CONNECTION,
        filesystem: FILESYSTEM,
        life: FuseLife::Serves,
        session: Some(FuseSession {
            minor: 45,
            flags: 0x1_0041_2809,
            readahead: 0x20000,
            max_write: 0x100000,
            max_pages: 256,
            max_background: 12,
            congestion_threshold: 9,
            time_step: 1,
            timeout: 0,
        }),
        users: INITIAL,
        pids: INITIAL,
        subtype: Some(Bytes(b"sshfs".to_vec())),
        lacks: 1 << 34,
        is_interruptible: true,
        last_request: 1234,
        last_watch: 2,
        next_device: 3,
        key: [1, 2, 3, 4],
    }
}

/// Gives `record` a filesystem in no tree with a directory and two files that
/// are open, one of them twice, and with two devices. A third one has a
/// connection that is over, and a fourth one none. An instance of `inotify`
/// watches the first file.
pub fn add(record: &mut Record) {
    let filesystem = FILESYSTEM;
    record.kernel_filesystems.push(KernelFilesystem {
        number: filesystem,
        kind: Bytes(b"fuse".to_vec()),
        device: 0x31,
        options: Bytes(b"user_id=1000,group_id=100,allow_other".to_vec()),
        shows: Shows::All,
    });
    let mounted = MOUNTED;
    record.mounted_filesystems.push(MountedFilesystem {
        number: mounted,
        filesystem,
        owner: INITIAL,
        source: Some(Bytes(b"far:/data".to_vec())),
        is_read_only: false,
        has_strays: false,
        internal: None,
    });
    let first = 50;
    let named = |number, directory, name: &[u8], inode, is_gone| NamedFile {
        number,
        mounted,
        directory,
        name: Bytes(name.to_vec()),
        inode: Some(inode),
        made: None,
        is_gone,
    };
    record.named_files.extend([
        named(first, 0, b"", ROOT, false),
        named(first + 1, first, b"data", DATA, false),
        named(first + 2, first, b"stale", STALE, true),
    ]);
    record.mounts.push(Mount {
        number: MOUNT,
        id: 2,
        mounted,
        root: first,
        place: None,
        tree: None,
        is_internal: false,
        flags: 0,
        kept_flags: 0,
        is_locked: false,
        is_expiring: false,
        peers: 0,
        master: 0,
        is_unbindable: false,
        owners: INITIAL,
    });
    let open = record.files.last().unwrap().number + 1;
    let opened = |number, flags, place| File {
        number,
        flags,
        notice: None,
        to: To::Node(Node {
            place,
            position: 0,
            listed: Bytes(Vec::new()),
            opener: 1,
            rights: 0x3fff,
            is_writer: false,
            created: false,
            is_unheard: false,
            is_from_below: false,
            errors: [0, 0],
        }),
    };
    let at = |file| Place { mount: MOUNT, file };
    // That of another device.
    let of_reader = record.log_readers[0].file;
    let mut all = record.files.iter();
    let device = match &all.find(|file| file.number == of_reader).unwrap().to {
        To::Node(node) => node.place.clone(),
        _ => unreachable!(),
    };
    record.files.extend([
        opened(open, 0o2, at(first + 1)),
        opened(open + 1, 0o0, at(first + 1)),
        opened(open + 2, 0o1, at(first + 2)),
        // The directory, and the place of a file alone.
        opened(open + 3, 0o0, at(first)),
        opened(open + 4, 0o10_000_000, at(first + 1)),
        opened(open + 5, 0o2, device.clone()),
        opened(open + 6, 0o2, device.clone()),
        opened(open + 7, 0o2, device.clone()),
        opened(open + 8, 0o2, device),
    ]);
    record.watches.push(Watches {
        file: 21,
        watches: vec![Watch {
            descriptor: 6,
            mask: 0xfff,
            filesystem,
            inode: DATA,
        }],
    });

    // Those of others have higher numbers.
    record.kernel_filesystems.sort_by_key(|own| own.number);
    record.mounted_filesystems.sort_by_key(|own| own.number);
    record.named_files.sort_by_key(|file| file.number);
    record.mounts.sort_by_key(|mount| mount.number);
    let place = |own: &Watches| (own.file, own.watches[0].descriptor);
    record.watches.sort_by_key(place);

    record.fuse_connections.extend([
        connection(),
        FuseConnection {
            number: OVER,
            filesystem: 0,
            life: FuseLife::Over(true),
            session: None,
            subtype: None,
            ..connection()
        },
    ]);
    let stale = FuseFile {
        is_stale: true,
        ..file(STALE, 77, 0o100_644)
    };
    record.fuse_files.extend([
        FuseFiles {
            connection: CONNECTION,
            files: vec![file(ROOT, 1, 0o040_755), file(DATA, 77, 0o100_600)],
        },
        FuseFiles {
            connection: CONNECTION,
            files: vec![stale],
        },
    ]);
    let of = |file, of, handle, watch| FuseOpen {
        file,
        of,
        handle,
        flags: 0o100_002,
        said: 2,
        is_emptied: false,
        watch,
    };
    let device = |file, number| FuseDevice {
        file,
        number,
        opener: INITIAL,
        starts_first: false,
    };
    let opens = |connection, opens, devices| FuseOpens {
        connection,
        opens,
        devices,
    };
    let ready = FuseDevice {
        starts_first: true,
        ..device(open + 8, 0)
    };
    record.fuse_opens.extend([
        opens(0, vec![], vec![ready]),
        opens(
            CONNECTION,
            vec![
                of(open, DATA, Some(0), Some(2)),
                of(open + 1, DATA, Some(8), None),
                of(open + 2, STALE, None, Some(1)),
                of(open + 3, ROOT, None, None),
            ],
            vec![],
        ),
        opens(
            CONNECTION,
            vec![],
            vec![device(open + 5, 0), device(open + 6, 2)],
        ),
        opens(OVER, vec![], vec![device(open + 7, 0)]),
    ]);
    let table = |descriptors, name| FuseLockTable { descriptors, name };
    let locks_of = |file, name, is_whole| FuseLockFile {
        file,
        name,
        is_whole,
    };
    record.fuse_lock_owners.extend([
        FuseLockOwners {
            connection: CONNECTION,
            tables: vec![table(1, 1 << 63)],
            files: vec![locks_of(open, 12, true), locks_of(open + 2, 11, false)],
        },
        FuseLockOwners {
            connection: OVER,
            tables: vec![table(1, 11)],
            files: vec![],
        },
    ]);
}

/// Takes all of that from `record` again, for who adds other files and mounts.
pub fn take_away(record: &mut Record) {
    let devices = record.fuse_opens.iter().flat_map(|own| &own.devices);
    let devices: Vec<u32> = devices.map(|own| own.file).collect();
    let is_there = |file: &File| match &file.to {
        To::Node(node) => node.place.mount == MOUNT || devices.contains(&file.number),
        _ => false,
    };
    record.files.retain(|file| !is_there(file));
    record.mounts.retain(|mount| mount.number != MOUNT);
    record.named_files.retain(|file| file.mounted != MOUNTED);
    record
        .mounted_filesystems
        .retain(|own| own.number != MOUNTED);
    record
        .kernel_filesystems
        .retain(|own| own.number != FILESYSTEM);
    record
        .watches
        .retain(|own| own.watches[0].filesystem != FILESYSTEM);
    record.fuse_connections.clear();
    record.fuse_files.clear();
    record.fuse_opens.clear();
    record.fuse_lock_owners.clear();
}

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

fn look(section: &str, cases: &[(&str, Damage)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), format!("{section}: {wanted}"), "case {at}");
    }
}

fn session(record: &mut Record) -> &mut FuseSession {
    record.fuse_connections[0].session.as_mut().unwrap()
}

#[test]
fn a_filesystem_has_its_connection() {
    assert_eq!(after(|_| ()), "fits");
    let over = after(|record| {
        record.fuse_connections[0].life = FuseLife::Over(false);
        record.fuse_opens.remove(2);
    });
    assert_eq!(over, "fits");
    let refused = after(|record| {
        record.fuse_connections[0].life = FuseLife::Refused;
        record.fuse_connections[0].session = None;
    });
    assert_eq!(refused, "fits");
    // On a disk that a driver finds, and on one that the kernel makes.
    let on_found = after(|record| {
        let device = record.lower_disks[0].part.device;
        on_disk(record, device);
    });
    let on_made = after(|record| {
        let device = record.loop_disks[0].device;
        on_disk(record, device);
    });
    assert_eq!([on_found, on_made], ["fits"; 2]);
    let without = after(|record| record.fuse_connections.clear());
    assert_eq!(
        without,
        "kernel filesystem: a filesystem of FUSE without its connection"
    );
    let agreed = "nothing that a server can agree on";
    let life = "another life than its server agreed on";
    look(
        "connection of FUSE",
        &[
            ("numbers out of order", |record| {
                record.fuse_connections.swap(0, 1);
            }),
            ("numbers out of order", |record| {
                record.fuse_connections[0].number = 0;
            }),
            ("two connections of one filesystem", |record| {
                record.fuse_connections[1].filesystem = FILESYSTEM;
            }),
            ("no such filesystem", |record| {
                record.fuse_connections[1].filesystem = 42;
            }),
            ("no such filesystem", |record| {
                // It is one of NFS.
                record.fuse_connections[1].filesystem = 40;
            }),
            ("a filesystem on no such disk", |record| {
                on_disk(record, 0x31);
            }),
            ("no such user namespace", |record| {
                record.fuse_connections[0].users = 77;
            }),
            ("no such namespace", |record| {
                record.fuse_connections[0].pids = 77;
            }),
            (agreed, |record| session(record).time_step = 0),
            (agreed, |record| session(record).time_step = 1_000_000_001),
            (agreed, |record| session(record).max_pages = 0),
            (agreed, |record| session(record).max_write = 0),
            ("no number of a request", |record| {
                record.fuse_connections[0].last_request = 1235;
            }),
            (life, |record| record.fuse_connections[0].session = None),
            (life, |record| {
                record.fuse_connections[0].life = FuseLife::Refused;
            }),
            ("a connection that serves nothing", |record| {
                let own = connection();
                record.fuse_connections[1] = FuseConnection {
                    number: OVER,
                    filesystem: 0,
                    ..own
                };
            }),
            ("a connection that nobody serves", |record| {
                record.fuse_opens.remove(2);
            }),
        ],
    );
}

/// Has the filesystem be on the disk `device`.
fn on_disk(record: &mut Record, device: u64) {
    let mut all = record.kernel_filesystems.iter_mut();
    let own = all.find(|own| own.number == FILESYSTEM).unwrap();
    (own.kind, own.device) = (Bytes(b"fuseblk".to_vec()), device);
}

fn files(record: &mut Record) -> &mut Vec<FuseFile> {
    &mut record.fuse_files[0].files
}

/// The name of a file that the server has no name for any more.
fn name(record: &mut Record) -> &mut NamedFile {
    let mut all = record.named_files.iter_mut();
    all.find(|file| file.mounted == MOUNTED && file.is_gone)
        .unwrap()
}

#[test]
fn a_file_has_one_name_at_the_server() {
    look(
        "files of FUSE",
        &[
            ("files out of order", |record| record.fuse_files.swap(0, 1)),
            ("files out of order", |record| files(record).swap(0, 1)),
            ("no such connection", |record| {
                record.fuse_files[1].connection = 4;
            }),
            ("a file without a number", |record| {
                files(record)[0].number = 0;
            }),
            ("two files with one name at the server", |record| {
                record.fuse_files[1].files[0].is_stale = false;
            }),
            ("a filesystem without its root", |record| {
                files(record).remove(0);
            }),
            ("a filesystem without its root", |record| {
                files(record)[0].id = 2;
            }),
            ("no such type", |record| {
                files(record)[0].attributes.mode = 0o755;
            }),
            ("no such size", |record| {
                files(record)[1].attributes.size = 1 << 63;
            }),
            ("no such time", |record| {
                files(record)[1].attributes.changed.nanos = 1_000_000_000;
            }),
        ],
    );
    let named = after(|record| name(record).inode = Some(8));
    assert_eq!(named, "named file: no such file of FUSE");
    let watched = after(|record| {
        let mut all = record.watches.iter_mut().map(|own| &mut own.watches[0]);
        all.find(|watch| watch.filesystem == FILESYSTEM)
            .unwrap()
            .inode = 8;
    });
    assert_eq!(watched, "watches: no such file of FUSE");
}

fn opens(record: &mut Record) -> &mut Vec<FuseOpen> {
    &mut record.fuse_opens[1].opens
}

fn devices(record: &mut Record) -> &mut Vec<FuseDevice> {
    &mut record.fuse_opens[2].devices
}

#[test]
fn an_open_file_is_open_at_the_server() {
    let other = "another file than the one that is open";
    let free = "a number that is still free";
    let twice = "a number that is there twice";
    look(
        "opens of FUSE",
        &[
            ("open files out of order", |record| opens(record).swap(0, 1)),
            ("open files out of order", |record| {
                devices(record).swap(0, 1);
            }),
            ("no such connection", |record| {
                record.fuse_opens[1].connection = 2;
            }),
            ("no such file", |record| opens(record)[0].of = 5),
            ("no such file", |record| opens(record)[3].file = 60_000),
            (other, |record| opens(record)[0].of = STALE),
            // The place of a file alone.
            (other, |record| opens(record)[3].file += 1),
            (free, |record| opens(record)[0].watch = Some(3)),
            (free, |record| opens(record)[0].watch = Some(0)),
            (twice, |record| opens(record)[0].watch = Some(1)),
            ("no such user namespace", |record| {
                devices(record)[0].opener = 77;
            }),
            ("no such file", |record| devices(record)[1].file = 60_000),
            // An eventfd or the like.
            ("a file that is no device", |record| {
                let is_node = |file: &&File| matches!(file.to, To::Node(_));
                let number = record.files.iter().find(|file| !is_node(file));
                devices(record)[0].file = number.unwrap().number;
            }),
            (free, |record| devices(record)[1].number = 3),
            (twice, |record| devices(record)[1].number = 0),
            (twice, |record| {
                let file = devices(record)[0].file;
                record.fuse_opens[3].devices[0].file = file;
            }),
            ("a number without a connection", |record| {
                record.fuse_opens[0].devices[0].number = 1;
            }),
        ],
    );
    let not = after(|record| {
        opens(record).remove(1);
    });
    assert_eq!(not, format!("file: {NOT_OPEN}"));
    let path = after(|record| {
        let open = opens(record).remove(1);
        let mut all = record.files.iter_mut();
        let file = all.find(|file| file.number == open.file);
        file.unwrap().flags |= 0o10_000_000;
    });
    assert_eq!(path, "fits");
}

fn owners(record: &mut Record) -> &mut FuseLockOwners {
    &mut record.fuse_lock_owners[0]
}

#[test]
fn a_server_knows_owners_of_locks_apart() {
    let twice = "two owners with one name";
    let none = "no such connection";
    look(
        "lock owners of FUSE",
        &[
            ("owners out of order", |record| {
                owners(record).files.swap(0, 1);
            }),
            ("owners out of order", |record| {
                let own = owners(record).clone();
                record.fuse_lock_owners.insert(1, own);
            }),
            (none, |record| record.fuse_lock_owners[1].connection = 4),
            (none, |record| {
                let own = &mut record.fuse_lock_owners[1];
                own.connection = 4;
                own.tables.clear();
                own.files = vec![FuseLockFile {
                    file: 1,
                    name: 1,
                    is_whole: false,
                }];
            }),
            ("no such descriptors", |record| {
                owners(record).tables[0].descriptors = 77;
            }),
            // It is open at no server, or at another one.
            (NOT_OPEN, |record| owners(record).files[1].file += 60_000),
            (NOT_OPEN, |record| {
                let file = owners(record).files.pop().unwrap();
                record.fuse_lock_owners[1].files.push(file);
            }),
            (twice, |record| owners(record).files[0].name = 11),
            (twice, |record| owners(record).tables[0].name = 11),
        ],
    );
}

/// Adds an overlay on the mount, and a file of it that is open to be read.
fn add_overlay(record: &mut Record) {
    let below = layers::Below {
        mount: MOUNT,
        root: ROOT,
        data: DATA,
        opened: opens(record)[1].file,
    };
    let file = layers::add(record, &below);
    let open = FuseOpen {
        file,
        watch: None,
        ..opens(record)[1].clone()
    };
    opens(record).push(open);
}

#[test]
fn an_overlay_has_files_of_a_program_below() {
    assert_eq!(after(add_overlay), "fits");
    // It opens a directory only to list it.
    let of_root = after(|record| {
        add_overlay(record);
        opens(record).pop();
        layers::open_the_root(record);
    });
    assert_eq!(of_root, "fits");
    let other = "opens of FUSE: another file than the one that is open";
    let cases: [(&str, Damage); 7] = [
        (&format!("file: {NOT_OPEN}"), |record| {
            opens(record).pop();
        }),
        (other, |record| opens(record).last_mut().unwrap().of = STALE),
        (other, |record| {
            layers::open_the_root(record);
            opens(record).last_mut().unwrap().of = ROOT;
        }),
        ("files of an overlay: no such file of FUSE", |record| {
            layers::files(record)[1].lower[0].inode = 5;
        }),
        (layers::TAKES_CHANGES, layers::take_changes),
        (layers::IS_DEEP, layers::add_another),
        // An overlay does not tell its layers of locks.
        (
            "lock owners of FUSE: locks on a file of an overlay",
            |record| {
                let file = record.files.last().unwrap().number;
                let own = FuseLockFile {
                    file,
                    name: 99,
                    is_whole: true,
                };
                owners(record).files.push(own);
            },
        ),
    ];
    for (wanted, change) in cases {
        let damaged = after(|record| {
            add_overlay(record);
            change(record);
        });
        assert_eq!(damaged, wanted);
    }
}

/// The checks take no longer for each file and open file if there are more.
#[test]
fn many_files_are_looked_at_in_time() {
    const COUNT: u64 = 100_000;
    let mut record = sample::x86();
    let first = record.files.last().unwrap().number + 1;
    let last = record.named_files.last().unwrap().number;
    let named = name(&mut record).clone();
    let open = opens(&mut record)[1].clone();
    let mut all = record.files.iter();
    let opened = all.find(|file| file.number == open.file).unwrap().clone();
    let numbers = 1000..1000 + COUNT;
    record.fuse_files.push(FuseFiles {
        connection: CONNECTION,
        files: numbers.map(|at| file(at, at, 0o100_644)).collect(),
    });
    let mut more = Vec::new();
    for at in 0..COUNT as u32 {
        let of = 1000 + u64::from(at);
        record.named_files.push(NamedFile {
            number: last + 1 + at,
            name: Bytes(at.to_be_bytes().map(|byte| byte | 0x80).to_vec()),
            inode: Some(of),
            is_gone: true,
            ..named.clone()
        });
        let place = Place {
            mount: MOUNT,
            file: last + 1 + at,
        };
        let To::Node(node) = &opened.to else {
            unreachable!()
        };
        record.files.push(File {
            number: first + at,
            to: To::Node(Node {
                place,
                ..node.clone()
            }),
            ..opened.clone()
        });
        more.push(FuseOpen {
            file: first + at,
            of,
            ..open.clone()
        });
    }
    let own = FuseOpens {
        connection: CONNECTION,
        opens: more,
        devices: vec![],
    };
    record.fuse_opens.insert(3, own);
    let start = Instant::now();
    assert_eq!(sample::check(&record), Ok(()));
    let took = start.elapsed();
    assert!(took < Duration::from_secs(20), "{took:?}");
}
