//! A mount of NFS for the samples, and what the checks say of others.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use std::time::{Duration, Instant};

use super::sample;
use crate::{parts::*, Bytes, Record};

/// The numbers of the filesystem and of its mount.
const FILESYSTEM: u32 = 40;
const MOUNTED: u32 = 40;
const MOUNT: u32 = 40;
/// The files there.
const ROOT: u64 = 1;
const DATA: u64 = 4;
const GONE: u64 = 9;

/// What is wrong with it.
type Damage = fn(&mut Record);

fn time(seconds: i64) -> FileTime {
    FileTime { seconds, nanos: 7 }
}

fn file(number: u64, kind: u32) -> NfsFile {
    NfsFile {
        number,
        handle: Bytes(vec![number as u8; 28]),
        device: 0x30,
        attributes: NfsAttributes {
            has: [0x11_001a, 0x00b0_a23a, 0],
            kind,
            change: 77,
            size: 5000,
            space_used: 8192,
            filesystem: [0, 5],
            number: 1000 + number,
            mounted_on: 1000 + number,
            mode: 0o644,
            links: 1,
            user: Some(1000),
            group: None,
            node: [0, 0],
            born: time(1),
            accessed: time(4),
            modified: time(2),
            changed: time(3),
        },
        listing: [0; 8],
        hidden: None,
    }
}

fn state(last: u8) -> NfsState {
    let mut other = [9; 12];
    other[11] = last;
    NfsState { sequence: 3, other }
}

fn mount(filesystem: u32) -> NfsMount {
    NfsMount {
        filesystem,
        mounter: 1,
        net: INITIAL,
        most_name: 255,
        supported: [0xfff, 0xff_ffff, 0x800],
        exclusive: [0xff, 0xffff, 0],
        devices: vec![NfsDevice {
            id: [0, 5],
            device: 0x30,
        }],
        next_file: 10,
        next_client: 2,
        next_hidden: 6,
        client: NfsClient {
            name: Bytes(b"Epitaph 0123 1".to_vec()),
            verifier: [1, 2, 3, 4, 5, 6, 7, 8],
            number: 0x1234_5678_9abc_def0,
            sequence: 2,
            scope: 0xfeed,
            next_owner: 4,
            lease: 90_000_000_000,
            renewed: 1_000_000_000,
            session: Some(NfsSession {
                id: [6; 16],
                calls: 1234,
                slots: vec![17, 400, 3, 1],
                limit: 3,
                back: vec![
                    NfsBackSlot {
                        sequence: 2,
                        statuses: vec![0, 10049],
                    },
                    NfsBackSlot {
                        sequence: 0,
                        statuses: vec![],
                    },
                ],
            }),
            old_session: Some([5; 16]),
        },
    }
}

/// Gives `record` a mount in no tree with a directory and two files. One of
/// them is open twice, with locks of a program and of an open file. The other
/// lost its name, and an owner has no locks on it any more. An instance of
/// `inotify` watches the first one.
pub fn add(record: &mut Record) {
    let filesystem = FILESYSTEM;
    record.kernel_filesystems.push(KernelFilesystem {
        number: filesystem,
        kind: Bytes(b"nfs4".to_vec()),
        device: 0x30,
        options: Bytes(b"vers=4.2,hard,proto=tcp,sec=sys,addr=10.0.0.9".to_vec()),
        shows: Shows::All,
    });
    let mounted = MOUNTED;
    record.mounted_filesystems.push(MountedFilesystem {
        number: mounted,
        filesystem,
        owner: INITIAL,
        source: Some(Bytes(b"10.0.0.9:/export".to_vec())),
        is_read_only: false,
        has_strays: false,
        internal: None,
    });
    let first = 60;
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
        named(first + 2, first, b"gone", GONE, true),
    ]);
    record.mounts.push(Mount {
        number: MOUNT,
        id: 1,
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
    let opened = |number, flags, file| File {
        number,
        flags,
        notice: None,
        to: To::Node(Node {
            place: Place { mount: 40, file },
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
    let files = [
        opened(open, 0o2, first + 1),
        opened(open + 1, 0o0, first + 1),
        opened(open + 2, 0o1, first + 2),
        // The directory, and the place of a file alone.
        opened(open + 3, 0o0, first),
        opened(open + 4, 0o10_000_000, first + 1),
    ];
    record.files.extend(files);

    record.watches.push(Watches {
        file: 21,
        watches: vec![Watch {
            descriptor: 7,
            mask: 0xfff,
            filesystem,
            inode: DATA,
        }],
    });

    record.nfs_mounts.push(mount(filesystem));
    let gone = NfsFile {
        hidden: Some(NfsHidden {
            directory: ROOT,
            name: Bytes(b".nfs0000000000000005".to_vec()),
        }),
        ..file(GONE, 1)
    };
    record.nfs_files.extend([
        NfsFiles {
            filesystem,
            files: vec![file(ROOT, 2), file(DATA, 1)],
        },
        NfsFiles {
            filesystem,
            files: vec![gone],
        },
    ]);
    let of = |number, owner, file, held| NfsOpen {
        number,
        owner,
        file,
        state: state(number as u8),
        held,
    };
    let opening = |file, open, access| NfsOpening {
        file,
        open,
        access,
        user: 1,
        is_unheard: open != 0,
    };
    record.nfs_opens.push(NfsOpens {
        filesystem,
        opens: vec![of(0, 1000, DATA, 3), of(2, 0, GONE, 3)],
        openings: vec![
            opening(open, 0, 3),
            opening(open + 1, 0, 1),
            opening(open + 2, 2, 3),
        ],
    });
    let owner = |name, open, file, descriptors, is_whole| NfsLockOwner {
        name,
        open,
        state: (name != 3).then(|| state(100 + name as u8)),
        file,
        descriptors,
        is_whole,
    };
    record.nfs_locks.push(NfsLocks {
        filesystem,
        owners: vec![
            owner(0, 0, open, 1, false),
            owner(1, 0, open, 0, true),
            owner(3, 2, open + 2, 1, false),
        ],
        through: vec![
            NfsLockedThrough {
                name: 0,
                file: open,
            },
            NfsLockedThrough {
                name: 0,
                file: open + 1,
            },
            NfsLockedThrough {
                name: 1,
                file: open,
            },
        ],
    });
}

/// Takes all of that from `record` again, for who adds other files and mounts.
pub fn take_away(record: &mut Record) {
    let is_there = |file: &File| match &file.to {
        To::Node(node) => node.place.mount == MOUNT,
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
    record.nfs_mounts.clear();
    record.nfs_files.clear();
    record.nfs_opens.clear();
    record.nfs_locks.clear();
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

fn client(record: &mut Record) -> &mut NfsClient {
    &mut record.nfs_mounts[0].client
}

fn session(record: &mut Record) -> &mut NfsSession {
    client(record).session.as_mut().unwrap()
}

#[test]
fn a_mount_has_what_its_server_knows_it_by() {
    assert_eq!(after(|_| ()), "fits");
    // The next kernel makes another session.
    assert_eq!(after(|record| client(record).session = None), "fits");
    let without = after(|record| record.nfs_mounts.clear());
    assert_eq!(
        without,
        "kernel filesystem: a mount of NFS without its state"
    );
    look(
        "mount of NFS",
        &[
            ("numbers out of order", |record| {
                record.nfs_mounts.push(record.nfs_mounts[0].clone());
            }),
            ("no such filesystem", |record| {
                let own = NfsMount {
                    filesystem: 41,
                    ..record.nfs_mounts[0].clone()
                };
                record.nfs_mounts.push(own);
            }),
            ("no such filesystem", |record| {
                let own = NfsMount {
                    filesystem: 14,
                    ..record.nfs_mounts[0].clone()
                };
                record.nfs_mounts.insert(0, own);
            }),
            ("no such credentials", |record| {
                record.nfs_mounts[0].mounter = 0;
            }),
            ("no such network namespace", |record| {
                record.nfs_mounts[0].net = 5;
            }),
            ("a server that takes no names", |record| {
                record.nfs_mounts[0].most_name = 0;
            }),
            ("filesystems out of order", |record| {
                let devices = &mut record.nfs_mounts[0].devices;
                devices.push(devices[0].clone());
            }),
            ("no name that a client may have", |record| {
                client(record).name.0.clear();
            }),
            ("no name that a client may have", |record| {
                client(record).name.0 = vec![b'a'; 1025];
            }),
            ("a lease that is always over", |record| {
                client(record).lease = 0;
            }),
            ("no such slots", |record| session(record).slots.clear()),
            ("no such slots", |record| {
                session(record).slots = vec![1; 65]
            }),
            ("no such slots", |record| session(record).limit = 0),
            ("no such slots", |record| session(record).limit = 5),
            ("more calls back than there may be", |record| {
                let back = &mut session(record).back;
                back.resize(5, back[0].clone());
            }),
            ("more calls back than there may be", |record| {
                session(record).back[1].statuses = vec![0; 4];
            }),
        ],
    );
}

fn files(record: &mut Record) -> &mut Vec<NfsFile> {
    &mut record.nfs_files[0].files
}

fn hidden(record: &mut Record) -> &mut NfsHidden {
    record.nfs_files[1].files[0].hidden.as_mut().unwrap()
}

#[test]
fn a_file_has_one_handle() {
    look(
        "files of NFS",
        &[
            ("files out of order", |record| record.nfs_files.swap(0, 1)),
            ("files out of order", |record| files(record).swap(0, 1)),
            ("no such mount", |record| {
                record.nfs_files[1].filesystem = 41;
            }),
            ("a number that is still free", |record| {
                files(record)[0].number = 0;
            }),
            ("a number that is still free", |record| {
                record.nfs_mounts[0].next_file = GONE;
            }),
            ("a mount without its root", |record| {
                files(record).remove(0);
                record.nfs_files[1].files[0].hidden = None;
            }),
            ("no such handle", |record| files(record)[0].handle.0.clear()),
            ("no such handle", |record| {
                files(record)[0].handle.0 = vec![1; 129];
            }),
            ("two files with one handle", |record| {
                files(record)[0].handle = record.nfs_files[1].files[0].handle.clone();
            }),
            ("no such type", |record| {
                files(record)[0].attributes.kind = 0;
            }),
            ("no such type", |record| {
                files(record)[0].attributes.kind = 10;
            }),
            ("no such time", |record| {
                files(record)[0].attributes.changed.nanos = 1_000_000_000;
            }),
            ("no such name", |record| hidden(record).name.0.clear()),
            ("no such name", |record| hidden(record).name.0[0] = b'/'),
            ("no such directory", |record| {
                hidden(record).directory = DATA;
            }),
            ("no such directory", |record| hidden(record).directory = 8),
        ],
    );
    let named = after(|record| record.named_files.last_mut().unwrap().inode = Some(8));
    assert_eq!(named, "named file: no such file of a mount of NFS");
}

/// Nothing else may lead to a file that somebody watches.
#[test]
fn a_file_that_is_watched_is_there() {
    let watch = |record: &mut Record, inode| {
        record.watches.last_mut().unwrap().watches[0].inode = inode;
    };
    let alone = after(|record| {
        files(record).push(file(5, 1));
        watch(record, 5);
    });
    assert_eq!(alone, "fits");
    let missing = after(|record| watch(record, 5));
    assert_eq!(missing, "watches: no such file of a mount of NFS");
}

fn opens(record: &mut Record) -> &mut NfsOpens {
    &mut record.nfs_opens[0]
}

/// The place of the file that the mount has open first.
fn first_file(record: &mut Record) -> usize {
    let number = opens(record).openings[0].file;
    number as usize - 1
}

#[test]
fn an_open_file_is_open_at_the_server() {
    let more = "open for more than the server has it open for";
    let nothing = "open for what no file is open for";
    let not = "a file that is not open at the server";
    look(
        "opens of NFS",
        &[
            ("numbers out of order", |record| {
                opens(record).opens.swap(0, 1);
            }),
            ("numbers out of order", |record| {
                opens(record).openings.swap(0, 1);
            }),
            ("no such file", |record| opens(record).opens[0].file = 5),
            (nothing, |record| opens(record).opens[0].file = ROOT),
            (nothing, |record| opens(record).opens[0].held = 0),
            (nothing, |record| opens(record).opens[0].held = 4),
            ("two opens of one user", |record| {
                let own = opens(record).opens[0].clone();
                opens(record).opens.push(NfsOpen { number: 3, ..own });
            }),
            ("no such open", |record| opens(record).openings[2].open = 1),
            ("no such credentials", |record| {
                opens(record).openings[0].user = 0;
            }),
            (more, |record| opens(record).openings[0].access = 0),
            (more, |record| opens(record).opens[0].held = 1),
            ("no such file", |record| {
                opens(record).openings[2].file = 60_000;
            }),
            // It is open to be written as well.
            (not, |record| opens(record).openings[0].access = 1),
            (not, |record| opens(record).openings[2].open = 0),
            (not, |record| opens(record).openings[2].file += 2),
            ("an open that nobody has", |record| {
                let own = opens(record).opens[0].clone();
                opens(record).opens.push(NfsOpen {
                    number: 3,
                    owner: 7,
                    ..own
                });
            }),
        ],
    );
    let file = after(|record| {
        record.nfs_locks.clear();
        opens(record).openings.remove(1);
    });
    assert_eq!(file, format!("file: {not}"));
    let path = after(|record| {
        let file = first_file(record) + 1;
        record.nfs_locks.clear();
        opens(record).openings.remove(1);
        record.files[file].flags |= 0o10_000_000;
    });
    assert_eq!(path, "fits");
}

fn locks(record: &mut Record) -> &mut NfsLocks {
    &mut record.nfs_locks[0]
}

#[test]
fn an_owner_of_locks_has_the_file_open() {
    let not = "a file that is not open at the server";
    look(
        "locks of NFS",
        &[
            ("owners out of order", |record| {
                locks(record).owners.swap(0, 1);
            }),
            ("owners out of order", |record| {
                locks(record).through.swap(0, 1);
            }),
            ("a name that is still free", |record| {
                client(record).next_owner = 3;
            }),
            ("no such open", |record| locks(record).owners[0].open = 1),
            ("locks on another file", |record| {
                locks(record).owners[0].open = 2;
            }),
            (not, |record| locks(record).owners[0].file += 3),
            ("no such descriptors", |record| {
                locks(record).owners[0].descriptors = 2;
            }),
            ("two names of one owner", |record| {
                let own = locks(record).owners[0].clone();
                // The table has the file through another opening, too.
                let file = own.file + 1;
                let own = NfsLockOwner {
                    name: 2,
                    file,
                    ..own
                };
                locks(record).owners.insert(2, own);
            }),
            ("no such owner of locks", |record| {
                locks(record).through[2].name = 2;
            }),
            ("locks on another file", |record| {
                locks(record).through[2].file += 2;
            }),
        ],
    );
}

/// The overlay on it, with its mounts: that of the layer, and its own.
const OVERLAY: u32 = 41;
const LAYER: u32 = 41;

/// Adds an overlay on the mount, and a file of it that is open to be read.
fn add_overlay(record: &mut Record) {
    let mut kind = record.kernel_filesystems.last().unwrap().clone();
    (kind.number, kind.kind) = (OVERLAY, Bytes(b"overlay".to_vec()));
    record.kernel_filesystems.push(kind);
    let mut mounted = record.mounted_filesystems.last().unwrap().clone();
    (mounted.number, mounted.filesystem) = (OVERLAY, OVERLAY);
    record.mounted_filesystems.push(mounted);
    let first = record.named_files.last().unwrap().number + 1;
    let named = |number, directory, name: &[u8], inode| NamedFile {
        number,
        mounted: OVERLAY,
        directory,
        name: Bytes(name.to_vec()),
        inode: Some(inode),
        made: None,
        is_gone: false,
    };
    let root = record.mounts.last().unwrap().root;
    let files = [
        named(first, 0, b"", OVERLAY_ROOT),
        named(first + 1, first, b"data", 2),
    ];
    record.named_files.extend(files);
    let next = record.next_numbers.as_mut().unwrap();
    next.mount += 2;
    let model = Mount {
        is_internal: true,
        id: next.mount - 2,
        number: LAYER,
        root,
        ..record.mounts.last().unwrap().clone()
    };
    let own = Mount {
        is_internal: false,
        id: next.mount - 1,
        number: LAYER + 1,
        mounted: OVERLAY,
        root: first,
        ..model.clone()
    };
    record.mounts.extend([model, own]);

    let layer = |mount| OverlayLayer {
        mount,
        source: 1,
        is_marked: false,
    };
    record.overlays.push(Overlay {
        filesystem: OVERLAY,
        layers: vec![layer(LAYER)],
        has_upper: false,
        data_only: 0,
        work_base: None,
        work: None,
        index: None,
        ..record.overlays[0].clone()
    });
    let mut root = record.overlay_files[0].files[0].clone();
    root.upper = None;
    root.lower = vec![LayerFile {
        layer: 0,
        inode: ROOT,
    }];
    let mut data = root.clone();
    (data.number, data.kind) = (2, 0o10);
    (data.directory, data.name) = (OVERLAY_ROOT, Bytes(b"data".to_vec()));
    data.lower[0].inode = DATA;
    record.overlay_files.push(OverlayFiles {
        filesystem: OVERLAY,
        files: vec![root, data],
    });

    let first_open = first_file(record);
    let mut file = record.files[first_open + 1].clone();
    file.number = record.files.last().unwrap().number + 1;
    let To::Node(node) = &mut file.to else {
        unreachable!()
    };
    node.place = Place {
        mount: LAYER + 1,
        file: first + 1,
    };
    opens(record).openings.push(NfsOpening {
        file: file.number,
        open: 0,
        access: 1,
        user: 1,
        is_unheard: false,
    });
    record.files.push(file);
}

#[test]
fn an_overlay_has_files_of_a_server_below() {
    assert_eq!(after(add_overlay), "fits");
    let not = "a file that is not open at the server";
    let cases: [(&str, Damage); 7] = [
        (&format!("file: {not}"), |record| {
            opens(record).openings.pop();
        }),
        (&format!("opens of NFS: {not}"), |record| {
            opens(record).openings.last_mut().unwrap().access = 2;
        }),
        (&format!("opens of NFS: {not}"), |record| {
            opens(record).openings.last_mut().unwrap().open = 2;
        }),
        (
            "files of an overlay: no such file of a mount of NFS",
            |record| {
                let files = &mut record.overlay_files.last_mut().unwrap().files;
                files[1].lower[0].inode = 5;
            },
        ),
        ("overlay: changes that go to a server", |record| {
            let own = record.overlays.last_mut().unwrap();
            (own.has_upper, own.work_base) = (true, Some(ROOT));
            let layer = own.layers[0].clone();
            own.layers.push(layer);
        }),
        (
            "overlay: an overlay on one with a layer of a server",
            |record| {
                let next = record.next_numbers.as_mut().unwrap();
                next.mount += 1;
                let mount = Mount {
                    number: LAYER + 2,
                    id: next.mount - 1,
                    is_internal: true,
                    ..record.mounts.last().unwrap().clone()
                };
                let mut kind = record.kernel_filesystems.last().unwrap().clone();
                kind.number = OVERLAY + 1;
                record.kernel_filesystems.push(kind);
                let mut own = record.overlays.last().unwrap().clone();
                (own.filesystem, own.layers[0].mount) = (OVERLAY + 1, mount.number);
                record.mounts.push(mount);
                record.overlays.push(own);
            },
        ),
        // An overlay does not tell its layers of locks.
        ("locks of NFS: locks on another file", |record| {
            let file = record.files.last().unwrap().number;
            locks(record).owners[1].file = file;
        }),
    ];
    for (wanted, change) in cases {
        let damaged = after(|record| {
            add_overlay(record);
            change(record);
        });
        assert_eq!(damaged, wanted);
    }
}

/// The checks take no longer for each file, open and owner if there are more.
#[test]
fn many_files_are_looked_at_in_time() {
    const COUNT: u64 = 100_000;
    let mut record = sample::x86();
    let filesystem = record.nfs_mounts[0].filesystem;
    record.nfs_mounts[0].next_file = 1000 + COUNT;
    record.nfs_mounts[0].client.next_owner = 1000 + COUNT;
    let first = record.files.last().unwrap().number + 1;
    let named = record.named_files.last().unwrap().clone();
    let at = first_file(&mut record);
    let opened = record.files[at].clone();
    let all = NfsFiles {
        filesystem,
        files: (0..COUNT)
            .map(|at| NfsFile {
                handle: Bytes((at + 1000).to_be_bytes().to_vec()),
                ..file(at + 1000, 1)
            })
            .collect(),
    };
    record.nfs_files.push(all);
    for at in 0..COUNT as u32 {
        let number = named.number + 1 + at;
        record.named_files.push(NamedFile {
            number,
            inode: Some(1000 + u64::from(at)),
            ..named.clone()
        });
        let To::Node(node) = &opened.to else {
            panic!("no file with a place")
        };
        let place = Place {
            file: number,
            ..node.place.clone()
        };
        record.files.push(File {
            number: first + at,
            to: To::Node(Node {
                place,
                ..node.clone()
            }),
            ..opened.clone()
        });
    }
    record.nfs_opens.push(NfsOpens {
        filesystem,
        opens: (0..COUNT)
            .map(|at| NfsOpen {
                number: 1000 + at as u32,
                owner: 0,
                file: 1000 + at,
                state: state(1),
                held: 3,
            })
            .collect(),
        openings: (0..COUNT)
            .map(|at| NfsOpening {
                file: first + at as u32,
                open: 1000 + at as u32,
                access: 3,
                user: 1,
                is_unheard: false,
            })
            .collect(),
    });
    record.nfs_locks.push(NfsLocks {
        filesystem,
        owners: (0..COUNT)
            .map(|at| NfsLockOwner {
                name: 1000 + at,
                open: 1000 + at as u32,
                state: Some(state(2)),
                file: first + at as u32,
                descriptors: 1,
                is_whole: false,
            })
            .collect(),
        through: vec![],
    });
    let start = Instant::now();
    assert_eq!(sample::check(&record), Ok(()));
    let took = start.elapsed();
    assert!(took < Duration::from_secs(20), "{took:?}");
}
