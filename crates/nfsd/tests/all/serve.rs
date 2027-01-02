//! Whole requests, written as this project's own client writes them.

use crate::common;

use buffer::Bytes;
use common::{
    answer, body, by_hand, connection, limits, results, Client, Files, Noise, CHANNEL, IDENTITY,
    ROOT, SECOND, VERIFIER,
};
use nfs::{
    answer::{Answers, Opened, Stored},
    attr::{Attribute, Attributes, Bitmap, Changes, Filesystem, Kind, NewTime, Owner},
    handle::{Handle, StateId},
    locks::{Span, WHOLE},
    ops::{
        Channel, Claim, Compound, Listing, Locker, Making, New, Open, Operation, Request, Stable,
        Taking,
    },
    rpc::{self, Credential, Message, Refusal, Target},
    status::{Failure, Status},
    xdr::{Reader, Writer},
};
use nfsd::{
    call::{self, Record},
    limits::Limits,
    request::TARGET_MAX,
    serve::{serve, Host},
};

fn tree() -> Files {
    let files = Files::new(limits());
    let directory = files.add(ROOT, "directory", Kind::Directory, b"");
    files.add(directory, "file", Kind::Regular, b"some bytes");
    files.add(ROOT, "link", Kind::Link, b"directory/file");
    files.add(ROOT, "fifo", Kind::Fifo, b"");
    files
}

fn opening<'a>(owner: &'a [u8], claim: Claim<'a>) -> Open<'a> {
    Open {
        access: 1,
        owner,
        making: None,
        claim,
    }
}

/// Opens the file of [`tree`].
fn open(client: &mut Client, owner: &[u8]) -> (StateId, Handle) {
    client.ask(
        |compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.open(&opening(owner, Claim::Name(b"file")));
            compound.handle();
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            let opened = answers.open().unwrap();
            assert_eq!((opened.flags, opened.delegation), (4, None));
            (opened.state, answers.handle().unwrap())
        },
    )
}

#[test]
fn a_file_is_found_opened_read_and_closed() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let (state, handle) = open(&mut client, b"owner");
    assert_eq!(state.sequence, 1);
    assert_eq!(files.open_count(), 1);
    let read = |client: &mut Client, state, offset, count| {
        client.ask(
            |compound| {
                compound.put(&handle);
                compound.read(state, offset, count);
            },
            |mut answers| {
                answers.done(Operation::PUTFH).unwrap();
                let data = answers.data(count).unwrap();
                (data.bytes.to_vec().unwrap(), data.is_end)
            },
        )
    };
    assert_eq!(
        read(&mut client, state, 0, 100),
        (b"some bytes".into(), true)
    );
    assert_eq!(
        read(&mut client, state.latest(), 5, 3),
        (b"byt".into(), false)
    );
    assert_eq!(read(&mut client, state, 50, 3), (vec![], true));
    assert_eq!(
        read(&mut client, StateId::ANONYMOUS, 0, 4),
        (b"some".into(), false)
    );
    // Again by the same owner is the same open.
    let (again, _) = open(&mut client, b"owner");
    assert_eq!(again, state.next());
    assert_eq!(files.open_count(), 1);
    let (other, _) = open(&mut client, b"other");
    assert_ne!(other.other, state.other);
    assert_eq!(files.open_count(), 2);
    let status = client.status(|compound| {
        compound.put(&handle);
        compound.read(state, 0, 1);
    });
    assert_eq!(status, Status::OLD_STATEID);
    let close = |client: &mut Client, state| {
        client.status(|compound| {
            compound.put(&handle);
            compound.close(state);
        })
    };
    assert_eq!(close(&mut client, again), Status::OK);
    assert_eq!(files.open_count(), 1);
    assert_eq!(close(&mut client, again), Status::BAD_STATEID);
    assert_eq!(close(&mut client, other), Status::OK);
    assert_eq!(files.open_count(), 0);
}

/// The state that OPEN left is what the operations behind it mean.
#[test]
fn a_file_is_read_in_the_request_that_opens_it() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let bytes = client.ask(
        |compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.open(&opening(b"owner", Claim::Name(b"file")));
            compound.read(StateId::CURRENT, 0, 4);
            compound.close(StateId::CURRENT);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            answers.open().unwrap();
            let bytes = answers.data(4).unwrap().bytes.to_vec().unwrap();
            answers.close().unwrap();
            bytes
        },
    );
    assert_eq!(bytes, b"some");
    assert_eq!(files.open_count(), 0);
    let status = client.status(|compound| {
        compound.put_root();
        compound.close(StateId::CURRENT);
    });
    assert_eq!(status, Status::BAD_STATEID);
}

#[test]
fn attributes_are_those_that_were_asked_for() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let wanted = Bitmap::of(&[Attribute::TYPE, Attribute::SIZE, Attribute::OWNER]);
    // One that no file has.
    let asked = wanted.with(Attribute::ACL);
    let (file, filesystem) = client.ask(
        |compound| {
            compound.put_root();
            compound.look_up(b"link");
            compound.attributes(asked);
            compound.attributes(Filesystem::LIMITS);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            (answers.attributes().unwrap(), answers.filesystem().unwrap())
        },
    );
    assert_eq!(file.has, wanted);
    assert_eq!((file.kind, file.size), (Kind::Link, 14));
    assert_eq!(file.owner, Owner::Number(1000));
    assert_eq!((filesystem.lease, filesystem.most_name), (90, 255));
    assert!(filesystem.supported.has(Attribute::CHANGE));
    assert!(!filesystem.supported.has(Attribute::ACL));
}

#[test]
fn names_lead_where_they_may() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let long = [b'a'; 256];
    let cases: [(&[u8], Status); 9] = [
        (b"directory", Status::OK),
        (b"nothing", Status::NOENT),
        (b"", Status::INVAL),
        (b".", Status::BADNAME),
        (b"..", Status::BADNAME),
        (b"directory/file", Status::BADNAME),
        (b"a\0b", Status::BADNAME),
        (&long, Status::NAMETOOLONG),
        // Nobody asks for UTF-8.
        (b"\xff\xfe", Status::NOENT),
    ];
    for (name, wanted) in cases {
        let status = client.status(|compound| {
            compound.put_root();
            compound.look_up(name);
        });
        assert_eq!(status, wanted, "{name:?}");
    }
    let mut below = |name: &[u8]| {
        client.status(|compound| {
            compound.put_root();
            compound.look_up(name);
            compound.look_up(b"file");
        })
    };
    assert_eq!(below(b"link"), Status::SYMLINK);
    assert_eq!(below(b"fifo"), Status::NOTDIR);
    let above = client.status(|compound| {
        compound.put_root();
        compound.look_up_parent();
    });
    assert_eq!(above, Status::NOENT);
    let back = client.ask(
        |compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.look_up_parent();
            compound.handle();
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            answers.done(Operation::LOOKUPP).unwrap();
            answers.handle().unwrap()
        },
    );
    assert_eq!(back, files.handle_of(ROOT));
}

#[test]
fn links_and_rights_are_read() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let target = client.ask(
        |compound| {
            compound.put_root();
            compound.save();
            compound.look_up(b"link");
            compound.read_link();
            compound.restore();
            compound.access(0x3f);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::SAVEFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            let target = answers.read_link().unwrap().to_vec().unwrap();
            answers.done(Operation::RESTOREFH).unwrap();
            // Of a directory: nothing to execute.
            let access = answers.access().unwrap();
            assert_eq!((access.known, access.granted), (0x1f, 0x03));
            target
        },
    );
    assert_eq!(target, b"directory/file");
    let status = client.status(|compound| {
        compound.put_root();
        compound.read_link();
    });
    assert_eq!(status, Status::WRONG_TYPE);
}

/// All names of a directory, as many as go into `most` bytes at a time.
fn list(client: &mut Client, names: u32, most: u32) -> (Vec<Vec<u8>>, usize) {
    let mut listing = Listing {
        cookie: 0,
        verifier: [0; 8],
        names,
        most,
        attributes: Bitmap::of(&[Attribute::TYPE, Attribute::FILEID]),
    };
    let (mut found, mut requests) = (Vec::new(), 0);
    loop {
        requests += 1;
        let mut last = listing.cookie;
        let is_end = client.ask(
            |compound| {
                compound.put_root();
                compound.list(&listing);
            },
            |mut answers| {
                answers.done(Operation::PUTROOTFH).unwrap();
                let mut entries = answers.list().unwrap();
                while let Some(entry) = entries.read().unwrap() {
                    assert_eq!(entry.attributes.has, listing.attributes);
                    last = entry.cookie;
                    found.push(entry.name.to_vec().unwrap());
                }
                entries.is_end()
            },
        );
        if is_end {
            return (found, requests);
        }
        listing.cookie = last;
    }
}

#[test]
fn a_directory_is_listed_in_parts() {
    let files = Files::new(limits());
    let names: Vec<Vec<u8>> = (0..100)
        .map(|at| format!("file{at}").into_bytes())
        .collect();
    for name in &names {
        files.add(
            ROOT,
            core::str::from_utf8(name).unwrap(),
            Kind::Regular,
            b"",
        );
    }
    let mut client = Client::new(&files, "client", 1);
    assert_eq!(list(&mut client, 0, 1 << 20), (names.clone(), 1));
    let (found, requests) = list(&mut client, 0, 1000);
    assert_eq!((found, requests > 3), (names.clone(), true));
    let (found, requests) = list(&mut client, 100, 1 << 20);
    assert_eq!((found, requests > 10), (names.clone(), true));
    // One name goes whatever the client would like. That it was the last one
    // is known when there is no other.
    assert_eq!(list(&mut client, 1, 1 << 20), (names, 101));
    let mut status = |cookie, verifier, most| {
        client.status(|compound| {
            compound.put_root();
            compound.list(&Listing {
                cookie,
                verifier,
                names: 0,
                most,
                attributes: Bitmap::default(),
            });
        })
    };
    assert_eq!(status(0, [0; 8], 0), Status::TOOSMALL);
    assert_eq!(status(0, [0; 8], 30), Status::TOOSMALL);
    assert_eq!(status(0, [0; 8], u32::MAX), Status::OK);
    assert_eq!(status(1, [0; 8], 4096), Status::BAD_COOKIE);
    assert_eq!(status(0, [1; 8], 4096), Status::BAD_COOKIE);
    assert_eq!(status(u64::MAX, [0; 8], 4096), Status::OK);
}

/// A file that nothing can be said of is an entry with the reason, if the
/// client asked for that, and else the end of the listing.
#[test]
fn a_file_without_attributes_is_listed_with_the_reason() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let mut list = |failure, attributes: &[Attribute]| {
        files.failure.set(Some(failure));
        client.ask(
            |compound| {
                compound.put_root();
                compound.list(&Listing {
                    cookie: 0,
                    verifier: [0; 8],
                    names: 0,
                    most: 4096,
                    attributes: Bitmap::of(attributes),
                });
            },
            |mut answers| {
                answers.done(Operation::PUTROOTFH).unwrap();
                let status = answers.status();
                let mut entries = answers.list().map_err(|_| status)?;
                let mut errors = Vec::new();
                while let Some(entry) = entries.read().unwrap() {
                    errors.push(entry.attributes.error);
                }
                Ok(errors)
            },
        )
    };
    let both = [Attribute::RDATTR_ERROR, Attribute::SIZE];
    assert_eq!(list(Status::IO, &both), Ok(vec![5, 0, 0]));
    assert_eq!(list(Status::IO, &[Attribute::SIZE]), Err(Status::IO));
    // Gone in between.
    assert_eq!(list(Status::NOENT, &both), Ok(vec![0, 0]));
    assert_eq!(list(Status::DELAY, &both), Err(Status::DELAY));
}

fn mode(mode: u32) -> Changes {
    Changes {
        mode: Some(mode),
        ..Changes::default()
    }
}

/// Has a request work in the root, and hands on what is said of the last of
/// its operations, which is the first of `put`.
fn in_root<T>(
    client: &mut Client,
    put: impl FnOnce(&mut Compound),
    read: impl FnOnce(&mut Answers<'_>) -> nfs::answer::Answer<T>,
) -> Result<T, Failure> {
    client.ask(
        |compound| {
            compound.put_root();
            put(compound);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            read(&mut answers)
        },
    )
}

#[test]
fn files_are_made() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let mut make = |new, name: &[u8]| {
        in_root(
            &mut client,
            |compound| {
                compound.create(new, name, &mode(0o700));
                compound.handle();
            },
            |answers| {
                let (change, set) = answers.create()?;
                assert_eq!(change.after, change.before + 1);
                assert_eq!(set, Bitmap::of(&[Attribute::MODE]));
                answers.handle()
            },
        )
    };
    for (new, name, kind) in [
        (New::Directory, "made", Kind::Directory),
        (New::Link(b"a/b/c"), "symlink", Kind::Link),
        (New::Fifo, "pipe", Kind::Fifo),
    ] {
        let handle = make(new, name.as_bytes()).unwrap();
        let node = files.look_up(&ROOT, name.as_bytes()).unwrap();
        // It is the current file behind that.
        assert_eq!(handle, files.handle_of(node));
        let nodes = files.nodes.borrow();
        assert_eq!((nodes[node].kind, nodes[node].mode), (kind, 0o700));
    }
    let node = files.look_up(&ROOT, b"symlink").unwrap();
    assert_eq!(files.nodes.borrow()[node].data, b"a/b/c");
    let mut fails = |new, name: &[u8]| make(new, name).unwrap_err();
    assert_eq!(fails(New::Directory, b"made"), Status::EXIST.into());
    assert_eq!(fails(New::Directory, b".."), Status::BADNAME.into());
    assert_eq!(fails(New::Directory, b""), Status::INVAL.into());
    assert_eq!(fails(New::Link(b""), b"new"), Status::INVAL.into());
    assert_eq!(fails(New::Link(b"a\0b"), b"new"), Status::INVAL.into());
    let long = [b'a'; TARGET_MAX + 1];
    assert_eq!(fails(New::Link(&long), b"new"), Status::NAMETOOLONG.into());
    assert!(make(New::Link(&long[1..]), b"new").is_ok());
    // A regular file is made by an OPEN, and there is no kind 100.
    for kind in [1, 8, 100] {
        let status = client.status_of(2, |writer| {
            writer.u32(Operation::PUTROOTFH.0);
            writer.u32(Operation::CREATE.0);
            writer.u32(kind);
            writer.opaque(b"regular");
            Changes::default().write(writer);
        });
        assert_eq!(status, Status::BADTYPE);
    }
}

#[test]
fn names_are_given_and_taken_away() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let link = |client: &mut Client, from: &[u8], to: &[u8]| {
        in_root(
            client,
            |compound| {
                compound.look_up(from);
                compound.save();
                compound.put_root();
                compound.link(to);
            },
            |answers| {
                answers.done(Operation::LOOKUP)?;
                answers.done(Operation::SAVEFH)?;
                answers.done(Operation::PUTROOTFH)?;
                answers.link()
            },
        )
    };
    let change = link(&mut client, b"fifo", b"second").unwrap();
    assert_eq!(change.after, change.before + 1);
    let node = files.look_up(&ROOT, b"fifo").unwrap();
    assert_eq!(files.look_up(&ROOT, b"second"), Ok(node));
    let again = link(&mut client, b"fifo", b"second");
    assert_eq!(again, Err(Status::EXIST.into()));
    let of_directory = link(&mut client, b"directory", b"other");
    assert_eq!(of_directory, Err(Status::ISDIR.into()));
    let remove = |client: &mut Client, name: &[u8]| {
        in_root(
            client,
            |compound| compound.remove(name),
            |answers| answers.remove(),
        )
    };
    let change = remove(&mut client, b"fifo").unwrap();
    assert_eq!(change.after, change.before + 1);
    assert_eq!(remove(&mut client, b"fifo"), Err(Status::NOENT.into()));
    assert_eq!(files.look_up(&ROOT, b"second"), Ok(node));
    let full = remove(&mut client, b"directory");
    assert_eq!(full, Err(Status::NOTEMPTY.into()));
    // Nothing was saved, and there is nothing in a file.
    let status = client.status(|compound| {
        compound.put_root();
        compound.link(b"new");
    });
    assert_eq!(status, Status::NOFILEHANDLE);
    let status = client.status(|compound| {
        compound.put_root();
        compound.look_up(b"second");
        compound.remove(b"name");
    });
    assert_eq!(status, Status::NOTDIR);
}

#[test]
fn files_are_renamed() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let mut rename = |from: &[u8], to: &[u8]| {
        in_root(
            &mut client,
            |compound| {
                compound.look_up(b"directory");
                compound.save();
                compound.put_root();
                compound.rename(from, to);
            },
            |answers| {
                answers.done(Operation::LOOKUP)?;
                answers.done(Operation::SAVEFH)?;
                answers.done(Operation::PUTROOTFH)?;
                answers.rename()
            },
        )
    };
    let directory = files.look_up(&ROOT, b"directory").unwrap();
    let file = files.look_up(&directory, b"file").unwrap();
    // The change of the old directory comes first.
    files.nodes.borrow_mut()[ROOT].change = 1000;
    let (from, to) = rename(b"file", b"fifo").unwrap();
    assert!(from.before < 1000 && from.after > from.before);
    assert!(to.before == 1000 && to.after > to.before);
    assert_eq!(files.look_up(&directory, b"file"), Err(Status::NOENT));
    assert_eq!(files.look_up(&ROOT, b"fifo"), Ok(file));
    assert_eq!(rename(b"file", b"new"), Err(Status::NOENT.into()));
    assert_eq!(rename(b"file", b"a/b"), Err(Status::BADNAME.into()));
    assert_eq!(rename(b".", b"new"), Err(Status::BADNAME.into()));
    let status = client.status(|compound| {
        compound.put_root();
        compound.rename(b"fifo", b"new");
    });
    assert_eq!(status, Status::NOFILEHANDLE);
}

#[test]
fn attributes_are_set() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let directory = files.look_up(&ROOT, b"directory").unwrap();
    let file = files.look_up(&directory, b"file").unwrap();
    let set = |client: &mut Client, node, state, changes: &Changes| {
        client.ask(
            |compound| {
                compound.put(&files.handle_of(node));
                compound.set_attributes(state, changes);
            },
            |mut answers| {
                answers.done(Operation::PUTFH).unwrap();
                answers.set_attributes()
            },
        )
    };
    let changes = Changes {
        size: Some(4),
        owner: Some(5),
        ..mode(0o640)
    };
    let none = StateId::ANONYMOUS;
    assert_eq!(set(&mut client, file, none, &changes), Ok(changes.bitmap()));
    {
        let nodes = files.nodes.borrow();
        let node = &nodes[file];
        assert_eq!((node.mode, node.owner), (0o640, 5));
        assert_eq!(node.data, b"some");
    }
    let size = |size| Changes {
        size: Some(size),
        ..Changes::default()
    };
    let mut fails =
        |node, state, changes: &Changes| set(&mut client, node, state, changes).unwrap_err();
    assert_eq!(fails(directory, none, &size(0)), Status::ISDIR.into());
    let pipe = files.look_up(&ROOT, b"fifo").unwrap();
    assert_eq!(fails(pipe, none, &size(0)), Status::WRONG_TYPE.into());
    assert_eq!(fails(file, none, &size(1 << 63)), Status::FBIG.into());
    let unknown = StateId {
        sequence: 1,
        other: [7; 12],
    };
    assert_eq!(fails(file, unknown, &size(0)), Status::STALE_STATEID.into());
    let umask = Changes {
        mode_and_umask: Some((0o666, 0o22)),
        ..Changes::default()
    };
    assert_eq!(fails(file, none, &umask), Status::INVAL.into());
    // The state is about the size alone.
    let owner = mode(0o600);
    assert_eq!(set(&mut client, file, unknown, &owner), Ok(owner.bitmap()));
    // One that is open to read does not have its size set by that, and one that
    // others may not write to is left as it is.
    let mut open = opening(b"owner", Claim::Name(b"file"));
    let state = open_in_directory(&mut client, &open, 0);
    let result = set(&mut client, file, state, &size(0));
    assert_eq!(result, Err(Status::OPENMODE.into()));
    open.owner = b"other";
    open_in_directory(&mut client, &open, 2);
    let result = set(&mut client, file, none, &size(0));
    assert_eq!(result, Err(Status::LOCKED.into()));
}

/// Opens a file of the directory of [`tree`], and denies others this.
fn open_in_directory(client: &mut Client, open: &Open<'_>, deny: u32) -> StateId {
    let Claim::Name(name) = open.claim else {
        panic!("not by its name");
    };
    client.slots[0] += 1;
    let (session, sequence) = (client.session, client.slots[0]);
    let bytes = by_hand(client.minor, 4, |writer| {
        writer.u32(Operation::SEQUENCE.0);
        writer.fixed(&session);
        [sequence, 0, 0, 0]
            .iter()
            .for_each(|&word| writer.u32(word));
        writer.u32(Operation::PUTROOTFH.0);
        writer.u32(Operation::LOOKUP.0);
        writer.opaque(b"directory");
        writer.u32(Operation::OPEN.0);
        [0, open.access, deny, 0, 0]
            .iter()
            .for_each(|&word| writer.u32(word));
        writer.opaque(open.owner);
        writer.u32(0);
        writer.u32(0);
        writer.opaque(name);
    });
    let reply = answer(client.files, &client.peer, client.on, &bytes).expect("an answer");
    results(&reply, |mut answers| {
        answers.sequence().unwrap();
        answers.done(Operation::PUTROOTFH).unwrap();
        answers.done(Operation::LOOKUP).unwrap();
        answers.open().unwrap().state
    })
}

/// A client that would not hear of a change does not get it.
#[test]
fn no_change_is_made_without_room_for_its_answer() {
    let files = tree();
    let mut client = Client::stranger(&files, "client", 1);
    client.introduce().unwrap();
    let small = Channel {
        most_reply: 600,
        most_kept: 512,
        most_operations: 100,
        ..CHANNEL
    };
    client.create_session(&small).unwrap();
    let status = client.status(|compound| compound.reclaim_complete());
    assert_eq!(status, Status::OK);
    // How often a file is made and moved, with ever less room.
    let mut statuses = Vec::new();
    for count in 0..60 {
        let name = format!("{count}");
        let status = client.status(|compound| {
            compound.put_root();
            (0..count).for_each(|_| compound.access(1));
            compound.create(New::Directory, name.as_bytes(), &Changes::default());
        });
        let is_there = files.look_up(&ROOT, name.as_bytes()).is_ok();
        assert_eq!(is_there, status == Status::OK, "{count}: {status:?}");
        statuses.push(status);
    }
    assert!(statuses.contains(&Status::OK));
    assert!(statuses.contains(&Status::REP_TOO_BIG_TO_CACHE));
}

fn making<'a>(owner: &'a [u8], name: &'a [u8], making: Making<'a>) -> Open<'a> {
    Open {
        access: 3,
        making: Some(making),
        ..opening(owner, Claim::Name(name))
    }
}

/// Opens a file of the root.
fn open_in_root(client: &mut Client, open: &Open<'_>) -> Result<Opened, Failure> {
    in_root(
        client,
        |compound| compound.open(open),
        |answers| answers.open(),
    )
}

/// Writes to a file by a request that is written by hand, as the client leaves
/// it to others to put the bytes in.
fn write(
    client: &mut Client,
    handle: &Handle,
    state: StateId,
    offset: u64,
    bytes: &[u8],
) -> Result<Stored, Failure> {
    client.slots[0] += 1;
    let (session, sequence) = (client.session, client.slots[0]);
    let record = by_hand(client.minor, 3, |writer| {
        writer.u32(Operation::SEQUENCE.0);
        writer.fixed(&session);
        [sequence, 0, 0, 0]
            .iter()
            .for_each(|&word| writer.u32(word));
        writer.u32(Operation::PUTFH.0);
        handle.write(writer);
        writer.u32(Operation::WRITE.0);
        state.write(writer);
        writer.u64(offset);
        writer.u32(1);
        writer.opaque(bytes);
    });
    let reply = answer(client.files, &client.peer, client.on, &record).expect("an answer");
    results(&reply, |mut answers| {
        answers.sequence().unwrap();
        answers.done(Operation::PUTFH).unwrap();
        answers.written(bytes.len() as u32)
    })
}

#[test]
fn a_file_is_made_by_opening_it() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let private = mode(0o600);
    let empty = Changes {
        size: Some(0),
        ..private
    };
    let make = |client: &mut Client, how| {
        let open = making(b"owner", b"new", how);
        let opened = open_in_root(client, &open)?;
        let made = opened.directory.after != opened.directory.before;
        Ok::<_, Failure>((opened.state, opened.set, made))
    };
    let (state, set, made) = make(&mut client, Making::IfMissing(&private)).unwrap();
    assert_eq!((set, made), (private.bitmap(), true));
    let file = files.look_up(&ROOT, b"new").unwrap();
    assert_eq!(files.nodes.borrow()[file].mode, 0o600);
    files.nodes.borrow_mut()[file].data = b"bytes".into();
    // One that is there gets nothing but no size.
    let other = mode(0o666);
    let again = make(&mut client, Making::IfMissing(&other)).unwrap();
    assert_eq!(again, (state.next(), Bitmap::default(), false));
    assert_eq!(files.nodes.borrow()[file].mode, 0o600);
    assert_eq!(files.nodes.borrow()[file].data, b"bytes");
    let (_, set, made) = make(&mut client, Making::IfMissing(&empty)).unwrap();
    assert_eq!((set, made), (Bitmap::of(&[Attribute::SIZE]), false));
    assert_eq!(files.nodes.borrow()[file].data, b"");
    let new = make(&mut client, Making::New(&private));
    assert_eq!(new, Err(Status::EXIST.into()));
    // Two files are never made in the place of one that is not there by name.
    let mut here = making(b"owner", b"", Making::New(&private));
    here.claim = Claim::Current;
    let here = open_in_root(&mut client, &here).unwrap_err();
    assert_eq!(here, Status::INVAL.into());
    let link = making(b"owner", b"link", Making::IfMissing(&private));
    assert_eq!(
        open_in_root(&mut client, &link).unwrap_err(),
        Status::SYMLINK.into()
    );
    // Once to read and once to write.
    assert_eq!(files.open_count(), 2);
}

/// The one who made a file and did not hear of it finds it again, and nobody
/// else takes it for theirs.
#[test]
fn a_file_is_made_for_one() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let changes = mode(0o600);
    let make = |client: &mut Client, verifier| {
        let open = making(b"owner", b"new", Making::Exclusive(verifier, &changes));
        open_in_root(client, &open).map(|opened| (opened.state, opened.set))
    };
    let verifier = [0xff, 2, 3, 4, 5, 6, 7, 8];
    let (state, set) = make(&mut client, verifier).unwrap();
    let times = Bitmap::of(&[Attribute::TIME_ACCESS, Attribute::TIME_MODIFY]);
    assert_eq!(set, times.with(Attribute::MODE));
    assert_eq!(make(&mut client, verifier), Ok((state.next(), times)));
    let exists = Err(Status::EXIST.into());
    assert_eq!(make(&mut client, [1, 2, 3, 4, 5, 6, 7, 8]), exists);
    // It has been written to since.
    let file = files.look_up(&ROOT, b"new").unwrap();
    files.nodes.borrow_mut()[file].data = b"bytes".into();
    assert_eq!(make(&mut client, verifier), exists);
    files.nodes.borrow_mut()[file].data.clear();
    files.nodes.borrow_mut()[file].times[1].seconds += 1;
    assert_eq!(make(&mut client, verifier), exists);
    let timed = Changes {
        accessed: Some(NewTime::Now),
        ..changes
    };
    let open = making(b"owner", b"other", Making::Exclusive(verifier, &timed));
    let result = open_in_root(&mut client, &open).unwrap_err();
    assert_eq!(result, Status::INVAL.into());
}

/// A file that others may not see emptied stays as it is, and the open that
/// asked for it is none.
#[test]
fn a_file_is_emptied_by_who_may() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let file = files.add(ROOT, "file", Kind::Regular, b"bytes");
    let empty = Changes {
        size: Some(0),
        ..Changes::default()
    };
    let mut open = making(b"owner", b"file", Making::IfMissing(&empty));
    open.access = 1;
    files.is_read_only.set(true);
    let result = open_in_root(&mut client, &open).unwrap_err();
    assert_eq!(result, Status::ACCESS.into());
    assert_eq!(files.open_count(), 0);
    open.access = 2;
    assert_eq!(files.nodes.borrow()[file].data, b"bytes");
    open_in_root(&mut client, &open).unwrap();
    assert_eq!(files.nodes.borrow()[file].data, b"");
}

#[test]
fn bytes_are_written() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let private = mode(0o600);
    let new = making(b"owner", b"new", Making::New(&private));
    let state = open_in_root(&mut client, &new).unwrap().state;
    let file = files.look_up(&ROOT, b"new").unwrap();
    let handle = files.handle_of(file);
    let stored = write(&mut client, &handle, state, 2, b"some bytes").unwrap();
    let wanted = Stored {
        count: 10,
        stable: Stable::Data,
        verifier: VERIFIER,
    };
    assert_eq!(stored, wanted);
    let none = StateId::ANONYMOUS;
    assert_eq!(write(&mut client, &handle, none, 0, b"").unwrap().count, 0);
    write(&mut client, &handle, none, 0, b"x").unwrap();
    assert_eq!(files.nodes.borrow()[file].data, b"x\0some bytes");
    let verifier = client.ask(
        |compound| {
            compound.put(&handle);
            compound.commit(0, 0);
        },
        |mut answers| {
            answers.done(Operation::PUTFH).unwrap();
            answers.commit()
        },
    );
    assert_eq!(verifier, Ok(VERIFIER));
    let mut fails = |handle: &Handle, state, offset, bytes: &[u8]| {
        write(&mut client, handle, state, offset, bytes).unwrap_err()
    };
    let last = i64::MAX as u64;
    assert_eq!(fails(&handle, state, last, b"x"), Status::FBIG.into());
    assert_eq!(fails(&handle, state, u64::MAX, b"x"), Status::FBIG.into());
    let long = vec![0; limits().data as usize + 1];
    assert_eq!(fails(&handle, state, 0, &long), Status::INVAL.into());
    let root = files.handle_of(ROOT);
    assert_eq!(fails(&root, none, 0, b"x"), Status::ISDIR.into());
    // One that reads.
    let reads = opening(b"other", Claim::Name(b"new"));
    let reads = open_in_root(&mut client, &reads).unwrap().state;
    let result = write(&mut client, &handle, reads, 0, b"x").unwrap_err();
    assert_eq!(result, Status::OPENMODE.into());
    let status = client.status(|compound| {
        compound.put(&handle);
        compound.commit(u64::MAX, 1);
    });
    assert_eq!(status, Status::INVAL);
}

/// With less access the state is the next one, which operations behind that
/// may mean.
#[test]
fn an_open_may_do_less() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let private = mode(0o600);
    let mut open = making(b"owner", b"new", Making::IfMissing(&private));
    open.access = 1;
    open_in_root(&mut client, &open).unwrap();
    open.access = 2;
    let state = open_in_root(&mut client, &open).unwrap().state;
    let handle = files.handle_of(files.look_up(&ROOT, b"new").unwrap());
    assert_eq!(files.open_count(), 2);
    let mut reduce = |access| {
        client.ask(
            |compound| {
                compound.put(&handle);
                compound.downgrade(state, access);
                compound.read(StateId::CURRENT, 0, 1);
            },
            |mut answers| {
                answers.done(Operation::PUTFH)?;
                let state = answers.downgrade()?;
                answers.data(1).map(|_| state)
            },
        )
    };
    for access in [0, 4, 7] {
        assert_eq!(reduce(access), Err(Status::INVAL.into()), "{access}");
    }
    assert_eq!(reduce(1), Ok(state.next()));
    assert_eq!(files.open_count(), 1);
    assert_eq!(reduce(1), Err(Status::OLD_STATEID.into()));
}

#[test]
fn only_regular_files_are_opened() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let mut status = |name: &[u8]| {
        client.status(|compound| {
            compound.put_root();
            compound.open(&opening(b"owner", Claim::Name(name)));
        })
    };
    assert_eq!(status(b"directory"), Status::ISDIR);
    assert_eq!(status(b"link"), Status::SYMLINK);
    assert_eq!(status(b"fifo"), Status::WRONG_TYPE);
    assert_eq!(status(b"nothing"), Status::NOENT);
    let mut claim = |claim| {
        client.status(|compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.look_up(b"file");
            compound.open(&opening(b"owner", claim));
        })
    };
    assert_eq!(claim(Claim::Current), Status::OK);
    assert_eq!(claim(Claim::Previous(None)), Status::NO_GRACE);
    let state = StateId::default();
    assert_eq!(claim(Claim::Delegation(state)), Status::BAD_STATEID);
}

/// A client says first that it takes nothing back.
#[test]
fn files_are_opened_after_the_reclaim() {
    let files = tree();
    let mut client = Client::stranger(&files, "client", 1);
    client.introduce().unwrap();
    client.create_session(&CHANNEL).unwrap();
    let mut open = || {
        client.status(|compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.open(&opening(b"owner", Claim::Name(b"file")));
        })
    };
    assert_eq!(open(), Status::GRACE);
    let status = client.status(|compound| compound.reclaim_complete());
    assert_eq!(status, Status::OK);
    let mut open = || {
        client.status(|compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.open(&opening(b"owner", Claim::Name(b"file")));
        })
    };
    assert_eq!(open(), Status::OK);
    let status = client.status(|compound| compound.reclaim_complete());
    assert_eq!(status, Status::COMPLETE_ALREADY);
}

/// The comparisons: one goes on if all are the same, the other if not.
#[test]
fn attributes_are_compared() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let mut compare = |operation: Operation, words: &[u32], values: &[u8]| {
        client.status_of(2, |writer| {
            writer.u32(Operation::PUTROOTFH.0);
            writer.u32(operation.0);
            writer.length(words.len());
            words.iter().for_each(|&word| writer.u32(word));
            writer.opaque(values);
        })
    };
    let change = [1 << Attribute::CHANGE.0];
    let known = files.nodes.borrow()[ROOT].change;
    let [same, other] = [known, known + 1].map(u64::to_be_bytes);
    assert_eq!(compare(Operation::VERIFY, &change, &same), Status::OK);
    assert_eq!(
        compare(Operation::VERIFY, &change, &other),
        Status::NOT_SAME
    );
    assert_eq!(
        compare(Operation::VERIFY, &change, &same[..4]),
        Status::NOT_SAME
    );
    assert_eq!(compare(Operation::NVERIFY, &change, &same), Status::SAME);
    assert_eq!(compare(Operation::NVERIFY, &change, &other), Status::OK);
    let error = [1 << Attribute::RDATTR_ERROR.0];
    assert_eq!(compare(Operation::VERIFY, &error, &[]), Status::INVAL);
    let acl = [1 << Attribute::ACL.0];
    assert_eq!(compare(Operation::VERIFY, &acl, &[]), Status::ATTRNOTSUPP);
    let unknown = [0, 0, 0, 1];
    assert_eq!(
        compare(Operation::VERIFY, &unknown, &[]),
        Status::ATTRNOTSUPP
    );
}

#[test]
fn the_kinds_of_credentials_are_told() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    client.slots[0] += 1;
    let (session, sequence) = (client.session, client.slots[0]);
    let ask = |sequence, count, put: &dyn Fn(&mut Writer)| {
        let bytes = by_hand(2, count, |writer| {
            writer.u32(Operation::SEQUENCE.0);
            writer.fixed(&session);
            [sequence, 0, 0, 0]
                .iter()
                .for_each(|&word| writer.u32(word));
            writer.u32(Operation::PUTROOTFH.0);
            put(writer);
        });
        answer(&files, &client.peer, client.on, &bytes).unwrap()
    };
    let reply = ask(sequence, 3, &|writer| {
        writer.u32(Operation::SECINFO.0);
        writer.opaque(b"directory");
    });
    // One flavor, which is AUTH_SYS.
    assert_eq!(reply[reply.len() - 8..], [0, 0, 0, 1, 0, 0, 0, 1]);
    // There is no current file after it.
    let reply = ask(sequence + 1, 4, &|writer| {
        writer.u32(Operation::SECINFO_NO_NAME.0);
        writer.u32(0);
        writer.u32(Operation::GETFH.0);
    });
    results(&reply, |answers| {
        assert_eq!(answers.status(), Status::NOFILEHANDLE)
    });
    let reply = ask(sequence + 2, 3, &|writer| {
        writer.u32(Operation::SECINFO_NO_NAME.0);
        writer.u32(1);
    });
    results(&reply, |answers| {
        assert_eq!(answers.status(), Status::NOENT)
    });
}

/// Whoever has none finds out which one it takes, and gets no further.
#[test]
fn files_take_some_credentials() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    client.peer.who = None;
    let mut status = |put: &dyn Fn(&mut Compound)| client.status(put);
    let handle = files.handle_of(ROOT);
    assert_eq!(status(&|compound| compound.put_root()), Status::OK);
    let attributes = |compound: &mut Compound| compound.attributes(Attributes::ALL);
    assert_eq!(
        status(&|compound| {
            compound.put_root();
            attributes(compound);
        }),
        Status::WRONGSEC
    );
    assert_eq!(
        status(&|compound| {
            compound.put(&handle);
            compound.handle();
        }),
        Status::WRONGSEC
    );
    assert_eq!(
        status(&|compound| {
            compound.put(&handle);
            compound.look_up(b"directory");
            compound.handle();
        }),
        Status::WRONGSEC
    );
    let open = opening(b"owner", Claim::Name(b"link"));
    assert_eq!(
        status(&|compound| {
            compound.put(&handle);
            compound.open(&open);
        }),
        Status::WRONGSEC
    );
}

/// What a request may look like as a whole.
#[test]
fn requests_have_an_order() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let ask = |minor, count, put: &dyn Fn(&mut Writer)| {
        let bytes = by_hand(minor, count, put);
        let reply = answer(&files, &client.peer, client.on, &bytes).unwrap();
        results(&reply, |answers| answers.status())
    };
    let root = |writer: &mut Writer| writer.u32(Operation::PUTROOTFH.0);
    assert_eq!(ask(0, 1, &root), Status::MINOR_VERS_MISMATCH);
    assert_eq!(ask(3, 1, &root), Status::MINOR_VERS_MISMATCH);
    assert_eq!(ask(2, 0, &|_| {}), Status::OK);
    assert_eq!(ask(2, 1, &root), Status::OP_NOT_IN_SESSION);
    assert_eq!(ask(2, 1, &|writer| writer.u32(2)), Status::OP_ILLEGAL);
    assert_eq!(ask(2, 1, &|writer| writer.u32(76)), Status::OP_ILLEGAL);
    // CLONE came with 4.2.
    assert_eq!(ask(1, 1, &|writer| writer.u32(71)), Status::OP_ILLEGAL);
    assert_eq!(
        ask(2, 1, &|writer| writer.u32(71)),
        Status::OP_NOT_IN_SESSION
    );
    assert_eq!(ask(2, 1, &|_| {}), Status::BADXDR);
    let leave = |writer: &mut Writer| {
        writer.u32(Operation::DESTROY_CLIENTID.0);
        writer.u64(5);
    };
    assert_eq!(ask(2, 1, &leave), Status::STALE_CLIENTID);
    assert_eq!(ask(2, 2, &leave), Status::NOT_ONLY_OP);
    assert_eq!(
        client.status_of(1, |writer| writer.u32(71)),
        Status::NOTSUPP
    );
    let sequence = client.status_of(1, |writer| {
        writer.u32(Operation::SEQUENCE.0);
        writer.raw(&[0; 32]);
    });
    assert_eq!(sequence, Status::SEQUENCE_POS);
    let status = client.status(|compound| compound.handle());
    assert_eq!(status, Status::NOFILEHANDLE);
    let status = client.status(|compound| compound.restore());
    assert_eq!(status, Status::NOFILEHANDLE);
}

/// What is not a request of this protocol gets the answer that RPC has for it.
#[test]
fn other_calls_are_refused() {
    let files = tree();
    let client = Client::stranger(&files, "client", 1);
    let ask = |target: Target, change: &dyn Fn(&mut Vec<u8>)| {
        let mut writer = Writer::new();
        rpc::call(&mut writer, 9, target, Credential::Sys(common::IDENTITY));
        let mut bytes = writer.finish().unwrap().bytes;
        change(&mut bytes);
        let reply = answer(&files, &client.peer, client.on, &bytes)?;
        let pieces = [buffer::Bytes::from_vec(reply)];
        let Ok(Message::Reply(reply)) = Message::read(Reader::new(&pieces)) else {
            panic!("not a reply");
        };
        Some(reply.outcome.map(|results| results.left()))
    };
    let target = Target {
        program: 100_003,
        version: 4,
        procedure: 0,
    };
    let same = |_: &mut Vec<u8>| {};
    assert_eq!(ask(target, &same), Some(Ok(0)));
    let version = Target {
        version: 3,
        ..target
    };
    let four = Refusal::ProgramMismatch { low: 4, high: 4 };
    assert_eq!(ask(version, &same), Some(Err(four)));
    let program = Target {
        program: 100_005,
        ..target
    };
    assert_eq!(ask(program, &same), Some(Err(Refusal::ProgramMissing)));
    let procedure = Target {
        procedure: 2,
        ..target
    };
    assert_eq!(ask(procedure, &same), Some(Err(Refusal::ProcedureMissing)));
    let compound = Target {
        procedure: 1,
        ..target
    };
    assert_eq!(ask(compound, &same), Some(Err(Refusal::GarbledArguments)));
    let word = |at: usize, value: u32| {
        move |bytes: &mut Vec<u8>| bytes[at * 4..][..4].copy_from_slice(&value.to_be_bytes())
    };
    let two = Refusal::RpcMismatch { low: 2, high: 2 };
    assert_eq!(ask(target, &word(2, 3)), Some(Err(two)));
    let credential = Some(Err(Refusal::Auth(1)));
    // Kerberos.
    assert_eq!(ask(target, &word(6, 6)), credential);
    assert_eq!(ask(target, &word(7, 401)), credential);
    // The name of the machine is longer than the credential.
    assert_eq!(ask(target, &word(9, 200)), credential);
    // The number of groups.
    assert_eq!(ask(target, &word(13, 17)), credential);
    let verifier = Some(Err(Refusal::Auth(3)));
    assert_eq!(ask(target, &word(14, 1)), verifier);
    assert_eq!(ask(target, &word(15, 500)), verifier);
    // Neither a call nor a reply, and one that is too short to be either.
    assert_eq!(ask(target, &word(1, 2)), None);
    assert_eq!(ask(target, &|bytes| bytes.truncate(7)), None);
}

/// Requests that are cut at any byte get an answer or end the connection, and
/// leave no slot taken.
#[test]
fn requests_may_end_anywhere() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let (state, handle) = open(&mut client, b"owner");
    type Put = Box<dyn Fn(&mut nfs::ops::Compound)>;
    let puts: Vec<Put> = vec![
        Box::new(|compound| {
            compound.put_root();
            compound.look_up(b"directory");
            compound.open(&opening(b"cut", Claim::Name(b"file")));
            compound.handle();
            compound.attributes(Attributes::ALL);
        }),
        Box::new(move |compound| {
            compound.put(&handle);
            compound.read(state, 0, 100);
            compound.test_states(&[state, StateId::CURRENT]);
        }),
        Box::new(|compound| {
            compound.put_root();
            compound.save();
            compound.access(63);
            compound.list(&Listing {
                cookie: 0,
                verifier: [0; 8],
                names: 100,
                most: 1000,
                attributes: Attributes::ALL,
            });
        }),
    ];
    let all = [Status::OK; 2];
    for put in puts {
        let len = body(&client.request(0, &put)).len();
        for end in 0..len {
            client.create_session(&CHANNEL).unwrap();
            let whole = body(&client.request(0, &put));
            let reply = answer(&files, &client.peer, client.on, &whole[..end]);
            assert_eq!(reply.is_none(), end < 24, "cut at {end}");
            // The slot is free: it takes the same request if it has not begun,
            // or else the next one.
            let again = answer(&files, &client.peer, client.on, &whole).unwrap();
            let next = body(&client.request(0, |compound| compound.put_root()));
            let next = answer(&files, &client.peer, client.on, &next).unwrap();
            let statuses = [again, next].map(|reply| results(&reply, |it| it.status()));
            let has_begun = [Status::SEQ_FALSE_RETRY, Status::OK];
            assert!(
                statuses == all || statuses == has_begun,
                "cut at {end}: {statuses:?}"
            );
        }
    }
}

/// The arguments of an operation, as words and opaque bytes.
enum Part {
    Words(&'static [u32]),
    Opaque(&'static [u8]),
}

/// An operation with all of its arguments says what it is, and with a byte less
/// that it is incomplete.
#[test]
fn operations_need_all_of_their_arguments() {
    use Part::{Opaque, Words};
    const STATE: Part = Words(&[0; 4]);
    const SIZES: Part = Words(&[0, 4096, 4096, 4096, 16, 8, 0]);
    let in_session: &[(Operation, &[Part])] = &[
        (Operation::ACCESS, &[Words(&[1])]),
        (Operation::CLOSE, &[Words(&[0]), STATE]),
        (
            Operation::CREATE,
            &[Words(&[2]), Opaque(b"name"), Words(&[2, 0, 2, 4, 0o755])],
        ),
        (
            Operation::CREATE,
            &[
                Words(&[5]),
                Opaque(b"target"),
                Opaque(b"name"),
                Words(&[0, 0]),
            ],
        ),
        (
            Operation::CREATE,
            &[Words(&[3, 1, 2]), Opaque(b"name"), Words(&[0, 0])],
        ),
        (Operation::GETATTR, &[Words(&[2, 1, 2])]),
        (Operation::LINK, &[Opaque(b"name")]),
        (Operation::REMOVE, &[Opaque(b"name")]),
        (Operation::RENAME, &[Opaque(b"name"), Opaque(b"other")]),
        (
            Operation::SETATTR,
            &[STATE, Words(&[2, 16, 1 << 22, 24, 0, 1, 1, 0, 5, 0])],
        ),
        (
            Operation::SETATTR,
            &[STATE, Words(&[2, 0, 16, 8]), Opaque(b"1000")],
        ),
        (Operation::LOOKUP, &[Opaque(b"name")]),
        (Operation::VERIFY, &[Words(&[1, 16]), Opaque(&[0; 8])]),
        (Operation::NVERIFY, &[Words(&[1, 16]), Opaque(&[0; 8])]),
        (
            Operation::OPEN,
            &[
                Words(&[0, 1, 0, 0, 0]),
                Opaque(b"owner"),
                Words(&[0, 0]),
                Opaque(b"name"),
            ],
        ),
        (
            Operation::OPEN,
            &[
                Words(&[0, 1, 0, 0, 0]),
                Opaque(b"owner"),
                Words(&[0, 2]),
                STATE,
                Opaque(b"name"),
            ],
        ),
        (Operation::COMMIT, &[Words(&[0, 0, 1])]),
        (
            Operation::LOCK,
            &[
                Words(&[2, 0, 0, 0, 0, 1, 1, 0]),
                STATE,
                Words(&[0, 0, 0]),
                Opaque(b"owner"),
            ],
        ),
        (
            Operation::LOCK,
            &[Words(&[1, 0, 0, 0, 0, 1, 0]), STATE, Words(&[0])],
        ),
        (
            Operation::LOCKT,
            &[Words(&[1, 0, 0, 0, 1, 0, 0]), Opaque(b"owner")],
        ),
        (
            Operation::LOCKU,
            &[Words(&[1, 0]), STATE, Words(&[0, 0, 0, 1])],
        ),
        (
            Operation::WRITE,
            &[STATE, Words(&[0, 0, 2]), Opaque(b"some bytes")],
        ),
        (Operation::OPEN_DOWNGRADE, &[STATE, Words(&[0, 1, 0])]),
        (
            Operation::OPEN,
            &[
                Words(&[0, 1, 0, 0, 0]),
                Opaque(b"owner"),
                Words(&[1, 1, 2, 0, 2, 4, 0o600, 0]),
                Opaque(b"name"),
            ],
        ),
        (
            Operation::OPEN,
            &[
                Words(&[0, 1, 0, 0, 0]),
                Opaque(b"owner"),
                Words(&[1, 3, 8, 9, 0, 0, 0]),
                Opaque(b"name"),
            ],
        ),
        (
            Operation::OPEN,
            &[
                Words(&[0, 1, 0, 0, 0]),
                Opaque(b"owner"),
                Words(&[1, 2, 8, 9, 0]),
                Opaque(b"name"),
            ],
        ),
        (Operation::PUTFH, &[Opaque(&[1; 9])]),
        (Operation::READ, &[STATE, Words(&[0, 0, 1])]),
        (Operation::READDIR, &[Words(&[0, 0, 0, 0, 1, 1, 1, 2])]),
        (Operation::SECINFO, &[Opaque(b"name")]),
        (Operation::SECINFO_NO_NAME, &[Words(&[1])]),
        (
            Operation::BACKCHANNEL_CTL,
            &[
                Words(&[1, 3, 0, 1, 5]),
                Opaque(b"host"),
                Words(&[0, 0, 1, 7, 6, 1]),
                Opaque(b"one"),
                Opaque(b"two"),
            ],
        ),
        (Operation::FREE_STATEID, &[STATE]),
        (Operation::TEST_STATEID, &[Words(&[2]), STATE, STATE]),
        (Operation::RECLAIM_COMPLETE, &[Words(&[0])]),
    ];
    let alone: &[(Operation, &[Part])] = &[
        (
            Operation::EXCHANGE_ID,
            &[
                Words(&[0, 1]),
                Opaque(b"me"),
                Words(&[0, 0]),
                Words(&[1]),
                Opaque(b"org"),
                Opaque(b"name"),
                Words(&[0, 0, 0]),
            ],
        ),
        (
            Operation::EXCHANGE_ID,
            &[Words(&[0, 1]), Opaque(b"me"), Words(&[0, 1, 1, 8, 1, 8, 0])],
        ),
        (
            Operation::EXCHANGE_ID,
            &[
                Words(&[0, 1]),
                Opaque(b"me"),
                Words(&[0, 2, 0, 0, 1]),
                Opaque(b"hash"),
                Words(&[1]),
                Opaque(b"cipher"),
                Words(&[1, 1, 0]),
            ],
        ),
        (
            Operation::CREATE_SESSION,
            &[Words(&[0, 9, 1, 0]), SIZES, SIZES, Words(&[7, 1, 0])],
        ),
        (Operation::DESTROY_SESSION, &[Words(&[1; 4])]),
        (Operation::DESTROY_CLIENTID, &[Words(&[0, 9])]),
        (
            Operation::BIND_CONN_TO_SESSION,
            &[Words(&[1, 1, 1, 1, 3, 0])],
        ),
    ];
    let write = |writer: &mut Writer, operation: Operation, parts: &[Part]| {
        writer.u32(operation.0);
        parts.iter().for_each(|part| match part {
            Words(words) => words.iter().for_each(|&word| writer.u32(word)),
            Opaque(bytes) => writer.opaque(bytes),
        });
    };
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let status = |client: &Client, bytes: &[u8]| {
        let reply = answer(&files, &client.peer, client.on, bytes).unwrap();
        results(&reply, |answers| answers.status())
    };
    for (operation, parts) in in_session {
        let mut end = 0;
        loop {
            client.slots[0] += 1;
            let (session, sequence) = (client.session, client.slots[0]);
            let mut start = 0;
            let whole = by_hand(2, 3, |writer| {
                writer.u32(Operation::SEQUENCE.0);
                writer.fixed(&session);
                [sequence, 0, 0, 0]
                    .iter()
                    .for_each(|&word| writer.u32(word));
                writer.u32(Operation::PUTROOTFH.0);
                start = writer.len();
                write(writer, *operation, parts);
            });
            let end_here = start + end;
            let found = status(&client, &whole[..end_here.min(whole.len())]);
            if end_here >= whole.len() {
                assert_ne!(found, Status::BADXDR, "{operation:?}");
                break;
            }
            assert_eq!(found, Status::BADXDR, "{operation:?} cut at {end}");
            end += 1;
        }
    }
    for (operation, parts) in alone {
        let whole = by_hand(2, 1, |writer| write(writer, *operation, parts));
        let start = by_hand(2, 1, |_| {}).len();
        for end in start..whole.len() {
            let found = status(&client, &whole[..end]);
            assert_eq!(found, Status::BADXDR, "{operation:?} cut at {end}");
        }
        assert_ne!(status(&client, &whole), Status::BADXDR, "{operation:?}");
    }
}

/// Requests with places changed at random never panic, and never make the
/// server keep more than it may.
#[test]
fn requests_may_be_anything() {
    let files = tree();
    let mut noise = Noise::new(11);
    let mut client = Client::new(&files, "client", 1);
    let (state, handle) = open(&mut client, b"owner");
    let changes = Changes {
        size: Some(9),
        owner: Some(1),
        ..mode(0o600)
    };
    let private = mode(0o600);
    let span = Span {
        range: WHOLE,
        is_write: false,
    };
    for round in 0..30_000 {
        let request = client.request(0, |compound| {
            compound.put(&handle);
            match round % 13 {
                9 => {
                    compound.put_root();
                    compound.open(&making(b"other", b"new", Making::IfMissing(&changes)));
                    compound.downgrade(StateId::CURRENT, 3);
                }
                10 => {
                    compound.put_root();
                    let how = Making::Exclusive([1; 8], &private);
                    compound.open(&making(b"other", b"made", how));
                    compound.commit(0, 9);
                }
                11 => {
                    compound.open(&opening(b"other", Claim::Current));
                    let (open, owner) = (StateId::CURRENT, &b"it"[..]);
                    compound.lock(span, Taking::Now, Locker::New { open, owner });
                    compound.unlock(WHOLE, StateId::CURRENT);
                }
                12 => compound.test_lock(WHOLE, true, b"it"),
                0 => compound.read(state, 0, 100),
                5 => compound.set_attributes(StateId::ANONYMOUS, &changes),
                6 => {
                    compound.put_root();
                    compound.create(New::Link(b"target"), b"new", &changes);
                }
                7 => {
                    compound.put_root();
                    compound.save();
                    compound.rename(b"new", b"other");
                }
                8 => {
                    compound.save();
                    compound.put_root();
                    compound.link(b"new");
                    compound.remove(b"new");
                }
                1 => compound.open(&opening(b"other", Claim::Current)),
                2 => compound.close(state),
                3 => compound.test_states(&[state; 3]),
                _ => compound.list(&Listing {
                    cookie: 0,
                    verifier: [0; 8],
                    names: 100,
                    most: 1000,
                    attributes: Attributes::ALL,
                }),
            }
        });
        let bytes = noise.damage(&body(&request));
        answer(&files, &client.peer, client.on, &bytes);
        let words = noise.bytes(400);
        answer(&files, &client.peer, client.on, &words);
        let bytes = by_hand(2, noise.below(4) as u32, |writer| {
            writer.u32(40 + noise.below(20) as u32);
            writer.raw(&noise.bytes(200));
        });
        answer(&files, &client.peer, client.on, &bytes);
        files.wait(noise.next() % SECOND);
        if round % 100 == 0 {
            client.restart();
        }
    }
    let state = files.state.borrow();
    assert!(state.used() <= state.limits().memory);
}

/// No answer is longer than the client can take. What does not fit is said by
/// a status, and what was there before it stays.
#[test]
fn answers_are_no_longer_than_they_may_be() {
    let files = Files::new(Limits::of(1 << 30));
    files.add(ROOT, "file", Kind::Regular, &[7; 100_000]);
    let mut client = Client::new(&files, "client", 1);
    let small = Channel {
        most_reply: 2000,
        most_kept: 600,
        ..CHANNEL
    };
    client.create_session(&small).unwrap();
    for times in 1..12 {
        let request = client.request(0, |compound| {
            compound.put_root();
            compound.look_up(b"file");
            (0..times).for_each(|_| compound.read(StateId::ANONYMOUS, 0, 700));
        });
        let reply = client.send(&request);
        assert!(reply.len() <= 2000, "{} bytes", reply.len());
        results(&reply, |mut answers| {
            answers.sequence().unwrap();
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            let first = answers.data(700).unwrap();
            assert_eq!(first.bytes.len(), 700);
        });
    }
    // A read gets as much as there is room for.
    let len = client.ask(
        |compound| {
            compound.put_root();
            compound.look_up(b"file");
            compound.read(StateId::ANONYMOUS, 0, 100_000);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            answers.data(100_000).unwrap().bytes.len()
        },
    );
    assert!((1700..2000).contains(&len), "{len}");
    let request = client.request(0, |compound| (0..16).for_each(|_| compound.put_root()));
    let reply = client.send(&request);
    results(&reply, |answers| {
        assert_eq!(answers.status(), Status::TOO_MANY_OPS)
    });
    client.slots[0] -= 1;
    let status = client.status(|compound| {
        compound.put_root();
        (0..12).for_each(|_| compound.attributes(Attributes::ALL));
    });
    assert_eq!(status, Status::REP_TOO_BIG);
    let status = client.status(|compound| {
        compound.put_root();
        (0..5).for_each(|_| compound.attributes(Attributes::ALL));
        // Has the client ask for the answer to be kept.
        compound.free_state(StateId::default());
    });
    assert_eq!(status, Status::REP_TOO_BIG_TO_CACHE);
}

/// Two connections of one session.
#[test]
fn a_connection_ends_and_the_session_goes_on() {
    let files = tree();
    let mut client = Client::new(&files, "client", 1);
    let first = client.on;
    let calls_back = || {
        let state = files.state.borrow();
        let (_, connections) = state.callback(&client.session).unwrap();
        connections.collect::<Vec<_>>()
    };
    assert_eq!(calls_back(), [first]);
    files.state.borrow_mut().disconnected(first);
    assert_eq!(calls_back(), []);
    client.on = connection();
    let status = client.status(|compound| compound.put_root());
    assert_eq!(status, Status::OK);
}

/// Only what belongs to a session keeps a connection from being a stranger's.
#[test]
fn a_connection_is_known_by_its_requests() {
    let files = tree();
    let mut client = Client::stranger(&files, "client", 1);
    let has_session = |client: &Client, request: &Request| {
        let pieces = [Bytes::copy_from(&body(request))];
        let Ok(Record::Call(call)) = call::read(Reader::new(&pieces)) else {
            panic!("not a call");
        };
        serve(&files, &client.peer, client.on, call).has_session
    };
    let mut compound = Compound::alone(Credential::Sys(IDENTITY), 2);
    compound.destroy_client(5);
    let mut stranger = compound.finish().unwrap();
    stranger.address(1, None);
    assert!(!has_session(&client, &stranger));
    client.introduce().unwrap();
    client.create_session(&CHANNEL).unwrap();
    assert!(!has_session(&client, &stranger));
    let mut request = client.request(0, |compound| compound.put_root());
    assert!(has_session(&client, &request));
    // The same once more, and one of a session that is not there.
    assert!(has_session(&client, &request));
    client.session[15] ^= 1;
    request = client.request(0, |compound| compound.put_root());
    assert!(!has_session(&client, &request));
}
