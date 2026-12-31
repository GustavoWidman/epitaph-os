//! UNIX sockets that go on: a connection with messages, a listener with one that
//! nobody has accepted, and one for datagrams that go to a closed one.

use alloc::{
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};

use abi::OpenFlags;
use handover::{
    parts::{
        Attribute, Descriptor, File, Holder, KeptOptions, Listening, Message, Messages, Nameless,
        Payload, Peer, Role, Sender, SocketKind, StampOptions, To, UnixAddress, UnixOptions,
        UnixSocket, Waiting, INITIAL,
    },
    Bytes, Record,
};
use vfs::{FdTable, FileOps, OpenFile};

use super::{machine, process::Order};
use crate::{
    eventfd::EventFd,
    fs::nameless,
    namespace::{NetNs, PidNs},
    pidfd::record::Targets,
    test::{check, TestResult},
    unix::{
        record::{Reached, Seen},
        Socket,
    },
};

/// The numbers of those that a file leads to.
const OPEN: [u32; 6] = [1, 2, 3, 5, 6, 8];

fn bytes(text: &[u8]) -> Bytes {
    Bytes(text.to_vec())
}

fn options() -> UnixOptions {
    UnixOptions {
        send_buffer: 5000,
        receive_buffer: 6000,
        passes: [true, false, true],
        kept: KeptOptions {
            on: 1 << 2,
            linger: [1, 30],
            priority: 6,
            device: 0,
        },
        stamps: StampOptions {
            legacy: Some(35),
            flags: 0x18,
            is_new: true,
            was_asked: false,
        },
        peek_offset: 3,
        tells_what_is_left: true,
        low_water: 2,
        receive_timeout: Some(5_000_000_001),
        send_timeout: None,
    }
}

fn sockets(first_inode: u64, sender: Sender) -> Vec<UnixSocket> {
    let socket = |number, kind, role| UnixSocket {
        number,
        file: Nameless {
            inode: first_inode + u64::from(number),
            user: 3,
            group: 4,
            mode: 0o700 + number,
        },
        attributes: Vec::new(),
        kind,
        address: UnixAddress::Unnamed,
        is_found: false,
        bound: None,
        role,
        is_unaccepted: false,
        is_closed: false,
        is_read_shut: false,
        is_write_shut: false,
        error: 0,
        peer: Some(Peer {
            sender: sender.clone(),
            groups: vec![number, 9],
        }),
        options: options(),
        waiting: 0,
        domain: 0,
        net: INITIAL,
    };
    let name = || UnixAddress::Abstract(bytes(b"\0of the kernel's test"));
    let attribute = |name: &[u8], value: &[u8]| Attribute {
        name: bytes(name),
        value: bytes(value),
    };
    vec![
        UnixSocket {
            attributes: vec![attribute(b"user.b", b"1"), attribute(b"user.a", b"")],
            address: UnixAddress::Path(bytes(b"/run/of its listener")),
            is_write_shut: true,
            error: 104,
            waiting: 8,
            ..socket(1, SocketKind::Stream, Role::Connected(2))
        },
        UnixSocket {
            is_read_shut: true,
            peer: None,
            ..socket(2, SocketKind::Stream, Role::Connected(1))
        },
        // In another network namespace than the last one, which has the same
        // name.
        UnixSocket {
            address: name(),
            is_found: true,
            net: 5,
            ..socket(
                3,
                SocketKind::Packets,
                Role::Listening(Listening {
                    backlog: 7,
                    pending: vec![4],
                }),
            )
        },
        UnixSocket {
            address: name(),
            is_unaccepted: true,
            ..socket(4, SocketKind::Packets, Role::Connected(5))
        },
        socket(5, SocketKind::Packets, Role::Connected(4)),
        UnixSocket {
            waiting: 3,
            ..socket(6, SocketKind::Datagram, Role::Connected(7))
        },
        UnixSocket {
            is_closed: true,
            is_read_shut: true,
            is_write_shut: true,
            ..socket(7, SocketKind::Datagram, Role::Unconnected)
        },
        UnixSocket {
            address: name(),
            is_found: true,
            ..socket(
                8,
                SocketKind::Packets,
                Role::Listening(Listening {
                    backlog: 1,
                    pending: Vec::new(),
                }),
            )
        },
    ]
}

/// The messages have these `files`, and come from `sender`.
fn messages(files: Vec<u32>, sender: Sender) -> Vec<Messages> {
    let message = |len| Message {
        len,
        taken: 0,
        is_peeked: false,
        files: Vec::new(),
        counts_for: 0,
        counts: 0,
        sender: None,
        from: UnixAddress::Unnamed,
        at: None,
        sent_by: 0,
    };
    vec![
        Messages {
            socket: 1,
            messages: vec![
                // Somebody has the files of its first bytes.
                Message {
                    taken: 2,
                    counts_for: 54321,
                    counts: 2,
                    ..message(5)
                },
                Message {
                    counts_for: 54321,
                    counts: files.len() as u32,
                    files,
                    sender: Some(sender),
                    ..message(3)
                },
            ],
        },
        Messages {
            socket: 6,
            messages: vec![
                Message {
                    is_peeked: true,
                    from: UnixAddress::Abstract(bytes(b"")),
                    at: Some(1_790_000_000_123_456_789),
                    sent_by: 6,
                    ..message(3)
                },
                message(0),
            ],
        },
    ]
}

/// Gives the first table of `record` the sockets, which name the processes with
/// these serial numbers.
pub fn add(record: &mut Record, [peer, sender]: [u64; 2]) {
    let of = |process| Sender {
        process,
        user: 5,
        group: 6,
    };
    let last = record.files.last().map_or(0, |last| last.number);
    let descriptors = &mut record.descriptors[0].descriptors;
    for (socket, file) in OPEN.into_iter().zip(last + 1..) {
        record.files.push(File {
            number: file,
            flags: OpenFlags::O_RDWR.0,
            notice: None,
            to: To::Unix(socket),
        });
        descriptors.push(Descriptor {
            number: descriptors.last().map_or(0, |last| last.number + 1),
            is_closed_by_exec: false,
            file,
        });
    }
    // The end that has the message is among them.
    record.messages = messages(vec![last + 1, 1], of(sender));
    record.unix_sockets = sockets(record.machine.next_inode, of(peer));
    record.machine.next_inode += 9;
    let waiting = |socket, data: &[u8]| Waiting {
        holder: Holder::unix(socket),
        part: 0,
        data: Payload(data.to_vec()),
    };
    let own = [waiting(1, b"some and"), waiting(6, b"one")];
    record.waiting.extend(own);
    record.sort_waiting();
}

/// Closes the sockets in `files`. One of them has a message with itself in it,
/// so it would stay open for good, and with it the other file of that message
/// and the filesystem of that file.
pub fn close(files: &FdTable) {
    let mut next = 0;
    while let Some(fd) = files.next_open(next) {
        next = fd as usize + 1;
        let file = files.get(fd).ok();
        let socket = file.as_ref().and_then(|file| file.ops_as::<Socket>());
        if let (Some(file), Some(socket)) = (file, socket) {
            socket.release(&file);
        }
    }
}

/// Numbers the sockets of `record` in the order in which its files, which are in
/// theirs, and then the sockets lead to them.
pub fn put_in_order(record: &mut Record, files: &mut Order) {
    let mut sockets = Order::default();
    for file in &mut record.files {
        if let To::Unix(number) = &mut file.to {
            sockets.put(number);
        }
    }
    let mut left = core::mem::take(&mut record.unix_sockets);
    for place in 1.. {
        let next = left
            .iter()
            .position(|one| sockets.place_of(one.number) == place);
        let Some(next) = next else {
            break;
        };
        let mut socket = left.remove(next);
        sockets.put(&mut socket.number);
        match &mut socket.role {
            Role::Connected(peer) => sockets.put(peer),
            Role::Listening(Listening { pending, .. }) => {
                pending.iter_mut().for_each(|number| sockets.put(number));
            }
            Role::Unconnected | Role::Disconnected(_) => {}
        }
        record.unix_sockets.push(socket);
    }
    for some in &mut record.messages {
        sockets.put(&mut some.socket);
        for message in &mut some.messages {
            sockets.put(&mut message.sent_by);
            message.files.iter_mut().for_each(|file| files.put(file));
        }
    }
    record.messages.sort_by_key(|some| some.socket);
    let unix = Holder::unix(0).kind;
    let own = record.waiting.iter_mut().map(|part| &mut part.holder);
    own.filter(|holder| holder.kind == unix)
        .for_each(|holder| sockets.put(&mut holder.number));
}

/// Whoever goes to files, and to what they lead to, does so once for each, and
/// has none of them stay open.
pub fn sockets_are_gone_to_once() -> TestResult {
    const OTHERS: usize = 200;
    let nobody = Sender {
        process: 0,
        user: 0,
        group: 0,
    };
    let mut left = sockets(nameless::next(), nobody);
    left.truncate(2);
    left.iter_mut().for_each(|one| one.peer = None);
    let record = machine();
    let ends = left
        .iter()
        .map(|one| Socket::arrived(one, &record, None, NetNs::INITIAL));
    let ends = ends.collect::<Result<Vec<_>, _>>();
    let ends = ends.map_err(|_| "a socket cannot be made")?;
    let targets =
        Targets::of(&machine(), &[], |_| Ok(PidNs::INITIAL)).map_err(|_| "there is no process")?;
    let end = |number| Ok(ends[number as usize - 1].clone());
    for (one, left) in ends.iter().zip(&left) {
        let done = one.go_on_as(left, end, &targets);
        done.map_err(|_| "the ends are not connected")?;
    }
    let file = |ops| OpenFile::anonymous(ops, OpenFlags::O_RDWR);
    let mut files = Vec::new();
    for _ in 0..OTHERS {
        files.push(file(EventFd::new(0, false)));
    }
    files.push(file(ends[0].clone()));
    let files = files.into_iter().collect::<Result<Vec<_>, _>>();
    let files = files.map_err(|_| "a file does not open")?;
    let mut seen = Seen::default();
    let mut look = || {
        let mut found = [0; 2];
        for file in &files {
            let mut reached = Reached::default();
            let done = reached.add(file.clone(), &mut seen);
            done.map_err(|_| "there is no memory for what is seen")?;
            found[0] += reached.files.len();
            found[1] += reached.sockets.len();
        }
        Ok::<_, &str>(found)
    };
    check(look()? == [OTHERS + 1, 2], "not all are found")?;
    check(look()? == [0, 0], "one is found twice")?;
    let known: Vec<Weak<_>> = ends.iter().map(Arc::downgrade).collect();
    drop((files, ends));
    let is_open = known.iter().any(|end| end.strong_count() != 0);
    drop(seen);
    check(!is_open, "a socket stays open for whoever looked at it")
}
