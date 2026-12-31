//! A server of NFS for the samples, and what the checks say of others.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::{sample, tcp};
use crate::{parts::*, waiting::Writer, Bytes, Costs, Record};

/// What is wrong with it.
type Damage = fn(&mut Record);

const NET: u32 = INITIAL;
/// The places of the clients. Those between had others.
const FIRST: u32 = 1;
const SECOND: u32 = 4;
const HALF: &[u8] = b"half a request";

fn bytes(text: &[u8]) -> Bytes {
    Bytes(text.to_vec())
}

fn channel(slots: u32) -> NfsServerChannel {
    NfsServerChannel {
        most_request: 1 << 20,
        most_reply: 1 << 20,
        most_kept: 2048,
        most_operations: 16,
        slots,
    }
}

fn id(place: u32) -> [u8; 16] {
    let mut id = [7; 16];
    id[..4].copy_from_slice(&place.to_be_bytes());
    id
}

fn client(place: u32, name: &[u8]) -> NfsServerClient {
    NfsServerClient {
        id: 0xfeed << 32 | u64::from(place),
        name: bytes(name),
        verifier: [3; 8],
        address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1],
        user: Some([0, 100]),
        has_reclaimed: place == FIRST,
        may_be_listed: true,
        sequence: 5,
        answer: None,
    }
}

fn session(place: u32, client: u32) -> NfsServerSession {
    NfsServerSession {
        net: NET,
        id: id(place),
        client,
        fore: channel(2),
        program: 0x4000_0000,
        slots: vec![
            NfsServerSlot {
                sequence: 9,
                was_used: true,
                request: 0x1234_5678_9abc_def0,
                kept: Some(bytes(b"an answer")),
            },
            NfsServerSlot {
                sequence: 0,
                was_used: false,
                request: 0,
                kept: None,
            },
        ],
    }
}

fn open(place: u32, client: u32, owner: &[u8], files: [u32; 2], kinds: u32) -> NfsServerOpen {
    NfsServerOpen {
        place,
        client,
        serial: 10 + place,
        sequence: 2,
        owner: bytes(owner),
        handle: bytes(b"handle"),
        files,
        kinds,
    }
}

fn owner(place: u32, open: u32, number: u64) -> NfsServerLockOwner {
    NfsServerLockOwner {
        place,
        open,
        serial: 20 + place,
        sequence: 3,
        owner: bytes(b"owner"),
        number,
    }
}

fn lock(number: u64, first: u64, is_exclusive: bool) -> NfsServerLock {
    NfsServerLock {
        number,
        first,
        last: first + 9,
        is_exclusive,
    }
}

/// Bytes that no program has a lock on.
const LOCKED: u64 = 1000;

fn running() -> NfsRunningServer {
    NfsRunningServer {
        workers: 8,
        name: bytes(b"host"),
        secret: [11, 12],
        instance: 77,
        serial: 40,
        number: 6,
        verifier: [8; 8],
        grace: NfsServerGrace::Open(NfsServerGraceTime {
            left: 10_000_000_000,
            most: 200_000_000_000,
        }),
        list: Some(NfsClientList {
            inode: 4,
            version: 2,
            number: 15,
        }),
    }
}

/// Gives `record` a server with two clients that have one file open and locked
/// bytes of it, and a connection with a part of a request.
pub fn add(record: &mut Record) {
    let last = record.tcp_sockets.last().unwrap().number;
    let (listener, connected) = (last + 1, last + 2);
    let socket = |number, port, hold, life| {
        let like = record.tcp_sockets[1].clone();
        let local = like.local.clone().map(|local| Address { port, ..local });
        TcpSocket {
            number,
            local,
            hold: Some(hold),
            life,
            ..like
        }
    };
    let hold = PortShare::Own(PortHold {
        place: 1,
        rights: tcp::rights(),
    });
    let listens = TcpLife::Listens(TcpListener {
        backlog: 64,
        queue: vec![],
    });
    let sockets = [
        socket(listener, 2049, hold, listens),
        socket(
            connected,
            1000 + connected as u16,
            PortShare::Counted(tcp::rights()),
            TcpLife::Connected,
        ),
    ];
    record.tcp_sockets.extend(sockets);
    let mut connection = tcp::connection(connected);
    tcp::empty(&mut connection);
    record.tcp_connections.push(connection);

    let is_there = |file: &&File| matches!(&file.to, To::Node(node) if node.is_writer);
    let to = record.files.iter().find(is_there).unwrap().to.clone();
    let first = record.files.last().unwrap().number + 1;
    let files = [(first, 0o2), (first + 1, 0o0)].map(|(number, flags)| {
        let mut to = to.clone();
        if let To::Node(node) = &mut to {
            node.is_writer = false;
        }
        File {
            number,
            flags,
            notice: None,
            to,
        }
    });
    record.files.extend(files);

    record.nfs_servers.push(NfsServer {
        net: NET,
        has_version: true,
        minors: 6,
        lease: 90,
        grace: 90,
        // One that `rpc.nfsd` made, and one that the server did.
        listeners: vec![
            NfsServerListener { socket: 1, file: 8 },
            NfsServerListener {
                socket: listener,
                file: 0,
            },
        ],
        answered: 0b1101,
        counts: [1, 2, 3, 4, 5, 6, 7, 8, 9],
        operations: vec![0, 0, 0, 14, 15],
        running: Some(running()),
    });
    let opened = NfsServerOpened {
        id: id(0),
        sequence: 5,
        flags: 2,
        fore: channel(2),
        back: channel(16),
    };
    let first_client = NfsServerClient {
        answer: Some(NfsServerAnswer::Session(opened)),
        ..client(FIRST, b"first")
    };
    let second_client = NfsServerClient {
        user: None,
        answer: Some(NfsServerAnswer::Failed(10_008)),
        ..client(SECOND, b"second")
    };
    let name = |name, is_done| NfsServerName {
        name: bytes(name),
        is_done,
    };
    record.nfs_server_clients.extend([
        NfsServerClients {
            net: NET,
            clients: vec![first_client],
            before: vec![name(b"first", true), name(b"second", false)],
            leaving: vec![],
        },
        NfsServerClients {
            net: NET,
            clients: vec![second_client],
            before: vec![name(b"third", false)],
            leaving: vec![bytes(b"gone")],
        },
    ]);
    record
        .nfs_server_sessions
        .extend([session(0, FIRST), session(3, SECOND)]);
    record.nfs_server_opens.extend([
        NfsServerOpens {
            net: NET,
            // To read and write, asked for at once and one by one.
            opens: vec![
                open(0, FIRST, b"a", [first, first], 1 << 3),
                open(2, FIRST, b"b", [first + 1, first], 1 << 1 | 1 << 2),
            ],
            // One that came by both.
            owners: vec![owner(1, 0, 2), owner(2, 2, 2)],
            locks: vec![lock(2, LOCKED, true)],
            revoked: vec![NfsServerRevoked {
                client: SECOND,
                place: 1 << 31 | 5,
                serial: 9,
            }],
        },
        NfsServerOpens {
            net: NET,
            opens: vec![open(7, SECOND, b"a", [first + 1, 0], 1 << 1)],
            owners: vec![owner(3, 7, 5)],
            locks: vec![lock(2, LOCKED + 20, false), lock(5, LOCKED + 25, false)],
            revoked: vec![],
        },
    ]);
    record.nfs_server_connections.push(NfsServerConnection {
        net: NET,
        socket: connected,
        sessions: vec![
            NfsServerBinding {
                session: 0,
                calls_back: true,
            },
            NfsServerBinding {
                session: 3,
                calls_back: false,
            },
        ],
        waiting: HALF.len() as u32,
    });
    let mut writer = Writer::new(&mut record.waiting, Holder::nfs_requests(connected));
    writer.add(HALF).unwrap();
    record.sort_waiting();
}

/// Takes all of that from `record` again, for who adds other files and sockets.
pub fn take_away(record: &mut Record) {
    let sockets: Vec<_> = record.sockets_of_nfs_servers().collect();
    let opens = record.nfs_server_opens.iter().flat_map(|own| &own.opens);
    let files: Vec<_> = opens.flat_map(|open| open.files).collect();
    record.files.retain(|file| !files.contains(&file.number));
    record
        .tcp_sockets
        .retain(|own| !sockets.contains(&own.number));
    record
        .tcp_connections
        .retain(|own| !sockets.contains(&own.socket));
    let of_server = sockets.iter().map(|&socket| Holder::nfs_requests(socket));
    let of_server: Vec<_> = of_server.collect();
    record
        .waiting
        .retain(|part| !of_server.contains(&part.holder));
    clear(record);
}

/// Has nothing in `record` say that there is a server.
pub fn clear(record: &mut Record) {
    record.nfs_servers.clear();
    record.nfs_server_clients.clear();
    record.nfs_server_sessions.clear();
    record.nfs_server_opens.clear();
    record.nfs_server_connections.clear();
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

fn server(record: &mut Record) -> &mut NfsRunningServer {
    record.nfs_servers[0].running.as_mut().unwrap()
}

/// How a server is to be stays without one.
#[test]
fn a_server_may_be_set_up_and_not_run() {
    assert_eq!(after(|_| ()), "fits");
    let alone = after(|record| {
        let mut own = record.nfs_servers[0].clone();
        take_away(record);
        own.listeners.clear();
        own.running = None;
        record.nfs_servers.push(own);
    });
    assert_eq!(alone, "fits");
    look(
        "NFS server",
        &[
            ("numbers out of order", |record| {
                record.nfs_servers.push(record.nfs_servers[0].clone());
            }),
            ("no such network namespace", |record| {
                record.nfs_servers[0].net = 5;
            }),
            ("no such socket", |record| {
                record.nfs_servers[0].listeners[1].socket = 99;
            }),
            ("no such file", |record| {
                record.nfs_servers[0].listeners[0].file = 999;
            }),
            ("a file of another socket", |record| {
                record.nfs_servers[0].listeners[0].file = 7;
            }),
            ("a question that nobody asks", |record| {
                record.nfs_servers[0].answered = 16;
            }),
            ("a server that nobody works for", |record| {
                server(record).workers = 0;
            }),
        ],
    );
    // Its socket is that of nobody then.
    let lost = after(|record| {
        record.nfs_servers[0].listeners.pop();
    });
    assert_eq!(lost, "file: not one file for each socket");
}

fn clients(record: &mut Record) -> &mut NfsServerClients {
    &mut record.nfs_server_clients[1]
}

#[test]
fn a_client_has_a_place_and_a_name() {
    look(
        "clients of an NFS server",
        &[
            ("no such server", |record| {
                record.nfs_servers[0].running = None;
            }),
            ("no such server", |record| clients(record).net = 5),
            ("clients out of order", |record| {
                record.nfs_server_clients.swap(0, 1);
            }),
            ("clients out of order", |record| {
                clients(record).clients[0].id = u64::from(FIRST);
            }),
            ("no such place", |record| {
                clients(record).clients[0].id = 1 << 31;
            }),
            ("two clients with one name", |record| {
                clients(record).clients[0].name = bytes(b"first");
            }),
            ("no such name", |record| {
                clients(record).clients[0].name = bytes(&[b'a'; 1025]);
            }),
            ("no such name", |record| {
                clients(record).leaving[0] = bytes(&[b'a'; 1025]);
            }),
            ("names out of order", |record| {
                clients(record).before[0].name = bytes(b"second");
            }),
            ("names out of order", |record| {
                clients(record).before[0].name = bytes(&[b'z'; 1025]);
            }),
            ("one that may take nothing back", |record| {
                server(record).grace = NfsServerGrace::Ending;
            }),
        ],
    );
}

#[test]
fn a_session_is_that_of_a_client() {
    look(
        "session at an NFS server",
        &[
            ("places out of order", |record| {
                record.nfs_server_sessions.swap(0, 1);
            }),
            ("places out of order", |record| {
                record.nfs_server_sessions[1].id = id(0);
            }),
            ("no such place", |record| {
                record.nfs_server_sessions[1].id = id(1 << 31);
            }),
            ("no such client", |record| {
                record.nfs_server_sessions[1].client = 2;
            }),
            ("no such client", |record| {
                record.nfs_server_sessions[1].net = 5;
            }),
            ("no such slots", |record| {
                record.nfs_server_sessions[1].slots.pop();
            }),
            ("no such slots", |record| {
                let own = &mut record.nfs_server_sessions[1];
                own.slots.clear();
                own.fore.slots = 0;
            }),
        ],
    );
}

fn opens(record: &mut Record) -> &mut NfsServerOpens {
    &mut record.nfs_server_opens[0]
}

#[test]
fn an_open_has_its_files() {
    look(
        "opens at an NFS server",
        &[
            ("places out of order", |record| {
                record.nfs_server_opens.swap(0, 1);
            }),
            ("places out of order", |record| {
                opens(record).opens[1].place = 0
            }),
            ("no such place", |record| {
                record.nfs_server_opens[1].opens[0].place = 1 << 31;
            }),
            ("no such client", |record| opens(record).opens[1].client = 2),
            ("no such client", |record| {
                opens(record).revoked[0].client = 2;
            }),
            ("no such name", |record| {
                opens(record).opens[1].owner = bytes(&[b'a'; 1025]);
            }),
            ("no such handle", |record| {
                opens(record).opens[1].handle = bytes(b"");
            }),
            ("no such handle", |record| {
                opens(record).opens[1].handle = bytes(&[1; 129]);
            }),
            ("two opens of one owner", |record| {
                opens(record).opens[1].owner = bytes(b"a");
            }),
            ("no such kind of open", |record| {
                opens(record).opens[1].kinds = 0;
            }),
            ("no such kind of open", |record| {
                opens(record).opens[1].kinds |= 1 << 4;
            }),
            ("no such kind of open", |record| {
                opens(record).opens[1].kinds |= 1 << 16;
            }),
            ("no such file", |record| {
                opens(record).opens[1].files[0] = 0;
            }),
            ("a file for what it is not open for", |record| {
                opens(record).opens[1].kinds = 1 << 1;
            }),
            // One that is open to read alone, and a socket.
            ("a file that is open for something else", |record| {
                let files = &mut opens(record).opens[1].files;
                files[1] = files[0];
            }),
            ("a file that is open for something else", |record| {
                opens(record).opens[1].files[0] = 8;
            }),
        ],
    );
}

#[test]
fn an_owner_of_locks_has_one_number() {
    look(
        "opens at an NFS server",
        &[
            ("places out of order", |record| {
                opens(record).owners[1].place = 1;
            }),
            ("no such place", |record| {
                record.nfs_server_opens[1].owners[0].place = 1 << 31;
            }),
            ("no such open", |record| opens(record).owners[1].open = 1),
            ("no such name", |record| {
                opens(record).owners[1].owner = bytes(&[b'a'; 1025]);
            }),
            ("a number that is still free", |record| {
                server(record).number = 4;
            }),
            ("a number that is still free", |record| {
                opens(record).owners[1].number = 0;
            }),
            ("two numbers of one owner", |record| {
                opens(record).owners[1].number = 3;
            }),
            // It came by the same open twice.
            ("two numbers of one owner", |record| {
                opens(record).owners[1].open = 0;
            }),
            ("one number of two owners", |record| {
                opens(record).owners[1].owner = bytes(b"other");
            }),
            ("one number of two owners", |record| {
                record.nfs_server_opens[1].owners[0].number = 2;
            }),
            ("no such owner of locks", |record| {
                opens(record).locks[0].number = 1;
            }),
            ("places out of order", |record| {
                record.nfs_server_opens[1].locks.swap(0, 1);
            }),
            ("bytes out of order", |record| {
                opens(record).locks[0].last = LOCKED + 20;
            }),
            ("bytes out of order", |record| {
                opens(record).locks[0].last = LOCKED - 1;
            }),
            ("bytes out of order", |record| {
                record.nfs_server_opens[1].locks[1].last = 1 << 63;
            }),
        ],
    );
}

/// Those of clients and of programs are in the way of each other.
#[test]
fn locks_of_clients_exclude_others() {
    let wanted = "locks: two that exclude each other";
    let other = after(|record| record.nfs_server_opens[1].locks[1].is_exclusive = true);
    assert_eq!(other, wanted);
    let program = after(|record| {
        let file = opens(record).opens[0].files[0];
        record.locks.push(Locks {
            file,
            descriptors: 0,
            is_whole: false,
            locks: vec![Lock {
                first: LOCKED + 5,
                last: LOCKED + 5,
                is_exclusive: false,
                process: -1,
            }],
        });
    });
    assert_eq!(program, wanted);
}

#[test]
fn a_connection_belongs_to_sessions() {
    look(
        "connection of an NFS server",
        &[
            ("numbers out of order", |record| {
                // Bytes that two have would be noticed first.
                record.waiting.retain(|part| part.data.0 != HALF);
                record.nfs_server_connections[0].waiting = 0;
                let own = record.nfs_server_connections[0].clone();
                record.nfs_server_connections.push(own);
            }),
            ("no such server", |record| {
                record.nfs_server_connections[0].net = 5;
            }),
            ("no such session", |record| {
                record.nfs_server_connections[0].sessions[0].session = 1;
            }),
            ("sessions out of order", |record| {
                record.nfs_server_connections[0].sessions.swap(0, 1);
            }),
            ("sessions out of order", |record| {
                record.nfs_server_connections[0].sessions.clear();
            }),
        ],
    );
    let gone = after(|record| {
        let own = &mut record.nfs_server_connections[0];
        own.waiting = 0;
        own.socket = 99;
        let is_other = |part: &Waiting| part.data.0 != HALF;
        record.waiting.retain(is_other);
    });
    assert_eq!(gone, "connection of an NFS server: no such socket");
    let lost = after(|record| record.nfs_server_connections[0].waiting = 5);
    assert_eq!(lost, "waiting bytes: a part out of place");
    // A program has the socket as well, or nobody.
    let file = "file: not one file for each socket";
    let shared = after(|record| {
        let socket = record.nfs_server_connections[0].socket;
        record.files[6].to = To::TcpSocket(socket);
    });
    assert_eq!(shared, file);
    let nobodys = after(|record| {
        record.nfs_server_connections.clear();
        record.waiting.retain(|part| part.data.0 != HALF);
    });
    assert_eq!(nobodys, file);
}

/// The next kernel makes room for all of it before the last one ends.
#[test]
fn a_server_needs_memory() {
    let count = |change: fn(&mut Costs)| {
        let costs = Costs::of(change);
        let mut without = sample::x86();
        take_away(&mut without);
        sample::x86().bytes_for_files(&costs) - without.bytes_for_files(&costs)
    };
    assert_eq!(count(|costs| costs.nfs_server = 1), 1);
    assert_eq!(count(|costs| costs.nfs_server_worker = 1), 8);
    // Four names are only that.
    assert_eq!(count(|costs| costs.nfs_server_client = 1), 2 + 4);
    assert_eq!(count(|costs| costs.nfs_server_session = 1), 2);
    assert_eq!(count(|costs| costs.nfs_server_slot = 1), 4);
    assert_eq!(count(|costs| costs.nfs_server_open = 1), 3);
    assert_eq!(count(|costs| costs.nfs_server_owner = 1), 3 + 1);
    assert_eq!(count(|costs| costs.nfs_server_connection = 1), 1);
    // The highest places are 4, 3, 7 and 3.
    assert_eq!(count(|costs| costs.nfs_server_place = 1), 5 + 4 + 8 + 4);
    assert_eq!(count(|costs| costs.lock = 1), 3);
}
