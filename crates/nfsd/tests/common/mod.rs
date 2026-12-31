// Each test is a crate of its own, and none uses all of this.
#![allow(dead_code, unused_imports)]

pub mod files;
mod noise;
pub mod onward;

use std::cell::{Cell, RefCell};

use buffer::Bytes;
pub use files::{Files, ROOT, VERIFIER};
use nfs::{
    answer::Answers,
    ops::{Channel, ClientOwner, Compound, Operation, Request, SessionId, Turn},
    record::Records,
    rpc::{self, Credential, Identity, Message, Target},
    status::Status,
    xdr::{Reader, Writer},
};
use nfsd::{
    address::Address,
    call::{self, Record},
    connections::{Admission, ConnectionId, Connections},
    limits::Limits,
    serve::serve,
    state::Peer,
};
pub use noise::Noise;

pub const SECOND: u64 = 1_000_000_000;

pub const IDENTITY: Identity = Identity {
    stamp: 1,
    machine: b"host",
    uid: 0,
    gid: 0,
    groups: &[],
};

/// The limits of a machine with 1 GiB of memory.
pub fn limits() -> Limits {
    Limits::of(1 << 30)
}

pub fn address(last: u8) -> Address {
    Address::v4([192, 0, 2, last])
}

/// A number of a connection that no other one has.
pub fn connection() -> ConnectionId {
    thread_local! {
        static ALL: RefCell<Connections> = const { RefCell::new(Connections::new(usize::MAX)) };
        static NEXT: Cell<u32> = const { Cell::new(0) };
    }
    let number = NEXT.replace(NEXT.get() + 1);
    let from = Address::v4(number.to_be_bytes());
    match ALL.with_borrow_mut(|all| all.admit(from, u64::from(number))) {
        Admission::Admitted(id, _) => id,
        Admission::Refused => panic!("no connection"),
    }
}

/// The bytes of a record without the length in front.
pub fn body(request: &Request) -> Vec<u8> {
    let written = request.message();
    assert_eq!(written.data, None);
    written.bytes[4..].to_vec()
}

/// What the server says to a record, without the length in front. `None` if
/// the connection ends.
pub fn answer(files: &Files, peer: &Peer, on: ConnectionId, bytes: &[u8]) -> Option<Vec<u8>> {
    let pieces = [Bytes::copy_from(bytes)];
    let sent = match call::read(Reader::new(&pieces)).ok()? {
        Record::Call(call) => serve(files, peer, on, call).reply?,
        Record::Ping(answer) | Record::Refused(answer) => answer.ok()?,
        Record::Reply(_) => return None,
    };
    let mut records = Records::new();
    let mut whole = None;
    for mut piece in sent {
        assert!(whole.is_none(), "bytes behind the record");
        whole = records.take(&mut piece, usize::MAX).expect("a record");
        assert!(piece.is_empty());
    }
    let record = whole.expect("a whole record");
    Some(record.reader().raw(record.len()).unwrap().to_vec().unwrap())
}

/// The results in a reply.
pub fn results<T>(reply: &[u8], read: impl FnOnce(Answers<'_>) -> T) -> T {
    let pieces = [Bytes::copy_from(reply)];
    let Ok(Message::Reply(reply)) = Message::read(Reader::new(&pieces)) else {
        panic!("not a reply");
    };
    read(Answers::read(reply.outcome.expect("an answer")).expect("results"))
}

/// A client with a connection, and later a session.
pub struct Client<'a> {
    pub files: &'a Files,
    pub peer: Peer,
    pub on: ConnectionId,
    pub name: Vec<u8>,
    pub verifier: [u8; 8],
    pub id: u64,
    pub sequence: u32,
    pub session: SessionId,
    pub slots: Vec<u32>,
    pub minor: u32,
}

pub const CHANNEL: Channel = Channel {
    most_request: 1 << 20,
    most_reply: 1 << 20,
    most_kept: 2048,
    most_operations: 16,
    slots: 8,
};

impl<'a> Client<'a> {
    /// One that has not said anything.
    pub fn stranger(files: &'a Files, name: &str, last: u8) -> Client<'a> {
        Client {
            files,
            peer: Peer {
                address: address(last),
                who: Some((0, 0)),
            },
            on: connection(),
            name: name.into(),
            verifier: [1; 8],
            id: 0,
            sequence: 0,
            session: [0; 16],
            slots: Vec::new(),
            minor: 2,
        }
    }

    /// One with a session that has nothing to take back.
    pub fn new(files: &'a Files, name: &str, last: u8) -> Client<'a> {
        let mut client = Client::stranger(files, name, last);
        client.start();
        client
    }

    /// Has it lose all that it knew.
    pub fn restart(&mut self) {
        self.verifier = (u64::from_be_bytes(self.verifier) + 1).to_be_bytes();
        self.on = connection();
        self.start();
    }

    fn start(&mut self) {
        self.come_back();
        self.ask(
            |compound| compound.reclaim_complete(),
            |mut answers| {
                answers.done(Operation::RECLAIM_COMPLETE).unwrap();
            },
        );
    }

    /// Has it have a session, before it says what it takes back.
    pub fn come_back(&mut self) {
        self.introduce().unwrap();
        self.create_session(&CHANNEL).unwrap();
    }

    pub fn send(&self, request: &Request) -> Vec<u8> {
        answer(self.files, &self.peer, self.on, &body(request)).expect("an answer")
    }

    pub fn alone(&self, put: impl FnOnce(&mut Compound)) -> Vec<u8> {
        let mut compound = Compound::alone(Credential::Sys(IDENTITY), self.minor);
        put(&mut compound);
        let mut request = compound.finish().unwrap();
        request.address(7, None);
        self.send(&request)
    }

    pub fn introduce(&mut self) -> Result<u32, Status> {
        let owner = ClientOwner {
            verifier: self.verifier,
            id: &self.name,
        };
        let reply = self.alone(|compound| compound.exchange_id(&owner, 0));
        results(&reply, |mut answers| {
            let status = answers.status();
            let server = answers.exchange_id().map_err(|_| status)?;
            (self.id, self.sequence) = (server.client, server.sequence);
            Ok(server.flags)
        })
    }

    pub fn create_session(&mut self, fore: &Channel) -> Result<Channel, Status> {
        let (id, sequence) = (self.id, self.sequence);
        let reply = self.alone(|compound| {
            compound.create_session(id, sequence, 2, [fore, &CHANNEL], 0x4000_0000);
        });
        results(&reply, |mut answers| {
            let status = answers.status();
            let created = answers.create_session().map_err(|_| status)?;
            assert_eq!(created.sequence, sequence);
            self.sequence += 1;
            self.session = created.id;
            self.slots = vec![0; created.fore.slots as usize];
            Ok(created.fore)
        })
    }

    /// A request for a slot, which is not sent.
    pub fn request(&mut self, slot: usize, put: impl FnOnce(&mut Compound)) -> Request {
        let mut compound = Compound::new(Credential::Sys(IDENTITY), self.minor);
        put(&mut compound);
        let mut request = compound.finish().unwrap();
        self.slots[slot] += 1;
        let turn = Turn {
            session: self.session,
            sequence: self.slots[slot],
            slot: slot as u32,
            highest: slot as u32,
        };
        request.address(8, Some(turn));
        request
    }

    /// Sends a request in the first slot, and hands the results behind the
    /// first to `read`.
    pub fn ask<T>(
        &mut self,
        put: impl FnOnce(&mut Compound),
        read: impl FnOnce(Answers<'_>) -> T,
    ) -> T {
        let request = self.request(0, put);
        let reply = self.send(&request);
        results(&reply, |mut answers| {
            answers.sequence().expect("a place in the session");
            read(answers)
        })
    }

    /// The status of a request.
    pub fn status(&mut self, put: impl FnOnce(&mut Compound)) -> Status {
        self.ask(put, |answers| answers.status())
    }

    /// The status of a request whose operations are written by hand.
    pub fn status_of(&mut self, operations: u32, put: impl FnOnce(&mut Writer)) -> Status {
        self.slots[0] += 1;
        let (session, sequence) = (self.session, self.slots[0]);
        let bytes = by_hand(self.minor, operations + 1, |writer| {
            writer.u32(Operation::SEQUENCE.0);
            writer.fixed(&session);
            [sequence, 0, 0, 0]
                .iter()
                .for_each(|&word| writer.u32(word));
            put(writer);
        });
        let reply = answer(self.files, &self.peer, self.on, &bytes).expect("an answer");
        results(&reply, |answers| answers.status())
    }
}

/// A call whose operations are written by hand.
pub fn by_hand(minor: u32, count: u32, put: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut writer = Writer::new();
    let target = Target {
        program: 100_003,
        version: 4,
        procedure: 1,
    };
    rpc::call(&mut writer, 9, target, Credential::Sys(IDENTITY));
    writer.opaque(b"");
    writer.u32(minor);
    writer.u32(count);
    put(&mut writer);
    writer.finish().unwrap().bytes
}
