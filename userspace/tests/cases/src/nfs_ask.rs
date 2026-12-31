//! A client of NFS that asks a server one request at a time and hands over the
//! answers as they are, for a test of what the server says.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::FromRawFd;
use std::time::Duration;

use buffer::Bytes;
use nfs::{
    answer::Answers,
    ops::{Channel, ClientOwner, Compound, Operation, Request, SessionId, Turn},
    record::{Record, Records},
    rpc::{self, Credential, Identity, Message, Refusal, Target},
    status::Status,
    xdr::Writer,
};

use crate::fail;
use crate::namespaces::must;
use crate::raw::{call, Sys};

/// No answer takes longer, unless the test has the server wait.
const PATIENCE: Duration = Duration::from_secs(20);

pub const ROOT: Credential<'static> = Credential::Sys(Identity {
    stamp: 1,
    machine: b"asker",
    uid: 0,
    gid: 0,
    groups: &[],
});

const CHANNEL: Channel = Channel {
    most_request: 1 << 20,
    most_reply: 2 << 20,
    most_kept: 2048,
    most_operations: 64,
    slots: 64,
};

/// `struct sockaddr_in`
fn address(host: [u8; 4], port: u16) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..2].copy_from_slice(&2_u16.to_ne_bytes());
    bytes[2..4].copy_from_slice(&port.to_be_bytes());
    bytes[4..8].copy_from_slice(&host);
    bytes
}

/// A connection to the server on this machine, from the address `from`.
pub fn connect(from: [u8; 4]) -> TcpStream {
    const STREAM: u64 = 1 | 0o2_000_000;
    let socket = must(call(Sys::socket, [2, STREAM, 0]), "socket");
    let (own, server) = (address(from, 0), address([127, 0, 0, 1], 2049));
    must(call(Sys::bind, [socket, own.as_ptr() as u64, 16]), "bind");
    let connected = call(Sys::connect, [socket, server.as_ptr() as u64, 16]);
    must(connected, "connect");
    // SAFETY: nobody else has it.
    let stream = unsafe { TcpStream::from_raw_fd(socket as i32) };
    must(stream.set_read_timeout(Some(PATIENCE)), "a timeout");
    must(stream.set_nodelay(true), "nodelay");
    stream
}

/// Whether the server ends a connection, on which it says nothing any more.
pub fn is_ended(mut stream: &TcpStream) -> bool {
    match stream.read(&mut [0; 1]) {
        Ok(0) => true,
        Ok(_) => fail("the server says something"),
        Err(err) => err.kind() == io::ErrorKind::ConnectionReset,
    }
}

/// The next record that the server sends. An error if it ends the connection.
pub fn next_record(mut stream: &TcpStream, records: &mut Records) -> io::Result<Record> {
    let mut piece = [0; 1 << 16];
    loop {
        let len = stream.read(&mut piece)?;
        if len == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut bytes = Bytes::copy_from(&piece[..len]);
        match records.take(&mut bytes, usize::MAX) {
            Ok(Some(record)) => {
                assert!(bytes.is_empty(), "bytes behind the record");
                return Ok(record);
            }
            Ok(None) => {}
            Err(_) => fail("not a record"),
        }
    }
}

/// Hands the results in a record to `read`.
fn results<T>(record: &Record, read: impl FnOnce(Answers<'_>) -> T) -> Result<T, Refusal> {
    let Ok(Message::Reply(reply)) = Message::read(record.reader()) else {
        fail("not a reply");
    };
    Ok(read(Answers::read(reply.outcome?).expect("results")))
}

pub struct Asker {
    pub stream: TcpStream,
    records: Records,
    name: Vec<u8>,
    minor: u32,
    pub client: u64,
    pub session: SessionId,
    /// How often each slot was used.
    slots: Vec<u32>,
}

impl Asker {
    /// One that has not said who it is.
    pub fn stranger(from: [u8; 4], name: &str) -> Asker {
        Asker {
            stream: connect(from),
            records: Records::new(),
            name: name.into(),
            minor: 2,
            client: 0,
            session: [0; 16],
            slots: vec![0; CHANNEL.slots as usize],
        }
    }

    /// One with a session.
    pub fn new(name: &str) -> Asker {
        let mut asker = Asker::stranger([127, 0, 0, 1], name);
        asker.introduce().expect("no refusal").expect("a client");
        let done = asker.status(|compound| compound.reclaim_complete());
        assert_eq!(done, Status::OK, "RECLAIM_COMPLETE");
        asker
    }

    /// Says who it is, and makes a session.
    pub fn introduce(&mut self) -> Result<Result<(), Status>, Refusal> {
        let name = self.name.clone();
        let owner = ClientOwner {
            verifier: *b"a test's",
            id: &name,
        };
        let server = self.alone(
            |compound| compound.exchange_id(&owner, 0),
            |mut answers| {
                let status = answers.status();
                let server = answers.exchange_id().map_err(|_| status)?;
                Ok((server.client, server.sequence))
            },
        )?;
        let (client, sequence) = match server {
            Ok(server) => server,
            Err(status) => return Ok(Err(status)),
        };
        self.client = client;
        let channels = [&CHANNEL, &CHANNEL];
        let session = self.alone(
            |compound| compound.create_session(client, sequence, 0, channels, 0x4000_0000),
            |mut answers| {
                let status = answers.status();
                answers.create_session().map_err(|_| status)
            },
        )?;
        Ok(session.map(|session| {
            self.session = session.id;
            self.slots = vec![0; session.fore.slots as usize];
        }))
    }

    fn write(&mut self, request: &Request) -> io::Result<()> {
        self.stream.write_all(&request.message().bytes)
    }

    fn receive(&mut self) -> Record {
        let record = next_record(&self.stream, &mut self.records);
        must(record, "an answer")
    }

    /// Asks for something outside of a session.
    pub fn alone<T>(
        &mut self,
        put: impl FnOnce(&mut Compound),
        read: impl FnOnce(Answers<'_>) -> T,
    ) -> Result<T, Refusal> {
        let mut compound = Compound::alone(ROOT, self.minor);
        put(&mut compound);
        let mut request = compound.finish().expect("a request");
        request.address(7, None);
        must(self.write(&request), "a request");
        results(&self.receive(), read)
    }

    fn turn(&mut self, slot: usize) -> Turn {
        self.slots[slot] += 1;
        Turn {
            session: self.session,
            sequence: self.slots[slot],
            slot: slot as u32,
            highest: self.slots.len() as u32 - 1,
        }
    }

    /// The bytes of a request in a slot, which nobody has sent yet.
    pub fn message(&mut self, slot: usize, put: impl FnOnce(&mut Compound)) -> Vec<u8> {
        self.message_as(ROOT, slot, put)
    }

    fn message_as(
        &mut self,
        who: Credential<'_>,
        slot: usize,
        put: impl FnOnce(&mut Compound),
    ) -> Vec<u8> {
        let mut compound = Compound::new(who, self.minor);
        put(&mut compound);
        let mut request = compound.finish().expect("a request");
        request.address(8, Some(self.turn(slot)));
        request.message().bytes.to_vec()
    }

    /// The bytes of the next answer.
    pub fn answer(&mut self) -> Vec<u8> {
        let record = self.receive();
        let bytes = record.reader().raw(record.len()).expect("all of it");
        bytes.to_vec().expect("memory")
    }

    /// Hands the results of the next answer in the session to `read`.
    pub fn hear<T>(&mut self, read: impl FnOnce(Answers<'_>) -> T) -> T {
        let read = results(&self.receive(), |mut answers| {
            answers.sequence().expect("a place in the session");
            read(answers)
        });
        read.expect("no refusal")
    }

    /// Ends the session, and has the server forget the client.
    pub fn leave(mut self) {
        let session = self.session;
        let left = self.alone(
            |compound| compound.destroy_session(&session),
            |answers| answers.status(),
        );
        assert_eq!(left.unwrap(), Status::OK, "DESTROY_SESSION");
        let client = self.client;
        let left = self.alone(
            |compound| compound.destroy_client(client),
            |answers| answers.status(),
        );
        assert_eq!(left.unwrap(), Status::OK, "DESTROY_CLIENTID");
    }

    /// Sends a request in a slot, and leaves the answer where it is.
    pub fn send(&mut self, slot: usize, put: impl FnOnce(&mut Compound)) -> io::Result<()> {
        self.send_as(ROOT, slot, put)
    }

    fn send_as(
        &mut self,
        who: Credential<'_>,
        slot: usize,
        put: impl FnOnce(&mut Compound),
    ) -> io::Result<()> {
        let message = self.message_as(who, slot, put);
        self.stream.write_all(&message)
    }

    /// Asks in the session, and hands the results to `read`.
    pub fn ask_as<T>(
        &mut self,
        who: Credential<'_>,
        put: impl FnOnce(&mut Compound),
        read: impl FnOnce(Answers<'_>) -> T,
    ) -> T {
        must(self.send_as(who, 0, put), "a request");
        self.hear(read)
    }

    pub fn ask<T>(
        &mut self,
        put: impl FnOnce(&mut Compound),
        read: impl FnOnce(Answers<'_>) -> T,
    ) -> T {
        self.ask_as(ROOT, put, read)
    }

    pub fn status(&mut self, put: impl FnOnce(&mut Compound)) -> Status {
        self.ask(put, |answers| answers.status())
    }

    /// The status of a request whose operations are written by hand.
    pub fn status_of(&mut self, operations: u32, put: impl FnOnce(&mut Writer)) -> Status {
        let turn = self.turn(0);
        let mut writer = Writer::new();
        let record = nfs::record::begin(&mut writer);
        let target = Target {
            program: 100_003,
            version: 4,
            procedure: 1,
        };
        rpc::call(&mut writer, 9, target, ROOT);
        writer.opaque(b"");
        writer.u32(self.minor);
        writer.u32(operations + 1);
        writer.u32(Operation::SEQUENCE.0);
        writer.fixed(&turn.session);
        [turn.sequence, turn.slot, turn.highest, 0]
            .into_iter()
            .for_each(|word| writer.u32(word));
        put(&mut writer);
        let written = nfs::record::end(writer, record).expect("a record");
        must(self.stream.write_all(&written.bytes), "a request");
        results(&self.receive(), |answers| answers.status()).expect("no refusal")
    }
}
