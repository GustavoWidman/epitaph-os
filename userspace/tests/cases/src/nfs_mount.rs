//! A program that uses files through the part of the NFS client that knows its
//! server, with a TCP connection to [`Nfsd`].

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use buffer::Bytes;
use nfs::answer::Answers;
use nfs::attr::Changes;
use nfs::callback;
use nfs::client::{owner_name, Ask, Begun, Client, Do, Introduction, Opening, Received};
use nfs::handle::{Handle, StateId};
use nfs::opens::{OpenId, Room};
use nfs::ops::{share, Channel, Claim, ClientOwner, Compound, Making, Open, Stable, Turn};
use nfs::ops::{Operation, Request};
use nfs::record::{Record, Records};
use nfs::rpc::{Credential, Identity, Message};
use nfs::status::Status;

use crate::fail;
use crate::nfsd::{Nfsd, Opened, FILES};

/// How long anything may take. That is less than a client takes that renews its
/// lease twice before it notices something, and leaves time to print what
/// happened before the whole test is over.
const PATIENCE: Duration = Duration::from_secs(12);
pub const FILE_NAMES: [&str; 4] = ["a", "b", "c", "d"];

const ROOT: Credential = Credential::Sys(Identity {
    stamp: 0,
    machine: b"test",
    uid: 0,
    gid: 0,
    groups: &[],
});

/// What a caller wants of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wish {
    /// The handle of the exported directory.
    Root,
    /// To open a file, which is made if it is not there.
    Open {
        owner: u64,
        file: usize,
        access: u32,
    },
    Write {
        open: OpenId,
        file: usize,
        len: usize,
    },
    Read {
        open: OpenId,
        file: usize,
        len: u32,
    },
}

#[derive(Debug)]
pub enum End {
    Answer(Record),
    Again,
    Refused(Status),
}

/// Who has a file open, one entry for each time that it was opened.
#[derive(Clone, Copy, Debug)]
pub struct Held {
    pub id: OpenId,
    pub owner: u64,
    pub file: usize,
    pub access: u32,
}

/// A client with its connection.
pub struct Mount {
    client: Client,
    minor: u32,
    began: Instant,
    stream: Option<TcpStream>,
    records: Records,
    /// Requests whose reply has not come.
    kept: BTreeMap<u32, (Request, Wish)>,
    pub ends: Vec<(Wish, End)>,
    root: Handle,
    handles: BTreeMap<usize, Handle>,
    pub held: Vec<Held>,
    pub connections: usize,
    is_finished: bool,
    /// The last things that happened, for a test that fails.
    past: VecDeque<String>,
}

impl Mount {
    pub fn new(minor: u32) -> Mount {
        let mut mount = Mount {
            client: Client::new(0).unwrap(),
            minor,
            began: Instant::now(),
            stream: None,
            records: Records::new(),
            kept: BTreeMap::new(),
            ends: Vec::new(),
            root: Handle::NONE,
            handles: BTreeMap::new(),
            held: Vec::new(),
            connections: 0,
            is_finished: false,
            past: VecDeque::new(),
        };
        mount.root = mount.look();
        mount
    }

    /// Asks for the exported directory. The answer to anything also says what
    /// the server has taken away, which a client that asks for nothing hears
    /// when it renews its lease.
    pub fn look(&mut self) -> Handle {
        self.want(Wish::Root, |answers| {
            answers.done(Operation::PUTROOTFH)?;
            answers.handle()
        })
    }

    fn now(&self) -> u64 {
        self.began.elapsed().as_nanos() as u64
    }

    fn note(&mut self, what: String) {
        if self.past.len() == 60 {
            self.past.pop_front();
        }
        self.past
            .push_back(format!("{:?} {what}", self.began.elapsed()));
    }

    fn fail(&self, message: String) -> ! {
        for what in &self.past {
            println!("{what}");
        }
        fail(message)
    }

    fn lost(&mut self) {
        self.note("no connection".to_string());
        self.stream = None;
        self.records = Records::new();
        self.client.disconnected(self.now());
    }

    /// Breaks the connection without a word to the client.
    pub fn cut(&mut self) {
        if let Some(stream) = &self.stream {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn send(&mut self, mut request: Request, xid: u32, turn: Option<Turn>) {
        request.address(xid, turn);
        let message = request.into_message();
        let len = message.data.map_or(0, |data| data.len);
        let (before, after) = message.around();
        self.write(&[before, &content(len), after].concat());
    }

    fn write(&mut self, message: &[u8]) {
        let stream = self.stream.as_mut();
        if stream.is_some_and(|stream| stream.write_all(message).is_err()) {
            self.lost();
        }
    }

    /// Does what the client wants done.
    fn poll(&mut self) {
        while let Some(what) = self.client.poll(self.now()) {
            match what {
                Do::Connect => match TcpStream::connect("127.0.0.1:2049") {
                    Ok(stream) => {
                        stream.set_nodelay(true).unwrap();
                        self.stream = Some(stream);
                        self.connections += 1;
                        self.client.connected(self.now());
                        self.note("connected".to_string());
                    }
                    Err(_) => self.lost(),
                },
                Do::Send(sending, errand) => {
                    let who = Introduction {
                        owner: ClientOwner {
                            verifier: *b"a test's",
                            id: b"client of a test",
                        },
                        minor: self.minor,
                        channel: Channel {
                            most_request: 1 << 20,
                            most_reply: 1 << 20,
                            most_kept: 4096,
                            most_operations: 16,
                            slots: 16,
                        },
                    };
                    let request = errand.request(ROOT, &who).unwrap();
                    self.note(format!("sends {errand:?} {:?}", sending.turn));
                    self.send(request, sending.xid, sending.turn);
                }
                Do::Resend(sending) => {
                    let (request, wish) = self.kept[&sending.slot].clone();
                    self.note(format!("sends again {wish:?} {:?}", sending.turn));
                    self.send(request, sending.xid, sending.turn);
                }
                Do::Return { slot } => self.end(slot, End::Again),
                Do::Expire { slot } => {
                    self.fail(format!("the request in slot {slot} ran out of time"))
                }
                Do::Locks { .. } => self.fail("locks that nobody took".into()),
                Do::Finished => {
                    self.is_finished = true;
                    return;
                }
            }
        }
    }

    fn end(&mut self, slot: u32, end: End) {
        let (_, wish) = self.kept.remove(&slot).expect("a request in the slot");
        self.ends.push((wish, end));
    }

    /// Goes on until something arrives, something is to be done, or `most` is
    /// over.
    pub fn step(&mut self, most: Duration) {
        self.poll();
        if self.is_finished {
            return;
        }
        let next = self.client.next_time().map_or(most, |next| {
            Duration::from_nanos(next.saturating_sub(self.now())).min(most)
        });
        let next = next.max(Duration::from_micros(100));
        let Some(stream) = &mut self.stream else {
            return std::thread::sleep(next);
        };
        stream.set_read_timeout(Some(next)).unwrap();
        let mut bytes = vec![0; 1 << 17];
        match stream.read(&mut bytes) {
            Ok(0) => self.lost(),
            Ok(count) => {
                bytes.truncate(count);
                let mut bytes = Bytes::from_vec(bytes);
                while let Some(record) = self.records.take(&mut bytes, 2 << 20).unwrap() {
                    self.hear(record);
                }
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => self.lost(),
        }
    }

    fn hear(&mut self, record: Record) {
        let received = self.client.received(self.now(), record.reader());
        let status = match Message::read(record.reader()) {
            Ok(Message::Reply(reply)) => reply.outcome.ok().and_then(|outcome| {
                let answers = Answers::read(outcome).ok()?;
                Some(answers.status())
            }),
            _ => None,
        };
        self.note(format!("hears {status:?}, {received:?}"));
        match received.expect("an answer that makes sense") {
            Received::Nothing => {}
            Received::Call => {
                let Ok(Message::Call(call)) = Message::read(record.reader()) else {
                    fail("no call");
                };
                let reply = match callback::read(&call, self.minor) {
                    Ok(callback) => self.client.called(callback).write(call.xid),
                    Err(refused) => refused.write(call.xid),
                };
                self.write(&reply.unwrap().bytes);
            }
            Received::Again { slot } => self.end(slot, End::Again),
            Received::Refused { slot, status } => self.end(slot, End::Refused(status)),
            Received::Answer { slot, open } => {
                let wish = self.kept[&slot].1;
                if let (
                    Wish::Open {
                        owner,
                        file,
                        access,
                    },
                    Some(id),
                ) = (wish, open)
                {
                    self.held.push(Held {
                        id,
                        owner,
                        file,
                        access,
                    });
                }
                self.end(slot, End::Answer(record));
            }
        }
    }

    /// Sends a request for `wish`, unless there is no place for it yet or what
    /// it needs is lost.
    pub fn begin(&mut self, wish: Wish) -> Result<(), Begun> {
        let mut compound = Compound::new(ROOT, self.minor);
        let mut opening = None;
        match wish {
            Wish::Root => {
                compound.put_root();
                compound.handle();
            }
            Wish::Open {
                owner,
                file,
                access,
            } => {
                opening = Some(Opening { owner, access });
                let changes = Changes {
                    mode: Some(0o600),
                    ..Changes::default()
                };
                compound.put(&self.root);
                compound.open(&Open {
                    access: access | share::NO_DELEGATION,
                    owner: &owner_name(owner),
                    making: Some(Making::IfMissing(&changes)),
                    claim: Claim::Name(FILE_NAMES[file].as_bytes()),
                });
                compound.handle();
            }
            Wish::Write { open, file, len } => {
                compound.put(&self.handles[&file]);
                compound.write(self.state(open)?, 0, Stable::File, len);
            }
            Wish::Read { open, file, len } => {
                compound.put(&self.handles[&file]);
                compound.read(self.state(open)?, 0, len);
            }
        }
        let request = compound.finish().unwrap();
        let ask = Ask {
            changes_state: request.changes_state(),
            only_reads: request.only_reads(),
            limit: None,
            opening,
            locking: None,
        };
        let now = self.now();
        let begun = match self.client.begin(now, &ask) {
            Begun::NeedsRoom => {
                let room = Room::new(self.client.room_wanted()).unwrap();
                self.client.grow(room);
                self.client.begin(now, &ask)
            }
            begun => begun,
        };
        let Begun::Go(sending) = begun else {
            return Err(begun);
        };
        let old = self.kept.insert(sending.slot, (request.clone(), wish));
        assert!(old.is_none(), "slot {} has two requests", sending.slot);
        self.note(format!("sends {wish:?} {:?}", sending.turn));
        self.send(request, sending.xid, sending.turn);
        Ok(())
    }

    fn state(&self, open: OpenId) -> Result<StateId, Begun> {
        self.client.state(open).map_err(Begun::Failed)
    }

    /// Asks for one thing until the server does it.
    fn want<T>(&mut self, wish: Wish, read: impl Fn(&mut Answers) -> nfs::answer::Answer<T>) -> T {
        let deadline = Instant::now() + PATIENCE;
        let mut last = String::new();
        while Instant::now() < deadline {
            self.step(Duration::from_millis(1));
            match self.begin(wish) {
                Ok(()) => {}
                Err(Begun::Wait) => continue,
                Err(begun) => self.fail(format!("{wish:?}: {begun:?}")),
            }
            let end = loop {
                let end = self.ends.iter().position(|(other, _)| *other == wish);
                match end {
                    Some(end) => break self.ends.remove(end).1,
                    None if Instant::now() > deadline => self.fail(format!("no end of {wish:?}")),
                    None => self.step(Duration::from_millis(100)),
                }
            };
            last = format!("{end:?}");
            let record = match end {
                End::Answer(record) => record,
                End::Again | End::Refused(Status::DELAY) => continue,
                End::Refused(status) => self.fail(format!("{wish:?} is refused: {status:?}")),
            };
            match self.read(&record, &read) {
                Ok(result) => return result,
                Err(status) if status.has_lost_state() => self.doubt(wish),
                Err(Status::DELAY | Status::GRACE) => self.step(Duration::from_millis(100)),
                Err(status) => self.fail(format!("{wish:?}: {status:?}")),
            }
        }
        self.fail(format!("{wish:?} got nowhere: {last}"))
    }

    fn read<T>(
        &self,
        record: &Record,
        read: impl Fn(&mut Answers) -> nfs::answer::Answer<T>,
    ) -> Result<T, Status> {
        let Ok(Message::Reply(reply)) = Message::read(record.reader()) else {
            fail("no reply");
        };
        let mut answers = Answers::read(reply.outcome.unwrap()).unwrap();
        let status = answers.status();
        let result = answers.sequence().and_then(|_| read(&mut answers));
        result.map_err(|_| status)
    }

    /// The state that the wish was made with may be lost.
    fn doubt(&mut self, wish: Wish) {
        if let Wish::Write { open, .. } | Wish::Read { open, .. } = wish {
            if let Ok(state) = self.client.state(open) {
                self.client.doubt(open, state);
            }
        }
    }

    pub fn open(&mut self, owner: u64, file: usize, access: u32) -> OpenId {
        let handle = self.want(
            Wish::Open {
                owner,
                file,
                access,
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.open()?;
                answers.handle()
            },
        );
        self.handles.insert(file, handle);
        self.held.last().expect("an open file").id
    }

    /// Writes through an open and reads it back through another.
    pub fn use_both(&mut self, writer: OpenId, reader: OpenId, file: usize, len: usize) {
        let stored = self.want(
            Wish::Write {
                open: writer,
                file,
                len,
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.written(len as u32)
            },
        );
        assert_eq!(stored.count as usize, len);
        let read = self.want(
            Wish::Read {
                open: reader,
                file,
                len: len as u32,
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                Ok(answers.data(len as u32)?.bytes.to_vec().unwrap())
            },
        );
        assert!(read == content(len), "{} bytes came back", read.len());
        let path = format!("{FILES}/{}", FILE_NAMES[file]);
        assert!(fs::read(&path).unwrap()[..len] == content(len), "{path}");
    }

    /// The first that has this open is done with it.
    pub fn close(&mut self, id: OpenId, access: u32) {
        let place = self
            .held
            .iter()
            .position(|held| held.id == id && held.access == access);
        self.held.remove(place.expect("an open file"));
        self.client.close(id, access);
    }

    /// What the server should have open.
    pub fn wanted(&self) -> Vec<Opened> {
        let mut all = BTreeMap::new();
        for held in &self.held {
            *all.entry((held.file, held.owner)).or_insert(0) |= held.access;
        }
        let opened = all.into_iter().map(|((file, owner), access)| Opened {
            file: FILE_NAMES[file].to_string(),
            owner: Some(owner),
            access,
            is_revoked: false,
        });
        opened.collect()
    }

    /// Goes on until the server has open what the client has open, and nothing
    /// else.
    pub fn agree(&mut self, server: &Nfsd, what: &str) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            self.step(Duration::from_millis(5));
            let (opened, wanted) = (server.opened(), self.wanted());
            if opened == wanted && self.client.is_ready() && self.kept.is_empty() {
                return;
            }
            if Instant::now() > deadline {
                self.fail(format!(
                    "{what}: the server has {opened:?}, wanted is {wanted:?}, ready: {}, under way: {:?}",
                    self.client.is_ready(),
                    self.kept.values().map(|(_, wish)| wish).collect::<Vec<_>>()
                ));
            }
        }
    }

    pub fn leave(mut self, server: &Nfsd) {
        for held in std::mem::take(&mut self.held) {
            self.client.close(held.id, held.access);
        }
        self.client.leave();
        let deadline = Instant::now() + PATIENCE;
        while !self.is_finished {
            self.step(Duration::from_millis(100));
            if Instant::now() > deadline {
                self.fail(format!("the client does not leave: {:?}", server.opened()));
            }
        }
        assert_eq!(server.clients(), 0, "a client that left");
    }
}

/// What files have in them.
fn content(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at / 7 + at / 1000) as u8).collect()
}
