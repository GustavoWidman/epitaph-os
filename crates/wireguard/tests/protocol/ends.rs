//! Two ends and what is between them. An end does with the crate what a
//! kernel does: it moves messages, keeps the indexes and reads the clock.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use net::Instant;
use wireguard::{
    cookie::{Admission, Checker, Signer, Source},
    handshake::{Handshake, Identity, Opened},
    limit::{Limiter, Load},
    message::{Cookie, Data, Initiation, Kind, Response},
    peer::{Next, Outgoing, Peer, Ready},
    timers::Timers,
    transport::Keypair,
    Secret,
};

/// Numbers that look random and are the same each time.
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Random {
        Random(seed ^ 0x9e37_79b9_7f4a_7c15)
    }

    pub fn number(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut out = self.0;
        out = (out ^ out >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        out = (out ^ out >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        out ^ out >> 31
    }

    pub fn below(&mut self, end: u64) -> u64 {
        self.number() % end
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.number() as u8)
    }

    pub fn secret(&mut self) -> Secret<32> {
        Secret::copy(&self.bytes())
    }
}

pub struct Packet(pub Vec<u8>);

impl Outgoing for Packet {
    fn messages(&self) -> u64 {
        1
    }
}

/// A message, from and to.
#[derive(Clone)]
pub struct Letter {
    pub from: Source,
    pub to: Source,
    pub message: Vec<u8>,
}

impl Letter {
    pub fn kind(&self) -> Kind {
        Kind::of(*self.message.first_chunk().unwrap(), self.message.len()).unwrap()
    }

    pub fn is_keepalive(&self) -> bool {
        self.kind() == Kind::Data && self.message.len() == Data::LEAST
    }
}

pub fn source(address: &str) -> Source {
    let address: std::net::SocketAddr = address.parse().unwrap();
    Source {
        address: address.ip(),
        port: address.port(),
    }
}

/// What an end has to know of the other.
pub struct Other {
    pub public: wireguard::PublicKey,
    pub address: Source,
    pub now: Instant,
    pub seed: u64,
}

pub struct End {
    pub identity: Identity,
    pub address: Source,
    /// Where the other end was last heard.
    pub endpoint: Source,
    pub handshake: Handshake,
    pub peer: Peer<Packet>,
    checker: Checker,
    limiter: Limiter,
    load: Load,
    /// How many handshake messages seem to wait.
    pub waiting: usize,
    signer: Signer,
    pub keys: BTreeMap<u32, Arc<Keypair>>,
    pub random: Random,
    pub now: Instant,
    /// What leaves, until the network takes it.
    pub out: Vec<Letter>,
    /// The packets that came.
    pub came: Vec<Vec<u8>>,
    /// The packets that were dropped for want of a key.
    pub dropped: usize,
    /// How often both sides had a new key.
    pub agreed: usize,
}

/// How long after 1970 the monotonic clock started.
const EPOCH: Duration = Duration::from_secs(1_700_000_000);

impl End {
    pub fn new(private: &Secret<32>, address: Source, other: &Other) -> End {
        let identity = Identity::new(private).unwrap();
        let mut random = Random::new(u64::from(address.port) + other.seed);
        let mut peer = Peer::default();
        peer.timers.start();
        End {
            handshake: Handshake::new(other.public),
            signer: Signer::new(&other.public),
            checker: Checker::new(identity.public(), random.secret(), other.now),
            identity,
            address,
            endpoint: other.address,
            peer,
            limiter: Limiter::new(),
            load: Load::new(),
            waiting: 0,
            keys: BTreeMap::new(),
            random,
            now: other.now,
            out: Vec::new(),
            came: Vec::new(),
            dropped: 0,
            agreed: 0,
        }
    }

    fn number(&mut self) -> u32 {
        self.random.number() as u32
    }

    fn post(&mut self, to: Source, message: &[u8]) {
        self.out.push(Letter {
            from: self.address,
            to,
            message: message.to_vec(),
        });
    }

    pub fn send(&mut self, packet: &[u8]) {
        let old = self.peer.stage(Packet(packet.to_vec()));
        self.dropped += old.len();
        self.flush();
    }

    /// Sends an empty packet, unless there are others.
    pub fn keepalive(&mut self) {
        if self.peer.staged() == 0 {
            let old = self.peer.stage(Packet(Vec::new()));
            assert!(old.is_empty());
        }
        self.flush();
    }

    pub fn flush(&mut self) {
        loop {
            match self.peer.next(self.now) {
                Next::Send(ready) => self.seal(ready),
                Next::Nothing => return,
                Next::Wait { initiate } => {
                    if initiate {
                        self.initiate();
                    }
                    return;
                }
            }
        }
    }

    fn seal(&mut self, ready: Ready<Packet>) {
        let Ready { key, first, packet } = ready;
        let mut message = [&[0; 16], &packet.0[..], &[0; 16]].concat();
        key.seal(first, &mut message);
        self.post(self.endpoint, &message);
        let random = self.number();
        if self.peer.sent(packet.0.is_empty(), self.now, random) {
            self.initiate();
        }
    }

    pub fn initiate(&mut self) {
        let index = self.number();
        let wall = EPOCH + Duration::from_nanos(self.now.nanos());
        let ephemeral = self.random.secret();
        let initiation = self
            .handshake
            .initiate(&self.identity, index, &ephemeral, wall)
            .unwrap();
        self.sign_and_post(&mut initiation.write());
        let random = self.number();
        self.peer.timers.initiated(self.now, random);
    }

    fn sign_and_post(&mut self, message: &mut [u8]) {
        self.signer.sign(message, self.now);
        self.post(self.endpoint, message);
    }

    fn use_key(&mut self, keypair: Keypair) {
        let key = Arc::new(keypair);
        self.keys.insert(key.local(), key.clone());
        let gone = self.peer.add(key, self.now);
        for gone in gone.into_iter().flatten() {
            self.keys.remove(&gone.local()).unwrap();
        }
    }

    /// Takes a message that came.
    pub fn take(&mut self, letter: &Letter) {
        let mut message = letter.message.clone();
        let Some(kind) = Kind::of(*message.first_chunk().unwrap(), message.len()) else {
            return;
        };
        match kind {
            Kind::Data => self.take_data(letter.from, &mut message),
            Kind::Cookie => {
                let cookie = Cookie::read(message[..].try_into().unwrap());
                let known = self.handshake.index() == Some(cookie.receiver)
                    || self.keys.contains_key(&cookie.receiver);
                if known {
                    self.signer.take(&cookie, self.now);
                }
            }
            Kind::Initiation => {
                let message = message[..].try_into().unwrap();
                let initiation = Initiation::read(message);
                if self.admit(message, letter.from, initiation.sender) {
                    self.take_initiation(letter.from, initiation);
                }
            }
            Kind::Response => {
                let message = message[..].try_into().unwrap();
                let response = Response::read(message);
                if self.admit(message, letter.from, response.sender) {
                    self.take_response(letter.from, &response);
                }
            }
        }
    }

    fn admit(&mut self, message: &[u8], from: Source, sender: u32) -> bool {
        let now = self.now;
        let busy = self.load.is_high(self.waiting, now);
        self.checker.renew(|| self.random.secret(), now);
        let allow = || self.limiter.allow(0, from.address, now);
        match self.checker.admit(message, &from, busy, allow) {
            Admission::Take => true,
            Admission::Drop => false,
            Admission::Cookie => {
                let nonce = self.random.bytes();
                let reply = self.checker.reply(message, sender, &from, nonce);
                self.post(from, &reply.unwrap().write());
                false
            }
        }
    }

    fn take_initiation(&mut self, from: Source, initiation: Initiation) {
        let Some(opened) = Opened::new(&self.identity, initiation) else {
            return;
        };
        if opened.from != *self.handshake.remote()
            || !self.handshake.accept(&self.identity, opened, self.now)
        {
            return;
        }
        self.endpoint = from;
        let index = self.number();
        let ephemeral = self.random.secret();
        let respond = self.handshake.respond(index, &ephemeral, self.now);
        let (response, keypair) = respond.unwrap();
        self.use_key(keypair);
        self.sign_and_post(&mut response.write());
        self.peer.timers.responded(self.now);
        self.peer.timers.received(self.now);
    }

    fn take_response(&mut self, from: Source, response: &Response) {
        let Some(sent) = self.handshake.sent(response) else {
            return;
        };
        let Some(keypair) = sent.answered(&self.identity, response, self.now) else {
            return;
        };
        if self.handshake.complete(&keypair) {
            self.endpoint = from;
            self.agreed += 1;
            self.use_key(keypair);
            self.keepalive();
            self.peer.timers.received(self.now);
        }
    }

    fn take_data(&mut self, from: Source, message: &mut [u8]) {
        let (header, sealed) = message.split_first_chunk_mut().unwrap();
        let header = Data::read(header);
        let key = self.keys.get(&header.receiver).cloned();
        let Some(key) = key.filter(|key| key.opens(self.now)) else {
            return;
        };
        let Some(text) = key.open(header.counter, sealed) else {
            return;
        };
        let empty = text.is_empty();
        let received = self.peer.received(&key, header.counter, empty, self.now);
        let Some(received) = received else { return };
        self.endpoint = from;
        if let Some(gone) = received.gone {
            self.keys.remove(&gone.local()).unwrap();
        }
        if received.agreed {
            self.agreed += 1;
            self.flush();
        }
        if received.initiate {
            self.initiate();
        }
        if !empty {
            self.came.push(text.to_vec());
        }
    }

    /// The end under the next kernel, which has what this one leaves it. This
    /// one still tries to send, and nothing may come of that.
    fn leave(&mut self) -> End {
        let left = self.peer.leave().map(Secret::clone);
        let timers = self.peer.timers.leave();
        let peer = Peer::again(left, Timers::again(timers, self.now));
        let before = self.out.len();
        self.peer.unstage();
        self.send(b"after the record");
        let sent = &self.out[before..];
        assert!(sent.iter().all(|letter| letter.kind() != Kind::Data));
        self.out.truncate(before);

        let keys = peer.keys().map(|key| (key.local(), key.clone()));
        let mut random = Random::new(self.random.number());
        let (latest, last) = self.handshake.accepted_last();
        End {
            identity: Identity::new(self.identity.private()).unwrap(),
            address: self.address,
            endpoint: self.endpoint,
            handshake: Handshake::again(
                *self.handshake.remote(),
                self.handshake.preshared().clone(),
                latest,
                last,
            ),
            keys: keys.collect(),
            peer,
            checker: Checker::new(self.identity.public(), random.secret(), self.now),
            limiter: Limiter::new(),
            load: Load::new(),
            waiting: 0,
            signer: Signer::new(self.handshake.remote()),
            random,
            now: self.now,
            out: std::mem::take(&mut self.out),
            came: std::mem::take(&mut self.came),
            dropped: self.dropped,
            agreed: self.agreed,
        }
    }

    /// Writes a record for the next kernel, and goes on as if it had not.
    pub fn gives_up(&mut self) {
        self.peer.leave();
        self.peer.stay();
    }

    /// Does what is due.
    pub fn expire(&mut self) {
        let due = self.peer.expire(self.now);
        if due.give_up {
            self.dropped += self.peer.unstage().len();
        }
        if due.initiate {
            self.initiate();
        }
        if due.keepalive {
            self.keepalive();
        }
        if due.wipe {
            self.handshake.clear();
            for gone in self.peer.clear().into_iter().flatten() {
                self.keys.remove(&gone.local()).unwrap();
            }
        }
    }
}

/// What the network does to a message.
#[derive(Clone, Copy, Default)]
pub struct Weather {
    /// How many of a hundred messages are lost, and how many come again.
    pub lost: u64,
    pub repeated: u64,
    /// How long a message is on the way at least, and how much longer it may
    /// be. More than the time between two messages reorders them.
    pub delay: Duration,
    pub spread: Duration,
}

pub struct World {
    pub ends: [End; 2],
    pub now: Instant,
    pub weather: Weather,
    random: Random,
    /// What is on the way, by when it arrives.
    way: BTreeMap<(Instant, u64), Letter>,
    posted: u64,
    /// Every message that left, and when.
    pub log: Vec<(Instant, Letter)>,
}

/// How long a kernel takes to start.
pub const START: Duration = Duration::from_millis(300);

pub const ADDRESSES: [&str; 2] = ["192.0.2.1:51820", "[2001:db8::2]:51821"];

impl World {
    pub fn new(seed: u64) -> World {
        let now = Instant(5_000_000_000);
        let mut random = Random::new(seed);
        let private = [random.secret(), random.secret()];
        let addresses = ADDRESSES.map(source);
        let end = |which: usize| {
            let other = Other {
                public: *Identity::new(&private[1 - which]).unwrap().public(),
                address: addresses[1 - which],
                now,
                seed,
            };
            End::new(&private[which], addresses[which], &other)
        };
        World {
            ends: [end(0), end(1)],
            now,
            weather: Weather {
                delay: Duration::from_millis(10),
                ..Weather::default()
            },
            random,
            way: BTreeMap::new(),
            posted: 0,
            log: Vec::new(),
        }
    }

    /// Replaces an end by one that remembers nothing.
    pub fn restart(&mut self, which: usize) {
        let other = &self.ends[1 - which];
        let old = &self.ends[which];
        let new = End::new(
            old.identity.private(),
            old.address,
            &Other {
                public: *other.identity.public(),
                address: other.address,
                now: self.now,
                seed: self.posted,
            },
        );
        self.ends[which] = new;
    }

    /// Has an end go on under another kernel. What comes while that starts is
    /// lost.
    pub fn next_kernel(&mut self, which: usize) {
        self.collect();
        let mut next = self.ends[which].leave();
        let old = &mut self.ends[which];
        old.peer = Peer::default();
        old.address = source("203.0.113.1:1");
        self.pass(START);
        next.now = self.now;
        next.peer.timers.start();
        self.ends[which] = next;
    }

    /// Puts what the ends sent on its way.
    fn collect(&mut self) {
        for which in 0..2 {
            for letter in std::mem::take(&mut self.ends[which].out) {
                self.log.push((self.now, letter.clone()));
                if !self.random.chance(self.weather.lost) {
                    self.carry(letter.clone());
                }
                if self.random.chance(self.weather.repeated) {
                    self.carry(letter);
                }
            }
        }
    }

    pub fn carry(&mut self, letter: Letter) {
        let spread = self.weather.spread.as_nanos() as u64;
        let more = Duration::from_nanos(self.random.below(spread + 1));
        let arrives = self.now + self.weather.delay + more;
        self.posted += 1;
        self.way.insert((arrives, self.posted), letter);
    }

    /// The next moment at which something happens.
    fn next(&self) -> Option<Instant> {
        let arrival = self.way.keys().next().map(|(at, _)| *at);
        let timers = self.ends.iter().map(|end| end.peer.timers.next());
        timers.chain([arrival]).flatten().min()
    }

    fn set_clock(&mut self, now: Instant) {
        self.now = now;
        self.ends.iter_mut().for_each(|end| end.now = now);
    }

    /// Lets `time` pass.
    pub fn pass(&mut self, time: Duration) {
        let end = self.now + time;
        self.collect();
        while let Some(next) = self.next().filter(|next| *next <= end) {
            self.set_clock(next.max(self.now));
            while let Some(entry) = self.way.first_entry() {
                if entry.key().0 > self.now {
                    break;
                }
                let letter = entry.remove();
                // One without an end at its address is lost.
                if let Some(end) = self.ends.iter_mut().find(|end| end.address == letter.to) {
                    end.take(&letter);
                }
            }
            self.ends.iter_mut().for_each(End::expire);
            self.collect();
        }
        self.set_clock(end);
    }

    pub fn send(&mut self, from: usize, packet: &[u8]) {
        self.ends[from].send(packet);
        self.collect();
    }

    /// The messages of `kind` that left `from`, as seconds since the start.
    pub fn sent(&self, from: usize, kind: Kind) -> Vec<f64> {
        let address = self.ends[from].address;
        self.log
            .iter()
            .filter(|(_, letter)| letter.from == address && letter.kind() == kind)
            .map(|(at, _)| (at.nanos() - 5_000_000_000) as f64 / 1e9)
            .collect()
    }
}

pub fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

pub fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}
