//! Handshakes: what is sent to start one, and what becomes of the messages
//! that come.

use alloc::sync::Arc;

use net::Payload;
use wireguard::{
    chain::Link,
    cookie::{Admission, Source},
    handshake::Opened,
    message::{Cookie, Initiation, Kind, Response},
    Secret,
};

use super::{
    index::Entry,
    peer::{Endpoint, Peer},
    user::Charge,
    workers, Wireguard,
};
use crate::{inet, random, time};

/// Random bytes that nobody else learns.
fn secret() -> Secret<32> {
    Secret::with(|bytes| random::fill(bytes))
}

/// Starts a handshake with `peer`.
pub fn initiate(peer: &Arc<Peer>) {
    let device = &peer.device;
    let identity = device.identity.read();
    let Some(identity) = &*identity else {
        return;
    };
    let mut shaking = peer.shaking.lock();
    if !peer.is_live() {
        return;
    }
    let index = device.indexes.reserve(peer);
    if let Some(old) = shaking.index.replace(index) {
        device.indexes.remove(old);
    }
    let wall = time::realtime();
    let Some(initiation) = shaking.handshake.initiate(identity, index, &secret(), wall) else {
        return;
    };
    let mut message = initiation.write();
    shaking.signer.sign(&mut message, inet::now());
    // The peer's own handshake may end as soon as others get the lock, and
    // ends the timer of this one.
    peer.initiated();
    drop(shaking);
    peer.post_handshake(&message);
}

/// The longest message of a handshake.
const LONGEST: usize = Initiation::LEN;

/// A message of a handshake that came. It is a copy: who sent it may be
/// anybody, and does not get to keep a buffer that packets come in.
pub struct Message {
    device: Arc<Wireguard>,
    from: Endpoint,
    kind: Kind,
    bytes: [u8; LONGEST],
    _charge: Charge,
    /// Leads to the next that waits.
    pub link: Link<Message>,
}

impl Message {
    /// Of `data`, which has the length that `kind` has. `None` if so many
    /// packets wait that there is no memory for one more.
    pub fn new(
        device: Arc<Wireguard>,
        from: Endpoint,
        kind: Kind,
        data: &Payload,
    ) -> Option<Arc<Message>> {
        let charge = device.user.charge(LONGEST)?;
        let mut bytes = [0; LONGEST];
        data.copy_to(&mut bytes[..data.len()]);
        Some(Arc::new(Message {
            device,
            from,
            kind,
            bytes,
            _charge: charge,
            link: Link::default(),
        }))
    }

    fn start<const N: usize>(&self) -> &[u8; N] {
        self.bytes.first_chunk().expect("no message is longer")
    }

    pub fn run(&self) {
        match self.kind {
            Kind::Initiation => self.take_initiation(),
            Kind::Response => self.take_response(),
            Kind::Cookie => self.take_cookie(),
            Kind::Data => {}
        }
    }

    /// Whether to look at a message of `len` bytes that came with the index
    /// `sender`. If there is too much to do, who sent it may get a cookie
    /// instead.
    fn admit(&self, len: usize, sender: u32) -> bool {
        let now = inet::now();
        let message = &self.bytes[..len];
        let source = Source {
            address: self.from.address.ip(),
            port: self.from.address.port(),
        };
        let device = &self.device;
        let mut checker = device.checker.lock();
        let Some(checker) = &mut *checker else {
            return false;
        };
        checker.renew(secret, now);
        let network = device.origin.origin.inode;
        let allow = || workers::allow(&device.user, network, source.address, now);
        match checker.admit(message, &source, device.seats.is_busy(now), allow) {
            Admission::Take => true,
            Admission::Drop => false,
            Admission::Cookie => {
                let mut nonce = [0; 24];
                random::fill(&mut nonce);
                if let Some(reply) = checker.reply(message, sender, &source, nonce) {
                    device.answer(self.from, &reply.write());
                }
                false
            }
        }
    }

    fn take_initiation(&self) {
        let initiation = Initiation::read(self.start());
        if !self.admit(Initiation::LEN, initiation.sender) {
            return;
        }
        let identity = self.device.identity.read();
        let Some(identity) = &*identity else {
            return;
        };
        let Some(opened) = Opened::new(identity, initiation) else {
            return;
        };
        let Some(peer) = self.device.peer(&opened.from) else {
            return;
        };
        let mut shaking = peer.shaking.lock();
        let now = inet::now();
        if !peer.is_live() || !shaking.handshake.accept(identity, opened, now) {
            return;
        }
        peer.set_endpoint(self.from);
        let index = self.device.indexes.reserve(&peer);
        let Some((response, key)) = shaking.handshake.respond(index, &secret(), now) else {
            return self.device.indexes.remove(index);
        };
        peer.agree(key);
        let mut message = response.write();
        shaking.signer.sign(&mut message, now);
        drop(shaking);
        peer.responded();
        peer.post_handshake(&message);
        peer.heard();
        peer.count_received(Initiation::LEN);
    }

    fn take_response(&self) {
        let response = Response::read(self.start());
        if !self.admit(Response::LEN, response.sender) {
            return;
        }
        let Some(Entry::Handshake(peer)) = self.device.indexes.get(response.receiver) else {
            return;
        };
        let identity = self.device.identity.read();
        let Some(identity) = &*identity else {
            return;
        };
        let mut shaking = peer.shaking.lock();
        if !peer.is_live() {
            return;
        }
        let sent = shaking.handshake.sent(&response);
        let key = sent.and_then(|sent| sent.answered(identity, &response, inet::now()));
        let Some(key) = key.filter(|key| shaking.handshake.complete(key)) else {
            return;
        };
        // The index is the key's from here on.
        shaking.index = None;
        peer.set_endpoint(self.from);
        peer.agree(key);
        drop(shaking);
        peer.keep_alive();
        peer.heard();
        peer.count_received(Response::LEN);
    }

    fn take_cookie(&self) {
        let cookie = Cookie::read(self.start());
        if let Some(entry) = self.device.indexes.get(cookie.receiver) {
            let mut shaking = entry.peer().shaking.lock();
            shaking.signer.take(&cookie, inet::now());
        }
    }
}
