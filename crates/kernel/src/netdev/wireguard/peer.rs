//! A peer: its keys, the packets on their way to it and from it, and where
//! it is.
//!
//! A packet takes its counter and its place in the [`Line`] at once, under
//! the lock of the peer, so that they are in the same order. Sealed, the
//! packets leave in that order. Those that come are opened in any order, and
//! go on in the order they came: the window of the key sees them then.
//!
//! What handshakes need is under a lock that sleeps, as they take long. Who
//! holds it may take the lock of the state, and not the other way round.
//!
//! A peer that is removed gives up its keys at once. Its lines are emptied
//! then, so only a worker that is about to seal or open with a key still has
//! it, and wipes it when it is done. Nobody waits for that.

use alloc::sync::Arc;
use core::{
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use net::{
    route::scope,
    wire::ethernet::{ethertype, Header, Mac},
    Packet,
};
use wireguard::{
    cookie::Signer,
    handshake::{Handshake, Identity},
    inner,
    message::Data,
    peer::{Next, Peer as Core},
    transport::Keypair,
    PublicKey, Secret,
};

use super::{
    crypt::{Batch, Opened, Sealed, ToOpen, ToSeal},
    index::Indexes,
    line::Line,
    workers::{self, Job, Work},
    Wireguard,
};
use crate::{
    inet::{self, kernel_instant, Arrival},
    netdev::{backlog, config::scope_of, Count, Frame},
    random,
    sched::timer::{self, Expiry, TimerKey},
    sync::{IrqSpinLock, Mutex},
    time,
};

/// How many slots one goes on with that finished one, before others have a
/// turn.
const BUDGET: usize = 64;

/// Where a peer is, and which of this machine's addresses it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub source: Option<IpAddr>,
    /// The interface that its packets come by, zero if none did.
    pub interface: u32,
}

impl Endpoint {
    /// Where the datagram of `arrival` is from.
    pub fn of(from: SocketAddr, arrival: &Arrival) -> Endpoint {
        let link_local = scope_of(from.ip()) == scope::LINK;
        let address = match from {
            SocketAddr::V6(from) if link_local => {
                SocketAddrV6::new(*from.ip(), from.port(), 0, arrival.index).into()
            }
            _ => from,
        };
        Endpoint {
            address,
            source: Some(arrival.to),
            interface: arrival.index,
        }
    }

    pub fn forget_source(&mut self) {
        self.source = None;
        self.interface = 0;
    }
}

/// What takes a handshake to change.
pub struct Shaking {
    pub handshake: Handshake,
    pub signer: Signer,
    /// What the answer to the last initiation names.
    pub index: Option<u32>,
}

#[derive(Default)]
struct State {
    core: Core<Batch>,
    endpoint: Option<Endpoint>,
    sending: Line<ToSeal, Sealed>,
    receiving: Line<ToOpen, Opened>,
    /// When the last handshake ended, since 1970.
    last_handshake: Duration,
    armed: Option<TimerKey>,
    /// It was removed, and nothing comes back to it.
    gone: bool,
}

pub struct Peer {
    /// Its place among the peers of the device.
    pub id: u64,
    pub key: PublicKey,
    pub device: Arc<Wireguard>,
    pub shaking: Mutex<Shaking>,
    state: IrqSpinLock<State>,
    received: AtomicU64,
    sent: AtomicU64,
}

/// What is to be told of a peer besides its keys.
pub struct Told {
    pub endpoint: Option<SocketAddr>,
    pub interval: Option<Duration>,
    pub last_handshake: Duration,
    pub received: u64,
    pub sent: u64,
}

fn number() -> u32 {
    let mut bytes = [0; 4];
    random::fill(&mut bytes);
    u32::from_ne_bytes(bytes)
}

impl Peer {
    pub fn new(
        device: Arc<Wireguard>,
        id: u64,
        key: PublicKey,
        identity: Option<&Identity>,
    ) -> Arc<Peer> {
        Arc::new(Peer {
            id,
            key,
            device,
            shaking: Mutex::new(Shaking {
                handshake: Handshake::new(key, identity),
                signer: Signer::new(&key),
                index: None,
            }),
            state: IrqSpinLock::default(),
            received: AtomicU64::new(0),
            sent: AtomicU64::new(0),
        })
    }

    pub fn told(&self) -> Told {
        let state = self.state.lock();
        Told {
            endpoint: state.endpoint.map(|endpoint| endpoint.address),
            interval: state.core.timers.interval(),
            last_handshake: state.last_handshake,
            received: self.received.load(Ordering::Relaxed),
            sent: self.sent.load(Ordering::Relaxed),
        }
    }

    fn indexes(&self) -> &Indexes {
        &self.device.indexes
    }

    /// Whether it may shake hands: it was not removed, and the interface is
    /// up. Asked under the lock of [`Shaking`], which whoever changes that
    /// takes afterwards to wipe the keys.
    pub fn is_live(&self) -> bool {
        !self.state.lock().gone && self.device.is_up()
    }

    pub fn set_endpoint(&self, endpoint: Endpoint) {
        self.state.lock().endpoint = Some(endpoint);
    }

    /// Has the next packet choose the address it leaves from.
    pub fn forget_source(&self) {
        if let Some(endpoint) = &mut self.state.lock().endpoint {
            endpoint.forget_source();
        }
    }

    /// Whether anybody knows where the peer is.
    pub fn has_endpoint(&self) -> bool {
        self.state.lock().endpoint.is_some()
    }

    /// Sends `batch`, once there is a key.
    pub fn send(self: &Arc<Self>, batch: Batch) {
        let old = {
            let mut state = self.state.lock();
            if state.gone {
                return;
            }
            let old = state.core.stage(batch);
            self.flush(&mut state);
            old
        };
        self.count_dropped(old);
    }

    fn count_dropped(&self, batches: impl IntoIterator<Item = Batch>) {
        for batch in batches {
            self.count(Count::SendDropped, batch.messages);
        }
    }

    /// Counts `messages` that did not leave for one reason.
    pub fn count(&self, why: Count, messages: u64) {
        (0..messages).for_each(|_| self.device.count(why));
    }

    /// Sends the packets that wait, if there are a key and room for them, or
    /// asks for a key.
    fn flush(self: &Arc<Self>, state: &mut State) {
        while state.sending.has_room() {
            match state.core.next(inet::now()) {
                Next::Send(ready) => {
                    let bytes = ready.packet.bytes();
                    let mtu = self.device.mtu();
                    let slot = state.sending.push(ToSeal { ready, mtu }, bytes);
                    workers::crypt(Work::Seal(self.clone(), slot));
                }
                Next::Wait { initiate: true } => {
                    workers::shake(Job::Initiate(self.clone()));
                    break;
                }
                _ => break,
            }
        }
        self.arm(state);
    }

    /// Sends the packets that wait.
    pub fn send_staged(self: &Arc<Self>) {
        self.flush(&mut self.state.lock());
    }

    /// Gives the peer a sign of life: packets that wait, or an empty one.
    pub fn keep_alive(self: &Arc<Self>) {
        self.keep_alive_as(&mut self.state.lock());
    }

    fn keep_alive_as(self: &Arc<Self>, state: &mut State) {
        if state.gone {
            return;
        }
        if state.core.staged() == 0 {
            let old = state.core.stage(Batch::EMPTY);
            debug_assert!(old.is_empty());
        }
        self.flush(state);
    }

    /// Sends `runs` of messages of `segment` bytes to where the peer is, and
    /// says whether they left.
    fn post(
        &self,
        class: u8,
        segment: usize,
        bytes: usize,
        runs: impl IntoIterator<Item = buffer::Bytes>,
    ) -> bool {
        let Some(endpoint) = self.state.lock().endpoint else {
            return false;
        };
        let mut used = endpoint;
        let left = self.device.send(&mut used, class, segment, runs);
        if used != endpoint {
            let mut state = self.state.lock();
            if state.endpoint == Some(endpoint) {
                state.endpoint = Some(used);
            }
        }
        if left.is_ok() {
            self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
        }
        left.is_ok()
    }

    /// Sends a message of a handshake.
    pub fn post_handshake(&self, message: &[u8]) {
        /// Linux gives them the class AF41, as so little has to get through.
        const CLASS: u8 = 0x88;
        let bytes = buffer::Bytes::copy_from(message);
        if self.post(CLASS, message.len(), message.len(), [bytes]) {
            self.device.count(Count::Sent(message.len()));
        }
    }

    /// Goes on with what is sealed. `turn` says that the caller has the
    /// line already.
    pub fn drain_sealed(self: &Arc<Self>, turn: bool) {
        let mut state = self.state.lock();
        if !turn && !state.sending.start() {
            return;
        }
        for _ in 0..BUDGET {
            let Some(done) = state.sending.pop() else {
                return self.flush(&mut state);
            };
            drop(state);
            if let Some(sealed) = done {
                self.leave(sealed);
            }
            state = self.state.lock();
        }
        workers::crypt(Work::DrainSealed(self.clone()));
    }

    fn leave(self: &Arc<Self>, sealed: Sealed) {
        let Sealed {
            runs,
            segment,
            messages,
            bytes,
            class,
            empty,
        } = sealed;
        let left = self.post(class, segment, bytes, runs);
        if left {
            // The last is what is left of the bytes. Linux counts messages
            // without their headers.
            for at in 0..messages {
                let len = segment.min(bytes - at * segment);
                self.device.count(Count::Sent(len - Data::LEN));
            }
        }
        let mut state = self.state.lock();
        if state.core.sent(empty || !left, inet::now(), number()) {
            workers::shake(Job::Initiate(self.clone()));
        }
        self.arm(&mut state);
    }

    /// Has messages that came opened, if there is room for them.
    pub fn take(self: &Arc<Self>, sealed: ToOpen) {
        let bytes = sealed.data.pieces().iter().map(|piece| piece.capacity());
        let bytes = bytes.sum();
        let mut state = self.state.lock();
        if state.gone {
            return;
        }
        if !state.receiving.has_room() {
            drop(state);
            return self.device.count(Count::ReceiveDropped);
        }
        let slot = state.receiving.push(sealed, bytes);
        workers::crypt(Work::Open(self.clone(), slot));
    }

    /// Goes on with what is opened, as [`Peer::drain_sealed`] does.
    pub fn drain_opened(self: &Arc<Self>, turn: bool) {
        let mut state = self.state.lock();
        if !turn && !state.receiving.start() {
            return;
        }
        for _ in 0..BUDGET {
            let Some(done) = state.receiving.pop() else {
                return;
            };
            drop(state);
            if let Some(opened) = done {
                self.arrive(opened);
            }
            state = self.state.lock();
        }
        workers::crypt(Work::DrainOpened(self.clone()));
    }

    /// Hands up the packets that did not come before.
    fn arrive(self: &Arc<Self>, mut opened: Opened) {
        if !self.accept(&mut opened) {
            return;
        }
        let Some(table) = self.device.table.get() else {
            return;
        };
        for text in opened.texts {
            let packet = opened.buffer.slice(text.place);
            let len = packet.len() + super::crypt::AROUND;
            if !packet.is_empty() {
                let Ok(inner) = inner::read(&packet, packet.len()) else {
                    self.device.count(Count::ReceiveError);
                    continue;
                };
                let owner = table.peer(inner.source);
                if !owner.is_some_and(|owner| Arc::ptr_eq(owner, self)) {
                    self.device.count(Count::ReceiveError);
                    continue;
                }
                self.hand_up(packet.slice(0..inner.len), inner.source.is_ipv6());
            }
            self.count_received(len);
        }
    }

    fn hand_up(&self, packet: buffer::Bytes, v6: bool) {
        let kind = match v6 {
            true => ethertype::IPV6,
            false => ethertype::IPV4,
        };
        let mut packet = Packet::from_wire(packet);
        // Nobody but the peer can have changed it.
        packet.checksum = net::bytes::Checksum::Valid;
        if let Some(port) = self.device.port() {
            let header = Header::new(Mac::ZERO, Mac::ZERO, kind);
            backlog::receive(&port, Frame::new(header, packet));
        }
    }

    pub fn count_received(&self, len: usize) {
        self.received.fetch_add(len as u64, Ordering::Relaxed);
        self.device.count(Count::Received(len));
    }

    /// Keeps the texts of `opened` that did not come before, and says
    /// whether there are any.
    fn accept(self: &Arc<Self>, opened: &mut Opened) -> bool {
        let now = inet::now();
        let mut state = self.state.lock();
        let (mut agreed, mut initiate) = (false, false);
        opened.texts.retain(|text| {
            let empty = text.place.is_empty();
            let received = state.core.received(&opened.key, text.counter, empty, now);
            let Some(received) = received else {
                return false;
            };
            if let Some(gone) = received.gone {
                self.indexes().remove(gone.local());
            }
            agreed |= received.agreed;
            initiate |= received.initiate;
            true
        });
        if opened.texts.is_empty() {
            return false;
        }
        state.endpoint = Some(opened.from);
        if initiate {
            workers::shake(Job::Initiate(self.clone()));
        }
        if agreed {
            state.last_handshake = time::realtime();
            self.flush(&mut state);
        }
        self.arm(&mut state);
        true
    }

    /// Takes the key of a handshake into use.
    pub fn agree(self: &Arc<Self>, key: Keypair) {
        let key = Arc::new(key);
        let mut state = self.state.lock();
        if state.gone {
            return self.indexes().remove(key.local());
        }
        self.indexes().agree(self, &key);
        if key.is_initiator() {
            state.last_handshake = time::realtime();
        }
        for gone in state.core.add(key, inet::now()).into_iter().flatten() {
            self.indexes().remove(gone.local());
        }
        self.arm(&mut state);
    }

    pub fn initiated(self: &Arc<Self>) {
        let mut state = self.state.lock();
        state.core.timers.initiated(inet::now(), number());
        self.arm(&mut state);
    }

    pub fn responded(self: &Arc<Self>) {
        let mut state = self.state.lock();
        state.core.timers.responded(inet::now());
        self.arm(&mut state);
    }

    /// A message of a handshake came that is the peer's.
    pub fn heard(self: &Arc<Self>) {
        let mut state = self.state.lock();
        state.core.timers.received(inet::now());
        self.arm(&mut state);
    }

    /// Has the timer run when the next thing is due. One that runs too early
    /// is left, as most packets put off what is due.
    fn arm(self: &Arc<Self>, state: &mut State) {
        if state.gone {
            return;
        }
        let Some(next) = state.core.timers.next().map(kernel_instant) else {
            return;
        };
        if state.armed.is_some_and(|armed| armed.deadline() <= next) {
            return;
        }
        if let Some(armed) = state.armed.replace(timer::arm(next, self.clone())) {
            timer::cancel(armed);
        }
    }

    /// The interface came up.
    pub fn start(self: &Arc<Self>) {
        let mut state = self.state.lock();
        state.core.timers.start();
        match state.core.timers.interval() {
            Some(_) => self.keep_alive_as(&mut state),
            None => self.flush(&mut state),
        }
    }

    /// The interface went down: nothing waits any more, and the keys go.
    pub fn stop(&self) {
        let staged = {
            let mut state = self.state.lock();
            state.core.timers.stop();
            state.core.unstage()
        };
        self.count_dropped(staged);
        self.wipe();
    }

    /// Wipes all keys.
    pub fn wipe(&self) {
        let mut shaking = self.shaking.lock();
        shaking.handshake.clear();
        if let Some(index) = shaking.index.take() {
            self.indexes().remove(index);
        }
        let mut state = self.state.lock();
        let gone = state.core.clear();
        let waiting = (state.sending.clear(), state.receiving.clear());
        for gone in gone.iter().flatten() {
            self.indexes().remove(gone.local());
        }
        drop(state);
        waiting.0.iter().for_each(|slot| drop(slot.take()));
        waiting.1.iter().for_each(|slot| drop(slot.take()));
    }

    /// Lets no key seal any more, because this side is `identity` from here
    /// on.
    pub fn identify(&self, identity: Option<&Identity>) {
        self.shaking.lock().handshake.identify(identity);
        self.state.lock().core.stop_sealing();
    }

    pub fn preshare(&self, key: Secret<32>) {
        self.shaking.lock().handshake.preshare(key);
    }

    /// Sets how often the peer gets a sign of life, zero for never, and
    /// gives one at once if it got none before and the interface is up.
    pub fn set_interval(self: &Arc<Self>, seconds: u16, up: bool) {
        let mut state = self.state.lock();
        let timers = &mut state.core.timers;
        let first = timers.interval().is_none();
        timers.set_interval(Some(Duration::from_secs(seconds.into())));
        if first && seconds != 0 && up {
            self.keep_alive_as(&mut state);
        }
    }

    /// Takes the peer out of use for good.
    pub fn end(&self) {
        let armed = {
            let mut state = self.state.lock();
            state.gone = true;
            state.armed.take()
        };
        armed.map(timer::cancel);
        self.stop();
    }
}

impl Expiry for Peer {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let mut state = self.state.lock();
        if state.armed != Some(key) {
            return;
        }
        state.armed = None;
        let due = state.core.expire(inet::now());
        if due.forget_source {
            if let Some(endpoint) = &mut state.endpoint {
                endpoint.forget_source();
            }
        }
        let given_up = due.give_up.then(|| state.core.unstage());
        if due.initiate {
            workers::shake(Job::Initiate(self.clone()));
        }
        if due.wipe {
            workers::shake(Job::Wipe(self.clone()));
        }
        if due.keepalive {
            self.keep_alive_as(&mut state);
        }
        self.arm(&mut state);
        drop(state);
        self.count_dropped(given_up.into_iter().flatten());
    }
}
