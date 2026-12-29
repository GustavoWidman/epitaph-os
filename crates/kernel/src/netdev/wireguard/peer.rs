//! A peer: its keys, the packets on their way to it and from it, and where
//! it is.
//!
//! A packet takes its counter and its place in the [`Line`] at once, under
//! the lock of the peer, so that they are in the same order. Sealed, the
//! packets leave in that order. Those that come are opened in any order, and
//! go on in the order they came: the window of the key sees them then.
//!
//! A peer that has something for the workers to do is in their queue
//! once. Who takes it from there does one thing, and has put it back before
//! if there is more, so that others help.
//!
//! What handshakes need is under a lock that sleeps, as they take long. Who
//! holds it may take the lock of the state, and not the other way round.
//!
//! A peer that is removed gives up its keys at once. Its lines are emptied
//! then, so only a worker that is about to seal or open with a key still has
//! it, and wipes it when it is done. Nobody waits for that.

mod record;

use alloc::sync::Arc;
use core::{
    mem,
    net::{IpAddr, SocketAddr, SocketAddrV6},
    sync::atomic::{AtomicU64, AtomicU8, Ordering},
    time::Duration,
};

use net::{
    charge::Charge,
    route::scope,
    wire::ethernet::{ethertype, Header, Mac},
    Packet,
};
use wireguard::{
    chain::Link,
    cookie::Signer,
    handshake::Handshake,
    inner,
    message::Data,
    peer::{Next, Peer as Core},
    transport::Keypair,
    PublicKey, Secret,
};

use super::{
    crypt::{self, Batch, Opened, Sealed, ToOpen, ToSeal},
    handshake,
    index::Indexes,
    line::{Line, Slot},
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
const BUDGET: usize = 8;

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

/// What a worker does with a peer's packets.
enum Work {
    Seal(Arc<Slot<ToSeal, Sealed>>, ToSeal),
    Open(Arc<Slot<ToOpen, Opened>>, ToOpen),
    /// Goes on with a line in the place of who had it for long.
    DrainSealed,
    DrainOpened,
}

/// What takes a thread besides packets, as it may sleep or takes long.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Job {
    Initiate = 1,
    Wipe = 2,
}

#[derive(Default)]
struct State {
    core: Core<Batch>,
    endpoint: Option<Endpoint>,
    sending: Line<ToSeal, Sealed>,
    receiving: Line<ToOpen, Opened>,
    /// A worker is to go on with the line, as who had it did so for long.
    drain_sealed: bool,
    drain_opened: bool,
    /// The next packet to begin with is one to open, if there are both.
    opens: bool,
    /// The workers have it in their queue.
    queued: bool,
    /// When the last handshake ended, since 1970.
    last_handshake: Duration,
    armed: Option<TimerKey>,
    /// It was removed, and nothing comes back to it.
    gone: bool,
}

impl State {
    fn has_work(&self) -> bool {
        self.drain_sealed || self.drain_opened || self.sending.waits() || self.receiving.waits()
    }

    fn work(&mut self) -> Option<Work> {
        if mem::take(&mut self.drain_sealed) {
            return Some(Work::DrainSealed);
        }
        if mem::take(&mut self.drain_opened) {
            return Some(Work::DrainOpened);
        }
        self.opens = !self.opens;
        if self.receiving.waits() && (self.opens || !self.sending.waits()) {
            let (slot, sealed) = self.receiving.begin()?;
            return Some(Work::Open(slot, sealed));
        }
        let (slot, ready) = self.sending.begin()?;
        Some(Work::Seal(slot, ready))
    }
}

pub struct Peer {
    /// Its place among the peers of the device.
    pub id: u64,
    pub key: PublicKey,
    pub device: Arc<Wireguard>,
    pub shaking: Mutex<Shaking>,
    state: IrqSpinLock<State>,
    /// The [`Job`]s to do. While there are any, the peer is in the queue for
    /// them.
    jobs: AtomicU8,
    /// Lead to the next peer that has packets, and to the next with jobs.
    pub crypt: Link<Peer>,
    pub shake: Link<Peer>,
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
    pub fn new(device: Arc<Wireguard>, id: u64, key: PublicKey) -> Arc<Peer> {
        Peer::with(device, id, key, Handshake::new(key), State::default())
    }

    fn with(
        device: Arc<Wireguard>,
        id: u64,
        key: PublicKey,
        handshake: Handshake,
        state: State,
    ) -> Arc<Peer> {
        Arc::new(Peer {
            id,
            key,
            device,
            shaking: Mutex::new(Shaking {
                handshake,
                signer: Signer::new(&key),
                index: None,
            }),
            state: IrqSpinLock::new(state),
            jobs: AtomicU8::new(0),
            crypt: Link::default(),
            shake: Link::default(),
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

    /// Has a thread do `job`, unless the peer is gone.
    fn ask(self: &Arc<Self>, state: &State, job: Job) {
        if !state.gone && self.jobs.fetch_or(job as u8, Ordering::AcqRel) == 0 {
            self.device.seats.shake(self.clone());
        }
    }

    /// Does the jobs that somebody asked for.
    pub fn run_jobs(self: &Arc<Self>) {
        let jobs = self.jobs.swap(0, Ordering::AcqRel);
        if jobs & Job::Wipe as u8 != 0 {
            self.wipe();
        }
        if jobs & Job::Initiate as u8 != 0 {
            handshake::initiate(self);
        }
    }

    /// How many things somebody is still to do for it, among them its packets
    /// that are on their way, but not those that wait for a key.
    pub fn under_way(&self) -> usize {
        let state = self.state.lock();
        let of_lines = state.sending.under_way() + state.receiving.under_way();
        of_lines + usize::from(self.jobs.load(Ordering::Acquire) != 0)
    }

    /// Has a worker look at the peer if there is something to do. One that is
    /// gone has nothing.
    fn queue(self: &Arc<Self>, state: &mut State) {
        if !state.queued && !state.gone && state.has_work() {
            state.queued = true;
            self.device.seats.crypt(self.clone());
        }
    }

    /// Does one thing for the packets, and leaves the rest to who is next.
    pub fn work(self: &Arc<Self>) {
        let work = {
            let mut state = self.state.lock();
            let work = state.work();
            state.queued = false;
            self.queue(&mut state);
            work
        };
        match work {
            Some(Work::Seal(slot, ready)) => {
                let messages = ready.messages();
                let sealed = crypt::seal(ready);
                if sealed.is_none() {
                    self.count(Count::SendError, messages);
                }
                slot.finish(sealed);
                self.drain_sealed(false);
            }
            Some(Work::Open(slot, sealed)) => {
                slot.finish(crypt::open(sealed));
                self.drain_opened(false);
            }
            Some(Work::DrainSealed) => self.drain_sealed(true),
            Some(Work::DrainOpened) => self.drain_opened(true),
            None => {}
        }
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
                    state.sending.push(ToSeal { ready, mtu }, bytes);
                }
                Next::Wait { initiate } => {
                    // Nobody knows for how long. Who sent them may send to
                    // others meanwhile.
                    let waiting = state.core.waiting();
                    waiting.for_each(|batch| batch.let_go());
                    if initiate {
                        self.ask(state, Job::Initiate);
                    }
                    break;
                }
                Next::Nothing => break,
            }
        }
        self.queue(state);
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
    /// says whether they left. Until then they take what `buffer` says of the
    /// send buffer that it is of.
    fn post(
        &self,
        class: u8,
        segment: usize,
        bytes: usize,
        runs: impl IntoIterator<Item = buffer::Bytes>,
        buffer: Option<Charge>,
    ) -> bool {
        let Some(endpoint) = self.state.lock().endpoint else {
            return false;
        };
        let mut used = endpoint;
        let left = self.device.send(&mut used, class, segment, runs, buffer);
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
        if self.post(CLASS, message.len(), message.len(), [bytes], None) {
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
        state.drain_sealed = true;
        self.queue(&mut state);
    }

    fn leave(self: &Arc<Self>, sealed: Sealed) {
        let Sealed {
            runs,
            segment,
            messages,
            bytes,
            class,
            empty,
            charge,
            buffer,
        } = sealed;
        let left = self.post(class, segment, bytes, runs, buffer);
        drop(charge);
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
            self.ask(&state, Job::Initiate);
        }
        self.arm(&mut state);
    }

    /// Has messages that came opened, if there is room for them. They keep
    /// `bytes`.
    pub fn take(self: &Arc<Self>, sealed: ToOpen, bytes: usize) {
        let mut state = self.state.lock();
        if state.gone {
            return;
        }
        if !state.receiving.has_room() {
            drop(state);
            return self.device.count(Count::ReceiveDropped);
        }
        state.receiving.push(sealed, bytes);
        self.queue(&mut state);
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
        state.drain_opened = true;
        self.queue(&mut state);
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
            let len = packet.len() + crypt::AROUND;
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
            self.ask(&state, Job::Initiate);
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
        drop(waiting);
    }

    /// Wipes all that is secret, also what is shared before a handshake.
    pub fn forget(&self) {
        let mut shaking = self.shaking.lock();
        shaking.handshake.forget();
        shaking.signer.forget();
        drop(shaking);
        self.wipe();
    }

    /// Lets no key seal any more, because this side is someone else from here
    /// on.
    pub fn stop_sealing(&self) {
        self.state.lock().core.stop_sealing();
    }

    pub fn preshared(&self) -> Secret<32> {
        self.shaking.lock().handshake.preshared().clone()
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

    #[cfg(feature = "ktest")]
    pub fn test_key(&self) -> Option<Arc<Keypair>> {
        self.state.lock().core.keys().next().cloned()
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
        self.forget();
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
            self.ask(&state, Job::Initiate);
        }
        if due.wipe {
            self.ask(&state, Job::Wipe);
        }
        if due.keepalive {
            self.keep_alive_as(&mut state);
        }
        self.arm(&mut state);
        drop(state);
        self.count_dropped(given_up.into_iter().flatten());
    }
}
