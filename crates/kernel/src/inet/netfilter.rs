//! The packet filter of a network namespace: its ruleset and connections,
//! and the places on a packet's way where it goes through them.
//!
//! What rules say and what connections are is the `filter` crate's. Here
//! packets are handed to it at the hooks, with what it asks of the kernel
//! around it, and netlink's batches of changes are published.
//!
//! A mask says which hooks have anything to do, and is all that a packet
//! reads where there are no rules. The ruleset itself is an immutable
//! snapshot that a queue takes once for all its packets. Those who change it
//! take a lock that sleeps, work on a copy and publish that.

use alloc::{format, string::String, sync::Arc};
use core::{
    cell::Cell,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::UserNs;
use filter::{
    conntrack::{
        settings::Setting,
        tuple::{self, Tuple},
        zone::Zone,
        Event, Space, PARTS,
    },
    context::{
        self, Context, Device, Hook, Id, Lookup, Meta, Origin, Query, Reject, Route as Answer,
        Socket as Found, State,
    },
    hooks::Outcome,
    lock,
    ruleset::{Limits, Ruleset},
};
use klog::Level;
use net::{
    bytes::Packet,
    icmp::Error,
    ip::{self, Datagram},
    route::Flow,
    tcp::{reset_for, Segment},
    wire::{
        ethernet::{ethertype, Header, TAG},
        tcp::Flags,
    },
};

use super::{icmp, now, spread, tcp, udp, Queue, Sender};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    cgroup::memory,
    log,
    mm::asked,
    namespace::Net,
    netdev::{netlink, Config, Link, LOOPBACK},
    percpu,
    procfs::Piece,
    random,
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
    },
    sync::{IrqSpinLock, Mutex, MutexGuard, Published},
    time,
};

pub mod bridge;
pub mod frame;
pub mod legacy;
pub mod queue;
pub mod record;

pub use queue::{proc_queues, LetGo, Next};

/// Set by the first rule of any namespace that looks at the supplementary
/// groups of socket owners, and never cleared.
static ASKS_GROUPS: AtomicBool = AtomicBool::new(false);

/// Whether packets need the supplementary groups of their socket's owner.
#[inline]
pub(super) fn asks_groups() -> bool {
    ASKS_GROUPS.load(Ordering::Relaxed)
}

/// What the rules of `net` may take: a namespace that anybody may make has
/// less, and only there the way of a packet has a bound.
pub fn limits(net: &Net) -> Limits {
    match net.origin.owner.is_initial() {
        true => Limits {
            memory: 1 << 30,
            ..Limits::NONE
        },
        false => Limits {
            memory: 64 << 20,
            steps: 1 << 20,
        },
    }
}

/// How often a share of what timed out is taken away, while there is much that
/// does.
const SWEEP: Duration = Duration::from_secs(1);
/// After how many such shares all had their turn.
const SHARES: u32 = 16;
/// Of no more than so many connections and addresses all have their turn
/// at once. The timer then comes again when the last one would have had it.
const FEW: usize = 1024;
/// The hooks of a packet that leaves this machine, of either family.
const LEAVING: u32 = {
    let hooks = Hook::Output.bit() | Hook::Postrouting.bit();
    hooks | hooks << V6_HOOKS
};
/// The hooks of a packet from this machine to itself.
const LOCAL: u32 = LEAVING | {
    let hooks = Hook::Prerouting.bit() | Hook::Input.bit();
    hooks | hooks << V6_HOOKS
};
/// Where the hooks of IPv6 start in the mask.
const V6_HOOKS: u32 = 8;

/// The ruleset as a CPU has it, so that no two count the same references.
pub type Rules = Arc<Arc<Ruleset>>;

/// The filter of a network namespace.
#[derive(Default)]
pub struct Netfilter {
    /// Which hooks do something, as [`filter::hooks::Hooks::active`] says.
    active: AtomicU32,
    published: Published<Arc<Ruleset>>,
    /// Held by who changes the ruleset.
    writer: Mutex<()>,
    /// How often programs changed the ruleset or a set of ipset.
    changes: AtomicU64,
    /// How often they had when the next kernel could have gone on with it.
    checked: AtomicU64,
    /// Namespace switches under `/proc/sys/net/bridge`.
    pub bridge: bridge::Settings,
    /// NFLOG subscriptions indexed by the 16-bit group number.
    pub logs: filter::nflog::Groups<netlink::NetlinkSocket>,
    /// The packets that wait for what programs say of them.
    pub queues: filter::queue::Queues<netlink::NetlinkSocket, Next>,
    pub space: Space,
    pub ipsets: filter::ipset::Sets,
    /// The lists of the match `recent`.
    pub recent: filter::recent::Lists,
    /// The timer that takes away what timed out runs.
    sweeping: AtomicBool,
    /// Held while it does, and until it has told of that.
    sweeper: IrqSpinLock<()>,
    /// Another kernel is to go on, or this one has not all that the last one
    /// left: see [`rest`].
    rests: AtomicBool,
    /// The namespace went.
    ended: AtomicBool,
}

impl Netfilter {
    /// Active hooks for a frame resuming after neighbour resolution.
    pub fn active_hooks(&self) -> u32 {
        self.active.load(Ordering::Acquire)
    }

    /// The ruleset there is.
    pub fn ruleset(&self) -> Arc<Ruleset> {
        match self.published.get() {
            Some(ruleset) => Arc::clone(&ruleset),
            None => Arc::new(Ruleset::new()),
        }
    }

    /// Whether a packet that this machine sends itself has anything to go
    /// through.
    #[inline]
    pub fn sees_local(&self) -> bool {
        self.active.load(Ordering::Acquire) & LOCAL != 0
    }

    /// Keeps others from changing the ruleset.
    pub fn writer(&self) -> MutexGuard<'_, ()> {
        self.writer.lock()
    }

    /// Says that programs changed something, while the [writer](Self::writer) is
    /// held.
    pub fn changed(&self) {
        self.changes.fetch_add(1, Ordering::Relaxed);
    }

    /// Makes `ruleset` the one that packets go through, in the place of
    /// `old`. Waits for those on their way through that: much may go with
    /// it, and not in an interrupt, where the last of them may be.
    pub fn publish(&self, net: &Net, old: Arc<Ruleset>, ruleset: Ruleset) {
        self.changed();
        let hooks = &ruleset.hooks;
        if hooks.asks_groups() {
            // Before the rules, so that what is sent once they are there
            // has its groups.
            ASKS_GROUPS.store(true, Ordering::Relaxed);
        }
        let active = hooks.active();
        if hooks.tracks() {
            self.space.open(&Machine::of(net, &net.config()));
        }
        if hooks.accounts() {
            self.space.settings.set(Setting::Accounting, 1);
        }
        let loses = old.hooks.loses(hooks);
        self.published.lock().publish(Arc::new(ruleset));
        self.active.store(active, Ordering::Release);
        if self.is_timed() {
            self.sweep(net);
        }
        gone(old);
        // As on Linux, nothing waits any longer once a chain is gone, wherever
        // it waited. Nobody is on the way to a queue from there any more.
        if loses {
            self.queues.drop_all();
        }
    }

    /// Whether anything goes once its time is over.
    fn is_timed(&self) -> bool {
        self.space.count() != 0 || self.ipsets.timed() != 0 || self.ruleset().is_timed()
    }

    /// Whether little enough times out to look at all of it at once.
    fn has_few(&self) -> bool {
        self.space.count() + self.ipsets.timed() <= FEW
    }

    /// Whether the timer of [`Netfilter::sweep`] runs.
    #[cfg(feature = "ktest")]
    pub fn is_sweeping(&self) -> bool {
        self.sweeping.load(Ordering::Acquire)
    }

    /// Starts the timer that takes away what timed out. It runs until there is
    /// nothing left that does, and whoever adds the first such thing after that
    /// starts it again.
    pub fn sweep(&self, net: &Net) {
        if self.ended.load(Ordering::Relaxed) || self.sweeping.swap(true, Ordering::AcqRel) {
            return;
        }
        let sweep = Arc::new(Sweep {
            net: net.clone(),
            turn: AtomicU32::new(0),
        });
        timer::arm(time::now() + SWEEP, sweep);
    }

    /// Takes the rules and the connections away, once nobody is in the
    /// namespace.
    pub fn end(&self) {
        self.ended.store(true, Ordering::Relaxed);
        self.active.store(0, Ordering::Relaxed);
        let last = self.published.get().map(|last| (*last).clone());
        if let Some(last) = last {
            self.published.lock().publish(Arc::new(Ruleset::new()));
            gone(last);
        }
        self.queues.close(None);
        self.ipsets.clear();
        self.space.listen(0);
        self.space.forget(now(), |_| true);
    }
}

/// Waits until nobody else has a ruleset that is not published any more, and
/// frees it.
///
/// Packets take no lock for it. A queue has it for as long as it hands on the
/// packets that it took at once, and whoever comes later finds the new one. How
/// long each packet may be on its way has a bound, so this ends.
fn gone(ruleset: Arc<Ruleset>) {
    const PAUSE: Duration = Duration::from_millis(1);
    while Arc::strong_count(&ruleset) > 1 {
        sched::sleep(PAUSE);
    }
}

/// Has something happen between the last two looks of [`Sweep`], for a test.
#[cfg(feature = "ktest")]
pub mod pause {
    use alloc::boxed::Box;
    use core::sync::atomic::AtomicUsize;

    use crate::sync::IrqSpinLock;

    /// How often the timer came.
    pub static RUNS: AtomicUsize = AtomicUsize::new(0);

    type Event = Box<dyn FnOnce() + Send>;

    static EVENT: IrqSpinLock<Option<Event>> = IrqSpinLock::new(None);

    /// Has `event` run on the interrupt of the next timer that finds nothing
    /// left, or no event at all.
    pub fn set(event: Option<Event>) {
        let old = core::mem::replace(&mut *EVENT.lock(), event);
        drop(old);
    }

    pub(super) fn rests() {
        let event = EVENT.lock().take();
        if let Some(event) = event {
            event();
        }
    }
}

/// The timer of a namespace's filter.
struct Sweep {
    net: Net,
    turn: AtomicU32,
}

impl Sweep {
    /// Takes out what timed out of one share of the tables, or of all. A
    /// set that rules add to is looked at as a whole, once in all the turns, as
    /// one that is full takes out itself what timed out.
    fn take_out(&self) {
        let filter = &self.net.netfilter;
        let turn = self.turn.fetch_add(1, Ordering::Relaxed) % SHARES;
        let has_few = filter.has_few();
        let shares = if has_few { 0..SHARES } else { turn..turn + 1 };
        for share in shares {
            filter.space.sweep(now(), share as usize);
            filter.ipsets.sweep(now(), share as usize);
        }
        if has_few || turn == 0 {
            filter.ruleset().sweep(now());
        }
    }
}

impl Expiry for Sweep {
    fn expire(self: Arc<Self>, _: TimerKey) {
        let filter = &self.net.netfilter;
        #[cfg(feature = "ktest")]
        pause::RUNS.fetch_add(1, Ordering::Relaxed);
        {
            let _sweeper = filter.sweeper.lock();
            if !filter.rests.load(Ordering::Acquire) {
                self.take_out();
                tell(&self.net);
            }
        }
        if filter.is_timed() && !filter.ended.load(Ordering::Relaxed) {
            let shares = if filter.has_few() { SHARES } else { 1 };
            timer::arm(time::now() + SWEEP * shares, self);
            return;
        }
        #[cfg(feature = "ktest")]
        pause::rests();
        // What came since the look above found the timer running. Both sides
        // swap the same flag, so either this sees what came, or whoever added
        // it sees that the timer does not run.
        filter.sweeping.swap(false, Ordering::AcqRel);
        if filter.is_timed() {
            filter.sweep(&self.net);
        }
    }
}

/// Has nothing change any more in the filter of a namespace without packets, once
/// all who listen have heard of it. The next kernel has the same until its
/// sockets and interfaces are what they were: nobody would hear what timed out
/// meanwhile, and the connections by an address would seem to have lost it.
pub fn rest(net: &Net) {
    let filter = &net.netfilter;
    filter.rests.store(true, Ordering::Release);
    drop(filter.sweeper.lock());
    deliver(net);
}

/// The end of a [`rest`]. Does what was left until then. After a start the cards
/// are up and have the addresses that they had, those in question among them, so
/// a connection that goes out with one that is not there has lost it for good.
pub fn go_on(net: &Net) {
    net.netfilter.rests.store(false, Ordering::Release);
    addresses_changed(net);
    tell(net);
}

/// Tells who listens what became of connections, unless the filter rests.
pub fn tell(net: &Net) {
    let filter = &net.netfilter;
    if filter.space.has_events() && !filter.rests.load(Ordering::Acquire) {
        deliver(net);
    }
}

fn deliver(net: &Net) {
    for (event, message) in net.netfilter.space.events() {
        netlink::filter_event(net, message, Event::group(event));
    }
}

/// Forgets the connections that go out with an address which an interface
/// no longer has.
pub fn addresses_changed(net: &Net) {
    let space = &net.netfilter.space;
    if space.count() == 0 || net.netfilter.rests.load(Ordering::Acquire) {
        return;
    }
    let config = net.config();
    space.forget(now(), |conn| {
        let index = conn.masquerade.load(Ordering::Relaxed);
        if index == 0 {
            return false;
        }
        let address = tuple::ip(conn.reply.dst, conn.reply.v6);
        let link = config.link(index).filter(|link| link.is_up());
        link.is_none() || config.address(index, address).is_none()
    });
    tell(net);
}

/// Where the TCP connection that a socket has at `local` with `remote` went
/// when it began.
pub fn original_destination(
    net: &Net,
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<SocketAddr> {
    let answers = Tuple {
        src: tuple::address(local.ip()),
        dst: tuple::address(remote.ip()),
        sport: local.port(),
        dport: remote.port(),
        protocol: ip::TCP,
        v6: local.is_ipv6(),
    };
    let (conn, _) = net.netfilter.space.find(&answers, Zone::default(), now())?;
    let first = &conn.original;
    Some(SocketAddr::new(tuple::ip(first.dst, first.v6), first.dport))
}

/// `/proc/net/nf_conntrack`
pub fn proc_connections(net: &Net, _: &UserNs, piece: &mut Piece) {
    let (space, now) = (&net.netfilter.space, now());
    let list = |part, from| Ok(space.some(part, from, Piece::MOST));
    piece.by_key((0..PARTS).enumerate(), list, |piece, _, _, conn| {
        let _ = space.show(&conn, now, &mut piece.lines);
    });
}

/// `/proc/sys/net/netfilter/nf_conntrack_count`
pub fn proc_count(net: &Net) -> String {
    format!("{}\n", net.netfilter.space.count())
}

/// `/proc/sys/net/netfilter/nf_conntrack_buckets`
pub fn proc_buckets(net: &Net) -> String {
    format!("{}\n", net.netfilter.space.buckets())
}

/// Takes any number of lists for the table that Linux would take. How many
/// there are follows from how many connections there may be, so it changes
/// nothing.
pub fn set_buckets(net: &Net, count: u32) -> Result<(), Errno> {
    if *net != Net::INITIAL {
        return Err(Errno::EOPNOTSUPP);
    }
    match count {
        0 => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

/// Refuses to change what is only for reading.
pub fn set_fixed(_: &Net, _: &[u8]) -> Result<(), Errno> {
    Err(Errno::EPERM)
}

/// A file of `/proc/sys/net/netfilter`.
pub fn proc_setting(net: &Net, setting: Setting) -> String {
    format!("{}\n", net.netfilter.space.settings.get(setting))
}

pub fn set_setting(net: &Net, setting: Setting, value: i32) -> Result<(), Errno> {
    let value = u32::try_from(value).map_err(|_| Errno::EINVAL)?;
    if value > setting.most() {
        return Err(Errno::EINVAL);
    }
    // How much memory connections take is the host's to say.
    if setting == Setting::Max && *net != Net::INITIAL {
        return Err(Errno::EPERM);
    }
    net.netfilter.space.settings.set(setting, value);
    Ok(())
}

/// Says how the filter's locks work here, once the CPUs are up.
pub fn init() {
    queue::init();
    lock::set_host(lock::Host {
        mask: || CurrentArch::cpu().disable_interrupts(),
        restore: |enabled| CurrentArch::cpu().restore_interrupts(enabled),
        cpu: || percpu::this().id,
        cpus: percpu::all().count(),
        now: || now().nanos(),
    });
}

impl Device for Link {
    fn index(&self) -> u32 {
        Link::index(self)
    }

    fn name(&self) -> [u8; 16] {
        self.interface.name.padded()
    }

    fn kind(&self) -> u16 {
        self.interface.hardware_type()
    }

    fn group(&self) -> u32 {
        self.group
    }

    fn driver(&self) -> &'static str {
        self.interface.what().name().unwrap_or_default()
    }
}

/// What rules ask of the kernel.
pub struct Machine<'a> {
    net: &'a Net,
    config: &'a Config,
    /// What the packet comes from.
    sender: Option<Found>,
    /// There was no memory for something that a program asked for.
    is_short: Cell<bool>,
}

impl<'a> Machine<'a> {
    pub fn of(net: &'a Net, config: &'a Config) -> Machine<'a> {
        Machine {
            net,
            config,
            sender: None,
            is_short: Cell::new(false),
        }
    }

    pub fn is_short(&self) -> bool {
        self.is_short.get()
    }
}

/// The packet that a rule asks for the route of.
fn flow_of(query: &Query) -> Flow {
    Flow {
        src: query.src.filter(|src| !src.is_unspecified()),
        iif: match query.iif {
            0 => LOOPBACK,
            iif => iif,
        },
        oif: query.oif,
        mark: query.mark,
        tos: query.tos,
        ..Flow::to(query.dst)
    }
}

impl context::Host for Machine<'_> {
    fn named(&self, id: Id) -> Option<u32> {
        let names = &self.net.origin.owner;
        match id {
            Id::User(uid) => names.global_uid(uid),
            Id::Group(gid) => names.global_gid(gid),
        }
    }

    fn shown(&self, id: Id) -> u32 {
        let names = &self.net.origin.owner;
        match id {
            Id::User(uid) => names.shown_uid(uid),
            Id::Group(gid) => names.shown_gid(gid),
        }
    }

    fn is_home(&self) -> bool {
        crate::process::user_ns() == self.net.origin.owner
    }

    fn ipsets(&self) -> Option<&filter::ipset::Sets> {
        Some(&self.net.netfilter.ipsets)
    }

    fn recent(&self) -> Option<&filter::recent::Lists> {
        Some(&self.net.netfilter.recent)
    }

    fn most_connections(&self) -> usize {
        self.net.netfilter.space.settings.get(Setting::Max) as usize
    }

    fn now(&self) -> net::Instant {
        now()
    }

    /// The caller holds the lock of the ruleset, which others may wait for.
    fn breathe(&self) -> Result<(), Errno> {
        sched::reschedule_if_needed();
        match memory::settle_later() {
            true => Ok(()),
            false => Err(Errno::EINTR),
        }
    }

    fn room(&self, bytes: usize) -> Result<(), Errno> {
        if asked::has_room(bytes) {
            return Ok(());
        }
        self.lacks_room();
        Err(Errno::ENOMEM)
    }

    fn lacks_room(&self) {
        self.is_short.set(true);
    }

    fn clock(&self) -> u64 {
        time::realtime().as_nanos() as u64
    }

    fn random(&self) -> u32 {
        let mut bytes = [0; 4];
        random::fill(&mut bytes);
        u32::from_ne_bytes(bytes)
    }

    fn cpu(&self) -> u32 {
        percpu::this().id as u32
    }

    fn route(&self, query: &Query) -> Option<Answer> {
        let path = self.config.path(&flow_of(query)).ok()?;
        Some(Answer {
            kind: path.kind.rtm(),
            oif: path.oif,
            mtu: path.mtu as u32,
        })
    }

    fn lookup(&self, query: &Query, device: u32) -> Option<Lookup> {
        let found = self.config.find(&flow_of(query)).ok()?;
        Some(Lookup {
            kind: found.route.kind.rtm(),
            oif: found.hop.oif,
            passes: found.passes(device),
            length: found.route.dst.len(),
        })
    }

    fn address_kind(&self, address: IpAddr, device: Option<u32>) -> u8 {
        use net::route::Kind::*;
        if address.is_multicast() {
            return Multicast.rtm();
        }
        if let Some(kind) = self.config.routes.local(address, device) {
            return kind.rtm();
        }
        match address {
            IpAddr::V4(v4) if v4.is_broadcast() || v4.is_unspecified() => Broadcast.rtm(),
            _ => Unicast.rtm(),
        }
    }

    fn source(&self, device: u32, dst: IpAddr) -> Option<IpAddr> {
        let flow = Flow {
            oif: device,
            ..Flow::to(dst)
        };
        let path = self.config.path(&flow).ok();
        let along = path.and_then(|path| self.config.source_along(&path, dst));
        along.or_else(|| self.config.select_source(device, dst))
    }

    fn device_name(&self, device: u32) -> [u8; 16] {
        let link = self.config.link(device);
        link.map_or([0; 16], |link| link.interface.name.padded())
    }

    fn sender(&self) -> Option<Found> {
        self.sender
    }

    fn socket(&self, datagram: &Datagram, device: u32) -> Option<Found> {
        let front = datagram.upper_front();
        let port = |at: usize| u16::from_be_bytes([front[at], front[at + 1]]);
        if front.len() < 4 {
            return None;
        }
        let remote = SocketAddr::new(datagram.src, port(0));
        let local = SocketAddr::new(datagram.dst, port(2));
        match datagram.protocol {
            ip::TCP => tcp::socket_for(self.net, local, remote, device),
            ip::UDP => udp::socket_for(self.net, local, remote, device),
            _ => None,
        }
    }

    fn must_sweep(&self) {
        self.net.netfilter.sweep(self.net);
    }

    fn arp_reply(&self, device: u32, message: &net::wire::arp::Message) {
        if let Some(link) = self.config.link(device) {
            crate::netdev::ethernet::send_arp(&link.interface, message.target_mac, message);
        }
    }

    fn nflog(&self, context: &Context, group: u16, prefix: &[u8], length: Option<u32>) {
        if let Some((socket, message)) = self
            .net
            .netfilter
            .logs
            .record(context, group, prefix, length)
        {
            netlink::filter_log(&socket, message);
        }
    }

    fn reassemble(&self, device: u32, fragment: &Datagram) -> Option<Datagram> {
        let link = self.config.link(device)?;
        super::reassemble(fragment.clone(), link, &mut Queue::new(self.net))
    }

    fn transmit(&self, device: u32, context: &Context, next: Option<IpAddr>) {
        frame::transmit(self.config, device, context, next);
    }

    fn log(&self, level: u8, line: &[u8]) {
        // As on Linux, what other namespaces say is not for the host's log.
        if *self.net != Net::INITIAL {
            return;
        }
        let level = Level::from_number(level.into()).unwrap_or(Level::Warning);
        let text = core::str::from_utf8(line).unwrap_or("netfilter: unreadable prefix");
        log::say(level, format_args!("{text}"));
    }
}

/// Where a packet is when it goes through a hook.
#[derive(Clone, Copy)]
pub struct Crossing<'a> {
    pub hook: Hook,
    /// The links it came by and leaves by, as far as the hook knows them.
    pub iif: Option<&'a Link>,
    pub oif: Option<&'a Link>,
    /// The header of the frame it came in.
    pub ethernet: Option<&'a Header>,
    pub origin: Origin,
    /// The supplementary groups of that socket.
    pub groups: &'a [u32],
    /// What else rules see of it.
    pub sender: Option<Found>,
}

impl<'a> Crossing<'a> {
    pub fn arriving(hook: Hook, link: &'a Link, ethernet: Option<&'a Header>) -> Crossing<'a> {
        Crossing {
            hook,
            iif: Some(link),
            oif: None,
            ethernet,
            origin: Origin::Nobody,
            groups: &[],
            sender: None,
        }
    }
}

/// What becomes of a packet after a hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Passage {
    On,
    /// On, by another route than it had.
    Elsewhere,
    Stopped,
    /// A program decides about it, or was to: whoever sent it has done so.
    Taken,
}

impl Passage {
    #[inline]
    pub fn goes_on(self) -> bool {
        matches!(self, Passage::On | Passage::Elsewhere)
    }
}

impl Queue<'_> {
    /// Whether a packet has anything to go through in `hook`.
    #[inline]
    pub fn is_filtered(&self, hook: Hook, v6: bool) -> bool {
        let bit = hook.bit() << if v6 { V6_HOOKS } else { 0 };
        self.net.netfilter.active.load(Ordering::Acquire) & bit != 0
    }

    /// Whether one that leaves has.
    #[inline]
    pub fn is_filtered_leaving(&self) -> bool {
        self.net.netfilter.active.load(Ordering::Acquire) & LEAVING != 0
    }

    /// The rules as they were when the first packet of the queue came to a
    /// hook.
    fn take_rules(&mut self) -> Option<Rules> {
        let rules = self.rules.take();
        rules.or_else(|| self.net.netfilter.published.get())
    }

    /// Whether fragments have to be put together before the first hook.
    pub fn is_tracked(&mut self) -> bool {
        self.rules = self.take_rules();
        let rules = self.rules.as_ref();
        rules.is_some_and(|rules| rules.hooks.tracks())
    }

    /// Takes `datagram` through a hook, from its start or from where a program
    /// `let_go` of it, and answers its sender if a rule rejects it. When it has
    /// to wait, `next` says what comes behind the hook.
    pub fn pass(
        &mut self,
        config: &Config,
        crossing: Crossing,
        datagram: &mut Datagram,
        meta: &mut Meta,
        let_go: Option<LetGo>,
        next: &dyn Fn() -> Next,
    ) -> Passage {
        let Some(rules) = self.take_rules() else {
            return match let_go {
                None => Passage::On,
                Some(_) => Passage::Stopped,
            };
        };
        let mut bytes = [0; 14 + TAG];
        let ethernet = crossing.ethernet.map(|header| {
            header.emit(&mut bytes);
            &mut bytes[..header.len()]
        });
        let machine = Machine {
            sender: crossing.sender,
            ..Machine::of(self.net, config)
        };
        let mut context = Context {
            hook: crossing.hook,
            ethertype: match datagram.dst {
                IpAddr::V4(_) => ethertype::IPV4,
                IpAddr::V6(_) => ethertype::IPV6,
            },
            datagram,
            ethernet,
            bridge: config.link(meta.bridge_index).map(|link| context::Bridge {
                index: link.index(),
                name: link.name(),
                mac: link.interface.mac.0,
                vlan: None,
            }),
            packet_type: None,
            iif: crossing.iif.map(|link| link as &dyn Device),
            oif: crossing.oif.map(|link| link as &dyn Device),
            meta,
            origin: crossing.origin,
            groups: crossing.groups,
            host: &machine,
            space: &self.net.netfilter.space,
            nfproto: 0,
            reject: None,
        };
        let mut outcome = match let_go {
            None => rules.hooks.run(&mut context),
            Some(let_go) => let_go.go_on(&rules.hooks, &mut context),
        };
        if let Outcome::Queue(_) = outcome {
            let settled = self.settle(&rules.hooks, &mut context, outcome, next);
            let Some(settled) = settled else {
                self.rules = Some(rules);
                return Passage::Taken;
            };
            outcome = settled;
        }
        self.rules = Some(rules);
        match outcome {
            Outcome::Accept => Passage::On,
            Outcome::Reroute => Passage::Elsewhere,
            Outcome::Drop | Outcome::Queue(_) => Passage::Stopped,
            Outcome::Reject(reject) => {
                let index = crossing.iif.map_or(0, Link::index);
                self.reject(datagram, reject, index, meta);
                Passage::Stopped
            }
        }
    }

    /// Tells the sender of `datagram` that it got no further. The answer is
    /// part of the packet's connection, so that its addresses are translated
    /// back.
    fn reject(&mut self, datagram: &Datagram, reject: Reject, index: u32, meta: &Meta) {
        let answer = match reject {
            Reject::Reset => reset(datagram).map(|packet| (packet, Sender::default())),
            Reject::Icmp { kind, code } => {
                let error = Error::Filtered { kind, code };
                icmp::complaint(self.net, datagram, error, index)
            }
        };
        let Some((packet, sender)) = answer else {
            return;
        };
        let mut track = meta.track.clone();
        if track.conn.is_some() {
            track.state = State::Related;
            track.reply = !track.reply;
        }
        let meta = Meta {
            track,
            ..Meta::default()
        };
        self.answers.push((packet, sender, meta));
    }

    /// The flow of a packet of this machine that takes another route than
    /// the one it had.
    pub fn flow_again(&self, datagram: &Datagram, meta: &Meta, sender: &Sender) -> Flow {
        let mut flow = datagram.flow(LOOPBACK);
        flow.mark = meta.mark;
        flow.uid = sender.uid;
        flow.oif = sender.device;
        spread(self.net, &mut flow);
        flow
    }
}

/// The reset that answers a segment of TCP.
fn reset(datagram: &Datagram) -> Option<Packet> {
    let segment = Segment::parse(datagram).ok()?;
    if segment.has(Flags::RST) {
        return None;
    }
    let local = SocketAddr::new(datagram.dst, segment.header.dst_port);
    let remote = SocketAddr::new(datagram.src, segment.header.src_port);
    reset_for(&segment, local, remote, true)
}
