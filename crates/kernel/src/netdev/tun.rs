//! TUN and TAP devices: interfaces whose wire is a program. What the stack
//! sends on one, the program reads from `/dev/net/tun`, and what it writes
//! there the interface receives: bare IP packets on a TUN device, Ethernet
//! frames on a TAP one. How they look to it is in [`net::tun`].
//!
//! Each open file is a [`Queue`] once `TUNSETIFF` joined it to a device,
//! which spreads what it sends over its queues by connection. The device
//! lasts as long as it has queues, unless it is to persist. A file belongs
//! to the network namespace it was opened in, and its device starts there.

pub mod record;

use alloc::{collections::VecDeque, sync::Arc, sync::Weak, vec::Vec};
use core::{
    fmt,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering},
};

use abi::Errno;
use buffer::Bytes;
use cred::Capability;
use net::{
    bytes::Checksum,
    gso,
    tun::{flags, offload, Format, Steering, MOST, MOST_HEADER},
    vnet,
    wire::ethernet::{Mac, HEADER},
};
use spin::Once;
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use super::{
    config::QUEUE_LEN,
    ethernet,
    links::{self, Wanted},
    socket::{READABLE, WRITABLE},
    veth, Count, Device, Frame, Interface, Kind, Offloads, Port, What, NAME_SIZE,
};
use crate::{
    fs::nsfs,
    irq,
    namespace::{self, Namespace, Net, NetNs},
    poll::Head,
    process::{cred, signal::Restart},
    sync::{IrqSpinLock, Mutex, Published},
    uaccess,
};

const MAX_MTU: usize = 65535;
/// The packets a queue of a TUN device holds, Linux's `TUN_READQ_SIZE`.
const READ_QUEUE: u32 = 500;
/// The most queues of a device, Linux's `MAX_TAP_QUEUES`.
const MOST_QUEUES: usize = 256;

const TUNSETNOCSUM: u32 = 0x4004_54c8;
const TUNSETDEBUG: u32 = 0x4004_54c9;
const TUNSETIFF: u32 = 0x4004_54ca;
const TUNSETPERSIST: u32 = 0x4004_54cb;
const TUNSETOWNER: u32 = 0x4004_54cc;
const TUNSETLINK: u32 = 0x4004_54cd;
const TUNSETGROUP: u32 = 0x4004_54ce;
const TUNGETFEATURES: u32 = 0x8004_54cf;
const TUNSETOFFLOAD: u32 = 0x4004_54d0;
const TUNGETIFF: u32 = 0x8004_54d2;
const TUNGETSNDBUF: u32 = 0x8004_54d3;
const TUNSETSNDBUF: u32 = 0x4004_54d4;
const TUNGETVNETHDRSZ: u32 = 0x8004_54d7;
const TUNSETVNETHDRSZ: u32 = 0x4004_54d8;
const TUNSETQUEUE: u32 = 0x4004_54d9;
const TUNSETIFINDEX: u32 = 0x4004_54da;
const TUNSETVNETLE: u32 = 0x4004_54dc;
const TUNGETVNETLE: u32 = 0x8004_54dd;
const TUNSETCARRIER: u32 = 0x4004_54e2;
const TUNGETDEVNETNS: u32 = 0x54e3;
const SIOCSIFHWADDR: u32 = 0x8924;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGSKNS: u32 = 0x894c;

/// `sizeof(struct ifreq)`: the name, then here 16 bits of flags.
const IFREQ: usize = 40;

/// The id of a user or group that owns no device.
const NOBODY: u32 = u32::MAX;

/// Held while a file joins a device, leaves it or goes, so that nobody joins
/// one that goes with its last queue. Taken before every other lock here, and
/// before the one for what stands where, which may sleep.
static JOINING: Mutex<()> = Mutex::new(());

/// The queues of a device.
#[derive(Clone, Default)]
struct Queues {
    /// Those that take packets, each at its number.
    enabled: Vec<Arc<Queue>>,
    /// Those told to rest by `TUNSETQUEUE`.
    disabled: Vec<Arc<Queue>>,
    /// The device is gone.
    ended: bool,
}

pub struct Tun {
    tap: bool,
    port: Once<Weak<Port>>,
    /// [`flags::FEATURES`] and [`flags::PERSIST`].
    flags: AtomicU32,
    /// The length of the virtio header, if there is one.
    header: AtomicUsize,
    /// What its program does with packets, [`offload`].
    offloads: AtomicU32,
    /// The nominal link rate in Mbit/s, or SPEED_UNKNOWN. A tunnel need
    /// not know the rate of the network that carries its packets.
    speed: AtomicU32,
    /// Who may join it without `CAP_NET_ADMIN`.
    owner: AtomicU32,
    group: AtomicU32,
    /// The packets each queue holds.
    room: AtomicUsize,
    /// `TUNSETSNDBUF` and `TUNSETVNETLE`, which change nothing: a write is
    /// done with its packet when it returns, and headers are little-endian.
    send_buffer: AtomicI32,
    little_endian: AtomicBool,
    queues: Published<Queues>,
    steering: Steering,
}

/// What the device sent and nobody has read.
#[derive(Default)]
struct Inbox {
    /// The device the queue is of, which has the queue in turn: whoever
    /// takes it from there ends that.
    port: Option<Arc<Port>>,
    /// It takes packets, as this one of the device's queues.
    number: Option<u16>,
    frames: VecDeque<Frame>,
}

struct Queue {
    inbox: IrqSpinLock<Inbox>,
    head: Head,
}

impl Queue {
    /// Adds `frame`, unless there are `room` or the queue rests.
    fn push(&self, frame: Frame, room: usize) -> bool {
        {
            let mut inbox = self.inbox.lock();
            if inbox.number.is_none() || inbox.frames.len() >= room {
                return false;
            }
            inbox.frames.push_back(frame);
        }
        self.head.notify(READABLE);
        true
    }

    /// The device, and the queue's number there.
    fn port(&self) -> Option<(Arc<Port>, Option<u16>)> {
        let inbox = self.inbox.lock();
        Some((inbox.port.clone()?, inbox.number))
    }

    /// Makes it one of `port`, at `number`, or none, and forgets what it had
    /// if it takes no packets any more.
    fn set(&self, port: Option<Arc<Port>>, number: Option<u16>) {
        let mut inbox = self.inbox.lock();
        let old = core::mem::replace(&mut inbox.port, port);
        inbox.number = number;
        let frames = match number {
            None => core::mem::take(&mut inbox.frames),
            Some(_) => VecDeque::new(),
        };
        drop(inbox);
        drop((old, frames));
    }
}

impl Device for Tun {
    fn speed_duplex(&self) -> Option<(u32, bool)> {
        Some((self.speed.load(Ordering::Relaxed), true))
    }

    fn queue_pairs(&self) -> usize {
        self.count_queues().0.max(1)
    }

    fn transmit(&self, mut frame: Frame) {
        let queue = self.queues.get().and_then(|queues| {
            let at = frame
                .packet
                .tx_queue
                .map(usize::from)
                .filter(|&at| at < queues.enabled.len())
                .unwrap_or_else(|| self.steering.choose(&frame.packet, queues.enabled.len()));
            queues.enabled.get(at).cloned()
        });
        // A program may leave it there for as long as it likes.
        frame.packet.charge = None;
        let room = self.room.load(Ordering::Relaxed);
        if !queue.is_some_and(|queue| queue.push(frame, room)) {
            if let Some(port) = self.port.get().and_then(Weak::upgrade) {
                port.count(Count::SendDropped);
            }
        }
    }

    /// What the program said it does, for which it needs the virtio header.
    fn offloads(&self) -> Offloads {
        if !self.has(flags::VNET_HDR) {
            return Offloads {
                long: true,
                ..Offloads::default()
            };
        }
        let does = self.offloads.load(Ordering::Relaxed);
        Offloads {
            checksum: does & offload::CSUM != 0,
            tso4: does & offload::TSO4 != 0,
            tso6: does & offload::TSO6 != 0,
            uso: does & offload::USO4 != 0,
            long: true,
            inner_checksum: does & offload::CSUM != 0,
            // The virtio header has no word for one.
            tunnel: false,
        }
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn what(&self) -> What<'_> {
        What::Tun(self)
    }
}

/// A device without queues, in no namespace yet.
fn port(tap: bool, features: u32) -> Arc<Port> {
    let kind = match tap {
        true => Kind::Ethernet,
        false => Kind::Bare,
    };
    let tun = Arc::new(Tun {
        tap,
        port: Once::new(),
        flags: AtomicU32::new(features),
        header: AtomicUsize::new(vnet::LEN),
        offloads: AtomicU32::new(0),
        speed: AtomicU32::new(10_000),
        owner: AtomicU32::new(NOBODY),
        group: AtomicU32::new(NOBODY),
        room: AtomicUsize::new(queue_len(tap) as usize),
        send_buffer: AtomicI32::new(i32::MAX),
        little_endian: AtomicBool::new(false),
        queues: Published::new(),
        steering: Steering::default(),
    });
    let port = Port::new(kind, most_mtu(tap), Some(tun.clone()));
    tun.port.call_once(|| Arc::downgrade(&port));
    port
}

const fn most_mtu(tap: bool) -> usize {
    match tap {
        true => MAX_MTU - HEADER,
        false => MAX_MTU,
    }
}

fn queue_len(tap: bool) -> u32 {
    if tap {
        QUEUE_LEN
    } else {
        READ_QUEUE
    }
}

impl Tun {
    pub fn set_speed(&self, speed: u32) {
        self.speed.store(speed, Ordering::Relaxed);
    }

    fn has(&self, flag: u32) -> bool {
        self.flags.load(Ordering::Relaxed) & flag != 0
    }

    /// The `IFF_*` flags of the device.
    pub fn flags(&self) -> u32 {
        self.mode() | self.flags.load(Ordering::Relaxed)
    }

    /// [`flags::TUN`] or [`flags::TAP`].
    pub fn mode(&self) -> u32 {
        if self.tap {
            flags::TAP
        } else {
            flags::TUN
        }
    }

    pub fn owner(&self) -> Option<u32> {
        Some(self.owner.load(Ordering::Relaxed)).filter(|&owner| owner != NOBODY)
    }

    pub fn group(&self) -> Option<u32> {
        Some(self.group.load(Ordering::Relaxed)).filter(|&group| group != NOBODY)
    }

    /// How many queues take packets, and how many rest.
    pub fn count_queues(&self) -> (usize, usize) {
        let queues = self.queues.get();
        queues.map_or((0, 0), |q| (q.enabled.len(), q.disabled.len()))
    }

    /// Has each queue hold `len` packets.
    pub fn set_room(&self, len: u32) {
        self.room.store(len as usize, Ordering::Relaxed);
    }

    fn format(&self) -> Format {
        let header = match self.has(flags::VNET_HDR) {
            true => self.header.load(Ordering::Relaxed),
            false => 0,
        };
        Format {
            tap: self.tap,
            info: !self.has(flags::NO_PI),
            header,
        }
    }

    /// `EPERM` for who may not join the device in `net`.
    fn check_owner(&self, net: &Net) -> Result<(), Errno> {
        let cred = cred();
        let stranger = self.owner().is_some_and(|owner| owner != cred.euid)
            || self.group().is_some_and(|group| !cred.in_group(group));
        if stranger {
            net.require(Capability::NetAdmin)?;
        }
        Ok(())
    }

    /// Changes the queues as `change` says, and tells each its place in
    /// `port`. `EBADFD` once the device is gone.
    fn change_queues<T>(
        &self,
        port: &Arc<Port>,
        change: impl FnOnce(&mut Queues) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let mut current = self.queues.lock();
        let mut queues = current
            .current()
            .map_or_else(Queues::default, |q| (**q).clone());
        if queues.ended {
            return Err(Errno::EBADFD);
        }
        let changed = change(&mut queues)?;
        for (number, queue) in queues.enabled.iter().enumerate() {
            queue.set(Some(port.clone()), Some(number as u16));
        }
        for queue in &queues.disabled {
            queue.set(Some(port.clone()), None);
        }
        current.publish(queues);
        Ok(changed)
    }

    /// Adds `queue`, or has it take packets again: `EBUSY` if the device has
    /// its one queue, `E2BIG` if it has all it can.
    fn join(&self, port: &Arc<Port>, queue: &Arc<Queue>) -> Result<(), Errno> {
        self.change_queues(port, |queues| {
            if !self.has(flags::MULTI_QUEUE) && !queues.enabled.is_empty() {
                return Err(Errno::EBUSY);
            }
            queues.disabled.retain(|other| !Arc::ptr_eq(other, queue));
            if queues.enabled.len() + queues.disabled.len() == MOST_QUEUES {
                return Err(Errno::E2BIG);
            }
            queues.enabled.push(queue.clone());
            Ok(())
        })
    }

    /// Takes `queue` away, or has it rest; whether there are any left.
    fn leave(&self, port: &Arc<Port>, queue: &Arc<Queue>, rest: bool) -> Result<bool, Errno> {
        self.change_queues(port, |queues| {
            let others = |other: &Arc<Queue>| !Arc::ptr_eq(other, queue);
            queues.enabled.retain(others);
            queues.disabled.retain(others);
            if rest {
                queues.disabled.push(queue.clone());
            }
            Ok(!queues.enabled.is_empty() || !queues.disabled.is_empty())
        })
    }

    /// Lets go of every queue, whose files are of no device then.
    pub fn end(&self) {
        let mut current = self.queues.lock();
        let queues = current.current().cloned();
        current.publish(Queues {
            ended: true,
            ..Queues::default()
        });
        drop(current);
        let Some(queues) = queues else {
            return;
        };
        for queue in queues.enabled.iter().chain(&queues.disabled) {
            queue.set(None, None);
            queue.head.notify(READABLE | WRITABLE | PollEvents::ERR);
        }
    }

    /// Tells those that wait to write that the interface came up.
    pub fn came_up(&self) {
        for queue in self.queues.get().iter().flat_map(|queues| &queues.enabled) {
            queue.head.notify(WRITABLE);
        }
    }
}

/// The TUN device of `port`, which is one.
fn tun_of(port: &Port) -> Result<&Tun, Errno> {
    match port.what() {
        What::Tun(tun) => Ok(tun),
        _ => Err(Errno::EBADFD),
    }
}

/// Whether a program carries the packets of any device, in whatever namespace.
pub fn is_any_in_use() -> Result<bool, Errno> {
    let is_carried = |net: &NetNs| {
        let config = net.config();
        let mut ports = config.links.iter().map(|link| &link.interface.port);
        ports.any(|port| tun_of(port).is_ok_and(|tun| tun.count_queues().0 != 0))
    };
    Ok(namespace::net::all()?.iter().any(is_carried))
}

/// An opening of `/dev/net/tun`.
pub struct TunFile {
    net: NetNs,
    queue: Arc<Queue>,
    /// The index a device it makes is to have, zero for any.
    index: AtomicU32,
}

impl TunFile {
    pub fn open() -> TunFile {
        TunFile {
            net: Net::current(),
            queue: Arc::new(Queue {
                inbox: IrqSpinLock::default(),
                head: Head::new(),
            }),
            index: AtomicU32::new(0),
        }
    }

    /// Whether the kernel has a program carry packets by this one.
    pub fn takes_packets(&self) -> bool {
        let inbox = self.queue.inbox.lock();
        inbox.port.is_some() && inbox.number.is_some()
    }

    fn port(&self) -> Result<Arc<Port>, Errno> {
        Ok(self.queue.port().ok_or(Errno::EBADFD)?.0)
    }

    /// `TUNSETIFF`: joins the device `request` names, or makes it.
    fn set_interface(&self, request: &mut [u8; IFREQ]) -> Result<(), Errno> {
        let _joining = JOINING.lock();
        if self.queue.port().is_some() {
            return Err(Errno::EEXIST);
        }
        let wanted = request_flags(request);
        let features = wanted & flags::FEATURES;
        if wanted & flags::NAPI_FRAGS != 0 {
            self.net.require(Capability::NetAdmin)?;
            if wanted & flags::NAPI == 0 || wanted & (flags::TUN | flags::TAP) != flags::TAP {
                return Err(Errno::EINVAL);
            }
        }
        let name = &request[..NAME_SIZE - 1];
        let end = name.iter().position(|&byte| byte == 0);
        let name = &name[..end.unwrap_or(name.len())];
        let link = self.net.config().link_named(name).cloned();
        let interface = match link {
            Some(link) => {
                let port = &link.interface.port;
                let What::Tun(tun) = port.what() else {
                    return Err(Errno::EINVAL);
                };
                if wanted & flags::EXCL != 0 {
                    return Err(Errno::EBUSY);
                }
                if wanted & tun.mode() == 0
                    || (wanted & flags::MULTI_QUEUE != 0) != tun.has(flags::MULTI_QUEUE)
                {
                    return Err(Errno::EINVAL);
                }
                tun.check_owner(&self.net)?;
                let first = tun.count_queues() == (0, 0);
                tun.join(port, &self.queue)?;
                if first {
                    let keeps = tun.flags.load(Ordering::Relaxed) & !flags::FEATURES;
                    tun.flags.store(keeps | features, Ordering::Relaxed);
                }
                port.announce();
                link.interface
            }
            None => self.make(name, wanted, features)?,
        };
        interface.set_carrier(wanted & flags::NO_CARRIER == 0);
        request[..NAME_SIZE].copy_from_slice(&interface.name.padded());
        Ok(())
    }

    /// Makes the device `name`, with this queue.
    fn make(&self, name: &[u8], wanted: u32, features: u32) -> Result<Arc<Interface>, Errno> {
        self.net.require(Capability::NetAdmin)?;
        let (tap, usual): (_, &[u8]) = match wanted {
            _ if wanted & flags::TUN != 0 => (false, b"tun%d"),
            _ if wanted & flags::TAP != 0 => (true, b"tap%d"),
            _ => return Err(Errno::EINVAL),
        };
        let index = self.index.load(Ordering::Relaxed);
        let wants = Wanted {
            name: if name.is_empty() { usual } else { name },
            index: (index != 0).then_some(index),
            mac: if tap { veth::random_mac() } else { Mac::ZERO },
            queue_len: queue_len(tap),
            ..Wanted::default()
        };
        let port = port(tap, features);
        let tun = tun_of(&port)?;
        tun.join(&port, &self.queue)?;
        port.set_carrier(wanted & flags::NO_CARRIER == 0);
        links::add(&self.net, &port, &wants, None).inspect_err(|_| tun.end())
    }

    /// `TUNSETQUEUE`: has the queue rest, or take packets again.
    fn set_queue(&self, wanted: u32) -> Result<(), Errno> {
        let _joining = JOINING.lock();
        let (port, number) = self.queue.port().ok_or(Errno::EINVAL)?;
        let tun = tun_of(&port)?;
        match number {
            None if wanted & flags::ATTACH_QUEUE != 0 => tun.join(&port, &self.queue)?,
            Some(_) if wanted & flags::ATTACH_QUEUE != 0 => return Err(Errno::EINVAL),
            Some(_) if wanted & flags::DETACH_QUEUE != 0 && tun.has(flags::MULTI_QUEUE) => {
                tun.leave(&port, &self.queue, true)?;
            }
            _ => return Err(Errno::EINVAL),
        }
        port.announce();
        Ok(())
    }

    /// Leaves the device, which goes with its last queue.
    fn close(&self) {
        let _joining = JOINING.lock();
        let Some((port, _)) = self.queue.port() else {
            return;
        };
        let Ok(tun) = tun_of(&port) else {
            return;
        };
        let left = tun.leave(&port, &self.queue, false);
        self.queue.set(None, None);
        if left != Ok(false) {
            return;
        }
        if tun.has(flags::PERSIST) {
            port.set_carrier(false);
        } else if let Some(interface) = port.interface() {
            let _ = links::delete(&interface, None);
        }
    }

    /// A call on the device the file is of.
    fn configure(&self, cmd: u32, arg: u64) -> Result<u64, Errno> {
        let (port, number) = self.queue.port().ok_or(Errno::EBADFD)?;
        let tun = tun_of(&port)?;
        let interface = port.interface().ok_or(Errno::EBADFD)?;
        let own = || cred().user_ns.clone();
        match cmd {
            TUNGETIFF => {
                let mut request = [0; IFREQ];
                request[..NAME_SIZE].copy_from_slice(&interface.name.padded());
                let rests = if number.is_none() {
                    flags::DETACH_QUEUE
                } else {
                    0
                };
                // No filter is on the queue, `IFF_NOFILTER`, the value of
                // `IFF_NO_PI`.
                let shown = tun.flags() | rests | flags::NO_PI;
                request[NAME_SIZE..NAME_SIZE + 2].copy_from_slice(&(shown as u16).to_ne_bytes());
                uaccess::copy_to_user(arg, &request)?;
            }
            TUNSETNOCSUM | TUNSETDEBUG => {}
            TUNSETPERSIST => {
                let before = match arg {
                    0 => tun.flags.fetch_and(!flags::PERSIST, Ordering::Relaxed),
                    _ => tun.flags.fetch_or(flags::PERSIST, Ordering::Relaxed),
                };
                if (before & flags::PERSIST != 0) != (arg != 0) {
                    port.announce();
                }
            }
            TUNSETOWNER => {
                let owner = own().global_uid(arg as u32).ok_or(Errno::EINVAL)?;
                tun.owner.store(owner, Ordering::Relaxed);
                port.announce();
            }
            TUNSETGROUP => {
                let group = own().global_gid(arg as u32).ok_or(Errno::EINVAL)?;
                tun.group.store(group, Ordering::Relaxed);
                port.announce();
            }
            TUNSETLINK => {
                if port.is_up() {
                    return Err(Errno::EBUSY);
                }
                if arg != u64::from(port.hardware_type()) {
                    return Err(Errno::EINVAL);
                }
            }
            TUNSETOFFLOAD => {
                let wanted = u32::try_from(arg).map_err(|_| Errno::EINVAL)?;
                if !offload::possible(wanted) {
                    return Err(Errno::EINVAL);
                }
                tun.offloads.store(wanted, Ordering::Relaxed);
            }
            TUNGETSNDBUF => uaccess::write(arg, &tun.send_buffer.load(Ordering::Relaxed))?,
            TUNSETSNDBUF => {
                let size: i32 = uaccess::read(arg)?;
                if size <= 0 {
                    return Err(Errno::EINVAL);
                }
                tun.send_buffer.store(size, Ordering::Relaxed);
            }
            TUNGETVNETHDRSZ => {
                uaccess::write(arg, &(tun.header.load(Ordering::Relaxed) as i32))?;
            }
            TUNSETVNETHDRSZ => {
                let size = usize::try_from(uaccess::read::<i32>(arg)?);
                let size = size
                    .ok()
                    .filter(|size| (vnet::LEN..=MOST_HEADER).contains(size));
                tun.header
                    .store(size.ok_or(Errno::EINVAL)?, Ordering::Relaxed);
            }
            TUNGETVNETLE => {
                uaccess::write(arg, &i32::from(tun.little_endian.load(Ordering::Relaxed)))?;
            }
            TUNSETVNETLE => {
                let little = uaccess::read::<i32>(arg)? != 0;
                tun.little_endian.store(little, Ordering::Relaxed);
            }
            TUNSETCARRIER => port.set_carrier(uaccess::read::<i32>(arg)? != 0),
            TUNGETDEVNETNS => {
                interface.net.require(Capability::NetAdmin)?;
                let net = interface.net.try_hold().ok_or(Errno::EBADFD)?;
                return nsfs::install(Namespace::Net(net));
            }
            SIOCGIFHWADDR => {
                let mut request = [0; IFREQ];
                uaccess::copy_from_user(arg, &mut request)?;
                let value = &mut request[NAME_SIZE..];
                value[..8].fill(0);
                value[..2].copy_from_slice(&port.hardware_type().to_ne_bytes());
                if tun.tap {
                    value[2..8].copy_from_slice(&interface.mac.0);
                }
                uaccess::copy_to_user(arg, &request)?;
            }
            SIOCSIFHWADDR => {
                let mut request = [0; IFREQ];
                uaccess::copy_from_user(arg, &mut request)?;
                let value = &request[NAME_SIZE..];
                if value[..2] != port.hardware_type().to_ne_bytes() {
                    return Err(Errno::EINVAL);
                }
                let mac = Mac::from_slice(&value[2..8]);
                let net = &interface.net;
                net.change(|draft| draft.set_mac(interface.index, mac))?;
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(0)
    }
}

/// The flags of a `struct ifreq`.
fn request_flags(request: &[u8; IFREQ]) -> u32 {
    u32::from(u16::from_ne_bytes([
        request[NAME_SIZE],
        request[NAME_SIZE + 1],
    ]))
}

impl FileOps for TunFile {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut at = 0;
        let len = buf.len();
        self.read_to(file, len, &mut |piece| {
            buf[at..at + piece.len()].copy_from_slice(piece);
            at += piece.len();
            Ok(piece.len())
        })
    }

    /// One packet, with its headers: what does not fit is lost.
    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        self.port()?;
        let take = || {
            let mut inbox = self.queue.inbox.lock();
            match inbox.frames.pop_front() {
                // The device went while its program waited.
                None if inbox.port.is_none() => Some(Err(Errno::EFAULT)),
                frame => frame.map(|frame| Ok((frame, inbox.port.clone()))),
            }
        };
        let taken = match take() {
            Some(taken) => taken,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => {
                let taken = self.queue.head.wait(READABLE, None, Restart::Sys, take)?;
                taken.ok_or(Errno::EAGAIN)?
            }
        };
        let (
            Frame {
                header, mut packet, ..
            },
            port,
        ) = taken?;
        let port = port.ok_or(Errno::EBADFD)?;
        let format = tun_of(&port)?.format();
        let unfinished = format.header == 0 && packet.checksum == Checksum::Missing;
        let front = match unfinished {
            true => gso::finish_checksum(&mut packet),
            false => Ok(()),
        };
        let front = front.and_then(|()| format.front(&header, &mut packet, len));
        let front = front.map_err(|_| {
            port.count(Count::SendError);
            Errno::EINVAL
        })?;
        let mut left = len;
        let mut give = |bytes: &[u8]| -> Result<(), Errno> {
            let piece = &bytes[..bytes.len().min(left)];
            if !piece.is_empty() && sink(piece)? < piece.len() {
                return Err(Errno::EFAULT);
            }
            left -= piece.len();
            Ok(())
        };
        give(front.as_slice())?;
        give(packet.head())?;
        for piece in packet.payload.pieces() {
            give(piece.as_slice())?;
        }
        Ok(len - left)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> Result<usize, Errno> {
        self.write_owned(file, Bytes::copy_from(buf))
    }

    /// One packet, which the interface receives before the call returns.
    fn write_owned(&self, _file: &OpenFile, buf: Bytes) -> Result<usize, Errno> {
        let len = buf.len();
        let (port, number) = self.queue.port().ok_or(Errno::EBADFD)?;
        let tun = tun_of(&port)?;
        if len > MOST {
            return Err(Errno::EMSGSIZE);
        }
        let (header, packet) = tun.format().parse(buf).map_err(|_| {
            port.count(Count::ReceiveError);
            Errno::EINVAL
        })?;
        if !port.is_up() {
            port.count(Count::ReceiveDropped);
            return Err(Errno::EIO);
        }
        if let (Some(number), true) = (number, tun.has(flags::MULTI_QUEUE)) {
            tun.steering.learn(&packet, number);
        }
        // As from the interrupt of a card: what the packet sets off at its
        // socket, an answer among it, is more than a task has room for.
        irq::with_room(|| ethernet::receive_frame(&port, Frame::new(header, packet)));
        Ok(len)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> Result<u64, Errno> {
        match cmd {
            TUNSETIFF => {
                let mut request = [0; IFREQ];
                uaccess::copy_from_user(arg, &mut request)?;
                self.set_interface(&mut request)?;
                uaccess::copy_to_user(arg, &request)?;
                Ok(0)
            }
            TUNGETFEATURES => {
                let features = flags::TUN | flags::TAP | flags::NO_CARRIER | flags::FEATURES;
                uaccess::write(arg, &features)?;
                Ok(0)
            }
            TUNSETQUEUE => {
                let mut request = [0; IFREQ];
                uaccess::copy_from_user(arg, &mut request)?;
                self.set_queue(request_flags(&request))?;
                Ok(0)
            }
            TUNSETIFINDEX => {
                if self.queue.port().is_some() {
                    return Err(Errno::EPERM);
                }
                let index: i32 = uaccess::read(arg)?;
                let index = u32::try_from(index).map_err(|_| Errno::EINVAL)?;
                self.index.store(index, Ordering::Relaxed);
                Ok(0)
            }
            SIOCGSKNS => {
                self.net.require(Capability::NetAdmin)?;
                nsfs::install(Namespace::Net(self.net.clone()))
            }
            _ => self.configure(cmd, arg),
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let Ok(port) = self.port() else {
            return PollEvents::ERR;
        };
        let mut events = PollEvents::default();
        if !self.queue.inbox.lock().frames.is_empty() {
            events = events | READABLE;
        }
        if port.is_up() {
            events = events | WRITABLE;
        }
        events
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.queue.clone())
    }

    fn release(&self, _file: &OpenFile) {
        self.close();
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        match self.port().ok().and_then(|port| port.interface()) {
            Some(interface) => writeln!(out, "iff:\t{}", interface.name),
            None => Ok(()),
        }
    }
}

impl PollHead for Queue {
    fn watch(
        &self,
        place: Pin<&vfs::WatchPlace>,
        watcher: Arc<dyn vfs::Watcher>,
        events: PollEvents,
    ) {
        self.head.watch(place, watcher, events);
    }

    fn unwatch(&self, place: Pin<&vfs::WatchPlace>) {
        self.head.unwatch(place);
    }
}
