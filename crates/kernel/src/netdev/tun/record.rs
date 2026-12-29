//! TUN devices in the record of the programs that the next kernel goes on with:
//! what programs set of them, their queues, and the packets that nobody read.
//! What a device learned of flows it learns anew. Those who wait at one make
//! their calls again there.
//!
//! The devices are among the interfaces before the programs are there, and get
//! their queues with the open files of those.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::{mem, sync::atomic::Ordering};

use abi::Errno;
use buffer::Bytes;
use handover::{
    parts::{self, Frames, Holder, TunDevice, TunMarks, TunPlace, TunQueue, WaitingFrame},
    sort_by_key,
    waiting::{Reader, Writer},
    ByKey, Record, Why,
};
use net::{
    tun::{flags, offload, Format, MOST},
    vnet,
    wire::ethernet::Mac,
};

use super::{port, queue_len, tun_of, Inbox, Queue, Queues, Tun, TunFile, JOINING, NOBODY};
use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    namespace::{Net, NetNs},
    netdev::{config::Link, links::Wanted, Frame, Port, What},
    poll::Head,
    sched::reschedule_if_needed,
    sync::IrqSpinLock,
};

/// The marks have the bits of the flags, and there is one for each.
const _: () = {
    let kept = flags::TAP | flags::FEATURES | flags::PERSIST;
    let pairs = [
        (TunMarks::TAP, flags::TAP),
        (TunMarks::NAPI, flags::NAPI),
        (TunMarks::NAPI_FRAGS, flags::NAPI_FRAGS),
        (TunMarks::BACKPRESSURE, flags::BACKPRESSURE),
        (TunMarks::MULTI_QUEUE, flags::MULTI_QUEUE),
        (TunMarks::PERSIST, flags::PERSIST),
        (TunMarks::NO_PI, flags::NO_PI),
        (TunMarks::ONE_QUEUE, flags::ONE_QUEUE),
        (TunMarks::VNET_HDR, flags::VNET_HDR),
    ];
    let (mut all, mut at) = (0, 0);
    while at < pairs.len() {
        assert!(pairs[at].0 .0 == pairs[at].1);
        all |= pairs[at].1;
        at += 1;
    }
    assert!(all == kept);
};

/// How the packets are in the record, whatever their program sees: with what is
/// left to do for them, and the header of a link.
const FORMAT: Format = Format {
    tap: true,
    info: false,
    header: vnet::LEN,
};

/// What `net`, which has this `number`, has of TUN devices.
pub fn recorded(net: &Net, number: u32) -> Result<Vec<TunDevice>, Errno> {
    let mut all = Vec::new();
    for link in net.config().links.iter() {
        if let What::Tun(tun) = link.interface.what() {
            push(&mut all, tun.recorded(link, number))?;
        }
    }
    Ok(all)
}

impl Tun {
    fn recorded(&self, link: &Link, net: u32) -> TunDevice {
        let Self {
            tap: _,
            port: _,
            flags: _,
            header,
            offloads,
            speed,
            owner: _,
            group: _,
            // That of the interface.
            room: _,
            send_buffer,
            little_endian,
            // The open files say it.
            queues: _,
            steering: _,
        } = self;
        TunDevice {
            net,
            interface: link.index(),
            address: link.interface.mac.0,
            marks: TunMarks(self.flags() & !flags::TUN),
            virtio_header: header.load(Ordering::Relaxed) as u32,
            offloads: offloads.load(Ordering::Relaxed),
            send_buffer: send_buffer.load(Ordering::Relaxed),
            is_little_endian: little_endian.load(Ordering::Relaxed),
            speed: speed.load(Ordering::Relaxed),
            owner: self.owner(),
            group: self.group(),
            has_carrier: link.interface.carrier(),
        }
    }
}

/// Whether this kernel has what the device `left` leaves to its packets.
pub fn check(left: &TunDevice) -> Result<(), Why> {
    match offload::possible(left.offloads) {
        true => Ok(()),
        false => Err(Why::Value("offloads that no device has")),
    }
}

/// The highest MTU of the interface that the device `left` is behind.
pub fn most_mtu(left: &TunDevice) -> usize {
    super::most_mtu(left.marks.contains(TunMarks::TAP))
}

/// The device `left`, still without queues and in no namespace, and what its
/// interface begins with that has to be `own` again.
pub fn arrived<'a>(
    left: &TunDevice,
    own: &'a parts::Interface,
) -> Result<(Arc<Port>, Wanted<'a>), Errno> {
    let TunDevice {
        net: _,
        interface,
        address,
        marks: TunMarks(marks),
        virtio_header,
        offloads,
        send_buffer,
        is_little_endian,
        speed,
        owner,
        group,
        has_carrier,
    } = left;
    check(left).map_err(|_| Errno::EINVAL)?;
    let tap = marks & flags::TAP != 0;
    let port = port(tap, marks & !flags::TAP);
    let tun = tun_of(&port)?;
    tun.header.store(*virtio_header as usize, Ordering::Relaxed);
    tun.offloads.store(*offloads, Ordering::Relaxed);
    tun.send_buffer.store(*send_buffer, Ordering::Relaxed);
    tun.little_endian
        .store(*is_little_endian, Ordering::Relaxed);
    tun.speed.store(*speed, Ordering::Relaxed);
    let id = |of: &Option<u32>| of.unwrap_or(NOBODY);
    tun.owner.store(id(owner), Ordering::Relaxed);
    tun.group.store(id(group), Ordering::Relaxed);
    // How often it changed is in what the interface goes on with.
    port.carrier.store(*has_carrier, Ordering::Relaxed);
    let wanted = Wanted {
        name: &own.name.0,
        index: Some(*interface),
        mac: Mac(*address),
        queue_len: queue_len(tap),
        ..Wanted::default()
    };
    Ok((port, wanted))
}

impl TunFile {
    /// Adds the queue to `record`, with its packets. `number_of` gives the
    /// numbers of namespaces.
    pub fn record(
        &self,
        number: u32,
        number_of: impl Fn(&Net) -> Result<u32, Errno>,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let Self { net, queue, index } = self;
        let Queue {
            inbox,
            // Nobody waits.
            head: _,
        } = &**queue;
        let (port, place, frames) = {
            let mut inbox = inbox.lock();
            let Inbox {
                port,
                number,
                frames,
            } = &mut *inbox;
            (port.clone(), *number, mem::take(frames))
        };
        let waiting = record_frames(&frames, number, record);
        // A start that is given up has them where they were. Only what this kernel
        // itself asked a neighbor meanwhile can be there by now.
        let asked = mem::replace(&mut inbox.lock().frames, frames);
        for frame in asked {
            queue.push(frame, usize::MAX);
        }
        let interface = port.and_then(|port| port.place());
        let device = interface.map(|at| {
            Ok(TunPlace {
                net: number_of(&at.net)?,
                interface: at.index,
                place,
            })
        });
        let queue = TunQueue {
            number,
            net: number_of(net)?,
            wanted: index.load(Ordering::Relaxed),
            device: device.transpose()?,
            waiting: waiting?,
        };
        push(&mut record.tun_queues, queue)
    }

    /// The opening that `left` is of, in `net`, with its packets out of
    /// `record`. It has no device before [`enter`].
    pub fn arrived(left: &TunQueue, net: NetNs, record: &Record) -> Result<Arc<Self>, Why> {
        let TunQueue {
            number,
            net: _,
            wanted,
            // It gets there in `enter`.
            device: _,
            // Its packets say it.
            waiting: _,
        } = left;
        let inbox = Inbox {
            port: None,
            number: None,
            frames: frames_again(&Holder::tun(*number), record)?,
        };
        Ok(Arc::new(Self {
            net,
            queue: Arc::new(Queue {
                inbox: IrqSpinLock::new(inbox),
                head: Head::new(),
            }),
            index: (*wanted).into(),
        }))
    }
}

fn record_frames(frames: &VecDeque<Frame>, number: u32, record: &mut Record) -> Result<u64, Errno> {
    let holder = Holder::tun(number);
    let mut writer = Writer::new(&mut record.waiting, holder.clone());
    for (at, frame) in frames.iter().enumerate() {
        let (left, bytes) = record_frame(frame)?;
        writer.add(&bytes[vnet::LEN..]).map_err(|_| Errno::ENOMEM)?;
        if at.is_multiple_of(Frames::MOST) {
            let some = Frames {
                socket: holder.clone(),
                frames: Vec::new(),
            };
            push(&mut record.frames, some)?;
        }
        let some = record.frames.last_mut().expect("it has just been added");
        push(&mut some.frames, left)?;
        reschedule_if_needed();
    }
    Ok(writer.len())
}

/// `frame` in the record, and its bytes behind the header of virtio.
fn record_frame(frame: &Frame) -> Result<(WaitingFrame, Bytes), Errno> {
    let Frame {
        header,
        packet,
        // No hook sees it any more.
        hooks: _,
        filter: _,
    } = frame;
    let unreadable = |_| refused(&"a packet for a TUN device that nobody could read");
    let mut packet = packet.clone();
    let front = FORMAT.front(header, &mut packet, MOST);
    let front = front.map_err(unreadable)?;
    let mut bytes = list_of(front.as_slice().len() + packet.len())?;
    bytes.extend_from_slice(front.as_slice());
    bytes.extend_from_slice(packet.head());
    for piece in packet.payload.pieces() {
        bytes.extend_from_slice(piece.as_slice());
    }
    let offloads = *bytes.first_chunk().expect("the header of virtio");
    let bytes = Bytes::from_vec(bytes);
    // There is no way back from a kernel that cannot take it.
    FORMAT.parse(bytes.clone()).map_err(unreadable)?;
    let len = (bytes.len() - vnet::LEN) as u32;
    let left = WaitingFrame {
        len,
        whole: len,
        from: [0; 20],
        checksums: 0,
        packet_at: header.len() as u16,
        // It is in the header.
        tag: None,
        offloads,
        at: None,
    };
    Ok((left, bytes))
}

fn frames_again(holder: &Holder, record: &Record) -> Result<VecDeque<Frame>, Why> {
    let mut frames = VecDeque::new();
    let mut bytes = record.waiting_in(holder);
    for some in record.frames_in(holder) {
        let room = frames.try_reserve(some.frames.len());
        room.map_err(|_| Why::NoMemory)?;
        for left in &some.frames {
            frames.push_back(frame_again(left, &mut bytes)?);
            reschedule_if_needed();
        }
    }
    Ok(frames)
}

fn frame_again(left: &WaitingFrame, bytes: &mut Reader<'_>) -> Result<Frame, Why> {
    let WaitingFrame {
        len,
        whole: _,
        from: _,
        checksums: _,
        packet_at: _,
        tag: _,
        offloads,
        at: _,
    } = left;
    let len = *len as usize;
    let mut written = list_of(offloads.len() + len).map_err(|_| Why::NoMemory)?;
    written.extend_from_slice(offloads);
    bytes.each(len, |piece| written.extend_from_slice(piece))?;
    let parsed = FORMAT.parse(Bytes::from_vec(written));
    let (header, packet) = parsed.map_err(|_| Why::Value("a packet that is none"))?;
    Ok(Frame::new(header, packet))
}

/// Has the devices of `record` have those of `files` as their queues which were
/// that, each at its place.
pub fn enter(
    record: &Record,
    files: &[(u32, Arc<TunFile>)],
    net_of: impl Fn(u32) -> Result<NetNs, Why>,
) -> Result<(), Why> {
    let _joining = JOINING.lock();
    let queues = record.tun_queues.iter().zip(files);
    let queues = queues.filter_map(|(left, (_, file))| {
        let at = left.device.as_ref()?;
        Some(((at.net, at.interface), (at.place, &file.queue)))
    });
    let queues = ByKey::of(queues)?;
    for device in &record.tun_devices {
        let config = net_of(device.net)?.config();
        let link = config.link(device.interface);
        let link = link.ok_or(Why::Value("a device that is not there"))?;
        let port = &link.interface.port;
        let of_device = queues.with((device.net, device.interface));
        let mut own = list_of(of_device.clone().count()).map_err(|_| Why::NoMemory)?;
        own.extend(of_device);
        // Those that rest are the first.
        sort_by_key(&mut own, |(place, _)| *place);
        let rests = own.partition_point(|(place, _)| place.is_none());
        let [disabled, enabled] = [&own[..rests], &own[rests..]];
        let list = |of: &[(_, &Arc<Queue>)]| {
            let mut list = list_of(of.len())?;
            list.extend(of.iter().map(|(_, queue)| Arc::clone(queue)));
            Ok(list)
        };
        let tun = tun_of(port).map_err(|_| Why::Value("no TUN device"))?;
        let taken = tun.change_queues(port, |queues| {
            *queues = Queues {
                enabled: list(enabled)?,
                disabled: list(disabled)?,
                ended: false,
            };
            Ok(())
        });
        taken.map_err(|_: Errno| Why::NoMemory)?;
    }
    Ok(())
}
