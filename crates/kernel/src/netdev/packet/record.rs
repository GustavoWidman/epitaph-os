//! Packet sockets in the record of the programs that the next kernel goes on
//! with. Those who wait at one make their calls again there.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::time::Duration;

use abi::Errno;
use handover::{
    parts::{
        self, FrameMark, FrameMarks, Frames, Holder, PacketMember, PacketRing, RingMemory,
        WaitingFrame,
    },
    sort_by_key,
    waiting::{Reader, Writer},
    Record, Why,
};
use net::{
    vnet,
    wire::ethernet::{Mac, Tag},
};
use vfs::OpenFile;

use super::{
    ring::{Ring, Version},
    Frame, Hook, Member, PacketSocket, State,
};
use crate::{
    inet::{
        errors::record::{error_again, number_of},
        filter::Filter,
        record::{file, inode_again, record_attributes},
    },
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    mm::user::{Area, KernelPages, MemoryObject},
    namespace::NetNs,
    netdev::{
        links,
        send_buffer::SendBuffer,
        socket::{Extra, Settings},
    },
    poll::Head,
    process::leave::shared::Shared,
    sched::{reschedule_if_needed, timer},
    stamp::Last,
    sync::{IrqSpinLock, Mutex},
    time::nanos,
};

/// What a record without any says of a frame.
const NO_MARKS: FrameMark = FrameMark {
    mark: 0,
    priority: 0,
    lost: 0,
};

impl PacketSocket {
    /// Adds the socket to `record`, with its frames. It is in the namespace
    /// with the number `net`.
    pub fn record(&self, number: u32, net: u32, record: &mut Record) -> Result<(), Errno> {
        let Self {
            // The caller has its number.
            net: _,
            uid,
            raw,
            state: _,
            members,
            // Nobody waits.
            head: _,
            inode,
            // Nothing is on its way out.
            buffer: _,
        } = self;
        let Some(hook) = self.hook() else {
            return Err(refused(&"a socket that is closed"));
        };
        let Hook {
            socket: _,
            protocol,
            ifindex,
            running,
            ignore_outgoing,
            filter,
        } = hook;
        let holder = Holder::packet(number);
        filter.record(&holder, record)?;
        record_attributes(inode, &holder, record)?;
        let mut frames = Vec::new();
        gather(&mut frames, |give| {
            self.state.lock().frames.iter().for_each(give);
        })?;
        let waiting = record_frames(&frames, &holder, record)?;
        let members = {
            let members = members.lock();
            let mut left = list_of(members.len())?;
            left.extend(
                members
                    .iter()
                    .map(|(member, times)| member.recorded(*times)),
            );
            left
        };
        let state = self.state.lock();
        let State {
            // These are in sections of their own.
            frames: _,
            last,
            // It follows from them.
            bytes: _,
            queued,
            dropped,
            lost,
            auxdata,
            version,
            // See `leave_rings`.
            reserve: _,
            times: _,
            ring: _,
            freezes: _,
            vnet,
            settings,
            error,
        } = &*state;
        let socket = parts::PacketSocket {
            number,
            net,
            file: file(inode),
            user: *uid,
            is_raw: *raw,
            options: settings.recorded(),
            protocol,
            interface: ifindex,
            is_running: running,
            ignores_outgoing: ignore_outgoing,
            tells_more: *auxdata,
            version: version.number() as u32,
            virtio_header: *vnet as u32,
            queued: *queued,
            dropped: *dropped,
            last_read: last.recorded(),
            error: number_of(*error),
            members,
            waiting,
        };
        let is_plain = settings.extra == Extra::default() && lost == dropped;
        let further = (!is_plain).then(|| settings.extra.recorded(holder, *lost));
        drop(state);
        if let Some(further) = further {
            push(&mut record.further_options, further)?;
        }
        push(&mut record.packet_sockets, socket)
    }

    /// What it has for a ring, if it has some. `number` is its own, and
    /// `object` has that of the ring's memory.
    fn ring_recorded(
        &self,
        number: u32,
        object: impl Fn(&dyn MemoryObject) -> Option<u32>,
    ) -> Result<Option<PacketRing>, Errno> {
        let state = self.state.lock();
        if state.ring.is_none() && (state.reserve, state.times, state.freezes) == (0, 0, 0) {
            return Ok(None);
        }
        let ring = state.ring.as_ref().map(|ring| {
            let memory = object(&**ring.area().pages()).ok_or(Errno::EAGAIN)?;
            Ok::<_, Errno>(ring.recorded(memory))
        });
        Ok(Some(PacketRing {
            socket: number,
            reserve: state.reserve,
            times: state.times,
            freezes: state.freezes,
            ring: ring.transpose()?,
        }))
    }

    /// The socket `left` in `net`, with its frames out of `record` and its ring
    /// in the memory that `pages` finds. No frame gets to it yet, which
    /// [`enter`] sees to.
    pub fn arrived(
        left: &parts::PacketSocket,
        net: NetNs,
        record: &Record,
        pages: impl Fn(&RingMemory) -> Result<Arc<KernelPages>, Why>,
    ) -> Result<Arc<Self>, Why> {
        let parts::PacketSocket {
            number,
            net: _,
            file,
            user,
            is_raw,
            options,
            // It takes these in `enter`.
            protocol: _,
            interface: _,
            is_running: _,
            ignores_outgoing: _,
            tells_more,
            version,
            virtio_header,
            queued,
            dropped,
            last_read,
            error,
            members,
            // Its frames say it.
            waiting: _,
        } = left;
        let holder = Holder::packet(*number);
        let further = record.further_options_of(&holder);
        let frames = frames_again(&holder, record)?;
        let mut asked = list_of(members.len()).map_err(|_| Why::NoMemory)?;
        asked.extend(members.iter().map(Member::arrived));
        let own = record.packet_ring_of(*number);
        let reserve = own.map_or(0, |own| own.reserve);
        let ring = own.and_then(|own| own.ring.as_ref()).map(|ring| {
            let area = Area::arrived(pages(&ring.memory)?);
            Ring::arrived(ring, *version, reserve, area)
        });
        let head = Arc::new(Head::new());
        Ok(Arc::new(Self {
            net,
            uid: *user,
            raw: *is_raw,
            state: IrqSpinLock::new(State {
                bytes: frames.iter().map(|frame| frame.cost()).sum(),
                frames,
                last: Last::arrived(*last_read),
                queued: *queued,
                dropped: *dropped,
                lost: further.map_or(*dropped, |further| further.lost),
                auxdata: *tells_more,
                version: Version::of(*version as i32).ok_or(Why::Value("no such layout"))?,
                reserve,
                times: own.map_or(0, |own| own.times),
                ring: ring.transpose()?,
                freezes: own.map_or(0, |own| own.freezes),
                vnet: *virtio_header as usize,
                settings: Settings::arrived(options, further)?,
                error: error_again(*error)?,
            }),
            // It asks for them in `go_on`.
            members: Mutex::new(asked),
            inode: inode_again(file, c"PACKET", record.attributes_of(&holder))?,
            buffer: SendBuffer::new(&head),
            head,
        }))
    }
}

/// The object that `file` has the memory of its ring in, if it is a packet socket
/// with one.
pub fn memory_of(file: &OpenFile) -> Option<Arc<dyn MemoryObject>> {
    let socket = file.ops_as::<PacketSocket>()?;
    let state = socket.state.lock();
    Some(state.ring.as_ref()?.area().pages().clone())
}

/// Adds the rings of the packet sockets among `files` to `record`. `object` has
/// the number of what one has its memory in.
pub fn leave_rings(
    files: &Shared<OpenFile>,
    object: impl Fn(&dyn MemoryObject) -> Option<u32>,
    record: &mut Record,
) -> Result<(), Errno> {
    // In the order that their files know.
    let sockets = files.all().filter_map(|(_, file)| file.ops_as());
    let sockets: Shared<PacketSocket> = Shared::of(sockets)?;
    for (number, socket) in sockets.all() {
        if let Some(own) = socket.ring_recorded(number, &object)? {
            push(&mut record.packet_rings, own)?;
        }
        reschedule_if_needed();
    }
    Ok(())
}

/// Whether this kernel can go on with the ring that is in `own`, a part of
/// `record`.
pub fn check_ring(own: &PacketRing, record: &Record) -> Result<(), Why> {
    let Some(ring) = &own.ring else {
        return Ok(());
    };
    let sockets = &record.packet_sockets;
    let at = sockets.binary_search_by_key(&own.socket, |socket| socket.number);
    let at = at.map_err(|_| Why::Value("no such socket"))?;
    Ring::check(ring, sockets[at].version, own.reserve).map(drop)
}

fn record_frames(
    frames: &[Arc<Frame>],
    holder: &Holder,
    record: &mut Record,
) -> Result<u64, Errno> {
    let mut writer = Writer::new(&mut record.waiting, holder.clone());
    for (at, frame) in frames.iter().enumerate() {
        writer.add(&frame.data).map_err(|_| Errno::ENOMEM)?;
        if at.is_multiple_of(Frames::MOST) {
            let some = Frames {
                socket: holder.clone(),
                frames: Vec::new(),
            };
            push(&mut record.frames, some)?;
        }
        let some = record.frames.last_mut().expect("it has just been added");
        push(&mut some.frames, frame.recorded())?;
        reschedule_if_needed();
    }
    let bytes = writer.len();
    record_marks(frames, holder, record)?;
    Ok(bytes)
}

/// Adds what else is told of `frames`, if any of it is not 0.
fn record_marks(frames: &[Arc<Frame>], holder: &Holder, record: &mut Record) -> Result<(), Errno> {
    if frames.iter().all(|frame| frame.marks() == NO_MARKS) {
        return Ok(());
    }
    for some in frames.chunks(FrameMarks::MOST) {
        let mut marks = list_of(some.len())?;
        marks.extend(some.iter().map(|frame| frame.marks()));
        let some = FrameMarks {
            socket: holder.clone(),
            marks,
        };
        push(&mut record.frame_marks, some)?;
        reschedule_if_needed();
    }
    Ok(())
}

fn frames_again(holder: &Holder, record: &Record) -> Result<VecDeque<Arc<Frame>>, Why> {
    let mut frames = VecDeque::new();
    let mut bytes = record.waiting_in(holder);
    let marks = record.marks_in(holder).iter();
    let mut marks = marks.flat_map(|some| &some.marks);
    for some in record.frames_in(holder) {
        let room = frames.try_reserve(some.frames.len());
        room.map_err(|_| Why::NoMemory)?;
        for left in &some.frames {
            frames.push_back(Arc::new(Frame::arrived(left, marks.next(), &mut bytes)?));
            reschedule_if_needed();
        }
    }
    Ok(frames)
}

impl Frame {
    fn recorded(&self) -> WaitingFrame {
        let Self {
            at,
            vnet,
            data,
            length,
            from,
            checksum,
            network_offset,
            tag,
            // See `marks`.
            mark: _,
            priority: _,
            lost: _,
        } = self;
        WaitingFrame {
            len: data.len() as u32,
            whole: *length as u32,
            from: *from,
            checksums: *checksum,
            packet_at: *network_offset,
            tag: tag.map(|Tag { protocol, control }| [control, protocol]),
            offloads: vnet.emit(),
            at: at.map(nanos),
        }
    }

    fn marks(&self) -> FrameMark {
        FrameMark {
            mark: self.mark,
            priority: self.priority,
            lost: self.lost,
        }
    }

    fn arrived(
        left: &WaitingFrame,
        marks: Option<&FrameMark>,
        bytes: &mut Reader<'_>,
    ) -> Result<Self, Why> {
        let WaitingFrame {
            len,
            whole,
            from,
            checksums,
            packet_at,
            tag,
            offloads,
            at,
        } = left;
        let FrameMark {
            mark,
            priority,
            lost,
        } = marks.cloned().unwrap_or(NO_MARKS);
        let mut data = list_of(*len as usize).map_err(|_| Why::NoMemory)?;
        bytes.each(*len as usize, |piece| data.extend_from_slice(piece))?;
        Ok(Self {
            at: at.map(Duration::from_nanos),
            vnet: vnet::Header::parse(offloads),
            data,
            length: *whole as usize,
            from: *from,
            checksum: *checksums,
            network_offset: *packet_at,
            tag: tag.map(|[control, protocol]| Tag { protocol, control }),
            mark,
            priority,
            lost,
        })
    }
}

impl Member {
    fn recorded(&self, times: u32) -> PacketMember {
        let Self {
            ifindex,
            kind,
            len,
            mac,
        } = *self;
        PacketMember {
            interface: ifindex,
            kind,
            len,
            address: mac.0,
            times,
        }
    }

    fn arrived(left: &PacketMember) -> (Self, u32) {
        let PacketMember {
            interface,
            kind,
            len,
            address,
            times,
        } = *left;
        let member = Self {
            ifindex: interface,
            kind,
            len,
            mac: Mac(address),
        };
        (member, times)
    }
}

/// The sockets of a record with their numbers, in the order of those.
type Numbered = [(u32, Arc<PacketSocket>)];

/// Has the `sockets` of `record` get frames. One that is bound to an interface
/// does so as that comes up, as if it came back after it went down, but nobody
/// is told of it.
pub fn enter(record: &Record, sockets: &Numbered) -> Result<(), Why> {
    each_net(record, sockets, |own| enter_net(record, own))
}

/// Sockets with what the record has of them.
type OfNet<'a> = [(&'a parts::PacketSocket, &'a (u32, Arc<PacketSocket>))];

/// Calls `visit` with those of the `sockets` of `record` that are in one
/// namespace, for each that has some.
fn each_net(
    record: &Record,
    sockets: &Numbered,
    visit: impl Fn(&OfNet<'_>) -> Result<(), Why>,
) -> Result<(), Why> {
    let mut all = list_of(sockets.len()).map_err(|_| Why::NoMemory)?;
    all.extend(record.packet_sockets.iter().zip(sockets));
    sort_by_key(&mut all, |(left, _)| left.net);
    all.chunk_by(|(one, _), (next, _)| one.net == next.net)
        .try_for_each(visit)
}

/// [`enter`] for the `sockets` of one namespace.
fn enter_net(record: &Record, sockets: &OfNet<'_>) -> Result<(), Why> {
    let mut own = list_of(sockets.len()).map_err(|_| Why::NoMemory)?;
    for (left, (_, socket)) in sockets {
        let waits = left.interface != 0 && left.protocol != 0;
        own.push(Hook {
            socket: socket.clone(),
            protocol: left.protocol,
            ifindex: left.interface,
            running: left.is_running && !waits,
            ignore_outgoing: left.ignores_outgoing,
            filter: Filter::arrived(&Holder::packet(left.number), record)?,
        });
    }
    sort_by_key(&mut own, |hook| hook.socket.inode.ino);
    let (_, (_, first)) = &sockets[0];
    let hooks = &first.net.packets;
    let more = own.len();
    let add = |hooks: &mut Vec<Hook>| {
        hooks.extend(own);
        sort_by_key(hooks, |hook| hook.socket.inode.ino);
    };
    let added = hooks.replace(|count| list_of(count + more), add);
    added.map_err(|_| Why::NoMemory)
}

/// Has the interfaces receive what the `sockets` of `record` asked them for. They
/// are there but down. One that is gone receives nothing any more. The blocks of
/// rings that have frames go to their programs after a while, as they do else.
pub fn go_on(record: &Record, sockets: &Numbered) -> Result<(), Why> {
    for (_, socket) in sockets {
        if let Some(ring) = &mut socket.state.lock().ring {
            ring.go_on(|due| timer::arm(due, socket.clone()));
        }
    }
    each_net(record, sockets, |own| {
        for some in own.chunks(links::arrive_together(own.len())) {
            let net = &some[0].1 .1.net;
            let config = net.config();
            let mut asked = Vec::new();
            for (_, (_, socket)) in some {
                let mut members = socket.members.lock();
                members.retain(|(member, _)| {
                    let is_there = config.link(member.ifindex).is_some();
                    is_there || member.membership().is_none()
                });
                let members = members.iter().map(|(member, _)| member);
                asked.extend(members.filter_map(|own| Some((own.ifindex, own.membership()?))));
            }
            let _ = net.change(|draft| {
                for (index, membership) in asked {
                    // A card may go at any time.
                    let _ = draft.ask(index, membership, true);
                }
                Ok::<_, Errno>(())
            });
        }
        Ok(())
    })
}
