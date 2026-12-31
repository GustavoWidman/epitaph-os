//! The receive ring of a packet socket, `PACKET_RX_RING`: memory that the
//! program maps and the kernel puts frames in as they come.
//!
//! In versions 1 and 2 of its layout each frame has a slot of one size. In
//! version 3 a block takes as many frames as fit, and goes to the program once
//! it is full or some time after its first frame. A slot or a block has a
//! status word that says whose it is: 0 gives it to the kernel, and the
//! kernel sets a bit once all else in it is written.
//!
//! The program may write anywhere at any time. The kernel keeps for itself
//! where it is and how much is in a block, and reads nothing back but status
//! words, each of which only decides whether a frame is dropped.

use core::{ops::Range, sync::atomic::Ordering, time::Duration};

use abi::Errno;
use handover::{
    parts::{FrameRing, OpenBlock, RingMemory},
    Why,
};
use net::{wire::ethernet::Tag, View};

use super::{SOCKADDR_LL, STATUS_USER, STATUS_VLAN_VALID};
use crate::{
    mm::{user::Area, PAGE_SIZE},
    sched::timer::{self, TimerKey},
    time::{self, nanos},
};

/// `TP_STATUS_LOSING`: frames were dropped since `PACKET_STATISTICS` was read.
const STATUS_LOSING: u32 = 1 << 2;
/// `TP_STATUS_BLK_TMO`: a block's time was up before it was full.
const STATUS_TIMEOUT: u32 = 1 << 5;

/// `TPACKET_ALIGNMENT`, of slots and of what a frame starts with.
const ALIGNMENT: usize = 16;
/// The room for a link header before the packet, which a longer one exceeds.
const LINK_ROOM: usize = 16;

/// The offsets in `struct tpacket_block_desc`, its length and what it and the
/// frames in a block are aligned to.
const BLOCK_STATUS: u64 = 8;
const BLOCK_COUNT: u64 = 12;
const BLOCK_HEADER: usize = 48;
const BLOCK_ALIGNMENT: usize = 8;

/// How long a block of a program that names no time stays with the kernel.
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(8);

/// `TPACKET_V1`, `TPACKET_V2` and `TPACKET_V3`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    #[default]
    One,
    Two,
    Three,
}

impl Version {
    pub fn of(number: i32) -> Option<Version> {
        match number {
            0 => Some(Version::One),
            1 => Some(Version::Two),
            2 => Some(Version::Three),
            _ => None,
        }
    }

    pub fn number(self) -> i32 {
        self as i32
    }

    /// The length of the header of a frame, `PACKET_HDRLEN`. The frame's
    /// `struct sockaddr_ll` follows it.
    pub fn header_len(self) -> usize {
        match self {
            Version::One | Version::Two => 32,
            Version::Three => 48,
        }
    }
}

/// What a program asked a ring to be, `struct tpacket_req3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub version: Version,
    /// `PACKET_RESERVE`: the room that the program wants before each frame.
    pub reserve: u32,
    pub block_size: u32,
    pub blocks: u32,
    pub frame_size: u32,
    pub frames: u32,
    /// These are for blocks of version 3: how many milliseconds one is filled
    /// at most, or 0 for any time, the room at its start for the program, and
    /// `TP_FT_REQ_*`.
    pub timeout: u32,
    pub private: u32,
    pub features: u32,
}

impl Layout {
    /// The one in the bytes of a request. It has no blocks if the program
    /// wants the socket's ring to go.
    pub fn parse(version: Version, reserve: u32, request: &[u8]) -> Result<Layout, Errno> {
        let len = match version {
            Version::Three => 28,
            _ => 16,
        };
        let request = request.get(..len).ok_or(Errno::EINVAL)?;
        let word = |index: usize| {
            let bytes = request.get(4 * index..4 * index + 4);
            bytes.map_or(0, |bytes| {
                u32::from_ne_bytes(bytes.try_into().expect("4 bytes"))
            })
        };
        let layout = Layout {
            version,
            reserve,
            block_size: word(0),
            blocks: word(1),
            frame_size: word(2),
            frames: word(3),
            timeout: word(4),
            private: word(5),
            features: word(6),
        };
        match layout.is_sound() {
            true => Ok(layout),
            false => Err(Errno::EINVAL),
        }
    }

    fn is_sound(&self) -> bool {
        if self.blocks == 0 {
            return self.frames == 0;
        }
        let block = self.block_size as usize;
        let least = self.version.header_len() + SOCKADDR_LL + self.reserve as usize;
        let start = match self.version {
            Version::Three => self.first_frame(),
            _ => 0,
        };
        self.block_size > 0
            && i32::try_from(self.block_size).is_ok()
            && block.is_multiple_of(PAGE_SIZE)
            && block >= start + least
            && self.frame_size as usize >= least
            && (self.frame_size as usize).is_multiple_of(ALIGNMENT)
            && self.block_size >= self.frame_size
            && self.per_block().checked_mul(self.blocks) == Some(self.frames)
    }

    /// As it was asked for, `struct tpacket_req3`.
    pub fn words(&self) -> [u32; 7] {
        let Layout {
            version: _,
            reserve: _,
            block_size,
            blocks,
            frame_size,
            frames,
            timeout,
            private,
            features,
        } = *self;
        [
            block_size, blocks, frame_size, frames, timeout, private, features,
        ]
    }

    /// How many bytes the ring has, which all fit in an address.
    pub fn size(&self) -> u64 {
        u64::from(self.block_size) * u64::from(self.blocks)
    }

    fn per_block(&self) -> u32 {
        self.block_size / self.frame_size
    }

    /// How many slots or blocks there are.
    fn places(&self) -> u32 {
        match self.version {
            Version::Three => self.blocks,
            _ => self.frames,
        }
    }

    /// Where the first frame of a block of version 3 starts.
    fn first_frame(&self) -> usize {
        BLOCK_HEADER + (self.private as usize).next_multiple_of(BLOCK_ALIGNMENT)
    }

    /// Where the frame and the packet in it lie from the start of a slot, if
    /// that is `link` bytes of a link header before the packet.
    fn offsets(&self, link: usize) -> (usize, usize) {
        let header = self.version.header_len() + SOCKADDR_LL;
        let packet = (header + link.max(LINK_ROOM)).next_multiple_of(ALIGNMENT);
        let packet = packet + self.reserve as usize;
        (packet - link, packet)
    }

    fn timeout(&self) -> Duration {
        match self.timeout {
            0 => DEFAULT_TIMEOUT,
            millis => Duration::from_millis(millis.into()),
        }
    }
}

/// The bytes of a header, as long as the longest, which are written in order.
struct Header {
    bytes: [u8; BLOCK_HEADER],
    len: usize,
}

impl Header {
    fn new() -> Header {
        Header {
            bytes: [0; BLOCK_HEADER],
            len: 0,
        }
    }

    fn word(&mut self, value: u32) -> &mut Header {
        self.add(&value.to_ne_bytes())
    }

    fn half(&mut self, value: u16) -> &mut Header {
        self.add(&value.to_ne_bytes())
    }

    fn add(&mut self, bytes: &[u8]) -> &mut Header {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        self
    }

    /// The first `len` bytes, zero from the last written on.
    fn first(&self, len: usize) -> &[u8] {
        &self.bytes[..len]
    }
}

/// A frame that comes to a ring.
pub struct Arrival<'a> {
    /// As much of it as the filter kept.
    pub data: View<'a>,
    /// How long all of it is.
    pub length: usize,
    /// How much of it is the link's header.
    pub link: usize,
    pub from: [u8; SOCKADDR_LL],
    /// `TP_STATUS_*` of its checksums.
    pub checksum: u32,
    pub tag: Option<Tag>,
}

/// What came of a frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// There was room for it.
    pub is_kept: bool,
    /// The program has something new to read.
    pub is_ready: bool,
    /// The program has every block of version 3, for the first time since
    /// there was one for the kernel.
    pub is_frozen: bool,
}

/// The block of version 3 that takes frames.
struct Open {
    /// How many bytes are used.
    used: usize,
    frames: u32,
    /// Where the last frame starts.
    last: usize,
    /// When the first and the last came.
    times: Range<Duration>,
    /// What ends it if it does not get full. It has none until
    /// [`Ring::go_on`].
    timer: Option<TimerKey>,
}

pub struct Ring {
    area: Area,
    layout: Layout,
    /// The slot, or the block of version 3, that takes the next frame.
    next: u32,
    /// `None` until a frame is in the block.
    open: Option<Open>,
    /// How many blocks went to the program.
    sequence: u64,
    is_frozen: bool,
}

impl Ring {
    pub fn new(layout: Layout) -> Result<Ring, Errno> {
        let pages = layout.size() / PAGE_SIZE as u64;
        let pages = usize::try_from(pages).map_err(|_| Errno::ENOMEM)?;
        Ok(Ring {
            area: Area::asked(pages)?,
            layout,
            next: 0,
            open: None,
            sequence: 0,
            is_frozen: false,
        })
    }

    /// Gives one without frames another layout of as many bytes.
    pub fn lay_out(&mut self, layout: Layout) {
        assert!(self.next == 0 && self.open.is_none() && layout.size() == self.layout.size());
        self.layout = layout;
    }

    pub fn area(&self) -> &Area {
        &self.area
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Where slot or block `index` starts.
    fn start_of(&self, index: u32) -> u64 {
        let layout = &self.layout;
        let block_size = u64::from(layout.block_size);
        if layout.version == Version::Three {
            return u64::from(index) * block_size;
        }
        let (block, slot) = (index / layout.per_block(), index % layout.per_block());
        u64::from(block) * block_size + u64::from(slot) * u64::from(layout.frame_size)
    }

    /// Whether the program has the slot or block at `start`.
    fn is_programs(&self, start: u64) -> bool {
        // After what the program did with it before it gave it back.
        match self.layout.version {
            Version::One => self.area.long(start).load(Ordering::Acquire) != 0,
            Version::Two => self.area.word(start).load(Ordering::Acquire) != 0,
            Version::Three => {
                let status = self.area.word(start + BLOCK_STATUS);
                status.load(Ordering::Acquire) != 0
            }
        }
    }

    /// Whether the program has something to read. It does so in order, so
    /// what it got last tells.
    pub fn is_ready(&self) -> bool {
        let last = self.next.checked_sub(1).unwrap_or(self.layout.places() - 1);
        self.is_programs(self.start_of(last))
    }

    fn step(&mut self) {
        self.next = (self.next + 1) % self.layout.places();
    }

    /// Puts in a frame that came at `at`. `status` has further `TP_STATUS_*`
    /// for it, and `arm` has [`Ring::expire`] called.
    pub fn put(
        &mut self,
        frame: &Arrival,
        at: Duration,
        status: u32,
        is_losing: bool,
        arm: impl Fn(time::Instant) -> TimerKey,
    ) -> Outcome {
        let losing = if is_losing { STATUS_LOSING } else { 0 };
        let status = STATUS_USER | frame.checksum | status;
        let (link, packet) = self.layout.offsets(frame.link);
        // The headers have 16 bits for these.
        if packet > usize::from(u16::MAX) {
            return Outcome::default();
        }
        match self.layout.version {
            Version::Three => self.put_in_block(frame, at, status, losing, [link, packet], arm),
            _ => self.put_in_slot(frame, at, status | losing, [link, packet]),
        }
    }

    fn put_in_slot(
        &mut self,
        frame: &Arrival,
        at: Duration,
        status: u32,
        places: [usize; 2],
    ) -> Outcome {
        let start = self.start_of(self.next);
        if self.is_programs(start) {
            return Outcome::default();
        }
        let room = (self.layout.frame_size as usize).saturating_sub(places[0]);
        let kept = frame.data.len().min(room);
        let mut header = Header::new();
        header.word(frame.length as u32).word(kept as u32);
        header.half(places[0] as u16).half(places[1] as u16);
        header.word(at.as_secs() as u32);
        let mut status = status;
        if self.layout.version == Version::One {
            header.word(at.subsec_micros());
            self.area.copy_in(start + 8, header.first(20));
        } else {
            header.word(at.subsec_nanos());
            if let Some(tag) = frame.tag {
                header.half(tag.control).half(tag.protocol);
                status |= STATUS_VLAN_VALID;
            }
            self.area.copy_in(start + 4, header.first(28));
        }
        self.copy(start, frame, places[0], kept);
        // Whoever sees it sees all of the above.
        match self.layout.version {
            Version::One => {
                let word = self.area.long(start);
                word.store(status.into(), Ordering::Release);
            }
            _ => self.area.word(start).store(status, Ordering::Release),
        }
        self.step();
        Outcome {
            is_kept: true,
            is_ready: true,
            is_frozen: false,
        }
    }

    /// Copies the address of `frame` and `kept` bytes of it, `place` bytes
    /// after `start`.
    fn copy(&self, start: u64, frame: &Arrival, place: usize, kept: usize) {
        let header = self.layout.version.header_len() as u64;
        self.area.copy_in(start + header, &frame.from);
        let mut to = start + place as u64;
        for piece in frame.data.slice(0..kept).pieces() {
            self.area.copy_in(to, piece);
            to += piece.len() as u64;
        }
    }

    fn put_in_block(
        &mut self,
        frame: &Arrival,
        at: Duration,
        status: u32,
        losing: u32,
        places: [usize; 2],
        arm: impl Fn(time::Instant) -> TimerKey,
    ) -> Outcome {
        let mut outcome = Outcome::default();
        let (first, end) = (self.layout.first_frame(), self.layout.block_size as usize);
        // One that is too long for a block of its own is cut.
        let place = places[0].min(end - first);
        let kept = frame.data.len().min(end - first - place);
        let len = (place + kept).next_multiple_of(BLOCK_ALIGNMENT);
        if self.open.as_ref().is_some_and(|open| open.used + len > end) {
            self.close(losing);
            outcome.is_ready = true;
        }
        let start = self.start_of(self.next);
        if self.open.is_none() && self.is_programs(start) {
            outcome.is_frozen = !core::mem::replace(&mut self.is_frozen, true);
            return outcome;
        }
        self.is_frozen = false;
        let timeout = self.layout.timeout();
        let open = self.open.get_or_insert_with(|| Open {
            used: first,
            frames: 0,
            last: first,
            times: at..at,
            timer: Some(arm(time::now() + timeout)),
        });
        open.last = open.used;
        open.used += len;
        open.frames += 1;
        open.times.end = at;
        let start = start + open.last as u64;
        let (control, protocol) = frame.tag.map_or((0, 0), |tag| (tag.control, tag.protocol));
        let tagged = frame.tag.map_or(0, |_| STATUS_VLAN_VALID);
        let mut header = Header::new();
        header.word(len as u32);
        header.word(at.as_secs() as u32).word(at.subsec_nanos());
        header.word(kept as u32).word(frame.length as u32);
        header.word(status | tagged);
        header.half(place as u16).half(places[1] as u16);
        // No frame here has a hash of its flow.
        header.word(0).word(control.into()).half(protocol);
        self.area.copy_in(start, header.first(48));
        self.copy(start, frame, place, kept);
        outcome.is_kept = true;
        outcome
    }

    /// Gives the open block to the program, with `status` besides.
    fn close(&mut self, status: u32) {
        let Some(open) = self.open.take() else {
            return;
        };
        open.timer.map(timer::cancel);
        let start = self.start_of(self.next);
        let first = self.layout.first_frame() as u32;
        // The last frame has none after it.
        self.area.copy_in(start + open.last as u64, &[0; 4]);
        self.sequence = self.sequence.wrapping_add(1);
        let mut header = Header::new();
        header.word(self.layout.version.number() as u32);
        header.word(BLOCK_HEADER as u32);
        self.area.copy_in(start, header.first(8));
        let mut header = Header::new();
        header.word(open.frames).word(first).word(open.used as u32);
        for half in [self.sequence as u32, (self.sequence >> 32) as u32] {
            header.word(half);
        }
        for time in [open.times.start, open.times.end] {
            header.word(time.as_secs() as u32).word(time.subsec_nanos());
        }
        self.area.copy_in(start + BLOCK_COUNT, header.first(36));
        let word = self.area.word(start + BLOCK_STATUS);
        word.store(STATUS_USER | status, Ordering::Release);
        self.step();
    }

    /// What the next kernel goes on with, whose number for the memory is
    /// `object`.
    pub fn recorded(&self, object: u32) -> FrameRing {
        // Without `..`, as whoever adds a field has to see to it here.
        let Ring {
            area,
            layout,
            next,
            open,
            sequence,
            is_frozen,
        } = self;
        let [block_size, blocks, frame_size, frames, timeout, private, features] = layout.words();
        FrameRing {
            memory: RingMemory {
                object,
                first_page: 0,
                pages: area.pages().len() as u32,
            },
            block_size,
            blocks,
            frame_size,
            frames,
            timeout,
            private,
            features,
            next: *next,
            sequence: *sequence,
            is_frozen: *is_frozen,
            open: open.as_ref().map(|open| OpenBlock {
                used: open.used as u32,
                frames: open.frames,
                last: open.last as u32,
                times: [open.times.start, open.times.end].map(nanos),
            }),
        }
    }

    /// Whether this kernel can go on with the ring `left` of a socket with this
    /// `version` and `reserve`: all that says where a frame goes has to lie in
    /// its memory.
    pub fn check(left: &FrameRing, version: u32, reserve: u32) -> Result<Layout, Why> {
        let version = i32::try_from(version).ok().and_then(Version::of);
        let layout = Layout {
            version: version.ok_or(Why::Value("no such layout"))?,
            reserve,
            block_size: left.block_size,
            blocks: left.blocks,
            frame_size: left.frame_size,
            frames: left.frames,
            timeout: left.timeout,
            private: left.private,
            features: left.features,
        };
        if left.blocks == 0 || !layout.is_sound() {
            return Err(Why::Value("no such layout"));
        }
        if layout.size() != u64::from(left.memory.pages) * PAGE_SIZE as u64 {
            return Err(Why::Value("memory of another size"));
        }
        if left.next >= layout.places() {
            return Err(Why::Value("a place that is not there"));
        }
        let Some(open) = &left.open else {
            return Ok(layout);
        };
        let [last, used] = [open.last, open.used].map(|at| at as usize);
        // Each frame has a header at least.
        let most = open.used / layout.version.header_len() as u32;
        let is_there = layout.version == Version::Three
            && (1..=most).contains(&open.frames)
            && last >= layout.first_frame()
            && used <= layout.block_size as usize
            && used.checked_sub(last) >= Some(layout.version.header_len())
            && [last, used]
                .iter()
                .all(|at| at.is_multiple_of(BLOCK_ALIGNMENT));
        match is_there {
            true => Ok(layout),
            false => Err(Why::Value("a block with frames that are not there")),
        }
    }

    /// The ring `left` by the last kernel, in the memory `area`.
    pub fn arrived(left: &FrameRing, version: u32, reserve: u32, area: Area) -> Result<Ring, Why> {
        let layout = Ring::check(left, version, reserve)?;
        let open = left.open.as_ref().map(|open| Open {
            used: open.used as usize,
            frames: open.frames,
            last: open.last as usize,
            times: Duration::from_nanos(open.times[0])..Duration::from_nanos(open.times[1]),
            timer: None,
        });
        let mut ring = Ring {
            area,
            layout,
            next: left.next,
            open,
            sequence: left.sequence,
            is_frozen: left.is_frozen,
        };
        // Its time was up between the record and the end of the last kernel.
        if ring.open.is_some() && ring.is_programs(ring.start_of(ring.next)) {
            ring.open = None;
            ring.sequence = ring.sequence.wrapping_add(1);
            ring.step();
        }
        Ok(ring)
    }

    /// Has the time of a block with frames run, from its start.
    pub fn go_on(&mut self, arm: impl Fn(time::Instant) -> TimerKey) {
        let timeout = self.layout.timeout();
        if let Some(open) = &mut self.open {
            open.timer.get_or_insert_with(|| arm(time::now() + timeout));
        }
    }

    /// The timer `key` ran out. True if the program got a block for it.
    pub fn expire(&mut self, key: TimerKey, is_losing: bool) -> bool {
        // It may have been on its way when its block was full.
        if self
            .open
            .as_ref()
            .is_none_or(|open| open.timer != Some(key))
        {
            return false;
        }
        let losing = if is_losing { STATUS_LOSING } else { 0 };
        self.close(STATUS_TIMEOUT | losing);
        true
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        if let Some(timer) = self.open.as_ref().and_then(|open| open.timer) {
            timer::cancel(timer);
        }
    }
}
