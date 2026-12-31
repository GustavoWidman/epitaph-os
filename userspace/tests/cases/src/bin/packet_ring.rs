//! `PACKET_RX_RING`: memory that a packet socket on `lo` puts its frames in, in
//! each of the three layouts. Which requests are refused, and what is while
//! there is a ring or a mapping of it; where a frame, its header and its
//! address lie; that a frame is cut to its slot, and dropped and counted while
//! the program has the next one; that a block goes to the program once it is
//! full, or when its time is up; that a mapping outlives its socket; and that
//! no frame of several senders at once comes torn, twice or out of order.

use std::ffi::c_int;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::thread::scope;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cases::ev::EINVAL;
use cases::fail;
use cases::identity::expect;
use cases::memory::{map_at, Region, MAP_SHARED, PAGE, PROT_RW};
use cases::net::*;
use cases::packet::*;
use cases::sys;

const EBUSY: i32 = 16;

const PACKET_RX_RING: c_int = 5;
const PACKET_STATISTICS: c_int = 6;
const PACKET_VERSION: c_int = 10;
const PACKET_HDRLEN: c_int = 11;
const PACKET_RESERVE: c_int = 12;
const PACKET_TIMESTAMP: c_int = 17;

const STATUS_USER: u32 = 1 << 0;
const STATUS_LOSING: u32 = 1 << 2;
const STATUS_TIMEOUT: u32 = 1 << 5;
/// The bits that these tests look at.
const LOOKED_AT: u32 = STATUS_USER | STATUS_LOSING | STATUS_TIMEOUT;

/// `struct tpacket_block_desc`.
const BLOCK_HEADER: usize = 48;

/// `struct tpacket_req3`, of which versions 1 and 2 take the first four.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Request {
    block_size: u32,
    blocks: u32,
    frame_size: u32,
    frames: u32,
    timeout: u32,
    private: u32,
    features: u32,
}

impl Request {
    fn new(block_size: usize, blocks: usize, frame_size: usize) -> Request {
        Request {
            block_size: block_size as u32,
            blocks: blocks as u32,
            frame_size: frame_size as u32,
            frames: (block_size / frame_size * blocks) as u32,
            timeout: 0,
            private: 0,
            features: 0,
        }
    }

    fn give(&self, fd: &OwnedFd) -> std::io::Result<()> {
        set_opt(fd, SOL_PACKET, PACKET_RX_RING, self)
    }

    fn pages(&self) -> usize {
        (self.block_size * self.blocks) as usize / PAGE
    }
}

const NONE: Request = Request {
    block_size: 0,
    blocks: 0,
    frame_size: 0,
    frames: 0,
    timeout: 0,
    private: 0,
    features: 0,
};

/// A socket with a mapped ring.
struct Ring {
    fd: OwnedFd,
    memory: Region,
    version: i32,
}

impl Ring {
    fn new(kind: c_int, version: i32, reserve: i32, request: &Request) -> Ring {
        let fd = bound(kind, ETH_P_TEST, if_index("lo"));
        set(&fd, PACKET_VERSION, version);
        set(&fd, PACKET_RESERVE, reserve);
        must(request.give(&fd), "PACKET_RX_RING");
        let memory = map(&fd, request.pages()).unwrap_or_else(|errno| {
            fail(format!("mmap of a ring failed with {errno}"));
        });
        Ring {
            fd,
            memory,
            version,
        }
    }

    fn word(&self, at: usize) -> &AtomicU32 {
        // SAFETY: the ring is mapped, and what is asked for is in it.
        unsafe { &*self.memory.at.wrapping_add(at).cast() }
    }

    fn get(&self, at: usize) -> u32 {
        self.word(at).load(Ordering::Relaxed)
    }

    fn half(&self, at: usize) -> usize {
        // SAFETY: as in `word`.
        usize::from(unsafe {
            self.memory
                .at
                .wrapping_add(at)
                .cast::<u16>()
                .read_volatile()
        })
    }

    fn bytes(&self, at: usize, len: usize) -> Vec<u8> {
        let byte = |at| {
            // SAFETY: as in `word`.
            unsafe { self.memory.at.wrapping_add(at).read_volatile() }
        };
        (at..at + len).map(byte).collect()
    }

    /// The status of the slot at `at`, a word of 64 bits in version 1.
    fn status(&self, at: usize) -> u32 {
        match self.version {
            0 => {
                // SAFETY: as in `word`.
                let word: &AtomicU64 = unsafe { &*self.memory.at.wrapping_add(at).cast() };
                word.load(Ordering::Acquire) as u32
            }
            _ => self.word(at).load(Ordering::Acquire),
        }
    }

    fn give_back(&self, at: usize) {
        self.word(at).store(0, Ordering::Release);
    }

    fn is_ready(&self, ms: c_int) -> bool {
        must(poll_one(&self.fd, POLLIN, ms), "poll") & POLLIN != 0
    }

    /// The frames and the drops since this was asked last.
    fn statistics(&self) -> [u32; 2] {
        must(
            get_opt(&self.fd, SOL_PACKET, PACKET_STATISTICS),
            "PACKET_STATISTICS",
        )
    }

    /// The frame in the slot, or that of a block, at `at`.
    fn frame(&self, at: usize) -> Seen {
        let [whole, kept, places, secs, part, address] = match self.version {
            0 => [8, 12, 16, 20, 24, 32],
            1 => [4, 8, 12, 16, 20, 32],
            _ => [16, 12, 24, 4, 8, 48],
        };
        let part = self.get(at + part);
        let nanos = if self.version == 0 { part * 1000 } else { part };
        let kept = self.get(at + kept) as usize;
        let link = self.half(at + places);
        Seen {
            whole: self.get(at + whole) as usize,
            link,
            packet: self.half(at + places + 2),
            time: Duration::new(self.get(at + secs).into(), nanos),
            address: self.bytes(at + address, 20),
            data: self.bytes(at + link, kept),
        }
    }
}

/// What a ring tells of a frame.
#[derive(Debug)]
struct Seen {
    whole: usize,
    link: usize,
    packet: usize,
    time: Duration,
    address: Vec<u8>,
    data: Vec<u8>,
}

fn map(fd: &OwnedFd, pages: usize) -> Result<Region, i32> {
    Region::map(pages, PROT_RW, MAP_SHARED, fd.as_raw_fd())
}

fn set(fd: &OwnedFd, option: c_int, value: i32) {
    let what = format!("option {option} of SOL_PACKET to {value}");
    must(set_int(fd, SOL_PACKET, option, value), &what);
}

fn now() -> Duration {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.unwrap_or_else(|_| fail("the clock is before 1970"))
}

/// A frame of `len` bytes, its header included, that is all `number`.
fn numbered(len: usize, number: u8) -> Vec<u8> {
    frame(ETH_P_TEST, &vec![number; len - ETH_HEADER])
}

fn main() {
    let sender = bound(SOCK_RAW, 0, if_index("lo"));
    requests();
    rest_of_options();
    for version in [0, 1] {
        slots(&sender, version, SOCK_RAW, 0, [66, 80]);
        slots(&sender, version, SOCK_DGRAM, 0, [80, 80]);
        slots(&sender, version, SOCK_RAW, 24, [90, 104]);
        long_frames(&sender, version);
    }
    filtered(&sender);
    blocks(&sender);
    full_blocks(&sender);
    outlives(&sender);
    crowd();
}

/// What is no ring, and what a ring or a mapping stands in the way of.
fn requests() {
    let good = Request::new(2 * PAGE, 4, 2048);
    let bad = |version: i32, change: &dyn Fn(&mut Request)| {
        let fd = bound(SOCK_RAW, ETH_P_TEST, if_index("lo"));
        set(&fd, PACKET_VERSION, version);
        let mut request = good;
        change(&mut request);
        must_fail(request.give(&fd), EINVAL, &format!("{request:?}"));
    };
    for version in 0..3 {
        bad(version, &|request| request.block_size = 0);
        bad(version, &|request| request.block_size = 1 << 31);
        bad(version, &|request| request.block_size += 2048);
        bad(version, &|request| request.frame_size = 0);
        bad(version, &|request| request.frame_size = 32);
        bad(version, &|request| request.frame_size = 2056);
        bad(version, &|request| request.frame_size = 4 * PAGE as u32);
        bad(version, &|request| request.frames += 1);
        bad(version, &|request| request.blocks = 0);
        // Whose count of frames has more than 32 bits.
        bad(version, &|request| {
            (request.blocks, request.frames) = ((1 << 30) + 1, 4);
        });
    }
    bad(2, &|request| request.private = 2 * PAGE as u32);
    bad(2, &|request| request.private = u32::MAX);

    let fd = bound(SOCK_RAW, ETH_P_TEST, if_index("lo"));
    expect(map(&fd, 8).err(), Some(EINVAL), "a mapping without a ring");
    must(NONE.give(&fd), "no ring where there is none");
    let half = [2 * PAGE as u32, 4];
    must_fail(
        set_opt(&fd, SOL_PACKET, PACKET_RX_RING, &half),
        EINVAL,
        "half a request",
    );
    must(good.give(&fd), "a ring");
    must_fail(good.give(&fd), EBUSY, "a second ring");
    for option in [PACKET_VERSION, PACKET_RESERVE] {
        let result = set_int(&fd, SOL_PACKET, option, 1);
        must_fail(result, EBUSY, "an option that a ring depends on");
    }
    expect(map(&fd, 7).err(), Some(EINVAL), "a mapping of a part");
    expect(map(&fd, 9).err(), Some(EINVAL), "a mapping of more");
    let spare = Region::anonymous(8, MAP_SHARED);
    let shifted = map_at(spare.at, 8, PROT_RW, MAP_SHARED, fd.as_raw_fd(), PAGE);
    expect(shifted.err(), Some(EINVAL), "a mapping from the middle");
    let memory = map(&fd, 8).unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")));
    expect(memory.first_bytes(), vec![0; 8], "a new ring");
    must_fail(NONE.give(&fd), EBUSY, "the end of a ring that is mapped");
    let child = sys::spawn(|| {
        // It has the mapping as well.
        memory.set(0, 0);
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "a child");
    drop(memory);
    must(NONE.give(&fd), "the end of a ring that nobody maps");
    must(good.give(&fd), "the next ring");
}

fn rest_of_options() {
    let fd = bound(SOCK_RAW, ETH_P_TEST, if_index("lo"));
    for (option, value) in [(PACKET_RESERVE, 64), (PACKET_TIMESTAMP, 1 << 4)] {
        set(&fd, option, value);
        let got: i32 = must(get_opt(&fd, SOL_PACKET, option), "an option");
        expect(got, value, "an option");
        let result = set_opt(&fd, SOL_PACKET, option, &[1u8; 2]);
        must_fail(result, EINVAL, "half an option");
    }
    must_fail(
        set_int(&fd, SOL_PACKET, PACKET_RESERVE, -1),
        EINVAL,
        "less than nothing",
    );
    must_fail(
        set_int(&fd, SOL_PACKET, PACKET_VERSION, 3),
        EINVAL,
        "a version that there is not",
    );
    for (version, len) in [(0, 32), (1, 32), (2, 48)] {
        let mut value: i32 = version;
        let mut room = 4u32;
        // SAFETY: `value` has room for four bytes.
        let result = unsafe {
            raw::getsockopt(
                fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_HDRLEN,
                (&raw mut value).cast(),
                &mut room,
            )
        };
        expect((result, value), (0, len), "PACKET_HDRLEN");
    }
}

fn check(seen: &Seen, sent: &[u8], kind: c_int, places: [usize; 2], since: Duration) {
    let own = match kind {
        SOCK_RAW => sent,
        _ => &sent[ETH_HEADER..],
    };
    expect([seen.link, seen.packet], places, "where a frame lies");
    expect(
        (seen.whole, seen.data.len()),
        (own.len(), own.len()),
        "its length",
    );
    expect(seen.data == own, true, "its bytes");
    let mut address = vec![0; 20];
    address[..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
    address[2..4].copy_from_slice(&ETH_P_TEST.to_be_bytes());
    address[4..8].copy_from_slice(&if_index("lo").to_ne_bytes());
    // ARPHRD_LOOPBACK, PACKET_HOST and six bytes of zeros.
    address[8..10].copy_from_slice(&772u16.to_ne_bytes());
    address[11] = 6;
    expect(&seen.address, &address, "its address");
    // Version 1 has microseconds.
    let since = since - Duration::from_micros(1);
    if seen.time < since || seen.time > now() {
        fail(format!(
            "a frame came at {:?}, sent after {since:?}",
            seen.time
        ));
    }
}

/// Eight slots of 2 KiB in two blocks, filled more than once.
fn slots(sender: &OwnedFd, version: i32, kind: c_int, reserve: i32, places: [usize; 2]) {
    const SLOTS: usize = 8;
    let ring = Ring::new(kind, version, reserve, &Request::new(2 * PAGE, 2, 2048));
    let start = |index: usize| index % SLOTS * 2048;
    expect(ring.is_ready(0), false, "a ring without frames is ready");
    for round in 0..3 {
        // Each starts further in, as the last one ended there.
        let first = 5 * round;
        for index in first..first + 5 {
            let sent = numbered(60 + 100 * index, index as u8);
            let since = now();
            must(send(sender, &sent, 0), "a send");
            expect(ring.is_ready(WAIT_MS), true, "a ring with a frame is ready");
            let status = ring.status(start(index)) & LOOKED_AT;
            expect(status, STATUS_USER, "the status of a frame");
            check(&ring.frame(start(index)), &sent, kind, places, since);
        }
        for index in first..first + 5 {
            ring.give_back(start(index));
        }
        expect(ring.is_ready(0), false, "a ring that was read is ready");
    }
    expect(ring.statistics(), [15, 0], "the count of frames");
    // Eight fit from the last place on.
    for index in 0..SLOTS + 2 {
        must(send(sender, &numbered(100, index as u8), 0), "a send");
    }
    let bytes = |index| ring.frame(start(15 + index)).data[20];
    let kept: Vec<u8> = (0..SLOTS).map(bytes).collect();
    expect(
        kept,
        (0..SLOTS as u8).collect(),
        "the frames of a full ring",
    );
    ring.give_back(start(15));
    must(send(sender, &numbered(100, 77), 0), "a send");
    expect(bytes(0), 77, "the frame after a drop");
    let status = ring.status(start(15)) & LOOKED_AT;
    expect(status, STATUS_USER | STATUS_LOSING, "its status");
    expect(ring.statistics(), [11, 2], "the count with drops");
    ring.give_back(start(16));
    must(send(sender, &numbered(100, 78), 0), "a send");
    let status = ring.status(start(16)) & LOOKED_AT;
    expect(status, STATUS_USER, "the status once the drops are read");
}

/// Frames that have more than a page, or more than a slot.
fn long_frames(sender: &OwnedFd, version: i32) {
    let size = 4 * PAGE;
    let ring = Ring::new(SOCK_RAW, version, 0, &Request::new(size, 2, size));
    for (at, len) in [(0, 3 * PAGE + 5), (size, 5 * PAGE)] {
        let mut sent = numbered(len, 0);
        for (index, byte) in sent.iter_mut().enumerate().skip(ETH_HEADER) {
            *byte = (index % 251) as u8;
        }
        must(send(sender, &sent, 0), "a send of a long frame");
        expect(
            ring.is_ready(WAIT_MS),
            true,
            "a ring with a long frame is ready",
        );
        let seen = ring.frame(at);
        let kept = len.min(size - 66);
        expect((seen.whole, seen.data.len()), (len, kept), "its lengths");
        expect(seen.data == sent[..kept], true, "its bytes");
    }
}

/// The filter of the socket says how much of a frame goes in.
fn filtered(sender: &OwnedFd) {
    let ring = Ring::new(SOCK_RAW, 1, 0, &Request::new(PAGE, 1, 2048));
    must(
        attach(
            &ring.fd,
            &[
                insn(LD_B_ABS, 0, 0, ETH_HEADER as u32),
                insn(JEQ_K, 0, 1, 7),
                insn(RET_K, 0, 0, 30),
                insn(RET_K, 0, 0, 0),
            ],
        ),
        "SO_ATTACH_FILTER",
    );
    for number in [6, 7, 8] {
        must(send(sender, &numbered(100, number), 0), "a send");
    }
    expect(
        ring.is_ready(WAIT_MS),
        true,
        "a ring with a cut frame is ready",
    );
    let seen = ring.frame(0);
    expect(
        (seen.whole, seen.data.len()),
        (100, 30),
        "the lengths of it",
    );
    expect(seen.data[20], 7, "the frame that the filter takes");
    expect(ring.statistics(), [1, 0], "the count with a filter");
}

/// What a block of version 3 says of itself, with its frames.
struct Block {
    status: u32,
    sequence: u64,
    len: usize,
    frames: Vec<Seen>,
}

impl Ring {
    /// Waits for the block at `at`, reads it and gives it back.
    fn block(&self, at: usize, private: usize) -> Block {
        let limit = Instant::now() + Duration::from_millis(WAIT_MS as u64);
        while self.word(at + 8).load(Ordering::Acquire) == 0 {
            if Instant::now() > limit {
                fail(format!("no block at {at} came"));
            }
            self.is_ready(10);
        }
        let status = self.get(at + 8);
        let first = BLOCK_HEADER + private.next_multiple_of(8);
        expect(self.get(at), 2, "the version of a block");
        expect(
            self.get(at + 4) as usize,
            BLOCK_HEADER,
            "where the program's part is",
        );
        expect(
            self.get(at + 16) as usize,
            first,
            "where its first frame is",
        );
        let time = |at| Duration::new(self.get(at).into(), self.get(at + 4));
        let count = self.get(at + 12) as usize;
        let mut frames = Vec::new();
        let (mut place, mut next) = (at + first, if count == 0 { 0 } else { usize::MAX });
        while next != 0 {
            expect(place % 8, 0, "how a frame in a block is aligned");
            next = self.get(place) as usize;
            // Only the block says whether some were lost.
            let status = self.get(place + 20) & LOOKED_AT;
            expect(status, STATUS_USER, "the status of a frame in a block");
            frames.push(self.frame(place));
            place += next;
        }
        expect(count, frames.len(), "the count in a block");
        if let (Some(oldest), Some(newest)) = (frames.first(), frames.last()) {
            expect(time(at + 32) <= oldest.time, true, "when a block began");
            expect(time(at + 40), newest.time, "when a block ended");
        }
        let block = Block {
            status: status & LOOKED_AT,
            sequence: u64::from(self.get(at + 24)) | u64::from(self.get(at + 28)) << 32,
            len: self.get(at + 20) as usize,
            frames,
        };
        self.give_back(at + 8);
        block
    }
}

/// Blocks that go to the program because their time is up.
fn blocks(sender: &OwnedFd) {
    for (kind, reserve, private, places) in [
        (SOCK_RAW, 0, 0, [82, 96]),
        (SOCK_DGRAM, 0, 13, [96, 96]),
        (SOCK_RAW, 8, 100, [90, 104]),
    ] {
        let mut request = Request::new(2 * PAGE, 3, 2048);
        (request.timeout, request.private) = (60, private as u32);
        let ring = Ring::new(kind, 2, reserve, &request);
        expect(ring.is_ready(0), false, "a ring without blocks is ready");
        for round in 0..5 {
            let sent: Vec<_> = (0..3).map(|n| numbered(61 + 100 * n, round)).collect();
            let since = now();
            for frame in &sent {
                must(send(sender, frame, 0), "a send");
            }
            expect(ring.is_ready(WAIT_MS), true, "a ring with a block is ready");
            let block = ring.block(usize::from(round) % 3 * 2 * PAGE, private);
            expect(block.status, STATUS_USER | STATUS_TIMEOUT, "its status");
            expect(block.sequence, u64::from(round) + 1, "its number");
            // A machine that stands still may end one early.
            expect(block.frames.len(), 3, "its frames");
            for (seen, sent) in block.frames.iter().zip(&sent) {
                check(seen, sent, kind, places, since);
            }
            let one = |seen: &Seen| (seen.link + seen.data.len()).next_multiple_of(8);
            let frames: usize = block.frames.iter().map(one).sum();
            let start = BLOCK_HEADER + private.next_multiple_of(8);
            expect(block.len, start + frames, "its length");
            expect(
                ring.is_ready(0),
                false,
                "a ring whose blocks were read is ready",
            );
        }
        let statistics: [u32; 3] = must(
            get_opt(&ring.fd, SOL_PACKET, PACKET_STATISTICS),
            "PACKET_STATISTICS",
        );
        expect(statistics, [15, 0, 0], "the count of frames in blocks");
    }
}

/// Blocks that are full long before their time, until none is left.
fn full_blocks(sender: &OwnedFd) {
    const BLOCKS: usize = 3;
    let mut request = Request::new(2 * PAGE, BLOCKS, 2048);
    request.timeout = 60_000;
    let ring = Ring::new(SOCK_RAW, 2, 0, &request);
    // Seven with 82 bytes before each fit.
    let send_some = |count: u32| {
        for number in 0..count {
            must(send(sender, &numbered(1000, number as u8), 0), "a send");
        }
    };
    send_some(7);
    expect(ring.is_ready(0), false, "a block that is not full is there");
    send_some(1);
    expect(ring.is_ready(0), true, "a full block is there");
    // The rest of the second block, the third one, and four too many.
    send_some(6 + 7 + 4);
    let statistics = || -> [u32; 3] {
        must(
            get_opt(&ring.fd, SOL_PACKET, PACKET_STATISTICS),
            "PACKET_STATISTICS",
        )
    };
    expect(statistics(), [25, 4, 1], "the count with no block left");
    for index in 0..BLOCKS {
        let block = ring.block(index * 2 * PAGE, 0);
        expect(block.frames.len(), 7, "the frames of a full block");
        expect(
            block.status & STATUS_TIMEOUT,
            0,
            "a full block ended by its time",
        );
        expect(
            block.sequence,
            index as u64 + 1,
            "the number of a full block",
        );
    }
    send_some(8);
    let block = ring.block(0, 0);
    expect(
        (block.frames.len(), block.sequence),
        (7, 4),
        "the block after",
    );
    expect(statistics(), [8, 0, 0], "the count with blocks again");

    // Three too many, of which the next block tells.
    send_some(6 + 7 + 7 + 3);
    for index in [1, 2, 0] {
        ring.block(index * 2 * PAGE, 0);
    }
    send_some(8);
    let block = ring.block(2 * PAGE, 0);
    let wanted = STATUS_USER | STATUS_LOSING;
    expect(block.status, wanted, "the status after some were lost");

    // One that is longer than a block is cut.
    let ring = Ring::new(SOCK_RAW, 2, 0, &request);
    must(send(sender, &numbered(3 * PAGE, 9), 0), "a send");
    must(send(sender, &numbered(100, 10), 0), "a send");
    let mut block = ring.block(0, 0);
    if block.frames.is_empty() {
        // Linux looks whether it fits before it cuts it, and gives the program
        // the block that it does not fit in.
        block = ring.block(2 * PAGE, 0);
    }
    let seen = &block.frames[0];
    let room = 2 * PAGE - BLOCK_HEADER - 82;
    let lengths = (block.frames.len(), seen.whole, seen.data.len());
    expect(lengths, (1, 3 * PAGE, room), "a frame as long as a block");
}

/// The memory of a ring stays for who maps it, with what is in it. On Linux the
/// mapping keeps the socket as well, which goes on filling the ring.
fn outlives(sender: &OwnedFd) {
    let ring = Ring::new(SOCK_RAW, 1, 0, &Request::new(PAGE, 4, 2048));
    let sent = numbered(500, 42);
    must(send(sender, &sent, 0), "a send");
    expect(ring.is_ready(WAIT_MS), true, "a ring with a frame is ready");
    let Ring {
        fd,
        memory,
        version,
    } = ring;
    drop(fd);
    // Others take memory meanwhile, and frames go on coming.
    let other = Region::anonymous(64, MAP_SHARED);
    other.number();
    must(send(sender, &numbered(500, 43), 0), "a send");
    let ring = Ring {
        fd: bound(SOCK_RAW, ETH_P_TEST, if_index("lo")),
        memory,
        version,
    };
    expect(
        ring.frame(0).data == sent,
        true,
        "a frame after its socket closed",
    );
}

/// Several threads send at once, while one reads.
fn crowd() {
    const THREADS: usize = 4;
    const EACH: u32 = 3000;
    for version in [1, 2] {
        let mut request = Request::new(4 * PAGE, 16, 2048);
        request.timeout = 20;
        let ring = Ring::new(SOCK_RAW, version, 0, &request);
        let done = AtomicUsize::new(0);
        let seen = scope(|scope| {
            for thread in 0..THREADS {
                let done = &done;
                scope.spawn(move || {
                    let sender = bound(SOCK_RAW, 0, if_index("lo"));
                    for number in 0..EACH {
                        let mut payload = [thread as u32, number].map(u32::to_ne_bytes).concat();
                        let len = 100 + number as usize * 7 % 1300;
                        payload.resize(len, (number % 251) as u8 ^ thread as u8);
                        must(send(&sender, &frame(ETH_P_TEST, &payload), 0), "a send");
                    }
                    done.fetch_add(1, Ordering::Release);
                });
            }
            read_all(&ring, &request, || done.load(Ordering::Acquire) == THREADS)
        });
        let [frames, drops] = ring.statistics();
        expect(
            frames,
            THREADS as u32 * EACH,
            "the count of what several sent",
        );
        expect(seen, frames - drops, "how many of them were read");
        if seen == 0 {
            fail("none of them was read");
        }
    }
}

/// Reads what several threads send until they are done, and returns how many
/// frames it was.
fn read_all(ring: &Ring, request: &Request, is_done: impl Fn() -> bool) -> u32 {
    let mut last = [None; 4];
    let mut count = 0;
    let mut take = |seen: &Seen| {
        let word = |at: usize| {
            let bytes = &seen.data[ETH_HEADER + at..][..4];
            u32::from_ne_bytes(bytes.try_into().expect("four bytes"))
        };
        let (thread, number) = (word(0) as usize, word(4));
        let len = ETH_HEADER + 100 + number as usize * 7 % 1300;
        expect(
            (seen.whole, seen.data.len()),
            (len, len),
            "the length of one",
        );
        let fill = (number % 251) as u8 ^ thread as u8;
        let rest = &seen.data[ETH_HEADER + 8..];
        expect(
            rest.iter().all(|&byte| byte == fill),
            true,
            "the bytes of one",
        );
        if last[thread] >= Some(number) {
            fail(format!(
                "frame {number} of {thread} came after {:?}",
                last[thread]
            ));
        }
        last[thread] = Some(number);
        count += 1;
    };
    let (size, places) = match ring.version {
        2 => (request.block_size as usize, request.blocks as usize),
        _ => (request.frame_size as usize, request.frames as usize),
    };
    let status = if ring.version == 2 { 8 } else { 0 };
    let mut next = 0;
    loop {
        // In this order: what came before they were done is there then.
        let was_done = is_done();
        let start = next * size;
        if ring.word(start + status).load(Ordering::Acquire) != 0 {
            match ring.version {
                2 => ring.block(start, 0).frames.iter().for_each(&mut take),
                _ => {
                    take(&ring.frame(start));
                    ring.give_back(start);
                }
            }
            next = (next + 1) % places;
        } else if !ring.is_ready(200) && was_done {
            return count;
        }
    }
}
