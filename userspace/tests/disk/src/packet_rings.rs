//! Packet sockets of `network` that have their frames in a ring as a kernel
//! starts the next: one with slots of which some are read, one with a block that
//! is not full, and one whose block goes to its program during the start or soon
//! after. Each has a protocol of its own.

use std::ffi::c_int;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

use cases::identity::expect;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};
use cases::net::{get_int, get_opt, if_index, must, set_int, set_opt, SOCK_RAW};
use cases::networks::eventually;
use cases::packet::{bound, frame, SOL_PACKET};
use cases::raw::EBUSY;
use disk::written::Rng;

use super::{packet_sockets::send_frame, streams::Look};

const PACKET_RX_RING: c_int = 5;
const PACKET_STATISTICS: c_int = 6;
const PACKET_VERSION: c_int = 10;
const PACKET_RESERVE: c_int = 12;
/// `PACKET_VERSION` for slots and for blocks.
const SLOTS: c_int = 1;
const BLOCKS: c_int = 2;
const RESERVE: c_int = 32;
/// What each ring has: blocks of this size, and slots of the other.
const COUNT: u32 = 4;
const BLOCK: usize = 2 * PAGE;
const SLOT: usize = PAGE;
/// The payload of each frame, of which seven fit in a block with their headers.
const LENGTH: usize = 1000;
const IN_BLOCK: usize = 7;

pub const CASES: [fn(&mut Rng) -> Look; 3] = [with_slots, with_a_block, with_a_short_time];

/// `struct tpacket_req3`
type Request = [u32; 7];

struct Ring {
    socket: OwnedFd,
    memory: Region,
}

impl Ring {
    /// One whose blocks go to the program after `timeout` milliseconds.
    fn new(protocol: u16, version: c_int, timeout: u32) -> Ring {
        let socket = bound(SOCK_RAW, protocol, if_index("lo"));
        for (option, value) in [(PACKET_VERSION, version), (PACKET_RESERVE, RESERVE)] {
            must(set_int(&socket, SOL_PACKET, option, value), "an option");
        }
        must(ask(&socket, request(timeout)), "PACKET_RX_RING");
        let memory = map(&socket);
        Ring { socket, memory }
    }

    fn word(&self, at: usize) -> u32 {
        // SAFETY: the callers ask for what is in the ring.
        let word: &AtomicU32 = unsafe { &*self.memory.at.wrapping_add(at).cast() };
        word.load(Ordering::Acquire)
    }

    fn give_back(&self, at: usize) {
        // SAFETY: as in `word`.
        let word: &AtomicU32 = unsafe { &*self.memory.at.wrapping_add(at).cast() };
        word.store(0, Ordering::Release);
    }

    /// `length` bytes of the frame whose header is at `at`, where `place` says
    /// how far it lies behind that.
    fn frame(&self, at: usize, length: usize, place: usize) -> Vec<u8> {
        let start = at + (self.word(at + place) & 0xffff) as usize;
        let byte = |at| {
            // SAFETY: as in `word`.
            unsafe { self.memory.at.wrapping_add(at).read_volatile() }
        };
        (start..start + self.word(at + length) as usize)
            .map(byte)
            .collect()
    }

    /// Takes the frame in slot `slot`, if one is there.
    fn take_slot(&self, slot: usize) -> Option<Vec<u8>> {
        let at = slot * SLOT;
        (self.word(at) != 0).then(|| {
            let data = self.frame(at, 8, 12);
            self.give_back(at);
            data
        })
    }

    /// Takes block `block` with its number and its frames, if it is there.
    fn take_block(&self, block: usize) -> Option<(u32, Vec<Vec<u8>>)> {
        let at = block * BLOCK;
        if self.word(at + 8) == 0 {
            return None;
        }
        let mut place = at + self.word(at + 16) as usize;
        let mut frames = Vec::new();
        for _ in 0..self.word(at + 12) {
            frames.push(self.frame(place, 12, 24));
            place += self.word(place) as usize;
        }
        let number = self.word(at + 24);
        self.give_back(at + 8);
        Some((number, frames))
    }

    /// How many frames came and how many had no room, since the last time.
    fn statistics(&self) -> [u32; 2] {
        let read = get_opt(&self.socket, SOL_PACKET, PACKET_STATISTICS);
        must(read, "PACKET_STATISTICS")
    }
}

fn request(timeout: u32) -> Request {
    let slots = COUNT * (BLOCK / SLOT) as u32;
    [BLOCK as u32, COUNT, SLOT as u32, slots, timeout, 0, 0]
}

fn ask(socket: &OwnedFd, request: Request) -> std::io::Result<()> {
    set_opt(socket, SOL_PACKET, PACKET_RX_RING, &request)
}

fn map(socket: &OwnedFd) -> Region {
    let pages = COUNT as usize * BLOCK / PAGE;
    let mapped = Region::map(pages, PROT_RW, MAP_SHARED, socket.as_raw_fd());
    mapped.unwrap_or_else(|error| cases::fail(format!("mmap of a ring failed with {error}")))
}

/// Payloads that are all different.
fn payloads(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    (0..count).map(|_| rng.bytes(LENGTH)).collect()
}

fn send_all(protocol: u16, payloads: &[Vec<u8>]) {
    payloads
        .iter()
        .for_each(|payload| send_frame(protocol, payload));
}

/// The program read the first of three frames. The kernel goes on behind the
/// third, and drops what comes once it is at the second again.
fn with_slots(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x920a;
    const ALL: usize = COUNT as usize * BLOCK / SLOT;
    let ring = Ring::new(PROTOCOL, SLOTS, 0);
    let sent = payloads(rng, ALL + 1);
    let is = |came: Option<Vec<u8>>, at: usize, sent: &[Vec<u8>]| {
        let wanted = frame(PROTOCOL, &sent[at]);
        expect(came == Some(wanted), true, "the frame in a slot");
    };
    send_all(PROTOCOL, &sent[..3]);
    is(ring.take_slot(0), 0, &sent);
    Box::new(move || {
        for (option, wanted) in [(PACKET_VERSION, SLOTS), (PACKET_RESERVE, RESERVE)] {
            let value = get_int(&ring.socket, SOL_PACKET, option);
            expect(must(value, "getsockopt"), wanted, "an option of a ring");
        }
        let error = ask(&ring.socket, [0; 7]).err();
        let error = error.and_then(|error| error.raw_os_error());
        expect(error, Some(EBUSY), "to take a mapped ring away");
        send_all(PROTOCOL, &sent[3..]);
        send_frame(PROTOCOL, b"without room");
        expect(ring.statistics(), [ALL as u32 + 2, 1], "what came");
        // Another mapping has the same bytes.
        let Ring { socket, memory } = ring;
        drop(memory);
        let memory = map(&socket);
        let ring = Ring { socket, memory };
        for at in 1..=ALL {
            is(ring.take_slot(at % ALL), at, &sent);
        }
        let Ring { socket, memory } = ring;
        drop(memory);
        must(ask(&socket, [0; 7]), "to take a ring away");
    })
}

/// Its block has a time that does not end while the test runs, so it goes to
/// the program with all that fits, from before the start and from after it.
fn with_a_block(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x920b;
    const BEFORE: usize = 3;
    let ring = Ring::new(PROTOCOL, BLOCKS, 3_600_000);
    let sent = payloads(rng, IN_BLOCK + 1);
    send_all(PROTOCOL, &sent[..BEFORE]);
    Box::new(move || {
        send_all(PROTOCOL, &sent[BEFORE..IN_BLOCK]);
        expect(ring.take_block(0).is_none(), true, "a block with room");
        send_all(PROTOCOL, &sent[IN_BLOCK..]);
        let (number, frames) = ring.take_block(0).expect("a full block");
        expect(number, 1, "the number of the first block");
        let whole = |payload: &Vec<u8>| frame(PROTOCOL, payload);
        let wanted = sent[..IN_BLOCK].iter().map(whole);
        expect(frames.into_iter().eq(wanted), true, "a block's frames");
        expect(ring.statistics(), [IN_BLOCK as u32 + 1, 0], "what came");
    })
}

/// The time of its block ends at any moment of the start, or after it. Nothing
/// is lost or there twice, and the numbers of the blocks go on.
fn with_a_short_time(rng: &mut Rng) -> Look {
    const PROTOCOL: u16 = 0x920c;
    const BEFORE: usize = 2;
    let ring = Ring::new(PROTOCOL, BLOCKS, 500);
    let sent = payloads(rng, BEFORE + 1);
    send_all(PROTOCOL, &sent[..BEFORE]);
    Box::new(move || {
        let mut came = Vec::new();
        let mut blocks = 0;
        let mut have = |count: usize| {
            eventually("the frames of blocks whose time ends", || {
                while let Some((number, frames)) = ring.take_block(blocks % COUNT as usize) {
                    blocks += 1;
                    expect(number as usize, blocks, "the number of a block");
                    came.extend(frames);
                }
                came.len() >= count
            });
        };
        have(BEFORE);
        send_all(PROTOCOL, &sent[BEFORE..]);
        have(sent.len());
        let whole = |payload: &Vec<u8>| frame(PROTOCOL, payload);
        let wanted = sent.iter().map(whole);
        expect(came.into_iter().eq(wanted), true, "the frames of blocks");
    })
}
