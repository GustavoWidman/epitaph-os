//! What the workers do with packets: put several into one buffer and seal
//! them there, and open what came where it is.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Range;

use buffer::{Buffer, Bytes};
use net::{bytes::Checksum, charge, gso, Packet, Payload};
use wireguard::{
    inner,
    message::Data,
    peer::{Outgoing, Ready},
    transport::Keypair,
};

use super::{user::Charge, Endpoint};
use crate::inet;

/// What a message has around the packet: its header and the tag.
pub const AROUND: usize = Data::LEAST;
/// The room for the tag.
const TAG: usize = Data::LEAST - Data::LEN;
/// The most that goes as one UDP packet, over either family.
const MOST: usize = 65_535 - 20 - 8;

/// A packet of the interface, which is several if it is to be cut, or an
/// empty one that only gives a sign of life.
pub struct Batch {
    pub packet: Option<Packet>,
    pub messages: u64,
    /// The traffic class of the messages.
    pub class: u8,
    /// The memory it takes. A sign of life has none.
    pub charge: Option<Charge>,
}

impl Outgoing for Batch {
    fn messages(&self) -> u64 {
        self.messages
    }
}

impl Batch {
    pub const EMPTY: Batch = Batch {
        packet: None,
        messages: 1,
        class: 0,
        charge: None,
    };

    /// Takes no more of the send buffer of the socket that it is from.
    pub fn let_go(&mut self) {
        if let Some(packet) = &mut self.packet {
            packet.charge = None;
        }
    }

    /// The memory that it takes until it left.
    pub fn bytes(&self) -> usize {
        bytes_of(self.packet.as_ref().map_or(0, Packet::len), self.messages)
    }
}

/// The length of `messages` messages with packets of `len` bytes in them.
pub fn bytes_of(len: usize, messages: u64) -> usize {
    len + messages as usize * AROUND
}

pub struct ToSeal {
    pub ready: Ready<Batch>,
    pub mtu: usize,
}

impl ToSeal {
    pub fn messages(&self) -> u64 {
        self.ready.packet.messages
    }
}

/// Messages ready to go.
pub struct Sealed {
    /// The messages in a row, as many in each as go in one UDP packet.
    pub runs: Vec<Bytes>,
    /// The length of each, except maybe the last.
    pub segment: usize,
    pub messages: usize,
    pub bytes: usize,
    pub class: u8,
    /// It is a sign of life.
    pub empty: bool,
    pub charge: Option<Charge>,
    /// What the packet takes of the send buffer of the socket that it is from.
    pub buffer: Option<charge::Charge>,
}

/// Where the messages of a batch go. A packet is copied once, into the
/// buffer that it leaves in: who sent it may still need its own.
struct Runs {
    done: Vec<Bytes>,
    open: Option<Buffer>,
    messages: usize,
    /// The bytes of all messages that are still to come.
    left: usize,
}

impl Runs {
    /// Room for a message of `len` bytes: `None` without memory.
    fn room(&mut self, len: usize) -> Option<&mut Buffer> {
        let full = self
            .open
            .as_ref()
            .is_some_and(|open| open.len() + len > MOST || self.messages == gso::MOST_DATAGRAMS);
        if full {
            self.done.extend(self.open.take().map(Buffer::freeze));
        }
        if self.open.is_none() {
            self.messages = 0;
            self.open = Some(Buffer::try_new(self.left.min(MOST))?);
        }
        self.messages += 1;
        self.left -= len;
        self.open.as_mut()
    }
}

/// Seals what `work` has. `None` if a packet is broken or if there is no
/// memory. Nothing is sealed with a counter that the batch did not get: the
/// next batch has it, and two messages with one counter give the key away.
pub fn seal(work: ToSeal) -> Option<Sealed> {
    let ToSeal { ready, mtu } = work;
    let Ready { key, first, packet } = ready;
    let Batch {
        mut packet,
        messages,
        class,
        charge,
    } = packet;
    let empty = packet.is_none();
    let buffer = packet.as_mut().and_then(|packet| packet.charge.take());
    let packets = match packet {
        None => Vec::from([Packet::from_pieces(Payload::new())]),
        Some(packet) => match packet.gso {
            Some(mss) => gso::segment(&packet, mss.into()).ok()?,
            None => Vec::from([packet]),
        },
    };
    if packets.len() as u64 != messages {
        return None;
    }
    let length = |packet: &Packet| AROUND + packet.len() + inner::padding(packet.len(), mtu);
    let segment = packets.first().map(length)?;
    let bytes = packets.iter().map(length).sum();
    if segment > MOST {
        return None;
    }
    let mut runs = Runs {
        done: Vec::new(),
        open: None,
        messages: 0,
        left: bytes,
    };
    for (counter, mut packet) in (first..).zip(packets) {
        if packet.checksum == Checksum::Missing {
            gso::finish_checksum(&mut packet).ok()?;
        }
        let len = length(&packet);
        let buffer = runs.room(len)?;
        let start = buffer.len();
        buffer.extend(&[0; Data::LEN]);
        buffer.extend(packet.head());
        let pieces = packet.payload.pieces();
        pieces.iter().for_each(|piece| buffer.extend(piece));
        let zeroes = len - (buffer.len() - start);
        buffer.extend(&[0; TAG + 16][..zeroes]);
        key.seal(counter, &mut buffer[start..]);
    }
    runs.done.extend(runs.open.map(Buffer::freeze));
    Some(Sealed {
        runs: runs.done,
        segment,
        messages: messages as usize,
        bytes,
        class,
        empty,
        charge,
        buffer,
    })
}

/// Messages that came with one key from one place.
pub struct ToOpen {
    pub key: Arc<Keypair>,
    pub data: Payload,
    /// The length of each, except maybe the last.
    pub segment: usize,
    pub from: Endpoint,
    /// The traffic class they came with.
    pub class: u8,
    pub charge: Charge,
}

pub struct Text {
    pub counter: u64,
    /// Where it is in the buffer.
    pub place: Range<usize>,
}

/// The messages that the peer sealed. Whether they came before is still to
/// see.
pub struct Opened {
    pub key: Arc<Keypair>,
    pub buffer: Bytes,
    pub texts: Vec<Text>,
    pub from: Endpoint,
    /// What it takes until it is handed on.
    _charge: Charge,
}

/// The bytes of `data` in one buffer that nobody else sees, which is a copy
/// if need be. `None` without memory for that.
fn alone(data: Payload) -> Option<Bytes> {
    let len = data.len();
    let mut pieces = data.into_pieces();
    let mut first = pieces.next()?;
    if first.len() == len && first.unshared().is_some() {
        return Some(first);
    }
    let mut buffer = Buffer::try_new(len)?;
    buffer.extend(&first);
    pieces.for_each(|piece| buffer.extend(&piece));
    Some(buffer.freeze())
}

/// Opens what `work` has where it is, or in a copy if somebody else sees the
/// buffer.
pub fn open(work: ToOpen) -> Option<Opened> {
    let ToOpen {
        key,
        data,
        segment,
        from,
        class,
        charge,
    } = work;
    if !key.opens(inet::now()) {
        return None;
    }
    let mut buffer = alone(data)?;
    let mut texts = Vec::new();
    texts
        .try_reserve_exact(buffer.len().div_ceil(segment))
        .ok()?;
    let mut start = 0;
    for message in buffer.unshared()?.chunks_mut(segment) {
        let text = start + Data::LEN;
        start += message.len();
        let Some((header, sealed)) = message.split_first_chunk_mut() else {
            continue;
        };
        let counter = Data::read(header).counter;
        if let Some(opened) = key.open(counter, sealed) {
            inner::mark(class, opened);
            texts.push(Text {
                counter,
                place: text..text + opened.len(),
            });
        }
    }
    (!texts.is_empty()).then_some(Opened {
        key,
        buffer,
        texts,
        from,
        _charge: charge,
    })
}
