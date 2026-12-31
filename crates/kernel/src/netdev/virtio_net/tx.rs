//! Descriptor chains and indirect tables for virtio-net.
use super::{bus_address, mm, Frame, Queue, NET_HEADER};
use crate::netdev::{qdisc::Pending, transmit::Ring};
use alloc::{boxed::Box, vec, vec::Vec};
use net::{bytes::Checksum, vnet, wire::ethernet};
use virtio::{fill_indirect, Descriptor, Segment};

const TX_SEGMENTS: usize = 2 + net::bytes::PIECES;

/// One frame the device reads, kept at a fixed address until it is done.
pub struct TxSlot {
    /// The virtio header, then the Ethernet header, with a tag or without.
    header: [u8; NET_HEADER + ethernet::HEADER + ethernet::TAG],
    pub(in crate::netdev) frame: Frame,
    table: [Descriptor; TX_SEGMENTS],
    /// Stands in for `table` when the frame's data is in more pieces.
    long_table: Vec<Descriptor>,
}

impl TxSlot {
    fn header(&self) -> &[u8] {
        &self.header[..NET_HEADER + self.frame.header.len()]
    }
}

pub(super) struct Tx {
    queue: Queue,
    /// The frame of each chain in flight, by head.
    inflight: Vec<Option<Box<TxSlot>>>,
    indirect: bool,
}

impl Tx {
    pub(super) fn new(mut queue: Queue, indirect: bool) -> Self {
        queue.ring.disable_interrupts();
        Self {
            inflight: (0..queue.ring.size()).map(|_| None).collect(),
            queue,
            indirect,
        }
    }
}

impl Ring for Tx {
    type Slot = TxSlot;
    fn frame(slot: &TxSlot) -> &Frame {
        &slot.frame
    }

    fn frame_mut(slot: &mut TxSlot) -> &mut Frame {
        &mut slot.frame
    }

    fn queue(slot: Box<TxSlot>) -> Pending {
        Pending::Virtio(slot)
    }

    fn take(p: Pending) -> Box<TxSlot> {
        let Pending::Virtio(slot) = p else {
            unreachable!("foreign frame on virtio ring")
        };
        slot
    }

    fn room(&self) -> bool {
        self.queue.ring.free() != 0
    }

    fn empty(&self) -> bool {
        self.queue.ring.free() == self.queue.ring.size()
    }

    fn waiting(&self) -> u16 {
        self.queue.ring.unpublished()
    }

    fn expose(&mut self) {
        self.queue.ring.expose();
    }

    fn kick(&mut self) {
        self.queue.kick();
    }

    fn interrupts(&mut self, enable: bool) -> bool {
        if enable {
            self.queue.ring.enable_late_interrupts()
        } else {
            self.queue.ring.disable_interrupts();
            false
        }
    }

    /// Takes the frames the device finished sending off `tx`.
    fn reclaim(&mut self) -> usize {
        let mut bytes = 0;
        while let Some((head, _)) = self.queue.ring.pop_used() {
            if let Some(slot) = self
                .inflight
                .get_mut(usize::from(head))
                .and_then(Option::take)
            {
                bytes += slot.frame.len();
            }
        }
        bytes
    }

    /// The frame `frame` as the device reads it, with its headers for
    /// the device; `None` when its checksum is missing and is none the card
    /// can do.
    fn prepare(frame: Frame) -> Option<Box<TxSlot>> {
        let mut slot = Box::new(TxSlot {
            header: [0; NET_HEADER + ethernet::HEADER + ethernet::TAG],
            frame,
            table: [Descriptor::default(); TX_SEGMENTS],
            long_table: Vec::new(),
        });
        if slot.frame.packet.checksum == Checksum::Missing {
            let link = slot.frame.header.len();
            let offload = vnet::Header::describe(link, &mut slot.frame.packet).ok()?;
            slot.header[..vnet::LEN].copy_from_slice(&offload.emit());
        }
        let header = slot.frame.header;
        header.emit(&mut slot.header[NET_HEADER..]);
        Some(slot)
    }

    /// Puts `slot` on the ring of `tx`, or gives it back when the ring is
    /// full.
    fn add(&mut self, mut slot: Box<TxSlot>) -> Result<(), Box<TxSlot>> {
        let mut segments = [Segment {
            addr: 0,
            len: 0,
            device_writes: false,
        }; TX_SEGMENTS];
        let payload = slot.frame.packet.payload.pieces();
        if payload
            .iter()
            .any(|piece| mm::is_scattered(piece.as_slice()))
        {
            return self.add_scattered(slot);
        }
        let mut count = 0;
        let mut push = |addr: *const u8, len: usize| {
            if len > 0 {
                segments[count] = Segment {
                    addr: bus_address(addr),
                    len: len as u32,
                    device_writes: false,
                };
                count += 1;
            }
        };
        push(slot.header.as_ptr(), slot.header().len());
        let packet = &slot.frame.packet;
        push(packet.head().as_ptr(), packet.head().len());
        for piece in packet.payload.pieces() {
            push(piece.as_slice().as_ptr(), piece.len());
        }
        let head = if self.indirect {
            let len = fill_indirect(&mut slot.table[..count], &segments[..count]);
            self.queue
                .ring
                .add_indirect(bus_address(slot.table.as_ptr()), len)
        } else {
            self.queue.ring.add(&segments[..count])
        };
        match head {
            Some(head) => {
                self.inflight[usize::from(head)] = Some(slot);
                Ok(())
            }
            None => Err(slot),
        }
    }
}

impl Tx {
    /// [`Self::add`] for a frame whose data the device cannot reach in one
    /// piece for each slice.
    #[cold]
    fn add_scattered(&mut self, mut slot: Box<TxSlot>) -> Result<(), Box<TxSlot>> {
        let packet = &slot.frame.packet;
        let headers = [slot.header(), packet.head()];
        let payload = packet.payload.pieces().iter().map(|piece| piece.as_slice());
        let segments: Vec<Segment> = headers
            .into_iter()
            .chain(payload)
            .flat_map(mm::physical_runs)
            .map(|(addr, len)| Segment {
                addr: addr.as_u64(),
                len: len as u32,
                device_writes: false,
            })
            .collect();
        let head = if self.indirect {
            slot.long_table = vec![Descriptor::default(); segments.len()];
            let len = fill_indirect(&mut slot.long_table, &segments);
            self.queue
                .ring
                .add_indirect(bus_address(slot.long_table.as_ptr()), len)
        } else {
            self.queue.ring.add(&segments)
        };
        match head {
            Some(head) => {
                self.inflight[usize::from(head)] = Some(slot);
                Ok(())
            }
            None => Err(slot),
        }
    }
}
