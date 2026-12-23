//! One context (when offloading), followed by the headers and physical
//! runs of the payload. Only the final descriptor requests write-back.
use super::Bar;
use crate::{
    dma::Shared,
    mm,
    netdev::{qdisc::Pending, transmit, Frame},
    time,
};
use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{fence, Ordering};
use intel_net::{
    descriptor::{self, Context, MAX_PIECE},
    registers::*,
    Interrupts, Ring, BYTES, COUNT, STRIDE,
};
use net::{
    bytes::{Checksum, HEAD},
    gso,
    wire::ethernet,
};

pub struct Slot {
    pub(in crate::netdev) frame: Frame,
    context: Option<Context>,
    header: [u8; ethernet::HEADER + ethernet::TAG + HEAD],
    last: usize,
}

impl Slot {
    /// Writes the headers as the card takes them and returns their length.
    /// The packet keeps its own, by which the discipline tells its flow.
    fn headers(&mut self) -> usize {
        let link = self.frame.header;
        link.emit(&mut self.header);
        let packet = &self.frame.packet;
        let head = packet.head();
        let len = link.len() + head.len();
        let out = &mut self.header[link.len()..len];
        out.copy_from_slice(head);
        match self.context {
            Some(context) if !head.is_empty() => context.leave_lengths(out, packet.len()),
            _ => {}
        }
        len
    }

    fn pieces(&self, headers: usize) -> impl Iterator<Item = (u64, u16)> + '_ {
        core::iter::once(&self.header[..headers])
            .chain(
                self.frame
                    .packet
                    .payload
                    .pieces()
                    .iter()
                    .map(|b| b.as_slice()),
            )
            .flat_map(mm::physical_runs)
            .flat_map(|(addr, len)| {
                (0..len)
                    .step_by(MAX_PIECE)
                    .map(move |at| (addr.as_u64() + at as u64, (len - at).min(MAX_PIECE) as u16))
            })
    }
}

pub(super) struct Tx {
    io: Bar,
    irq: Interrupts,
    index: usize,
    model: &'static intel_net::Model,
    descriptors: Shared,
    slots: Vec<Option<Box<Slot>>>,
    ring: Ring,
    waiting: u16,
    pub active: bool,
    armed: bool,
    last_kick: Option<time::Instant>,
    pub progress: time::Instant,
}

impl Tx {
    pub fn new(
        io: Bar,
        irq: Interrupts,
        index: usize,
        model: &'static intel_net::Model,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            io,
            irq,
            index,
            model,
            descriptors: Shared::new(BYTES)?,
            slots: (0..COUNT).map(|_| None).collect(),
            ring: Ring::default(),
            waiting: 0,
            active: false,
            armed: false,
            last_kick: None,
            progress: time::now(),
        })
    }

    pub fn reset(&mut self) -> u64 {
        self.slots.fill_with(|| None);
        self.descriptors.clear(0..BYTES);
        self.ring = Ring::default();
        self.waiting = 0;
        self.armed = false;
        self.last_kick = None;
        self.descriptors.address(0)
    }

    fn store(&self, index: usize, words: [u32; 4]) {
        for (i, word) in words.into_iter().enumerate() {
            self.descriptors.store(index * STRIDE + i * 4, word);
        }
    }

    fn completed(&self) -> Option<usize> {
        let last = self.slots[self.ring.head()].as_ref()?.last;
        descriptor::done(self.descriptors.load(last * STRIDE + 12)).then_some(last)
    }

    /// The I219 needs an incomplete, non-EOP descriptor before a reset
    /// when PCI reports buffered descriptors. The spare entry is ours.
    pub fn flush_pch(&self) -> Result<(), &'static str> {
        use intel_net::Io;
        let at = self.io.read(tx(0) + TAIL) as usize;
        if at >= COUNT {
            return Err("bad transmit tail");
        }
        self.io.change(TCTL, 0, ENABLE);
        self.store(
            at,
            descriptor::data(false, None, 512, self.descriptors.address(0), 512, false),
        );
        fence(Ordering::Release);
        self.io.write(tx(0) + TAIL, ((at + 1) % COUNT) as u32);
        self.io.flush();
        Ok(())
    }
}

impl transmit::Ring for Tx {
    type Slot = Slot;
    fn prepare(mut frame: Frame) -> Option<Box<Slot>> {
        let mac = frame.header.len() as u8;
        let length = frame.len() as u32;
        let p = &mut frame.packet;
        let context = if p.checksum == Checksum::Missing {
            let off = gso::partial_checksum(p).ok()?;
            let ctx = Context {
                mac,
                ip: off.csum_start.try_into().ok()?,
                transport: (off.header_len - off.csum_start).try_into().ok()?,
                tcp: off.csum_offset == 16,
                ipv4: p.front()[0] >> 4 == 4,
                mss: p.gso.unwrap_or(0),
            };
            ctx.encode(false, length)?;
            if p.head().is_empty() {
                // Headers too long for a head go out from where they are.
                let length = p.len();
                ctx.leave_lengths(p.front_mut(off.header_len), length);
            }
            Some(ctx)
        } else {
            None
        };
        Some(Box::new(Slot {
            frame,
            context,
            header: [0; ethernet::HEADER + ethernet::TAG + HEAD],
            last: 0,
        }))
    }

    fn frame(slot: &Slot) -> &Frame {
        &slot.frame
    }

    fn frame_mut(slot: &mut Slot) -> &mut Frame {
        &mut slot.frame
    }

    fn queue(slot: Box<Slot>) -> Pending {
        Pending::Intel(slot)
    }

    fn take(p: Pending) -> Box<Slot> {
        let Pending::Intel(slot) = p else {
            unreachable!("foreign frame on Intel ring")
        };
        slot
    }

    fn room(&self) -> bool {
        self.active && self.ring.free() > 0
    }

    fn empty(&self) -> bool {
        self.ring.head() == self.ring.tail()
    }

    fn waiting(&self) -> u16 {
        self.waiting
    }

    fn add(&mut self, mut slot: Box<Slot>) -> Result<(), Box<Slot>> {
        let headers = slot.headers();
        let count = slot.pieces(headers).count();
        if count + usize::from(slot.context.is_some()) > self.ring.free() {
            return Err(slot);
        }
        if self.empty() {
            self.progress = time::now();
        }
        let first = self.ring.tail();
        let length = slot.frame.len() as u32;
        if let Some(ctx) = slot.context {
            let at = self.ring.push().expect("reserved context");
            self.store(
                at,
                ctx.encode(self.model.advanced(), length)
                    .expect("validated context"),
            );
        }
        let mut last = first;
        for (i, (address, len)) in slot.pieces(headers).enumerate() {
            last = self.ring.push().expect("reserved data");
            self.store(
                last,
                descriptor::data(
                    self.model.advanced(),
                    slot.context,
                    length,
                    address,
                    len,
                    i + 1 == count,
                ),
            );
        }
        slot.last = last;
        self.slots[first] = Some(slot);
        self.waiting += 1;
        Ok(())
    }

    fn kick(&mut self) {
        use intel_net::Io;
        if self.active {
            fence(Ordering::Release);
            self.io
                .write(self.model.tx(self.index) + TAIL, self.ring.tail() as u32);
            // Reclaim an isolated offload context even if no further send
            // follows. On a plain frame the extra interrupt can compete
            // with the reply, especially on a quiet receive queue.
            let now = time::now();
            let idle = self
                .last_kick
                .replace(now)
                .is_none_or(|last| now >= last + core::time::Duration::from_millis(1));
            if self.waiting == 1
                && idle
                && !self.armed
                && self.slots[self.ring.head()]
                    .as_ref()
                    .is_some_and(|slot| slot.context.is_some())
            {
                self.irq.transmit(&self.io, self.index, true);
                self.armed = true;
            }
            self.waiting = 0;
        }
    }

    fn reclaim(&mut self) -> usize {
        let mut bytes = 0;
        while self.active {
            let Some(last) = self.completed() else { break };
            let first = self.ring.head();
            if !self.ring.complete(first, last, true) {
                break;
            }
            bytes += self.slots[first]
                .take()
                .expect("completed slot")
                .frame
                .len();
        }
        if bytes > 0 {
            self.progress = time::now();
        }
        bytes
    }

    fn interrupts(&mut self, enable: bool) -> bool {
        if !self.active {
            return false;
        }
        // The 82574 masks the source on delivery. Re-arm even if it was
        // enabled on the previous pass.
        if enable || self.armed {
            self.irq.transmit(&self.io, self.index, enable);
            self.armed = enable;
        }
        enable && self.completed().is_some()
    }
}
