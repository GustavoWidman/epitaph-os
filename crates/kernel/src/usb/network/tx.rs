//! The discipline charges Ethernet bytes, including frames waiting for the
//! USB worker. An aggregate retires all of its frames in one completion.
use super::{Result, Signal, Stream};
use crate::{
    mm,
    netdev::{
        qdisc::{Outgoing, Pending},
        transmit, Frame,
    },
};
use ::usb::{ncm, rndis, rtl};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use net::{bytes::Checksum, checksum::Sum, gso};

pub(in crate::usb) struct Tx {
    pub pending: VecDeque<Box<Outgoing>>,
    pub busy: usize,
    pub completed: usize,
    pub wake: Arc<Signal>,
    waiting: u16,
}
impl Tx {
    pub fn new(wake: Arc<Signal>) -> Self {
        Self {
            pending: VecDeque::new(),
            busy: 0,
            completed: 0,
            wake,
            waiting: 0,
        }
    }
}
impl transmit::Ring for Tx {
    type Slot = Outgoing;
    fn prepare(frame: Frame) -> Option<Box<Outgoing>> {
        (frame.len() <= 1518 || (frame.packet.gso.is_some() && frame.len() <= 65535 + 18))
            .then(|| Box::new(Outgoing { frame, local: None }))
    }
    fn frame(slot: &Outgoing) -> &Frame {
        &slot.frame
    }

    fn frame_mut(slot: &mut Outgoing) -> &mut Frame {
        &mut slot.frame
    }
    fn queue(slot: Box<Outgoing>) -> Pending {
        Pending::Software(slot)
    }
    fn take(p: Pending) -> Box<Outgoing> {
        let Pending::Software(slot) = p else {
            unreachable!()
        };
        slot
    }
    fn room(&self) -> bool {
        self.busy < 64
    }
    fn empty(&self) -> bool {
        self.busy == 0
    }
    fn add(&mut self, slot: Box<Outgoing>) -> core::result::Result<(), Box<Outgoing>> {
        if !self.room() {
            return Err(slot);
        }
        self.pending.push_back(slot);
        self.busy += 1;
        self.waiting += 1;
        Ok(())
    }
    fn waiting(&self) -> u16 {
        self.waiting
    }
    fn kick(&mut self) {
        self.waiting = 0;
        self.wake.notify();
    }
    fn reclaim(&mut self) -> usize {
        core::mem::take(&mut self.completed)
    }
    fn interrupts(&mut self, _enable: bool) -> bool {
        false
    }
}

/// Frames the adapter can never take, dropped without being sent.
#[derive(Default)]
pub(super) struct Refused {
    pub count: usize,
    pub bytes: usize,
}
impl Refused {
    fn take(&mut self, slot: Option<Box<Outgoing>>) {
        if let Some(slot) = slot {
            self.count += 1;
            self.bytes += slot.frame.len();
        }
    }
}

pub(super) struct Output {
    // These allocations retain the physical runs named by the TD.
    header: Vec<u8>,
    packet: Option<Box<Outgoing>>,
    pub count: usize,
    pub bytes: usize,
}
fn header(frame: &Frame, rndis: bool) -> Vec<u8> {
    let mut h = if rndis {
        rndis::header(frame.len()).unwrap().to_vec()
    } else {
        Vec::new()
    };
    let prefix = h.len();
    h.resize(prefix + frame.header.len(), 0);
    frame.header.emit(&mut h[prefix..]);
    h.extend_from_slice(frame.packet.head());
    h
}
impl Output {
    pub fn single(slot: Box<Outgoing>, rndis: bool) -> Self {
        Self {
            header: header(&slot.frame, rndis),
            bytes: slot.frame.len(),
            packet: Some(slot),
            count: 1,
        }
    }
    /// Aggregates frames from the front of `pending`, copying no more
    /// than one block can carry, and refuses a first frame no block holds.
    pub fn block(
        pending: &mut VecDeque<Box<Outgoing>>,
        format: ncm::Format,
        seq: u16,
        refused: &mut Refused,
    ) -> Option<Self> {
        loop {
            let mut room = format.size();
            let frames: Vec<_> = pending
                .iter()
                .take(format.count())
                .take_while(|slot| {
                    let fits = room != 0;
                    room = room.saturating_sub(slot.frame.len());
                    fits
                })
                .map(|slot| {
                    let mut data = header(&slot.frame, false);
                    for piece in slot.frame.packet.payload.pieces() {
                        data.extend_from_slice(piece)
                    }
                    data
                })
                .collect();
            if frames.is_empty() {
                return None;
            }
            let Some((header, count)) = format.build(seq, frames.iter().map(Vec::as_slice)) else {
                refused.take(pending.pop_front());
                continue;
            };
            let bytes = pending.drain(..count).map(|slot| slot.frame.len()).sum();
            return Some(Self {
                header,
                packet: None,
                count,
                bytes,
            });
        }
    }
    /// Packs frames from the front of `pending` into one transfer, and
    /// refuses those the adapter cannot offload.
    pub fn realtek(pending: &mut VecDeque<Box<Outgoing>>, refused: &mut Refused) -> Option<Self> {
        let mut header = Vec::new();
        let mut bytes = 0;
        let mut count = 0;
        while let Some(slot) = pending.front_mut() {
            let len = slot.frame.len();
            let mac = slot.frame.header.len();
            let p = &mut slot.frame.packet;
            let off = if p.checksum == Checksum::Missing {
                let Ok(c) = gso::partial_checksum(p) else {
                    refused.take(pending.pop_front());
                    continue;
                };
                Some(rtl::Offload {
                    offset: mac + c.csum_start,
                    tcp: c.csum_offset == 16,
                    ipv4: p.front()[0] >> 4 == 4,
                    mss: p.gso.unwrap_or(0),
                })
            } else {
                None
            };
            let Some(out) = rtl::reserve(&mut header, len, off) else {
                if count == 0 {
                    refused.take(pending.pop_front());
                    continue;
                }
                break;
            };
            slot.frame.header.emit(out);
            let end = mac + p.head().len();
            out[mac..end].copy_from_slice(p.head());
            p.payload.copy_to(&mut out[end..]);
            if let Some(o) = off.filter(|o| !o.ipv4 && o.mss != 0) {
                // IPv6 TSO takes the pseudo-header sum without a length.
                let mut sum = Sum::new();
                sum.add(&out[mac + 8..mac + 40]);
                sum.add_u16(6);
                out[mac + 4..mac + 6].fill(0);
                out[o.offset + 16..o.offset + 18].copy_from_slice(&(!sum.finish()).to_be_bytes());
            }
            bytes += len;
            count += 1;
            pending.pop_front();
        }
        (count != 0).then_some(Self {
            header,
            packet: None,
            count,
            bytes,
        })
    }
    pub fn submit(self, pipe: &mut Stream<'_, Self>, packet: usize) -> Result<()> {
        let runs: Vec<_> = core::iter::once(self.header.as_slice())
            .chain(self.packet.iter().flat_map(|slot| {
                slot.frame
                    .packet
                    .payload
                    .pieces()
                    .iter()
                    .map(|b| b.as_slice())
            }))
            .flat_map(mm::physical_runs)
            .map(|(p, n)| (p.as_u64(), n as u32))
            .collect();
        let len = runs.iter().map(|(_, n)| *n as usize).sum::<usize>();
        pipe.push(self, runs.into_iter(), len)?;
        if len.is_multiple_of(packet) {
            pipe.push(
                Self {
                    header: Vec::new(),
                    packet: None,
                    count: 0,
                    bytes: 0,
                },
                core::iter::empty(),
                0,
            )?;
        }
        Ok(())
    }
}
