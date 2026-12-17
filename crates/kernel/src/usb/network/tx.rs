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
use ::usb::{ncm, rndis};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};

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
        (frame.len() <= 1518).then(|| Box::new(Outgoing { frame, local: None }))
    }
    fn frame(slot: &Outgoing) -> &Frame {
        &slot.frame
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
    pub fn block(
        pending: &mut VecDeque<Box<Outgoing>>,
        format: ncm::Format,
        seq: u16,
    ) -> Result<Self> {
        let frames: Vec<_> = pending
            .iter()
            .map(|slot| {
                let mut data = header(&slot.frame, false);
                for piece in slot.frame.packet.payload.pieces() {
                    data.extend_from_slice(piece)
                }
                data
            })
            .collect();
        let (header, count) = format
            .build(seq, frames.iter().map(Vec::as_slice))
            .ok_or("frame exceeds NTB")?;
        let bytes = pending.drain(..count).map(|slot| slot.frame.len()).sum();
        Ok(Self {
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
