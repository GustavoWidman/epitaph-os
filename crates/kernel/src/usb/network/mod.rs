//! One worker per Ethernet function owns its endpoint queues. Neither a
//! packet sender nor a receive-mode change sleeps for a USB transaction.
#![forbid(unsafe_code)]
mod control;
mod tx;

use super::{
    stream::{Signal, Stream},
    Peripheral, Result, Setup,
};
use crate::{
    device, log, mm,
    netdev::{
        self, doorbell, ethernet, qdisc,
        transmit::{self, Transmit},
        Count, Device, Frame, Offloads, Port,
    },
    percpu,
    sched::{self, timer::TimerKey},
    sync::IrqSpinLock,
    time,
};
use ::usb::{
    cdc::{Function, Protocol},
    rndis, rtl,
};
use abi::Errno;
use alloc::{
    collections::VecDeque,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use buffer::Bytes;
use control::Control;
use core::{
    sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering},
    time::Duration,
};
use net::{vnet, wire::ethernet::Mac, Payload};
use spin::Once;
use tx::{Output, Refused, Tx};

pub(super) struct Card {
    on: Arc<device::Device>,
    port: Once<Weak<Port>>,
    tx: IrqSpinLock<Transmit<Tx>>,
    wake: Arc<Signal>,
    mode: AtomicU16,
    /// The address it was made with, and the one it receives frames to.
    permanent: Mac,
    mac: IrqSpinLock<Mac>,
    speed: AtomicU32,
    full: AtomicBool,
    realtek: bool,
}

pub(super) fn attach(
    dev: &Arc<Peripheral>,
    on: &Arc<device::Device>,
    f: Function,
    rate: u32,
) -> Result<Arc<Card>> {
    let mut control = Control::new(dev, f);
    let mac = Mac(control.start(rate)?);
    control.filter(2)?;
    let wake = Arc::new(Signal::new());
    let card = Arc::new(Card {
        on: on.clone(),
        port: Once::new(),
        tx: IrqSpinLock::new(Transmit::new(Tx::new(wake.clone()))),
        wake,
        mode: AtomicU16::new(2),
        permanent: mac,
        mac: IrqSpinLock::new(mac),
        speed: AtomicU32::new(control.speed),
        full: AtomicBool::new(true),
        realtek: f.protocol == Protocol::Realtek,
    });
    let interface = netdev::add_ethernet(card.clone(), mac, 1500, 1500);
    card.port.call_once(|| Arc::downgrade(&interface.port));
    interface.set_carrier(control.carrier);
    let worker = card.clone();
    let device = dev.clone();
    let params = control.ncm;
    let port = interface.port.clone();
    if sched::spawn_large(f.protocol.driver(), move || {
        let mut control = Control::new(&device, f);
        control.ncm = params;
        control.carrier = port.carrier();
        control.speed = worker.speed.load(Ordering::Acquire);
        worker.work(&mut control, &port)
    })
    .is_err()
    {
        card.remove();
        return Err("cannot start USB network thread".into());
    }
    Ok(card)
}

fn post(pipe: &mut Stream<'_, Vec<u8>>, b: Vec<u8>) -> Result<()> {
    let len = b.len();
    let runs: Vec<_> = mm::physical_runs(&b)
        .map(|(p, n)| (p.as_u64(), n as u32))
        .collect();
    pipe.push(b, runs.into_iter(), len)
}

impl Card {
    pub fn remove(&self) {
        self.wake.notify();
        if let Some(port) = self.port.get().and_then(Weak::upgrade) {
            port.set_carrier(false);
            netdev::links::unplug(&port);
        }
    }
    fn work(&self, control: &mut Control<'_>, port: &Arc<Port>) {
        while !control.dev.gone.load(Ordering::Acquire) {
            if !port.is_up() {
                self.wake.wait(None);
                continue;
            }
            let result = self.run(control, port);
            // All streams have stopped. Release frames waiting on the
            // discipline and account for the cancelled USB requests.
            {
                let mut tx = self.tx.lock();
                tx.discipline.cancel();
                *tx = Transmit::new(Tx::new(self.wake.clone()));
            }
            if let Err(why) = result {
                if !control.dev.gone.load(Ordering::Acquire) {
                    log!(Warning, "Epitaph USB network: {why}");
                    super::delay(100);
                }
            }
        }
    }

    /// Gives back the ring slots and queued bytes of frames done with.
    fn retire(&self, count: usize, bytes: usize) {
        if count != 0 {
            {
                let mut tx = self.tx.lock();
                tx.ring.busy -= count;
                tx.ring.completed += bytes;
            }
            transmit::interrupt(self, 0);
        }
    }

    fn run(&self, control: &mut Control<'_>, port: &Arc<Port>) -> Result<()> {
        let dev = control.dev;
        let f = control.f;
        let mut rx = Stream::<Vec<u8>>::new(dev, f.input, &self.wake)?;
        let mut tx = Stream::<Output>::new(dev, f.output, &self.wake)?;
        let mut status = f
            .status
            .map(|ep| Stream::<Vec<u8>>::new(dev, ep, &self.wake))
            .transpose()?;
        let mut mode = u16::MAX;
        let mut mac = None;
        let mut pending = VecDeque::new();
        let mut frames = VecDeque::new();
        let mut seq = 0u16;
        let mut keepalive = time::now();
        let size = control.ncm.map_or(
            if self.realtek {
                rtl::RECEIVE
            } else if f.protocol == Protocol::Rndis {
                rndis::RECEIVE
            } else {
                2048
            },
            |p| p.input.size(),
        );
        while port.is_up() && !dev.gone.load(Ordering::Acquire) {
            let wanted = self.mode.load(Ordering::Acquire);
            if mode != wanted {
                control.filter(wanted)?;
                mode = wanted;
            }
            let wanted = *self.mac.lock();
            if self.realtek && mac != Some(wanted) {
                control.address(wanted)?;
                mac = Some(wanted);
            }
            if let (Some(pipe), Some(ep)) = (&mut status, f.status) {
                if let Some((b, Ok(n))) = pipe.take() {
                    control.status(&b[..n], self)
                }
                if pipe.len() == 0 {
                    post(pipe, vec![0; usize::from(ep.packet).max(16)])?;
                    pipe.kick();
                }
            }
            if self.realtek && time::now() >= keepalive {
                // Some revisions signal only a carrier transition.
                control.status(&[], self);
                keepalive = time::now() + Duration::from_secs(2);
            } else if f.protocol == Protocol::Rndis && time::now() >= keepalive {
                control.command(rndis::KEEPALIVE, 0, 0)?;
                keepalive = time::now() + Duration::from_secs(5);
            }
            let mut count = 0;
            let mut bytes = 0;
            while let Some((output, result)) = tx.take() {
                count += output.count;
                bytes += output.bytes;
                if result.is_err() {
                    port.count(Count::SendError)
                }
            }
            self.retire(count, bytes);
            pending.append(&mut self.tx.lock().ring.pending);
            let mut refused = Refused::default();
            while !pending.is_empty() && tx.room() >= 24 {
                let output = if self.realtek {
                    Output::realtek(&mut pending, &mut refused)
                } else if let Some(params) = control.ncm {
                    let block = Output::block(&mut pending, params.output, seq, &mut refused);
                    seq = seq.wrapping_add(1);
                    block
                } else {
                    pending
                        .pop_front()
                        .map(|slot| Output::single(slot, f.protocol == Protocol::Rndis))
                };
                if let Some(output) = output {
                    output.submit(&mut tx, usize::from(f.output.packet))?;
                }
            }
            tx.kick();
            for _ in 0..refused.count {
                port.count(Count::SendDropped)
            }
            self.retire(refused.count, refused.bytes);

            let budget = qdisc::budget(64);
            let mut taken = 0;
            while frames.len() < budget && taken < budget {
                let Some((mut b, result)) = rx.take() else {
                    break;
                };
                taken += 1;
                let Ok(n) = result else {
                    port.count(Count::ReceiveError);
                    post(&mut rx, b)?;
                    continue;
                };
                if n == 0 {
                    post(&mut rx, b)?;
                    continue;
                }
                let ranges = match control.ncm {
                    Some(p) => p.input.frames(&b[..n]),
                    None if self.realtek => rtl::frames(&b[..n]),
                    None if f.protocol == Protocol::Rndis => rndis::frames(&b[..n]),
                    None => Some(core::iter::once(0..n).collect()),
                };
                let Some(ranges) =
                    ranges.filter(|rs| rs.iter().all(|r| (14..=1518).contains(&r.len())))
                else {
                    port.count(Count::ReceiveError);
                    post(&mut rx, b)?;
                    continue;
                };
                // A small reply can reuse even a large aggregate's allocation.
                if ranges.iter().all(|range| range.len() < 256) {
                    for range in ranges {
                        let valid = self.realtek && rtl::verified(&b, range.start);
                        match Bytes::try_copy_from(&b[range]) {
                            Some(frame) => frames.push_back((frame, valid)),
                            None => port.count(Count::ReceiveError),
                        }
                    }
                    post(&mut rx, b)?;
                    continue;
                }
                // The device keeps the buffer unless there is another for it,
                // so that it can receive again whenever there is memory.
                let Some(fresh) = mm::zeroes_if_spare(size) else {
                    ranges.iter().for_each(|_| port.count(Count::ReceiveError));
                    post(&mut rx, b)?;
                    continue;
                };
                post(&mut rx, fresh)?;
                b.truncate(n);
                let data = Bytes::from_vec(b);
                for range in ranges {
                    let valid = self.realtek && rtl::verified(&data, range.start);
                    frames.push_back((
                        (range.len() < 256)
                            .then(|| Bytes::try_copy_from(&data[range.clone()]))
                            .flatten()
                            .unwrap_or_else(|| data.slice(range)),
                        valid,
                    ));
                }
            }
            while rx.len() < 32 {
                post(&mut rx, vec![0; size])?
            }
            rx.kick();
            if !frames.is_empty() {
                crate::irq::count::receive();
                let _hold = doorbell::hold();
                let found = frames.drain(..budget.min(frames.len()));
                let found = found.map(|(data, valid)| {
                    let header = vnet::Header {
                        flags: if valid { vnet::DATA_VALID } else { 0 },
                        ..Default::default()
                    };
                    (Payload::from_bytes(data), header)
                });
                ethernet::receive_all(port, found);
            }
            if !frames.is_empty() || taken == budget {
                percpu::this().backlog.squeezed();
                // To give way each time would leave the card one budget for
                // every slice of a program that never rests.
                sched::reschedule_if_needed();
            } else {
                self.wake
                    .wait((self.realtek || f.protocol == Protocol::Rndis).then_some(keepalive));
            }
        }
        Ok(())
    }
}

impl transmit::Card for Card {
    type Ring = Tx;
    fn tx(&self, index: usize) -> Option<&IrqSpinLock<Transmit<Tx>>> {
        (index == 0).then_some(&self.tx)
    }
    fn port(&self) -> Option<Arc<Port>> {
        self.port.get()?.upgrade()
    }
    fn bell(&self) -> Option<doorbell::Bell> {
        None
    }
}
impl Device for Card {
    fn transmit(&self, frame: Frame) {
        transmit::send(self, frame)
    }
    fn state_changed(&self) {
        self.wake.notify()
    }
    fn resume(&self, index: usize, key: TimerKey) {
        transmit::resume(self, index, key)
    }
    fn discipline(&self, index: usize, visit: &mut dyn FnMut(&mut qdisc::Discipline)) {
        if index == 0 {
            visit(&mut self.tx.lock().discipline)
        }
    }
    fn byte_limit(&self, index: usize, visit: &mut dyn FnMut(&mut queue::ByteLimit)) {
        if index == 0 {
            visit(&mut self.tx.lock().limit)
        }
    }
    fn offloads(&self) -> Offloads {
        Offloads {
            checksum: self.realtek,
            tso4: self.realtek,
            tso6: self.realtek,
            uso: false,
            long: false,
            inner_checksum: false,
            tunnel: false,
        }
    }
    fn permanent_mac(&self) -> Option<Mac> {
        Some(self.permanent)
    }
    /// The worker tells a Realtek adapter. The USB classes have no request
    /// for it: such a card sends from another address, once it is down.
    fn set_mac(&self, mac: Mac) -> core::result::Result<(), Errno> {
        if !self.realtek && transmit::Card::port(self).is_some_and(|port| port.is_up()) {
            return Err(Errno::EBUSY);
        }
        *self.mac.lock() = mac;
        self.wake.notify();
        Ok(())
    }
    fn hardware(&self) -> Option<&Arc<device::Device>> {
        Some(&self.on)
    }
    fn speed_duplex(&self) -> Option<(u32, bool)> {
        let speed = self.speed.load(Ordering::Acquire);
        (speed != 0).then_some((speed, self.full.load(Ordering::Acquire)))
    }
    /// Multicast stays on whatever is asked: the stack keeps no list of
    /// groups to filter by, and IPv6 neighbour discovery needs them.
    fn set_receive_mode(&self, promiscuous: bool, _all_multicast: bool) {
        self.mode
            .store(u16::from(promiscuous) | 2, Ordering::Release);
        self.wake.notify()
    }
}
