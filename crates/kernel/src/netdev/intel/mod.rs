//! Intel PCI Ethernet. Only the control path reads device registers.
//! Completions and packet lengths come from DMA write-backs.
#![forbid(unsafe_code)]
mod rx;
#[cfg(feature = "ktest")]
pub(crate) mod test;
mod tx;
use rx::Rx;
pub(super) use tx::Slot;
use tx::Tx;

use super::{
    doorbell::Bell,
    qdisc::Discipline,
    transmit::{self, Card, Ring, Transmit},
    Count, Device, Frame, Offloads, Port, ETHERNET_MTU,
};
use crate::{
    block::Shutdown,
    device,
    irq::Handler,
    kprintln, log,
    mmio::Registers,
    pci::Function,
    percpu::{self, CpuSet},
    random,
    sched::{self, timer::TimerKey, Task},
    sync::{IrqSpinLock, Mutex},
    time,
};
use abi::Errno;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};
use intel_net::{registers::*, Interrupts, Io, Model};
use net::wire::ethernet::Mac;
use spin::Once;

type Result<T> = core::result::Result<T, &'static str>;
#[derive(Clone)]
struct Bar(Registers, Function);
impl Io for Bar {
    fn read(&self, reg: usize) -> u32 {
        self.0.read(reg)
    }

    fn write(&self, reg: usize, v: u32) {
        self.0.write(reg, v);
    }

    fn pci_read(&self, offset: u16) -> u16 {
        self.1.read16(offset)
    }

    fn pci_write(&self, offset: u16, value: u16) {
        self.1.write16(offset, value);
    }

    fn warning(&self, message: &'static str) {
        log!(Warning, "Epitaph {}: {message}", self.1.address);
    }

    fn delay(&self, micros: u32) {
        let delay = Duration::from_micros(u64::from(micros));
        if micros >= 1000 {
            sched::sleep(delay);
        } else {
            let _ = device::poll(delay, || false);
        }
    }
}

struct Pair {
    cpu: usize,
    rx: IrqSpinLock<Rx>,
    tx: IrqSpinLock<Transmit<Tx>>,
    worker: Once<Arc<Task>>,
    polling: AtomicBool,
    scheduled: AtomicBool,
}

struct Net {
    on: Arc<device::Device>,
    function: Function,
    model: &'static Model,
    io: Bar,
    /// The address the card was made with.
    permanent: Mac,
    /// The one it receives frames to, which a reset has it told again.
    mac: IrqSpinLock<Mac>,
    irq: Interrupts,
    pairs: Vec<Pair>,
    port: Once<Arc<Port>>,
    bell: Once<Bell>,
    status: AtomicU32,
    monitor: Once<Arc<Task>>,
    changed: AtomicBool,
    running: AtomicBool,
    promiscuous: AtomicBool,
    shutdown: Mutex<bool>,
}
static CARDS: Mutex<Vec<Arc<Net>>> = Mutex::new(Vec::new());

/// Returns once each card has told of its link, or after two seconds, so that a
/// test which counts free memory has the allocator to itself. QEMU's cards
/// have theirs half a second after their setup.
#[cfg(feature = "ktest")]
pub fn settle() {
    let deadline = time::now() + Duration::from_secs(2);
    for net in CARDS.lock().iter() {
        let has_link = || net.port.get().is_some_and(|port| port.carrier());
        while !has_link() && time::now() < deadline {
            sched::sleep(Duration::from_millis(10));
        }
        // Its thread has this lock until it has told everybody.
        drop(net.shutdown.lock());
    }
}

/// Stop DMA before firmware or another kernel can take over. Interrupts keep
/// the queues allocated even if a device fails to acknowledge the drain.
/// Only another kernel, which uses the same memory, must not start then.
pub fn stop(function: &Function, how: Shutdown) -> Result<()> {
    let mut result = Ok(());
    let cards = CARDS.lock();
    let its = |net: &&Arc<Net>| net.function.address == function.address;
    for net in cards.iter().filter(its) {
        let mut stopped = net.shutdown.lock();
        if *stopped {
            continue;
        }
        *stopped = true;
        let flush = net.quiesce();
        let stop = net.model.stop(&net.io, net.pairs.len());
        if let Err(why) = flush.and(stop) {
            log!(Warning, "Epitaph {} shutdown: {why}", net.function.address);
            if how == Shutdown::NextKernel {
                result = Err(why);
            }
        }
        net.io.change(CTRL_EXT, DRIVER_LOADED, 0);
        net.function.disable_bus_master();
    }
    result
}

pub fn probe(on: &Arc<device::Device>, function: Function) -> Result<()> {
    let model =
        intel_net::model(function.vendor, function.device).ok_or("unknown Intel controller")?;
    let cpus: Vec<_> = percpu::online().iter().collect();
    if function.vectors() == 0 || cpus.is_empty() {
        return Err("no interrupt target");
    }
    let irq = Interrupts::new(model, cpus.len(), function.msix_entries());
    if model.layout == intel_net::Layout::Desktop {
        // The 82574 can stop responding in either PCIe low-power state.
        if let Some(device::What::Pci(bridge)) = on.parent.as_ref().map(|p| &p.what) {
            bridge.disable_aspm();
        }
        function.disable_aspm();
    }
    let window = if model.layout == intel_net::Layout::SinglePort {
        SINGLE_PORT_WINDOW
    } else {
        WINDOW
    };
    let io = Bar(function.registers(0, 0, window)?, function.clone());
    function.enable();
    device::found(&function, io.read(RCTL) & ENABLE != 0);
    model.reset(&io)?;
    let mac = Mac(model.address(&io)?);
    model.negotiate(&io)?;
    let mut pairs = Vec::new();
    for (index, &cpu) in cpus.iter().take(irq.pairs).enumerate() {
        pairs.push(Pair {
            cpu,
            rx: IrqSpinLock::new(Rx::new()?),
            tx: IrqSpinLock::new(Transmit::new(Tx::new(io.clone(), irq, index, model)?)),
            worker: Once::new(),
            polling: AtomicBool::new(false),
            scheduled: AtomicBool::new(false),
        });
    }
    let net = Arc::new(Net {
        on: on.clone(),
        function,
        model,
        io,
        permanent: mac,
        mac: IrqSpinLock::new(mac),
        irq,
        pairs,
        port: Once::new(),
        bell: Once::new(),
        running: AtomicBool::new(false),
        promiscuous: AtomicBool::new(false),
        shutdown: Mutex::new(false),
        status: AtomicU32::new(0),
        monitor: Once::new(),
        changed: AtomicBool::new(false),
    });
    net.interrupts()?;
    for (index, pair) in net.pairs.iter().enumerate() {
        let poller = net.clone();
        let task = sched::spawn_on(model.family.driver(), CpuSet(1 << pair.cpu), move || {
            poller.worker(index)
        })
        .map_err(|_| "cannot start receive thread")?;
        pair.worker.call_once(|| task);
    }
    // The interrupt handlers retain the allocation even if a controller
    // refuses to drain on an error path.
    if let Err(err) = net.configure() {
        model.stop(&net.io, irq.pairs)?;
        return Err(err);
    }
    let monitor = net.clone();
    let task = sched::spawn("intel-link", move || monitor.watch())
        .map_err(|_| "cannot start link thread")?;
    net.monitor.call_once(|| task);
    if let Some(bell) = Bell::of(net.clone()) {
        net.bell.call_once(|| bell);
    }
    let interface = super::add_ethernet(net.clone(), mac, ETHERNET_MTU, model.mtu);
    net.port.call_once(|| interface.port.clone());
    net.start();
    CARDS.lock().push(net.clone());
    kprintln!(
        "Epitaph {} {} {} {} mac={} queues={}",
        model.family.driver(),
        model.name,
        net.function.address,
        interface.name,
        mac,
        irq.pairs
    );
    Ok(())
}

impl Net {
    fn count(&self, event: Count) {
        if let Some(port) = self.port.get() {
            port.count(event);
        }
    }

    fn configure(&self) -> Result<()> {
        let mut key = [0; 10];
        for word in &mut key {
            let mut bytes = [0; 4];
            random::fill(&mut bytes);
            *word = u32::from_ne_bytes(bytes);
        }
        let mac = *self.mac.lock();
        self.model
            .configure(&self.io, mac.0, self.pairs.len(), &key);
        for (index, pair) in self.pairs.iter().enumerate() {
            let rx = pair.rx.lock().reset();
            let tx = {
                let mut tx = pair.tx.lock();
                tx.limit = queue::ByteLimit::default();
                tx.ring.reset()
            };
            self.model.queue(&self.io, index, rx, tx)?;
        }
        Ok(())
    }

    fn start(&self) {
        for pair in &self.pairs {
            pair.rx.lock().active = true;
            pair.tx.lock().ring.active = true;
        }
        {
            let _rx = self.pairs[0].rx.lock();
            // It may have changed since the card was configured.
            self.model.set_address(&self.io, self.mac.lock().0);
            self.model
                .start(&self.io, self.promiscuous.load(Ordering::Relaxed));
            self.running.store(true, Ordering::Release);
        }
        self.irq.enable(&self.io);
        self.signal_link();
        for index in 0..self.pairs.len() {
            transmit::interrupt(self, index);
            self.receive(index);
        }
    }

    fn interrupts(self: &Arc<Self>) -> Result<()> {
        let mut targets: Vec<(usize, Handler)> = Vec::new();
        for (index, pair) in self.pairs.iter().enumerate() {
            let net = self.clone();
            targets.push((
                pair.cpu,
                Box::new(move || {
                    if !net.irq.msix {
                        // Quiesce takes the RX lock after clearing running.
                        // No cause read may cross into the PCH reset wait.
                        let cause = {
                            let _rx = net.pairs[index].rx.lock();
                            if !net.running.load(Ordering::Acquire) {
                                return;
                            }
                            net.io.read(ICR)
                        };
                        if cause & LSC != 0 {
                            net.signal_link();
                        }
                        if cause & TX_WRITEBACK != 0 {
                            transmit::interrupt(&*net, index);
                        }
                        if cause & RX_TIMER != 0 {
                            net.receive(index);
                        }
                    } else {
                        if !net.irq.separate {
                            transmit::interrupt(&*net, index);
                        }
                        net.receive(index);
                    }
                }),
            ));
        }
        if self.irq.separate {
            for (index, pair) in self.pairs.iter().enumerate() {
                let net = self.clone();
                targets.push((
                    pair.cpu,
                    Box::new(move || transmit::interrupt(&*net, index)),
                ));
            }
        }
        if self.irq.msix {
            let net = self.clone();
            targets.push((
                self.pairs[0].cpu,
                Box::new(move || {
                    let _rx = net.pairs[0].rx.lock();
                    if net.running.load(Ordering::Acquire) && net.irq.link_changed(&net.io) {
                        net.signal_link();
                    }
                }),
            ));
        }
        self.function.interrupt(targets)
    }
    // PHY access may sleep waiting for firmware. Only the monitor samples
    // the link, so the interrupt and watchdog cannot publish it out of order.
    fn signal_link(&self) {
        self.changed.store(true, Ordering::Release);
        if let Some(task) = self.monitor.get() {
            sched::wake(task);
        }
    }

    fn link(&self, signalled: bool, retry: &mut bool) -> bool {
        let status = self.io.read(STATUS);
        let before = self.status.swap(status, Ordering::Relaxed);
        let link = self.model.link(status);
        let changed = signalled || self.model.link(before) != link;
        if changed {
            if link.is_some() {
                // Time without carrier does not count against a busy ring.
                for pair in &self.pairs {
                    pair.tx.lock().ring.progress = time::now();
                }
            }
            if let Some(port) = self.port.get() {
                port.set_carrier(link.is_some());
            }
        }
        if changed || *retry {
            let result = self.model.update_link(&self.io, link);
            *retry = result.is_err();
            if let Err(why) = result {
                log!(Warning, "Epitaph {} link: {why}", self.function.address);
            }
        }
        link.is_some()
    }

    fn watch(&self) {
        let mut retry = false;
        let mut saturated = false;
        loop {
            sched::sleep_until_woken(Some(time::now() + Duration::from_secs(1)), || {
                self.changed.load(Ordering::Acquire)
            });
            let stopped = self.shutdown.lock();
            if *stopped {
                return;
            }
            if self.port.get().is_none() {
                continue;
            }
            if self.running.load(Ordering::Acquire) && self.model.phy_hung(&self.io, &mut saturated)
            {
                log!(Warning, "Epitaph {} PHY stalled", self.function.address);
            } else if self.running.load(Ordering::Acquire) {
                let changed = self.changed.swap(false, Ordering::AcqRel);
                if !self.link(changed, &mut retry) {
                    continue;
                }
                let mut stalled = false;
                for (i, pair) in self.pairs.iter().enumerate() {
                    transmit::interrupt(self, i);
                    let tx = pair.tx.lock();
                    if !tx.ring.empty() && time::now() > tx.ring.progress + Duration::from_secs(5) {
                        log!(
                            Warning,
                            "Epitaph {} {} tx ring {} stalled",
                            self.model.name,
                            self.function.address,
                            i
                        );
                        stalled = true;
                    }
                }
                if !stalled {
                    continue;
                }
            }
            saturated = false;
            if let Err(err) = self.restart() {
                log!(Error, "Epitaph {} reset: {err}", self.function.address);
                drop(stopped);
                sched::sleep(Duration::from_secs(5));
            }
        }
    }

    fn quiesce(&self) -> Result<()> {
        self.running.store(false, Ordering::Release);
        for pair in &self.pairs {
            pair.rx.lock().active = false;
            pair.tx.lock().ring.active = false;
        }
        if self.model.flush_required() {
            self.io.change(FEXTNVM11, 0, DISABLE_MULR_FIX);
            let flush = || self.function.read16(PCI_RING_STATUS) & FLUSH_REQUIRED != 0;
            if flush() {
                self.pairs[0].tx.lock().ring.flush_pch()?;
                self.io.delay(250);
                if flush() {
                    self.io.change(RCTL, ENABLE, 0);
                    self.io.flush();
                    self.io.delay(150);
                    self.io
                        .change(rx(0) + DCTL, THRESHOLD_MASK, FLUSH_THRESHOLDS);
                    self.io.change(RCTL, 0, ENABLE);
                    self.io.flush();
                    self.io.delay(150);
                    self.io.change(RCTL, ENABLE, 0);
                }
            }
        }
        Ok(())
    }

    fn restart(&self) -> Result<()> {
        self.quiesce()?;
        self.model.reset(&self.io)?;
        self.model.negotiate(&self.io)?;
        self.configure()?;
        self.start();
        Ok(())
    }
}

impl Card for Net {
    type Ring = Tx;
    fn tx(&self, index: usize) -> Option<&IrqSpinLock<Transmit<Tx>>> {
        Some(&self.pairs.get(index)?.tx)
    }

    fn port(&self) -> Option<Arc<Port>> {
        self.port.get().cloned()
    }

    fn bell(&self) -> Option<Bell> {
        self.bell.get().copied()
    }
}

impl Device for Net {
    fn hardware(&self) -> Option<&Arc<device::Device>> {
        Some(&self.on)
    }

    fn queue_pairs(&self) -> usize {
        self.pairs.len()
    }

    fn byte_limit(&self, index: usize, visit: &mut dyn FnMut(&mut queue::ByteLimit)) {
        if let Some(tx) = self.tx(index) {
            visit(&mut tx.lock().limit);
        }
    }

    fn discipline(&self, index: usize, visit: &mut dyn FnMut(&mut Discipline)) {
        if let Some(tx) = self.tx(index) {
            visit(&mut tx.lock().discipline);
        }
    }

    fn resume(&self, index: usize, key: TimerKey) {
        transmit::resume(self, index, key);
    }

    fn transmit(&self, frame: Frame) {
        transmit::send(self, frame);
    }

    fn ring(&self, queue: usize) {
        transmit::ring(self, queue);
    }

    fn rss(&self) -> bool {
        self.pairs.len() > 1
    }

    fn rx_checksum(&self) -> bool {
        true
    }

    fn offloads(&self) -> Offloads {
        Offloads {
            checksum: true,
            tso4: true,
            tso6: true,
            uso: false,
            long: false,
            // Nobody saw a card do either.
            inner_checksum: false,
            tunnel: false,
        }
    }

    fn set_receive_mode(&self, promiscuous: bool, _all_multicast: bool) {
        // Serialize the RCTL read with startup and the last RX stop.
        let _rx = self.pairs[0].rx.lock();
        self.promiscuous.store(promiscuous, Ordering::Relaxed);
        if self.running.load(Ordering::Acquire) {
            self.io.change(
                RCTL,
                UNICAST_PROMISC,
                if promiscuous { UNICAST_PROMISC } else { 0 },
            );
        }
    }

    fn permanent_mac(&self) -> Option<Mac> {
        Some(self.permanent)
    }

    fn set_mac(&self, mac: Mac) -> core::result::Result<(), Errno> {
        // A reset must not see its registers touched, and ends with the
        // address that is kept here.
        let _rx = self.pairs[0].rx.lock();
        *self.mac.lock() = mac;
        if self.running.load(Ordering::Acquire) {
            self.model.set_address(&self.io, mac.0);
        }
        Ok(())
    }

    fn speed_duplex(&self) -> Option<(u32, bool)> {
        self.model
            .link(self.status.load(Ordering::Relaxed))
            .map(|l| (l.speed, l.full))
    }
}
