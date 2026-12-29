//! A card while there is no memory for its receive buffers, and while its
//! device answers no command, and one without vectors. Each is on QEMU's user
//! network, whose gateway answers ARP.

use alloc::sync::Arc;
use core::{
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use net::{
    bytes::Checksum,
    wire::{
        arp,
        ethernet::{ethertype, Header, Mac},
    },
    Packet, Payload,
};
use spin::Once;

use super::{rx::Left, Device, Frame, Net, Pair, ALL_MULTICAST, F_CTRL_RX, PROMISCUOUS};
use crate::{
    device::poll,
    irq,
    netdev::quiet::Quiet,
    percpu, sched,
    sync::IrqSpinLock,
    test::{check, sched as sched_test, Test, TestResult},
    time::{self, skip},
    virtio_pci::UNASKED,
};

pub(crate) const TESTS: &[Test] = &[
    ("no_memory_to_receive", no_memory_to_receive),
    ("silent_device", silent_device),
    ("rest_beside_a_silent_device", rest_beside_a_silent_device),
    ("flood_beside_a_program", flood_beside_a_program),
    ("interrupts_beside_a_program", interrupts_beside_a_program),
    ("no_vectors", no_vectors),
    ("unclaimed_pin", unclaimed_pin),
];

pub(super) static CARD: Once<Arc<Net>> = Once::new();
/// The card that raises its interrupt pin.
pub(super) static WITHOUT_VECTORS: Once<Arc<Net>> = Once::new();
/// Has every request for a receive buffer fail.
pub(super) static NO_MEMORY: AtomicBool = AtomicBool::new(false);

/// The device answers no control command.
pub(super) static SILENT: AtomicBool = AtomicBool::new(false);
/// No mode, where the last one the device took is kept.
pub(super) const REFUSED: u8 = u8::MAX;

const MAC: Mac = Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// How long an answer may take on a slow machine.
const ANSWER: Duration = Duration::from_secs(2);
/// How long the card goes without memory, and how much of that its thread may
/// run.
const SHORTAGE: Duration = Duration::from_millis(500);
const MOST_RUN: Duration = Duration::from_millis(100);

/// What a poll of the thread left, which is never nothing during a flood.
pub(super) fn flood(left: Left) -> Left {
    match left {
        Left::Nothing if sched_test::flood(false) => Left::Frames,
        left => left,
    }
}

/// Asks the gateway for its address and returns whether a frame came.
fn is_answered(net: &Net) -> bool {
    is_answered_within(net, ANSWER)
}

fn is_answered_within(net: &Net, limit: Duration) -> bool {
    let received = || net.port.get().map_or(0, |port| port.stats().rx_packets);
    let before = received();
    let mut body = [0; arp::LEN];
    let mac = net.permanent.unwrap_or(MAC);
    arp::Message::request(mac, ADDRESS, GATEWAY).emit(&mut body);
    let packet = Packet::new(&body, Payload::new(), Checksum::Unchecked);
    let header = Header::new(Mac::BROADCAST, mac, ethertype::ARP);
    net.transmit(Frame::new(header, packet));
    poll(limit, || received() != before)
}

/// The thread sleeps between its tries, and the card receives again once
/// there is memory, without anybody's help.
fn no_memory_to_receive() -> TestResult {
    let net = CARD.get().ok_or("no virtio network card")?;
    let pair = net.pairs().first().ok_or("no queues")?;
    if !is_answered(net) {
        return Err("the gateway does not answer");
    }
    NO_MEMORY.store(true, Ordering::Relaxed);
    let result = go_without(net, pair);
    NO_MEMORY.store(false, Ordering::Relaxed);
    let ran = result?;
    let refilled = || pair.rx.lock().held() >= net.least_buffers;
    if !poll(ANSWER, refilled) {
        return Err("the card gets no buffers when there is memory");
    }
    if !is_answered(net) {
        return Err("the card does not receive again");
    }
    match ran <= MOST_RUN {
        true => Ok(()),
        false => Err("the thread keeps a CPU busy without memory"),
    }
}

/// Uses up the buffers of the card, and returns how long its thread runs
/// while there are no more.
fn go_without(net: &Net, pair: &Pair) -> Result<Duration, &'static str> {
    let held = || pair.rx.lock().held();
    while held() >= net.least_buffers {
        if !is_answered(net) {
            return Err("a buffer is left, and nothing comes");
        }
    }
    let thread = pair.poller.get().ok_or("no receive thread")?;
    let before = thread.time().ran;
    sched::sleep(SHORTAGE);
    Ok(Duration::from_nanos(thread.time().ran - before))
}

/// Whoever changes what a card receives goes on at once, with a lock held and
/// interrupts masked, however long the device takes to answer. It hears of the
/// last change once it answers again.
fn silent_device() -> TestResult {
    /// What a device is given to answer is a second.
    const AT_ONCE: Duration = Duration::from_millis(100);
    static HELD: IrqSpinLock<()> = IrqSpinLock::new(());
    let net = CARD.get().ok_or("no virtio network card")?;
    if net.features & F_CTRL_RX == 0 {
        return Ok(());
    }
    let told = || net.filter.told.load(Ordering::Acquire);
    let ask = |mode| net.set_receive_mode(mode & PROMISCUOUS != 0, mode & ALL_MULTICAST != 0);
    let usual = net.filter.mode.load(Ordering::Acquire);
    SILENT.store(true, Ordering::Relaxed);
    let before = time::now();
    for _ in 0..3 {
        let _held = HELD.lock();
        ask(PROMISCUOUS);
        ask(ALL_MULTICAST);
    }
    let took = time::now().saturating_duration_since(before);
    let failed = {
        let _skips = skip::idle_time();
        poll(ANSWER * 2, || told() == REFUSED)
    };
    SILENT.store(false, Ordering::Relaxed);
    ask(PROMISCUOUS);
    let last = poll(ANSWER * 2, || told() == PROMISCUOUS);
    ask(usual);
    let usual = poll(ANSWER, || told() == usual);
    if took > AT_ONCE {
        return Err("it waited for the device");
    }
    match failed && last && usual && is_answered(net) {
        true => Ok(()),
        false => Err("the device was not told what to receive"),
    }
}

/// The network comes to rest for the next kernel while a device is waited for
/// that does not answer.
fn rest_beside_a_silent_device() -> TestResult {
    let net = CARD.get().ok_or("no virtio network card")?;
    if net.features & F_CTRL_RX == 0 {
        return Ok(());
    }
    let ctrl = net.ctrl.get().ok_or("no control queue")?;
    let told = || net.filter.told.load(Ordering::Acquire);
    let usual = net.filter.mode.load(Ordering::Acquire);
    SILENT.store(true, Ordering::Relaxed);
    // The first command of it is the table of the groups.
    net.set_receive_mode(false, false);
    let waits = poll(ANSWER, || ctrl.try_lock().is_none());
    let (rests, failed) = {
        let _skips = skip::idle_time();
        let rests = Quiet::begin().map(drop);
        (rests, poll(ANSWER * 2, || told() == REFUSED))
    };
    SILENT.store(false, Ordering::Relaxed);
    net.set_receive_mode(usual & PROMISCUOUS != 0, usual & ALL_MULTICAST != 0);
    let is_usual = poll(ANSWER, || told() == usual);
    check(waits && failed, "nobody waited for the device")?;
    rests?;
    check(is_usual, "the device was not told what to receive")
}

/// The card that QEMU makes of `-nic user,model=virtio-net-pci` receives each
/// time, on the root's bus.
fn no_vectors() -> TestResult {
    let net = WITHOUT_VECTORS.get().ok_or("no card without vectors")?;
    match (0..5).all(|_| is_answered(net)) {
        true => Ok(()),
        false => Err("a frame raises no interrupt"),
    }
}

/// A pin that stays up with nobody to quiet it costs its line and not the CPU.
/// The card without vectors is deaf from here on.
fn unclaimed_pin() -> TestResult {
    let net = WITHOUT_VECTORS.get().ok_or("no card without vectors")?;
    let asked = time::now();
    check(is_answered(net), "a frame raises no interrupt")?;
    // Many times what an answer takes while somebody claims the interrupt.
    let long = 50 * time::now().saturating_duration_since(asked);
    UNASKED.store(true, Ordering::Relaxed);
    let heard = is_answered_within(net, long.clamp(Duration::from_millis(100), ANSWER));
    let taken = || percpu::online().iter().map(irq::count::of_devices).sum();
    // The interrupts of the other devices go on.
    let is_quiet = poll(ANSWER * 5, || {
        let before: u64 = taken();
        sched::sleep(Duration::from_millis(50));
        taken() - before < 1000
    });
    UNASKED.store(false, Ordering::Relaxed);
    check(!heard, "somebody claimed the interrupt")?;
    check(is_quiet, "the interrupts of nobody go on")
}

/// While frames never end, the thread that takes them shares its CPU with a
/// thread that never rests, and neither has it for itself.
fn flood_beside_a_program() -> TestResult {
    let net = CARD.get().ok_or("no virtio network card")?;
    let pair = net.pairs().first().ok_or("no queues")?;
    let receiver = pair.poller.get().ok_or("no receive thread")?;
    sched_test::shares_cpu_in_flood(receiver, pair.cpu, || {
        pair.polling.store(true, Ordering::Release);
        sched::wake(receiver);
    })
}

/// A program gets a part of the CPU that serves the interrupts of a card.
fn interrupts_beside_a_program() -> TestResult {
    let net = CARD.get().ok_or("no virtio network card")?;
    let pair = net.pairs().first().ok_or("no queues")?;
    let receiver = pair.poller.get().ok_or("no receive thread")?;
    let card = net.clone();
    sched_test::shares_cpu_with_interrupts(receiver, pair.cpu, move || {
        card.rx_interrupt(0);
        !card.pairs()[0].polling.load(Ordering::Acquire)
    })
}
