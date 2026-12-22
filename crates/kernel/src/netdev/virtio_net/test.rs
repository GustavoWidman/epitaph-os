//! A card while there is no memory for its receive buffers. It is on QEMU's
//! user network, whose gateway answers ARP.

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

use super::{Device, Frame, Net, Pair};
use crate::{
    device::poll,
    sched,
    test::{Test, TestResult},
};

pub(crate) const TESTS: &[Test] = &[("no_memory_to_receive", no_memory_to_receive)];

pub(super) static CARD: Once<Arc<Net>> = Once::new();
/// Has every request for a receive buffer fail.
pub(super) static NO_MEMORY: AtomicBool = AtomicBool::new(false);

const MAC: Mac = Mac([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// How long an answer may take on a slow machine.
const ANSWER: Duration = Duration::from_secs(2);
/// How long the card goes without memory, and how much of that its thread may
/// run.
const SHORTAGE: Duration = Duration::from_millis(500);
const MOST_RUN: Duration = Duration::from_millis(100);

/// Asks the gateway for its address and returns whether a frame came.
fn is_answered(net: &Net) -> bool {
    let received = || net.port.get().map_or(0, |port| port.stats().rx_packets);
    let before = received();
    let mut body = [0; arp::LEN];
    arp::Message::request(MAC, ADDRESS, GATEWAY).emit(&mut body);
    let packet = Packet::new(&body, Payload::new(), Checksum::Unchecked);
    let header = Header::new(Mac::BROADCAST, MAC, ethertype::ARP);
    net.transmit(Frame::new(header, packet));
    poll(ANSWER, || received() != before)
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
