//! What interfaces send by gets to its place in a record and back.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::parts::{TransmitQueue, INITIAL};
use net::wire::ethernet::Mac;
use queue::{ByteLimit, Codel, Fair, Kind, Pacing, Queue, Stats};

use super::network::with_each_refused;
use crate::{
    device,
    namespace::Net,
    netdev::{
        self, links, netlink,
        qdisc::{record, Discipline, Pending},
        Device, Frame, Interface, Offloads, ETHERNET_MTU, LOOPBACK,
    },
    sync::IrqSpinLock,
    test::{check, TestResult},
};

const MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x33]);

/// A card that sends nothing by some rings.
struct Rings {
    on: Arc<device::Device>,
    all: Vec<IrqSpinLock<(Discipline, ByteLimit)>>,
}

impl Device for Rings {
    fn transmit(&self, _frame: Frame) {}

    fn queue_pairs(&self) -> usize {
        self.all.len()
    }

    fn hardware(&self) -> Option<&Arc<device::Device>> {
        Some(&self.on)
    }

    fn discipline(&self, index: usize, visit: &mut dyn FnMut(&mut Discipline)) {
        visit(&mut self.all[index].lock().0)
    }

    fn byte_limit(&self, index: usize, visit: &mut dyn FnMut(&mut ByteLimit)) {
        visit(&mut self.all[index].lock().1)
    }

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

/// Runs `body` with a card that has `count` rings.
fn with_rings(count: usize, body: impl FnOnce(&Interface) -> TestResult) -> TestResult {
    let what = device::What::Platform { modalias: "" };
    let on = device::add(None, "card-with-rings", what);
    let ring = || {
        let discipline = Discipline::new(Queue::new(Kind::Pfifo, 1));
        IrqSpinLock::new((discipline, ByteLimit::default()))
    };
    let rings = Arc::new(Rings {
        on: on.clone(),
        all: (0..count).map(|_| ring()).collect(),
    });
    let card = netdev::add_ethernet(rings, MAC, ETHERNET_MTU, ETHERNET_MTU);
    let result = body(&card);
    links::unplug(&card.port);
    device::remove(&on);
    result
}

fn left_by(interface: &Interface) -> Result<Vec<TransmitQueue>, Errno> {
    let mut left = record::recorded(&Net::INITIAL, INITIAL)?.queues;
    left.retain(|queue| queue.interface == interface.index);
    Ok(left)
}

fn named(handle: u32, kind: Kind, limit: u32) -> Queue<Pending> {
    let mut queue = Queue::new(kind, limit);
    queue.handle = handle << 16;
    queue
}

/// Counters of which each has a value of its own.
fn counted(first: u32) -> Stats {
    Stats {
        packets: u64::from(first) << 32,
        bytes: u64::from(first) << 40,
        drops: first + 1,
        overlimits: first + 2,
        marks: first + 3,
        ce_marks: first + 4,
        max_packet: first + 5,
        overmemory: first + 6,
        new_flows: first + 7,
        horizon_drops: first + 8,
        horizon_caps: first + 9,
        flow_drops: first + 10,
        throttled: u64::from(first) + 11,
        band_drops: [12, 13, 14],
        overlimit_drops: first + 15,
        ..Stats::default()
    }
}

/// Of each kind one, and some in classes of others.
fn trees() -> Vec<Queue<Pending>> {
    let codel = Codel {
        target: 1000,
        interval: 2000,
        mtu: 3,
        ecn: true,
        ce_threshold: 4000,
    };
    let fair = Fair {
        flows: 5,
        quantum: 600,
        memory: 7,
        batch: 8,
        codel,
    };
    let pacing = Pacing {
        quantum: 1,
        initial: 2,
        flow_limit: 3,
        enabled: false,
        max_rate: 4,
        horizon: 5,
        drop_late: false,
        map: [2; 16],
        weights: [1 << 14, 1 << 15, 1 << 16],
        ce_threshold: 6,
        timer_slack: 7,
        refill_delay: 8,
        low_rate: 9,
        buckets_log: 10,
        orphan_mask: 11,
    };
    let bucket = Kind::Tbf {
        rate: 1 << 33,
        burst: 20_000,
    };
    let bands = |bands| Kind::Prio {
        bands,
        map: [1; 16],
    };
    let mut first = named(2, bucket, 1);
    first.replace(0, named(3, bands(2), 4));
    let mut second = named(4, bands(5), 5);
    second.replace(0, named(5, Kind::Codel(codel), 6));
    second.replace(1, named(6, Kind::FqCodel(fair), 7));
    second.replace(2, named(7, Kind::PfifoFast, 8));
    second.replace(3, named(8, Kind::Bfifo, 9));
    let mut third = named(0x8765, Kind::Fq(pacing), 10);
    for (at, queue) in [&mut first, &mut second, &mut third]
        .into_iter()
        .enumerate()
    {
        queue.stats = counted(100 * (at as u32 + 1));
    }
    [first, second, third].into()
}

pub fn queues_are_the_same_again() -> TestResult {
    let net = &Net::INITIAL;
    let mut left = Vec::new();
    with_rings(3, |card| {
        let has_none = left_by(card).is_ok_and(|left| left.is_empty());
        check(has_none, "queues are left that a card does not have")?;
        check(
            netlink::set_root(net, card.index, Some("mq")),
            "a card takes no queues",
        )?;
        let mut trees = trees();
        for (ring, tree) in trees.iter_mut().enumerate() {
            card.discipline(ring, |it| core::mem::swap(&mut it.queue, tree));
        }
        let device = card.device().ok_or("a card without a device")?;
        device.byte_limit(1, &mut |limit| {
            limit.hold = 12;
            limit.bound(13, 14)
        });
        // The lists of queues and of who has some that wait, and the
        // disciplines of each ring.
        left = with_each_refused(5, || left_by(card))?;
        let set_waiting = |count| card.discipline(0, |it| it.queue.stats.queued = count);
        set_waiting(5);
        let later = record::recorded(net, INITIAL);
        set_waiting(0);
        let later = later.map_err(|_| "no memory for a record")?;
        let waits = later.waiting.contains(&(card.index, 5));
        check(waits, "packets are lost that nobody counts")?;
        let of_first = later.queues.iter().find(|it| it.interface == card.index);
        let dropped = of_first.map(|queue| queue.disciplines[0].counts.dropped);
        check(
            dropped == Some(106),
            "a discipline does not count what is lost",
        )
    })?;
    let counts: Vec<_> = left.iter().map(|queue| queue.disciplines.len()).collect();
    check(counts == [4, 9, 1], "other disciplines are left")?;

    with_rings(3, |card| {
        left.iter_mut().for_each(|ring| ring.interface = card.index);
        let taken = record::take_again(card, &left);
        taken.map_err(|_| "a card does not take its queues again")?;
        let again = left_by(card).map_err(|_| "no memory for a record")?;
        if again != left {
            crate::log!(Error, "ktest: {again:?} and not {left:?}");
        }
        check(again == left, "the queues are not as they were")?;
        // As it comes up it gets no others.
        card.attach_queues(1000).map_err(|_| "no memory")?;
        let again = left_by(card).map_err(|_| "no memory for a record")?;
        check(again == left, "the queues are lost as the card comes up")
    })?;
    rings_come_and_go(left)?;
    a_new_one_has_another_handle()
}

/// Rings that the next kernel does not have are gone, and one that it has
/// besides gets what the last one had, without its names and counters.
fn rings_come_and_go(mut left: Vec<TransmitQueue>) -> TestResult {
    let mut new = None;
    with_rings(1, |card| {
        let is_there = netlink::set_root(&Net::INITIAL, card.index, Some("pfifo"));
        check(is_there, "a card takes no discipline")?;
        let queues = left_by(card).map_err(|_| "no memory for a record")?;
        new = (queues.first()).map(|queue| queue.disciplines[0].counts.clone());
        Ok(())
    })?;
    let new = new.ok_or("the queue of a card is left out")?;
    for count in [1, 2, 4] {
        with_rings(count, |card| {
            left.iter_mut().for_each(|ring| ring.interface = card.index);
            let taken = record::take_again(card, &left);
            taken.map_err(|_| "a card with other rings takes no queues")?;
            let mut wanted = left.clone();
            wanted.resize(count, left[2].clone());
            for (ring, queue) in wanted.iter_mut().enumerate() {
                queue.ring = ring as u32;
                // The one ring has nothing around it.
                if count == 1 {
                    queue.root = 0;
                }
                if ring >= left.len() {
                    for discipline in &mut queue.disciplines {
                        discipline.handle = 0;
                        discipline.counts = new.clone();
                    }
                }
            }
            let again = left_by(card).map_err(|_| "no memory for a record")?;
            if again != wanted {
                crate::log!(Error, "ktest: {again:?} and not {wanted:?}");
            }
            check(again == wanted, "other rings have other queues")
        })?;
        // The last one has classes and limits from here on.
        if count == 2 {
            left.swap(0, 2);
            left[2].bytes = left[1].bytes.clone();
            (0..).zip(&mut left).for_each(|(at, ring)| ring.ring = at);
        }
    }
    Ok(())
}

/// Has each of `interfaces`, one of each kind that is no card, go on with a
/// discipline.
pub fn go_on_with_queues(interfaces: &[u32]) -> TestResult {
    let net = &Net::INITIAL;
    let config = net.config();
    for &index in interfaces {
        let link = config.link(index).ok_or("no such interface")?;
        let interface = &link.interface;
        let has_none = left_by(interface).is_ok_and(|left| left.is_empty());
        check(has_none, "a queue is left that nobody set")?;
        let is_there = netlink::set_root(net, index, Some("pfifo"));
        check(is_there, "an interface takes no discipline")?;
        interface.discipline(0, |it| it.queue.stats = counted(index));
        let left = left_by(interface).map_err(|_| "no memory for a record")?;
        check(left.len() == 1, "the queue of an interface is left out")?;
        let is_gone = netlink::set_root(net, index, None);
        check(is_gone, "a discipline does not go")?;
        let taken = record::take_again(interface, &left);
        taken.map_err(|_| "an interface does not take its queue again")?;
        let again = left_by(interface).map_err(|_| "no memory for a record")?;
        check(again == left, "the queue is not as it was")?;
    }
    Ok(())
}

fn a_new_one_has_another_handle() -> TestResult {
    let net = &Net::INITIAL;
    let config = net.config();
    let lo = &config.link(LOOPBACK).ok_or("there is no lo")?.interface;
    let is_there = netlink::set_root(net, LOOPBACK, Some("pfifo"));
    let mut handle = 0;
    lo.discipline(0, |it| handle = it.queue.handle);
    let is_gone = netlink::set_root(net, LOOPBACK, None);
    check(is_there && is_gone, "lo takes no discipline")?;
    check(
        handle >> 16 > 0x8765,
        "a discipline has the handle of one that went on",
    )
}
