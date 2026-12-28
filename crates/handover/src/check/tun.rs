//! Whether the TUN devices of a record fit their interfaces and their queues.

use super::{
    datagrams::one_file_each,
    each, exists, list_of,
    nets::{self, each_net},
    rising, Checked,
};
use crate::{
    order::sort_by_key,
    parts::{of_net, To, TunDevice, TunMarks, TunQueue},
    section::Section,
    Error, Record,
};

/// The most queues of a device.
const MOST_QUEUES: usize = 256;
/// How long the header of virtio may be.
const HEADERS: core::ops::RangeInclusive<u32> = 10..=64;

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let devices = &record.tun_devices;
    each_net(record, devices, |own| {
        rising(own, |device| device.interface)?;
        each(own, |device| check_device(record, device))
    })?;
    let queues = &record.tun_queues;
    rising(queues, |queue| queue.number)?;
    each(queues, |queue| check_queue(record, queue))?;
    check_places(record)?;
    let numbers = queues.iter().map(|queue| queue.number);
    one_file_each(record, numbers, |to| match to {
        To::Tun(opening) => Some(opening.queue),
        _ => None,
    })
}

fn check_device(record: &Record, device: &TunDevice) -> Checked {
    let interface = nets::interface(record, device.net, device.interface);
    if interface.is_none_or(|interface| interface.card.is_some()) {
        return Err("no such interface");
    }
    if !HEADERS.contains(&device.virtio_header) {
        return Err("no such header of virtio");
    }
    match device.send_buffer > 0 {
        true => Ok(()),
        false => Err("no send buffer"),
    }
}

fn check_queue(record: &Record, queue: &TunQueue) -> Checked {
    nets::exists(record, queue.net)?;
    let Some(at) = &queue.device else {
        return match queue.waiting {
            0 => Ok(()),
            _ => Err("packets of no device"),
        };
    };
    let devices = of_net(&record.tun_devices, at.net);
    exists(devices, |at| at.interface, at.interface, "no such device")?;
    match at.place.is_none() && queue.waiting != 0 {
        true => Err("packets where it takes none"),
        false => Ok(()),
    }
}

/// The namespace and the number of a device, and where a queue is among those
/// of it that take packets.
type Place = ((u32, u32), Option<u16>);

/// The queues of each device that take packets are numbered from 0 on.
fn check_places(record: &Record) -> Result<(), Error> {
    let all = &record.tun_queues;
    let mut places = list_of(all.len()).map_err(|why| why.of(TunQueue::NAME))?;
    let of_devices = all.iter().filter_map(|queue| queue.device.as_ref());
    places.extend(of_devices.map(|at| ((at.net, at.interface), at.place)));
    // Those that rest are the last of a device.
    let order = |(device, place): &Place| (*device, place.is_none(), *place);
    sort_by_key(&mut places, order);
    let mut left = &places[..];
    each(&record.tun_devices, |device| {
        let is_of_it = |place: &Place| place.0 == (device.net, device.interface);
        let count = left.partition_point(is_of_it);
        let own;
        (own, left) = left.split_at(count);
        let taking = own.iter().map_while(|(_, place)| *place);
        if !taking.enumerate().all(|(at, place)| at == place.into()) {
            return Err("queues out of order");
        }
        if count > MOST_QUEUES || count > 1 && !device.marks.contains(TunMarks::MULTI_QUEUE) {
            return Err("too many queues");
        }
        // It would have gone with its last one.
        match count == 0 && !device.marks.contains(TunMarks::PERSIST) {
            true => Err("one without a queue"),
            false => Ok(()),
        }
    })
}
