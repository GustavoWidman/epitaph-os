//! Whether the rings of `io_uring` have their memory and their files, and those
//! of packet sockets their memory and their sockets.

use super::{each, exists, find, list_of, rising, Checked, NO_OBJECT, NO_THREAD};
use crate::{
    order::sort_by_key,
    parts::{Contents, File, IoRing, Owner, PacketRing, RingMemory, To},
    section::Section,
    Error, Record, Why, PAGE_SIZE,
};

/// Needs the runs to be in order and within their objects.
pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.io_rings, |own| own.number)?;
    each(&record.io_rings, |own| check_ring(record, own))?;
    check_files(record)?;
    rising(&record.packet_rings, |own| own.socket)?;
    each(&record.packet_rings, |own| check_packet_ring(record, own))
}

/// The next kernel knows the layouts, and looks at the places in there.
fn check_packet_ring(record: &Record, own: &PacketRing) -> Checked {
    let sockets = &record.packet_sockets;
    exists(sockets, |at| at.number, own.socket, "no such socket")?;
    match &own.ring {
        Some(ring) => check_memory(record, &ring.memory),
        None => Ok(()),
    }
}

fn check_ring(record: &Record, own: &IoRing) -> Checked {
    let sizes = [own.entries, own.results];
    if !sizes.iter().all(|size| size.is_power_of_two()) {
        return Err("a size that is no power of two");
    }
    for memory in [&own.shared, &own.requests] {
        check_memory(record, memory)?;
    }
    match own.issuer {
        0 => Ok(()),
        _ if !own.is_enabled => Err("a thread that submits before anybody may"),
        thread => exists(&record.threads, |at| at.tid, thread, NO_THREAD),
    }
}

/// The kernel writes to any page of it.
fn check_memory(record: &Record, memory: &RingMemory) -> Checked {
    const NOT_THERE: &str = "a page that is not there";
    let object = find(&record.objects, |at| at.number, memory.object).ok_or(NO_OBJECT)?;
    if !matches!(object.contents, Contents::Ring | Contents::Memory(true)) {
        return Err("memory that nobody may write to");
    }
    let end = memory.first_page.checked_add(memory.pages.into());
    let end = end.filter(|&end| end <= object.len / PAGE_SIZE as u64);
    let end = end.ok_or(NOT_THERE)?;
    let mut next = memory.first_page;
    if next == end {
        return Err(NOT_THERE);
    }
    let runs = record.runs_from(Owner::Object(memory.object), next);
    for run in runs.take_while(|run| run.page < end) {
        if run.page > next {
            return Err(NOT_THERE);
        }
        next = run.page + u64::from(run.count);
    }
    match next < end {
        true => Err(NOT_THERE),
        false => Ok(()),
    }
}

/// Each ring has the one file that it was made with.
fn check_files(record: &Record) -> Result<(), Error> {
    let files = record.files.iter().filter_map(|file| match file.to {
        To::IoRing(number) => Some(number),
        _ => None,
    });
    let mut numbers = list_of(files.clone().count()).map_err(|why| why.of(File::NAME))?;
    numbers.extend(files);
    sort_by_key(&mut numbers, |number| *number);
    let rings = record.io_rings.iter().map(|own| own.number);
    match numbers.iter().copied().eq(rings) {
        true => Ok(()),
        false => Err(Why::Value("not one file for each ring").of(File::NAME)),
    }
}
