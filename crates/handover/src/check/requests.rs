//! Whether each context of `io_setup` has a ring of its own, and waits for what
//! is there.

use super::{each, exists, find, list_of, Checked, NO_FILE, NO_OBJECT, NO_THREAD};
use crate::{
    order::sort_by_key,
    parts::{Contents, Object, Owner, PollRequest, Requests},
    section::Section,
    Error, Record, Why, PAGE_SIZE,
};

/// The bytes of an event in the ring, and of what is before the first one.
const EVENT: u64 = 32;
/// All `POLL*` that a request may name.
const EVENTS: u32 = 0xffff;

pub fn check(record: &Record) -> Result<(), Error> {
    each(&record.objects, |object| match object.contents {
        Contents::Ring if !is_whole(record, object) => Err("a ring that is not whole"),
        _ => Ok(()),
    })?;
    each(&record.requests, |own| check_context(record, own))?;
    let wrong = |why: Why| why.of(Requests::NAME);
    let mut rings = list_of(record.requests.len()).map_err(wrong)?;
    rings.extend(record.requests.iter().map(|own| own.ring));
    sort_by_key(&mut rings, |ring| *ring);
    if !rings.is_sorted_by(|one, next| one < next) {
        return Err(wrong(Why::Value("a ring of two")));
    }
    let mut names = list_of(record.requests.len()).map_err(wrong)?;
    let named = record.requests.iter();
    names.extend(named.filter_map(|own| Some((own.space, own.address?))));
    sort_by_key(&mut names, |name| *name);
    match names.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(wrong(Why::Value("two at one address"))),
    }
}

fn check_context(record: &Record, own: &Requests) -> Checked {
    const NO_SPACE: &str = "no such address space";
    exists(&record.spaces, |at| at.number, own.space, NO_SPACE)?;
    let ring = find(&record.objects, |at| at.number, own.ring).ok_or(NO_OBJECT)?;
    if ring.contents != Contents::Ring {
        return Err("an object that is no ring");
    }
    let slots = ring.len / EVENT - 1;
    if u64::from(own.tail) >= slots {
        return Err("an event past the end of the ring");
    }
    // One slot stays empty.
    if own.polls.len() as u64 >= slots {
        return Err("more requests than the ring has room for");
    }
    own.polls
        .iter()
        .try_for_each(|poll| check_poll(record, poll))
}

/// Whether all pages of a ring are there, as its kernel writes to any of them.
fn is_whole(record: &Record, ring: &Object) -> bool {
    let runs = record.runs_of(Owner::Object(ring.number)).flatten();
    let pages: u64 = runs.map(|run| u64::from(run.count)).sum();
    pages != 0 && ring.len == pages * PAGE_SIZE as u64
}

fn check_poll(record: &Record, poll: &PollRequest) -> Checked {
    exists(&record.files, |at| at.number, poll.file, NO_FILE)?;
    if poll.events & !EVENTS != 0 {
        return Err("no such events");
    }
    if poll.eventfd != 0 {
        let number = poll.eventfd;
        exists(&record.eventfds, |at| at.number, number, "no such eventfd")?;
    }
    match poll.thread {
        0 => Ok(()),
        thread => exists(&record.threads, |at| at.tid, thread, NO_THREAD),
    }
}
