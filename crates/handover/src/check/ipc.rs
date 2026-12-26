//! Whether each object of System V is in the table of one namespace that is
//! there, and what processes have of it is something that it has.

use alloc::vec::Vec;

use super::{each, find, list_of, mounts::check_place, namespaces, rising, Checked};
use crate::{
    order::sort_by_key,
    parts::{
        Contents, Granted, Ipc, Kind, Mapping, MessageQueue, Name, Object, Place, Segment,
        SemaphoreSet, SemaphoreUndo, Space, Table,
    },
    section::Section,
    Error, Record, Why,
};

/// The lowest bits of an id are the place of an object, and the next ones its
/// sequence.
const PLACES: u32 = 1 << 15;
const SEQUENCES: u32 = 1 << 16;
/// All that anybody may do, and `SHM_DEST` and `SHM_LOCKED` above that.
const PERMISSIONS: u32 = 0o777;
const DOOMED: u32 = 0o1000;
const LOCKED: u32 = 0o2000;
/// `SEMVMX`, and `SEMAEM` too.
const MOST: i32 = 32767;

const NO_SEGMENT: &str = "no such segment";

pub fn check(record: &Record) -> Result<(), Error> {
    rising_from_0(record)?;
    each(&record.ipc, |own| check_tables(record, own))?;
    each(&record.namespaces, |own| {
        match own.kind == Kind::Ipc && find_ipc(record, own.number).is_none() {
            true => Err("an IPC namespace without its tables"),
            false => Ok(()),
        }
    })?;
    rising(&record.segments, |own| own.number)?;
    each(&record.segments, |own| check_segment(record, own))?;
    check_once(&record.segments, |own| &own.granted)?;
    rising(&record.semaphore_sets, |own| own.number)?;
    each(&record.semaphore_sets, |own| check_set(record, own))?;
    check_once(&record.semaphore_sets, |own| &own.granted)?;
    rising(&record.message_queues, |own| own.number)?;
    each(&record.message_queues, |own| check_queue(record, own))?;
    check_once(&record.message_queues, |own| &own.granted)?;
    check_undo(record)?;
    check_mappings(record)
}

/// [`rising`] for numbers of which the first may be [`INITIAL`].
fn rising_from_0(record: &Record) -> Result<(), Error> {
    match record
        .ipc
        .is_sorted_by(|one, next| one.namespace < next.namespace)
    {
        true => Ok(()),
        false => Err(Why::Value("numbers out of order").of(Ipc::NAME)),
    }
}

fn find_ipc(record: &Record, namespace: u32) -> Option<&Ipc> {
    find(&record.ipc, |own| own.namespace, namespace)
}

fn check_tables(record: &Record, own: &Ipc) -> Checked {
    namespaces::is_of_kind(record, own.namespace, |kind| *kind == Kind::Ipc)?;
    for table in [&own.segments, &own.sets, &own.queues] {
        let Table {
            place,
            requested,
            last,
            sequence,
        } = *table;
        let is_id = |id: u32| i32::try_from(id).is_ok();
        let is_whole = place <= PLACES
            && last.is_none_or(|last| last < PLACES)
            && sequence < SEQUENCES
            && requested.is_none_or(is_id);
        if !is_whole {
            return Err("a table that gives no such ids");
        }
    }
    Ok(())
}

fn check_granted(record: &Record, own: &Granted, marks: u32) -> Checked {
    find_ipc(record, own.namespace).ok_or("no such IPC namespace")?;
    if own.id < 0 {
        return Err("no such id");
    }
    match own.mode & !(PERMISSIONS | marks) {
        0 => Ok(()),
        _ => Err("no such permissions"),
    }
}

/// Whether no two of a kind have one place in one table, or one key.
fn check_once<T: Section>(all: &[T], granted: impl Fn(&T) -> &Granted) -> Result<(), Error> {
    let of = |why: Why| why.of(T::NAME);
    let mut taken: Vec<(u32, u32)> = list_of(all.len()).map_err(of)?;
    let place = |own: &Granted| own.id as u32 % PLACES;
    taken.extend(
        all.iter()
            .map(&granted)
            .map(|own| (own.namespace, place(own))),
    );
    sort_by_key(&mut taken, |taken| *taken);
    if !taken.is_sorted_by(|one, next| one < next) {
        return Err(of(Why::Value("a place that is taken twice")));
    }
    taken.clear();
    let keyed = all.iter().map(granted).filter(|own| own.key != 0);
    taken.extend(keyed.map(|own| (own.namespace, own.key as u32)));
    sort_by_key(&mut taken, |taken| *taken);
    match taken.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(of(Why::Value("a key that is there twice"))),
    }
}

fn check_segment(record: &Record, own: &Segment) -> Checked {
    check_granted(record, &own.granted, DOOMED | LOCKED)?;
    check_place(record, &own.file)?;
    if own.file.mount != 0 {
        return Err("a file with a name");
    }
    match own.size == 0 || i64::try_from(own.size).is_err() {
        true => Err("no such size"),
        false => Ok(()),
    }
}

fn check_set(record: &Record, own: &SemaphoreSet) -> Checked {
    check_granted(record, &own.granted, 0)?;
    if !(1..=SemaphoreSet::MOST).contains(&own.semaphores.len()) {
        return Err("no such number of semaphores");
    }
    let is_value = |value: u16| i32::from(value) <= MOST;
    match own.semaphores.iter().all(|one| is_value(one.value)) {
        true => Ok(()),
        false => Err("a value that no semaphore has"),
    }
}

/// The bytes are checked with those of all who have some.
fn check_queue(record: &Record, own: &MessageQueue) -> Checked {
    check_granted(record, &own.granted, 0)?;
    match own.letters.iter().all(|letter| letter.kind > 0) {
        true => Ok(()),
        false => Err("no such kind of message"),
    }
}

/// Whether each is of a set, and of threads in its namespace.
fn check_undo(record: &Record) -> Result<(), Error> {
    let all = &record.semaphore_undos;
    let key = |own: &SemaphoreUndo| (own.set, own.owner);
    if !all.is_sorted_by(|one, next| key(one) < key(next)) {
        return Err(Why::Value("numbers out of order").of(SemaphoreUndo::NAME));
    }
    // The owners, with the views of their threads.
    let mut owners = list_of(record.threads.len()).map_err(|why| why.of(SemaphoreUndo::NAME))?;
    let threads = record
        .threads
        .iter()
        .filter(|thread| thread.semaphores != 0);
    owners.extend(threads.map(|thread| (thread.semaphores, thread.view)));
    sort_by_key(&mut owners, |owner| *owner);
    each(all, |own| {
        let set = find(&record.semaphore_sets, |set| set.number, own.set);
        let set = set.ok_or("no such set")?;
        let first = owners.partition_point(|(owner, _)| *owner < own.owner);
        let views = owners[first..].iter();
        let mut views = views
            .take_while(|(owner, _)| *owner == own.owner)
            .peekable();
        views.peek().ok_or("what no thread takes back")?;
        let is_in = |number| {
            let view = find(&record.views, |view| view.number, number);
            view.is_some_and(|view| view.ipc == set.granted.namespace)
        };
        if !views.all(|&(_, view)| is_in(view)) {
            return Err("threads of another namespace");
        }
        let is_there = |semaphore: u32| (semaphore as usize) < set.semaphores.len();
        let fits = |by: i32| by != 0 && (-MOST - 1..=MOST).contains(&by);
        if !own
            .changes
            .iter()
            .all(|one| is_there(one.semaphore) && fits(one.by))
        {
            return Err("a change that no semaphore has");
        }
        let rises = own
            .changes
            .is_sorted_by(|one, next| one.semaphore < next.semaphore);
        rises.then_some(()).ok_or("changes out of order")
    })
}

/// Whether each mapping of a segment shows that, and each that is to go has one.
fn check_mappings(record: &Record) -> Result<(), Error> {
    let all = &record.segments;
    let mut is_attached: Vec<bool> = list_of(all.len()).map_err(|why| why.of(Segment::NAME))?;
    is_attached.resize(all.len(), false);
    each(&record.spaces, |space: &Space| {
        let mut mappings = space.mappings.iter();
        mappings.try_for_each(|mapping| {
            let Name::Segment(number) = mapping.name else {
                return Ok(());
            };
            let at = all.binary_search_by_key(&number, |own| own.number);
            let at = at.map_err(|_| NO_SEGMENT)?;
            is_attached[at] = true;
            check_mapping(record, mapping, &all[at])
        })
    })?;
    let mut is_attached = is_attached.into_iter();
    each(all, |own| {
        let is_attached = is_attached.next() == Some(true);
        match own.granted.mode & DOOMED != 0 && !is_attached {
            true => Err("one that is gone with who had it"),
            false => Ok(()),
        }
    })
}

fn check_mapping(record: &Record, mapping: &Mapping, segment: &Segment) -> Checked {
    let object = find(&record.objects, |at: &Object| at.number, mapping.object);
    let shown: Option<&Place> = object.and_then(|object| match &object.contents {
        Contents::File(place) => Some(place),
        _ => None,
    });
    match mapping.is_shared && shown == Some(&segment.file) {
        true => Ok(()),
        false => Err("a segment that it does not show"),
    }
}
