//! Whether each object of System V is in the table of one namespace that is
//! there, and what processes have of it is something that it has.

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use super::{each, find, list_of, mounts::check_place, namespaces, rising, Checked};
use crate::{
    order::sort_by_key,
    parts::{
        Call, Change, Contents, GoesOn, Granted, Ipc, Kind, Like, Mapping, MessageQueue, Name,
        Object, Operation, Place, Segment, SemaphoreSet, SemaphoreUndo, SemaphoreWait, Space,
        Table, Thread, WaitNow, Waited,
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
/// What can be taken back from a semaphore.
const UNDO: RangeInclusive<i32> = -MOST - 1..=MOST;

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
    check_waits(record)?;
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
        let fits = |by: i32| by != 0 && UNDO.contains(&by);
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

/// Whether each is that of one thread, which makes its call again and has all that
/// this takes.
fn check_waits(record: &Record) -> Result<(), Error> {
    let of = |why: Why| why.of(SemaphoreWait::NAME);
    let all = &record.semaphore_waits;
    let mut waiting = list_of(all.len()).map_err(of)?;
    waiting.extend(all.iter().map(|own| own.thread));
    sort_by_key(&mut waiting, |thread| *thread);
    if !waiting.is_sorted_by(|one, next| one < next) {
        return Err(of(Why::Value("a thread that waits twice")));
    }
    each(all, |own| {
        let thread = find(&record.threads, |thread| thread.tid, own.thread);
        let thread = thread.ok_or("no such thread")?;
        let makes_again = |call: &Call| call.like == Like::Never && !call.is_interrupted;
        match &thread.goes_on {
            GoesOn::InCall(call) if makes_again(call) => {}
            _ => return Err("a thread that does not make its call again"),
        }
        match &own.now {
            WaitNow::For(waited) => check_waited(record, thread, waited),
            WaitNow::Done => Ok(()),
            WaitNow::Failed(error) => match (1..4096).contains(error) {
                true => Ok(()),
                false => Err("no such error"),
            },
        }
    })
}

fn check_waited(record: &Record, thread: &Thread, waited: &Waited) -> Checked {
    let Waited { set, operations } = waited;
    let set = find(&record.semaphore_sets, |own| own.number, *set).ok_or("no such set")?;
    let view = find(&record.views, |view| view.number, thread.view);
    if view.is_none_or(|view| view.ipc != set.granted.namespace) {
        return Err("a set of another namespace");
    }
    let is_one = |one: &Operation| {
        (one.semaphore as usize) < set.semaphores.len() && i16::try_from(one.change).is_ok()
    };
    if operations.is_empty() || !operations.iter().all(is_one) {
        return Err("operations that no call has");
    }
    let key = (set.number, thread.semaphores);
    let undos = &record.semaphore_undos;
    let undo = undos.binary_search_by_key(&key, |own| (own.set, own.owner));
    let changes: &[Change] = match undo {
        Ok(at) => &undos[at].changes,
        Err(_) if operations.iter().any(|one| one.is_undone) => {
            return Err("operations that nobody takes back");
        }
        Err(_) => &[],
    };
    match has_to_wait(operations, set, changes).map_err(|_| "no memory to look at them")? {
        true => Ok(()),
        false => Err("operations that need not wait"),
    }
}

/// Whether the first of `operations` that `set` does not allow is one that waits
/// for another value. The end of who asks for them makes these `changes`.
fn has_to_wait(
    operations: &[Operation],
    set: &SemaphoreSet,
    changes: &[Change],
) -> Result<bool, Why> {
    // Those on one semaphore after each other, so that each finds what the ones
    // before it leave.
    let mut order: Vec<(u32, usize)> = list_of(operations.len())?;
    order.extend((0..).zip(operations).map(|(at, one)| (one.semaphore, at)));
    sort_by_key(&mut order, |place| *place);
    // Where the first is, and whether it waits.
    let mut first: Option<(usize, bool)> = None;
    for own in order.chunk_by(|(one, _), (next, _)| one == next) {
        let semaphore = own[0].0;
        let taken_back = changes.binary_search_by_key(&semaphore, |one| one.semaphore);
        let mut taken_back = taken_back.map_or(0, |at| changes[at].by);
        let mut value = i32::from(set.semaphores[semaphore as usize].value);
        for &(_, at) in own {
            let Operation {
                semaphore: _,
                change,
                is_hasty,
                is_undone,
            } = operations[at];
            let result = value + change;
            let is_blocked = change == 0 && value != 0 || result < 0;
            if is_undone {
                taken_back -= change;
            }
            if is_blocked || result > MOST || !UNDO.contains(&taken_back) {
                if first.is_none_or(|(before, _)| at < before) {
                    first = Some((at, is_blocked && !is_hasty));
                }
                break;
            }
            value = result;
        }
    }
    Ok(first.is_some_and(|(_, waits)| waits))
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
