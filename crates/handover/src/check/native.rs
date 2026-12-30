//! Whether the queues of Epitaph's own calls have their memory, and whether
//! what they serve and what they have yet to say is there.

use alloc::vec::Vec;

use super::{each, exists, find, list_of, rising, Checked, NO_FILE, NO_PROCESS};
use crate::{
    order::sort_by_key,
    parts::{
        Contents, File, Handle, Handles, NativeQueue, Object, Owner, Pool, QueueEvent, QueueEvents,
        ServedConnection, Serves, TcpLife, To, WatchedFile,
    },
    section::Section,
    Error, Record, Why, PAGE_SIZE,
};

const PAGE: u64 = PAGE_SIZE as u64;
/// A handle has its place in this many bits, and how often that was used in
/// those above.
const INDEX_BITS: u32 = 20;
const PLACES: u32 = 1 << INDEX_BITS;
const NO_QUEUE: &str = "no such queue";

/// Needs the runs to be in order and within their objects.
pub fn check(record: &Record) -> Result<(), Error> {
    each(&record.objects, |object| match &object.contents {
        Contents::Pool(pool) => check_pool(object, pool),
        _ => Ok(()),
    })?;
    rising(&record.native_queues, |own| own.number)?;
    each(&record.native_queues, |own| check_lent(record, own))?;
    check_pools(record)?;
    check_files(record)?;
    check_handles(record)?;
    check_sockets(record)?;
    check_events(record)
}

fn check_pool(object: &Object, pool: &Pool) -> Checked {
    let block = u64::from(pool.block);
    match block.is_power_of_two()
        && block >= PAGE
        && object.len != 0
        && object.len.is_multiple_of(block)
    {
        true => Ok(()),
        false => Err("blocks of another size"),
    }
}

/// Whether the pages of all blocks that something is lent of are there, those
/// of each in a row.
fn check_lent(record: &Record, own: &NativeQueue) -> Checked {
    let object = find(&record.objects, |at| at.number, own.pool);
    let Some((len, pool)) = object.and_then(|object| match &object.contents {
        Contents::Pool(pool) => Some((object.len, pool)),
        _ => None,
    }) else {
        return Err("no such memory");
    };
    if !own.base.is_multiple_of(PAGE) || own.base.checked_add(len).is_none() {
        return Err("memory at no address");
    }
    let is_rising = own.lent.is_sorted_by(|one, next| one.block < next.block);
    if !is_rising || own.lent.iter().any(|lent| lent.count == 0) {
        return Err("blocks out of order");
    }
    let pages = u64::from(pool.block) / PAGE;
    let mut lent = own.lent.iter().map(|lent| u64::from(lent.block));
    for run in record.runs_of(Owner::Object(own.pool)).flatten() {
        let count = u64::from(run.count);
        if run.page % pages != 0 || count % pages != 0 {
            return Err("a block in pieces");
        }
        let first = run.page / pages;
        for block in first..first + count / pages {
            if lent.next() != Some(block) {
                return Err("other pages than those that are lent");
            }
        }
    }
    match lent.next() {
        None => Ok(()),
        Some(_) => Err("a block without its pages"),
    }
}

/// Each queue has memory of its own, and only that has pages.
fn check_pools(record: &Record) -> Result<(), Error> {
    let wrong = |why: Why| why.of(NativeQueue::NAME);
    let mut pools = list_of(record.native_queues.len()).map_err(wrong)?;
    pools.extend(record.native_queues.iter().map(|own| own.pool));
    sort_by_key(&mut pools, |pool| *pool);
    if !pools.is_sorted_by(|one, next| one < next) {
        return Err(wrong(Why::Value("memory of two")));
    }
    each(&record.objects, |object| {
        let is_pool = matches!(object.contents, Contents::Pool(_));
        let has_pages = || {
            record
                .runs_of(Owner::Object(object.number))
                .flatten()
                .next()
        };
        match is_pool && pools.binary_search(&object.number).is_err() && has_pages().is_some() {
            true => Err("lent pages of no queue"),
            false => Ok(()),
        }
    })
}

/// Each queue has the one file that it was made with.
fn check_files(record: &Record) -> Result<(), Error> {
    let files = record.files.iter().filter_map(|file| match file.to {
        To::NativeQueue(number) => Some(number),
        _ => None,
    });
    let mut numbers = list_of(files.clone().count()).map_err(|why| why.of(File::NAME))?;
    numbers.extend(files);
    sort_by_key(&mut numbers, |number| *number);
    match numbers
        .iter()
        .eq(record.native_queues.iter().map(|own| &own.number))
    {
        true => Ok(()),
        false => Err(Why::Value("not one file for each queue").of(File::NAME)),
    }
}

fn check_handles(record: &Record) -> Result<(), Error> {
    let mut next = (0, 0);
    each(&record.handles, |some| {
        exists(&record.native_queues, |at| at.number, some.queue, NO_QUEUE)?;
        let first = match some.queue == next.0 {
            true => next.1,
            false if some.queue < next.0 => return Err("handles out of order"),
            false => 0,
        };
        let count = some.handles.len();
        if some.first != first || count == 0 || count > (PLACES - first) as usize {
            return Err("handles out of order");
        }
        next = (some.queue, first + count as u32);
        let mut handles = some.handles.iter();
        handles.try_for_each(|handle| check_handle(record, handle))
    })
}

fn check_handle(record: &Record, handle: &Handle) -> Checked {
    let least = u32::from(handle.serves.is_some());
    if !(least..1 << (u32::BITS - INDEX_BITS)).contains(&handle.uses) {
        return Err("a place that was used another number of times");
    }
    match &handle.serves {
        None => Ok(()),
        Some(Serves::Connection(served)) => check_served(record, served),
        Some(Serves::Listener(file)) => match leads_to(record, *file)? {
            To::TcpSocket(_) => Ok(()),
            _ => Err("a listener that is no socket"),
        },
        Some(Serves::Watched(watched)) => check_watched(record, watched),
    }
}

fn leads_to(record: &Record, file: u32) -> Result<&To, &'static str> {
    let file = find(&record.files, |at| at.number, file).ok_or(NO_FILE)?;
    Ok(&file.to)
}

fn check_served(record: &Record, served: &ServedConnection) -> Checked {
    let socket = find(&record.tcp_sockets, |at| at.number, served.socket);
    let socket = socket.ok_or("no such socket")?;
    match served.file {
        0 if socket.life != TcpLife::Connected => Err("a socket without a connection or a file"),
        0 => Ok(()),
        file => match leads_to(record, file)? {
            To::TcpSocket(number) if *number == served.socket => Ok(()),
            _ => Err("a file of another socket"),
        },
    }
}

fn check_watched(record: &Record, watched: &WatchedFile) -> Checked {
    let to = match watched.file {
        0 => None,
        file => Some(leads_to(record, file)?),
    };
    match (to, watched.signals_of) {
        // It would keep itself open, or be asked whether it is ready to say so.
        (Some(To::NativeQueue(_) | To::Epoll(_)), _) => Err("a queue in a circle"),
        (_, 0) => Ok(()),
        (Some(To::Signals(_)), pid) => exists(&record.processes, |at| at.pid, pid, NO_PROCESS),
        _ => Err("signals of a file that has none"),
    }
}

/// A connection has one handle at the most.
fn check_sockets(record: &Record) -> Result<(), Error> {
    let served = || record.served_connections().map(|served| served.socket);
    let mut sockets = list_of(served().count()).map_err(|why| why.of(Handles::NAME))?;
    sockets.extend(served());
    sort_by_key(&mut sockets, |socket| *socket);
    match sockets.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("a connection with two handles").of(Handles::NAME)),
    }
}

fn check_events(record: &Record) -> Result<(), Error> {
    let wrong = |why: Why| why.of(QueueEvents::NAME);
    let is_whole = |some: &QueueEvents| !some.events.is_empty();
    let rise = |one: &QueueEvents, next: &QueueEvents| one.queue <= next.queue;
    if !record.queue_events.iter().all(is_whole) || !record.queue_events.is_sorted_by(rise) {
        return Err(wrong(Why::Value("events out of order")));
    }
    for of_queue in record
        .queue_events
        .chunk_by(|one, next| one.queue == next.queue)
    {
        let number = of_queue[0].queue;
        let own = find(&record.native_queues, |at| at.number, number);
        let own = own.ok_or(wrong(Why::Value(NO_QUEUE)))?;
        check_events_of(record, own, of_queue).map_err(wrong)?;
    }
    Ok(())
}

/// Whether what the events of a queue lend is lent, and is some of what their
/// connections count as held.
fn check_events_of(record: &Record, own: &NativeQueue, all: &[QueueEvents]) -> Result<(), Why> {
    let events = || all.iter().flat_map(|some| &some.events);
    if events().any(|event| !(1..=QueueEvent::LAST).contains(&event.kind)) {
        return Err(Why::Value("no such event"));
    }
    let object = find(&record.objects, |at| at.number, own.pool);
    let Some(Contents::Pool(pool)) = object.map(|object| &object.contents) else {
        return Err(Why::Value("no such memory"));
    };
    let block = u64::from(pool.block);
    let lending = || events().filter(|event| event.lends());
    let mut blocks: Vec<u64> = list_of(lending().count())?;
    for event in lending() {
        if event.len == 0 || event.at % block + u64::from(event.len) > block {
            return Err(Why::Value("bytes across the end of a block"));
        }
        blocks.push(event.at / block);
    }
    sort_by_key(&mut blocks, |block| *block);
    for same in blocks.chunk_by(|one, next| one == next) {
        let count = |at: &crate::parts::LentBlock| u64::from(at.block);
        let lent = find(&own.lent, count, same[0]);
        if lent.is_none_or(|lent| (lent.count as usize) < same.len()) {
            return Err(Why::Value("bytes that are not lent"));
        }
    }
    let of_connections = || events().filter(|event| event.kind == QueueEvent::DATA);
    let mut held: Vec<(u32, u32)> = list_of(of_connections().count())?;
    held.extend(of_connections().map(|event| (event.handle, event.len)));
    sort_by_key(&mut held, |(handle, _)| *handle);
    for same in held.chunk_by(|(one, _), (next, _)| one == next) {
        let served = record.connection_of(own.number, same[0].0);
        let served = served.ok_or(Why::Value("bytes of no connection"))?;
        let bytes: u64 = same.iter().map(|(_, len)| u64::from(*len)).sum();
        if bytes > served.held.into() {
            return Err(Why::Value("more bytes than are held"));
        }
    }
    Ok(())
}

impl Record {
    /// The connections that queues serve.
    pub fn served_connections(&self) -> impl Iterator<Item = &ServedConnection> + Clone {
        let handles = self.handles.iter().flat_map(|some| &some.handles);
        handles.filter_map(|handle| match &handle.serves {
            Some(Serves::Connection(served)) => Some(served),
            _ => None,
        })
    }

    /// What `handle` of a queue names, if that is a connection. The handles are
    /// in order.
    fn connection_of(&self, queue: u32, handle: u32) -> Option<&ServedConnection> {
        let index = handle % PLACES;
        let after = self
            .handles
            .partition_point(|some| (some.queue, some.first) <= (queue, index));
        let some = &self.handles[after.checked_sub(1)?];
        let at = index - some.first;
        let found = some.handles.get(at as usize)?;
        match &found.serves {
            Some(Serves::Connection(served))
                if some.queue == queue && found.uses == handle >> INDEX_BITS =>
            {
                Some(served)
            }
            _ => None,
        }
    }
}
