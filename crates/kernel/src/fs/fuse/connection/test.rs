//! A connection without a mount, whose server the test plays.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use ::fuse::{
    answer::{Attributes, Entry},
    init::Session,
    options::Options,
    proto::{InHeader, OutHeader, ReadIn, Wire, WriteOut},
    queue::{Failure, Taken},
    request::Request,
};
use abi::Errno;
use buffer::Bytes;
use cred::UserNs;
use vfs::PAGE_SIZE;

use super::{super::remember, Body, Connection, Reply, Rules};
use crate::{
    fs::{
        fuse::{
            device::{Device, Link},
            node::Node,
            open::View,
            record::add_bad,
            worker,
        },
        served::{dirty_pages, Served},
    },
    namespace::PidNs,
    percpu::{self, CpuSet},
    poll::Head,
    sched,
    sync::SpinLock,
    test::{check, sched::Join, storage::short_of_memory, Test, TestResult},
    time,
};

pub(crate) const TESTS: &[Test] = &[
    ("ends_without_a_request", ends_without_a_request),
    ("an_answer_without_memory", an_answer_without_memory),
    ("a_write_goes_again", a_write_goes_again),
    (
        "a_sync_waits_for_what_others_send",
        a_sync_waits_for_what_others_send,
    ),
    ("finds_what_was_replaced", finds_what_was_replaced),
];

const REGULAR: u32 = 0o100644;
/// Longer than the worker takes once it was woken.
const SOON: Duration = Duration::from_secs(2);

/// One that the worker knows, with a server that has started, and the number
/// of its device.
fn connect() -> Result<(Arc<Connection>, u32), &'static str> {
    let rules = Rules {
        options: Options::default(),
        user: 0,
        group: 0,
        block_size: PAGE_SIZE as u32,
    };
    let readers = Arc::new(Head::new());
    let (connection, device) =
        Connection::new(rules, UserNs::INITIAL, PidNs::INITIAL, readers, None);
    let session = Session::default();
    connection.session.call_once(|| session);
    connection.with(|queue| queue.start(Ok(session)));
    worker::start().map_err(|_| "no worker")?;
    remember(&connection);
    Ok((connection, device))
}

fn ends(connection: &Connection, within: Duration) -> bool {
    comes(within, || connection.with(|queue| queue.is_dead()))
}

/// Whether `is_so` within that time, in which other threads run.
fn comes(within: Duration, is_so: impl Fn() -> bool) -> bool {
    let until = time::now() + within;
    while !is_so() {
        if time::now() >= until {
            return false;
        }
        sched::sleep(Duration::from_millis(10));
    }
    true
}

/// A server that a test plays, for others to wait for.
pub(crate) struct Played {
    connection: Arc<Connection>,
    device: Device,
    number: u32,
}

impl Played {
    pub(crate) fn new() -> Result<Self, &'static str> {
        let (connection, number) = connect()?;
        let device = Device::of(UserNs::INITIAL);
        device.connect(Link {
            connection: connection.clone(),
            device: number,
            shared: Weak::new(),
        });
        Ok(Self {
            connection,
            device,
            number,
        })
    }

    /// Asks it for something, and waits for the answer.
    pub(crate) fn ask(&self) -> Result<(), Errno> {
        let request = Request::read(2, ReadIn::default());
        self.connection.ask(request).map(drop)
    }

    /// Whether it has something to read.
    pub(crate) fn is_asked(&self) -> bool {
        self.connection.with(|queue| queue.is_readable())
    }

    /// Reads a request, and returns the number to answer it by.
    pub(crate) fn read(&self) -> Result<u64, &'static str> {
        read_next(&self.connection, self.number).map(|(_, unique)| unique)
    }

    pub(crate) fn answer(&self, unique: u64) -> TestResult {
        let written = answer(&self.device, unique, &[]);
        written.map(drop).map_err(|_| "it cannot answer")
    }
}

impl Drop for Played {
    fn drop(&mut self) {
        self.connection.abort(false);
    }
}

/// A file of one page, which changed.
fn changed_file(connection: &Arc<Connection>) -> Result<Arc<Node>, &'static str> {
    let attr = Attributes {
        mode: REGULAR,
        nlink: 1,
        size: PAGE_SIZE as u64,
        ..Attributes::default()
    };
    let node = Node::new(
        connection,
        &Entry {
            node: 2,
            generation: 0,
            entry_valid: 0,
            attr_valid: 0,
            attr,
        },
    );
    let data = node.data.as_ref().ok_or("a file without contents")?;
    let page = data.claim(0..1, 1).map_err(|_| "no memory")?;
    page.ok_or("a page that is there already")?.are_there();
    change(&node)?;
    Ok(node)
}

/// Changes that page.
fn change(node: &Arc<Node>) -> TestResult {
    let data = node.data.as_ref().ok_or("a file without contents")?;
    let view = View::new(node.clone(), None, 0, 0, false);
    check(node.mark(data, &view, 0, None), "a page that is not there")
}

/// The last mount goes while nothing of a file may be written back, and the
/// file is cut before that is over. The server never gets a request, whose end
/// would end the connection.
fn ends_without_a_request() -> TestResult {
    let (connection, _) = connect()?;
    let node = changed_file(&connection)?;

    let hold = node.hold();
    connection.unmounted(false);
    worker::wake();
    if ends(&connection, Duration::from_millis(100)) {
        return Err("it ended before the server had the page");
    }
    node.cut(0);
    drop(hold);
    if connection.with(|queue| queue.has_background()) {
        return Err("a request for a page that is gone");
    }
    worker::wake();
    match ends(&connection, SOON) {
        true => Ok(()),
        false => Err("it does not end"),
    }
}

/// Has the server read the next request. Returns its number in the queue, and
/// that which the server knows.
fn read_next(connection: &Connection, device: u32) -> Result<(u64, u64), &'static str> {
    let next = connection.change(|queue| {
        let Ok(Some(Taken::Request { key, header, .. })) = queue.take(1 << 20) else {
            return None;
        };
        queue.copied(key, device, true).ok()?;
        Some((key, InHeader::read(&header)?.unique))
    });
    next.ok_or("nothing to read")
}

/// Answers the request `unique` with `body`.
fn answer(device: &Device, unique: u64, body: &[u8]) -> Result<usize, Errno> {
    let len = OutHeader::SIZE + body.len();
    let header = OutHeader {
        len: len as u32,
        error: 0,
        unique,
    }
    .to_bytes();
    let (mut first, mut rest) = (&header[..], body);
    device.write_message(len, &mut |buffer, len| {
        let from = if first.is_empty() {
            &mut rest
        } else {
            &mut first
        };
        let left: &[u8] = from;
        let (now, later) = left.split_at(len.min(left.len()));
        buffer.extend(now);
        *from = later;
        now.len()
    })
}

/// With only the last pages left, which are the kernel's, there is no memory
/// for a long answer. The server hears so once, and whoever waits for it. The
/// next request is answered as ever.
fn an_answer_without_memory() -> TestResult {
    const LEN: usize = 3 * PAGE_SIZE;
    let (connection, number) = connect()?;
    let device = Device::of(UserNs::INITIAL);
    device.connect(Link {
        connection: connection.clone(),
        device: number,
        shared: Weak::new(),
    });
    let heard = Arc::new(SpinLock::new(None));
    let ask = || {
        let read = ReadIn {
            size: LEN as u32,
            ..ReadIn::default()
        };
        let heard = heard.clone();
        let then = move |_: &Arc<_>, answer: Reply| {
            *heard.lock() = Some(answer.map(|answer| answer.len()));
        };
        let request = Request::read(2, read);
        let sent = connection.send(request, Body::default(), true, Some(Box::new(then)));
        sent.map_err(|_| "no request")
    };
    let body = vec![7; LEN];

    ask()?;
    let (_, unique) = read_next(&connection, number)?;
    let written = short_of_memory(|| answer(&device, unique, &body))?;
    check(
        written == Err(Errno::ENOMEM),
        "the server does not hear of it",
    )?;
    let told = heard.lock().take();
    check(
        told == Some(Err(Failure::Unstored)),
        "who asked does not hear of it",
    )?;
    check(
        answer(&device, unique, &body) == Err(Errno::ENOENT),
        "the request is not over",
    )?;

    ask()?;
    let (_, unique) = read_next(&connection, number)?;
    let written = answer(&device, unique, &body);
    check(written == Ok(OutHeader::SIZE + LEN), "the next answer")?;
    let told = heard.lock().take();
    check(told == Some(Ok(LEN)), "what the next one was told")?;
    connection.abort(false);
    Ok(())
}

/// A page goes to the server again if there was no memory for the answer, and
/// the file has no error. If the server itself says that it has no memory, the
/// page is lost as with any error.
fn a_write_goes_again() -> TestResult {
    let (connection, number) = connect()?;
    let node = changed_file(&connection)?;
    let data = node.data.as_ref().ok_or("a file without contents")?;
    let told = data.lost.told();
    let dirty = dirty_pages();
    let write = |outcome| {
        check(node.start_write_back(), "nothing to write")?;
        let (key, _) = read_next(&connection, number)?;
        check(!data.is_dirty(0), "a page on its way counts as changed")?;
        let ended = connection.change(|queue| queue.finish(key, outcome));
        connection.end(ended.map_err(|_| "no request")?, Bytes::default());
        Ok::<(), &'static str>(())
    };

    write(Err(Failure::Unstored))?;
    check(data.is_dirty(0), "the page does not go again")?;
    check(!connection.unsaved.is_empty(), "the file counts as saved")?;
    check(dirty_pages() == dirty, "the count of changed pages")?;
    check(data.lost.tell(&told).is_ok(), "the file has an error")?;

    write(Err(Failure::Error(Errno::ENOMEM)))?;
    check(data.is_clean(), "a page that is lost stays")?;
    check(connection.unsaved.is_empty(), "the file has more to save")?;
    check(
        data.lost.tell(&told) == Err(Errno::ENOMEM),
        "the error of the server is gone",
    )?;
    connection.abort(false);
    Ok(())
}

/// Whoever waits until the server has a file waits for a page that another
/// thread sent in the meantime too: one that changed again while it was on its
/// way, or that has to go again.
fn a_sync_waits_for_what_others_send() -> TestResult {
    let (connection, number) = connect()?;
    let node = changed_file(&connection)?;
    // Threads of one CPU take turns only where they wait.
    let own = CpuSet(1 << percpu::this().id);
    sched::set_affinity(&sched::current(), own);
    let answered = |outcome: Result<(), Failure>| {
        let (key, _) = read_next(&connection, number)?;
        let written = WriteOut {
            size: PAGE_SIZE as u32,
            padding: 0,
        };
        let ended = connection.change(|queue| queue.finish(key, outcome));
        let body = Bytes::copy_from(&written.to_bytes());
        connection.end(ended.map_err(|_| "no request")?, body);
        Ok::<(), &'static str>(())
    };
    let round = |outcome: Result<(), Failure>| {
        check(node.start_write_back(), "nothing to write")?;
        if outcome.is_ok() {
            change(&node)?;
        }
        let steps = Arc::new([const { AtomicBool::new(false) }; 2]);
        let join = Join::new();
        let (file, told) = (node.clone(), steps.clone());
        join.spawn_on(own, move || {
            told[0].store(true, Ordering::Release);
            let saved = file.write_back();
            told[1].store(true, Ordering::Release);
            check(saved.is_ok(), "the file is not saved")
        })?;
        let [waits, is_saved] = &*steps;
        check(
            comes(SOON, || waits.load(Ordering::Acquire)),
            "the other thread does not run",
        )?;
        answered(outcome)?;
        // Before the other thread hears of the answer.
        let is_sent = node.start_write_back();
        sched::sleep(Duration::from_millis(20));
        let is_early = is_saved.load(Ordering::Acquire);
        answered(Ok(()))?;
        join.wait(1)?;
        check(is_sent, "the page did not go once more")?;
        check(!is_early, "a page on its way counts as saved")
    };
    let result = round(Ok(())).and_then(|()| {
        change(&node)?;
        round(Err(Failure::Unstored))
    });
    sched::set_affinity(&sched::current(), CpuSet::ALL);
    connection.abort(false);
    result
}

/// Files that serve nothing any more are found through names alone, each once,
/// though two directories lead to one of them and two others to each other.
/// Another look finds the same.
fn finds_what_was_replaced() -> TestResult {
    let (connection, _) = connect()?;
    let directory = |node| {
        let attr = Attributes {
            mode: 0o040755,
            nlink: 2,
            ..Attributes::default()
        };
        let entry = Entry {
            node,
            generation: 0,
            entry_valid: 0,
            attr_valid: 0,
            attr,
        };
        Node::new(&connection, &entry)
    };
    let [top, other, first, second, shared, good] = [2, 3, 4, 5, 6, 7].map(directory);
    let bad = [&first, &second, &shared];
    bad.iter().for_each(|node| node.go_bad());
    top.names.lead_to(b"first", &first);
    top.names.lead_to(b"good", &good);
    first.names.lead_to(b"second", &second);
    second.names.lead_to(b"first", &first);
    second.names.lead_to(b"shared", &shared);
    other.names.lead_to(b"shared", &shared);
    let mut result = Ok(());
    for _ in 0..2 {
        let mut nodes = vec![top.clone(), other.clone()];
        let found = add_bad(&mut nodes).map_err(|_| "no memory");
        let count = |node: &Arc<Node>| nodes.iter().filter(|own| Arc::ptr_eq(own, node)).count();
        let each_once = nodes.len() == 5 && bad.iter().all(|node| count(node) == 1);
        result = result
            .and(found)
            .and(check(each_once, "not each of them once"));
    }
    // They hold each other.
    drop(second.names.take_all());
    connection.abort(false);
    result
}
