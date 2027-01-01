//! Programs that serve their connections with queues of Epitaph's own go on
//! under one kernel after another. Two of them answer others all the while: one
//! by two threads that take turns at one queue, the other alone, and what it
//! sends back is long. Whoever asks looks whether each answer comes once and
//! has all of its bytes. Others wait for a queue in a call, some by an epoll,
//! and hear once from each kernel. The first process has a queue with something
//! of each kind and looks under each kernel whether that is as it was, another
//! one the same with datagrams, and one with thousands of connections that do
//! nothing until the last.

#[path = "queue_stays/datagrams.rs"]
mod datagrams;
#[path = "queue_stays/kept.rs"]
mod kept;
#[path = "queue_stays/service.rs"]
mod service;

use std::io::{PipeReader, PipeWriter, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use cases::ev::{epoll_events, EPOLLET, EPOLLIN};
use cases::identity::{expect, must};
use cases::networks::eventually;
use cases::raw::{call, Sys};
use cases::supervise::close;
use cases::sys::{self, Pid};
use cases::turns::Turns;
use datagrams::Datagrams;
use disk::next::{self, say, Next, INIT};
use disk::objects::{epoll, new_pipe, poll, watch, IN};
use disk::together::{at, Words};
use epitaph::{Event, Op, Queue, ACCEPTED, DATA, READY, SEND};
use kept::{Bare, Kept};
use service::Service;

epitaph::native!();

/// How many kernels they go on under.
const KERNELS: u32 = 6;
const RLIMIT_NOFILE: u64 = 7;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

fn listen() -> (TcpListener, SocketAddr) {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let address = must(listener.local_addr(), "getsockname");
    (listener, address)
}

/// Turns until something happens, and returns the first of that.
fn turn_until(queue: &Queue, mut ops: Vec<Op>, turns: &AtomicU64) -> Event {
    let mut events = [Event::default(); 32];
    loop {
        // SAFETY: what the ops send is there until the program ends.
        let count = must(unsafe { queue.turn(&ops, &mut events, None) }, "a turn");
        if count != 0 {
            return events[0];
        }
        // A turn that ended with nothing has carried out its ops.
        ops.clear();
        turns.fetch_add(1, Ordering::SeqCst);
    }
}

/// One that waits for its queue, and counts how often it heard of nothing.
struct Sleeper {
    name: &'static str,
    pid: Pid,
    count: &'static AtomicU64,
}

impl Sleeper {
    fn new(name: &'static str, words: &mut Words, wait: impl FnOnce(&AtomicU64)) -> Self {
        let count = words.take();
        let pid = sys::spawn(|| {
            wait(count);
            0
        });
        Self { name, pid, count }
    }

    /// Each kernel but the first one ended its wait once.
    fn look(&self, kernels: u32) {
        let count = || self.count.load(Ordering::SeqCst);
        eventually(self.name, || count() >= kernels.into());
        expect(count(), kernels.into(), self.name);
    }

    fn end(self) {
        expect(sys::wait(self.pid), 0, self.name);
    }
}

/// Those that wait for what only the last kernel has happen, which `stop` is.
fn sleepers(stop: &impl AsRawFd, words: &mut Words) -> Vec<Sleeper> {
    let queue = || {
        let mut turns = Turns::new(1 << 20);
        must(turns.queue.watch(stop.as_raw_fd()), "WATCH");
        // Until then the queue is ready, as it has not looked at the file.
        turns.expect_silence("a queue that nothing happens to");
        turns.queue
    };
    let turn = |count: &AtomicU64| {
        let event = turn_until(&queue(), Vec::new(), count);
        expect(event.kind, READY, "what ends a wait for a queue");
    };
    // Each time it is woken there has to be nothing but that a kernel started.
    let after = |queue: &Queue, count: &AtomicU64| {
        let mut events = [Event::default(); 32];
        // SAFETY: there are no ops.
        let turned = unsafe { queue.turn(&[], &mut events, Some(Duration::ZERO)) };
        if must(turned, "a turn") == 0 {
            count.fetch_add(1, Ordering::SeqCst);
            return false;
        }
        expect(events[0].kind, READY, "what ends a wait for a queue");
        true
    };
    let by_epoll = |events: u32| {
        move |count: &AtomicU64| {
            let (queue, epoll) = (queue(), epoll());
            watch(&epoll, &queue.fd(), events, 1);
            loop {
                let told = epoll_events(epoll.as_raw_fd(), -1);
                expect(told, vec![(EPOLLIN, 1)], "what an epoll says of a queue");
                if after(&queue, count) {
                    return;
                }
            }
        }
    };
    let by_poll = |count: &AtomicU64| {
        let queue = queue();
        while poll(&queue.fd(), IN).is_ok_and(|events| events == IN) {
            if after(&queue, count) {
                return;
            }
        }
    };
    vec![
        Sleeper::new("a turn without an end", words, turn),
        Sleeper::new("epoll_wait at a queue", words, by_epoll(EPOLLIN)),
        Sleeper::new(
            "epoll_wait at a queue by its edge",
            words,
            by_epoll(EPOLLIN | EPOLLET),
        ),
        Sleeper::new("poll of a queue", words, by_poll),
    ]
}

/// One that sends a number in each turn that waits. If a kernel had it make its
/// call once more, a number would come twice.
struct Counter {
    stream: TcpStream,
    pid: Pid,
}

impl Counter {
    fn new() -> Self {
        let (listener, address) = listen();
        let stream = must(TcpStream::connect(address), "connect");
        let (theirs, _) = must(listener.accept(), "accept");
        let pid = sys::spawn(|| {
            // This is the program's copy.
            close(stream.as_raw_fd());
            let queue = must(Queue::new(1 << 20), "a queue");
            let handle = must(queue.attach(theirs.as_raw_fd()), "attach");
            let mut events = [Event::default(); 32];
            for number in 0u32.. {
                let number = number.to_ne_bytes();
                let op = Op {
                    code: SEND,
                    handle,
                    data: at(&number),
                    data_len: 4,
                    ..Op::default()
                };
                // SAFETY: the number is there until the call returns.
                let turned = unsafe { queue.turn(&[op], &mut events, None) };
                if must(turned, "a turn that sends") != 0 {
                    break;
                }
            }
            0
        });
        Self { stream, pid }
    }

    fn sent(&mut self, number: u32) {
        let mut came = [0; 4];
        must(self.stream.read_exact(&mut came), "a number");
        expect(u32::from_ne_bytes(came), number, "the next number");
        must(self.stream.set_nonblocking(true), "O_NONBLOCK");
        thread::sleep(Duration::from_millis(20));
        let more = self.stream.read(&mut came).map_err(|error| error.kind());
        expect(
            more,
            Err(std::io::ErrorKind::WouldBlock),
            "what is behind it",
        );
        must(self.stream.set_nonblocking(false), "O_NONBLOCK");
    }

    fn end(self) {
        drop(self.stream);
        expect(sys::wait(self.pid), 0, "how one that counts ended");
    }
}

/// Connections that nothing happens to, and files that are not ready.
struct Many {
    turns: Turns,
    clients: Vec<TcpStream>,
    /// The handle of each client's other end, in their order.
    handles: Vec<u32>,
    files: Vec<(PipeReader, PipeWriter)>,
}

impl Many {
    /// The descriptors that each of the files is watched by.
    const EACH: usize = 1000;
    /// More handles than one section of a record has room for.
    const FILES: usize = 40;

    fn new() -> Self {
        let connections = match next::is_emulated() {
            true => 1_000,
            false => 10_000,
        };
        let limits = [100_000u64; 2];
        let args = [0, RLIMIT_NOFILE, at(&limits), 0];
        must(call(Sys::prlimit64, args), "RLIMIT_NOFILE");
        let mut turns = Turns::new(64 << 20);
        let (listener, address) = listen();
        let door = turns.attach(&listener);
        let (mut clients, mut handles) = (Vec::new(), Vec::new());
        for _ in 0..connections {
            clients.push(must(TcpStream::connect(address), "connect"));
            let event = turns.expect(ACCEPTED, "one of many");
            expect(event.handle, door, "whose it is");
            handles.push(event.value);
            turns.release(&event);
        }
        turns.tell(epitaph::CLOSE, door);
        let files: Vec<_> = (0..Self::FILES).map(|_| new_pipe()).collect();
        for (file, _) in &files {
            for _ in 0..Self::EACH {
                must(turns.queue.watch(file.as_raw_fd()), "WATCH");
            }
        }
        turns.expect_silence("many that do nothing");
        Self {
            turns,
            clients,
            handles,
            files,
        }
    }

    /// Asks some of them, which are others each time, or all.
    fn look(&mut self, kernel: u32, step: usize) {
        self.turns.expect_silence("many under the next kernel");
        let own = self.clients.iter().zip(&self.handles);
        for (mut client, &handle) in own.skip(kernel as usize).step_by(step) {
            let sent = handle.to_ne_bytes();
            must(client.write_all(&sent), "a question");
            let event = self.turns.expect(DATA, "one that did nothing");
            expect(event.handle, handle, "its handle");
            expect(self.turns.lent(&event), &sent[..], "what it sent");
            self.turns.give(handle, &event);
            self.turns.flush();
            let mut came = [0; 4];
            must(client.read_exact(&mut came), "an answer");
            expect(came, sent, "the answer");
        }
        self.turns.expect_silence("many after an answer");
    }

    fn end(mut self) {
        let (_, last) = &mut self.files[Self::FILES - 1];
        must(last.write_all(b"."), "a write to a pipe");
        let mut handles: Vec<u32> = (0..Self::EACH)
            .map(|_| self.turns.expect(READY, "a file of many").handle)
            .collect();
        handles.sort_unstable();
        handles.dedup();
        expect(handles.len(), Self::EACH, "how many hear of it");
        self.turns.expect_silence("many after a file");
    }
}

fn go_on() -> ! {
    let next = Next::found();
    let mut words = Words::shared();
    let (stop, mut writer) = new_pipe();
    let mut services = [Service::short(&mut words), Service::long(&mut words)];
    let sleepers = sleepers(&stop, &mut words);
    let mut counter = Counter::new();
    counter.sent(0);
    let mut many = Many::new();
    let mut kept = Kept::new();
    let mut bare = Bare::new();
    let mut datagrams = Datagrams::new();
    for number in 1..=KERNELS {
        let options = match number {
            KERNELS => "epitaph.handover=tight",
            _ => "",
        };
        next.load_with(number, options);
        kept.prepare();
        bare.prepare();
        datagrams.prepare();
        // They wait by the time that the next kernel starts.
        thread::sleep(Duration::from_millis(100));
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        kept.look();
        bare.look();
        datagrams.look();
        counter.sent(number);
        sleepers.iter().for_each(|one| one.look(number));
        services.iter_mut().for_each(Service::look);
        many.look(number, 200);
        say(&format!("queues go on under kernel {number}"));
    }
    services.into_iter().for_each(Service::end);
    counter.end();
    must(writer.write_all(b"."), "a write to a pipe");
    sleepers.into_iter().for_each(Sleeper::end);
    many.look(0, 1);
    many.end();
    kept.end();
    datagrams.end();
    say(&format!("queues went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
