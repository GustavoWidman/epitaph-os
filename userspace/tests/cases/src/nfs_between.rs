//! Something between an NFS client and its server, which passes on what they say
//! and does what a server must not or seldom does: answers late, says that it
//! restarted, talks without end, never listens.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::fail;
use crate::namespaces::must;
use crate::net::{set_int, SOL_SOCKET, SO_RCVBUF};

const LAST: u32 = 1 << 31;
const CALL: u32 = 0;
const REPLY: u32 = 1;
const ACCESS: u32 = 3;
const GETATTR: u32 = 9;
const COMMIT: u32 = 5;
const LOOKUP: u32 = 15;
const OPEN: u32 = 18;
const PUTFH: u32 = 22;
const READ: u32 = 25;
const WRITE: u32 = 38;
/// What a WRITE asks for that a COMMIT is to follow.
const UNSTABLE: u32 = 0;
/// No operation has this number.
const NONE: u32 = 9999;
/// Where the results begin in an answer without a tag, and how much of them
/// comes before that of the third operation, which follows SEQUENCE and PUTFH.
const RESULTS: usize = 36;
const BEFORE_THIRD: usize = 44 + 8;
/// How long anything here may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// How many records of a flood go out at a time.
const TOGETHER: usize = 1000;

/// What the server says over and over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flood {
    /// It calls back, and does not listen to the answers.
    Calls,
    /// It answers what nobody asked.
    Answers,
}

/// A request that something is to happen to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// It asks for the attributes of a file before anything else.
    Attributes,
    Open,
}

/// What the server fails to do, as the last thing of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spoiled {
    /// To say what the caller may do with a file that it looked up.
    Rights,
    /// To read a file that it opened.
    Reading,
}

/// The way to the client, for whole records.
struct Client {
    stream: Mutex<TcpStream>,
    /// How many have something to say beside a flood, which lets them go first.
    waiting: AtomicUsize,
    /// How many of its requests the server has yet to answer.
    asked: AtomicUsize,
}

impl Client {
    fn say(&self, message: &[u8]) -> io::Result<()> {
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let said = self.stream.lock().unwrap().write_all(&record(message));
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        said
    }

    fn flood(&self, records: &[u8]) -> io::Result<()> {
        while self.waiting.load(Ordering::Acquire) != 0 {
            thread::yield_now();
        }
        self.stream.lock().unwrap().write_all(records)
    }
}

#[derive(Default)]
struct State {
    /// `None` until there is a connection.
    client: Option<Arc<Client>>,
    connections: usize,
    is_deaf: bool,
    /// The answer to the next request of this kind is to be held back.
    holds: Option<Kind>,
    /// The number of that request once it came.
    held: Option<[u8; 4]>,
    /// The next request with this is to fail there.
    spoils: Option<Spoiled>,
    restart: Restart,
}

/// How far a restart is that the client is to believe in.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Restart {
    #[default]
    No,
    /// It comes with the next COMMIT, and no write is safe before.
    Soon,
    /// That one is here, and nothing goes on to the server.
    Now,
    Over,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    news: Condvar,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Waits until `is_so`.
    fn wait(&self, what: &str, is_so: impl Fn(&State) -> bool) {
        let state = self.state();
        let waited = self
            .news
            .wait_timeout_while(state, PATIENCE, |state| !is_so(state));
        if waited.unwrap().1.timed_out() {
            fail(format!("not within {PATIENCE:?}: {what}"));
        }
    }

    fn change(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state());
        self.news.notify_all();
    }
}

pub struct Between {
    pub port: u16,
    shared: Arc<Shared>,
}

impl Between {
    /// Takes connections for the server at `address`.
    pub fn start(address: &str) -> Between {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "a port");
        // Who does not listen notices sooner then.
        must(set_int(&listener, SOL_SOCKET, SO_RCVBUF, 16 << 10), "room");
        let port = must(listener.local_addr(), "the port").port();
        let shared = Arc::new(Shared::default());
        let (own, address) = (shared.clone(), address.to_string());
        thread::spawn(move || {
            for client in listener.incoming() {
                let client = must(client, "a client");
                let server = must(TcpStream::connect(&address), "the server");
                connect(&own, client, server);
            }
        });
        Between { port, shared }
    }

    pub fn connections(&self) -> usize {
        self.shared.state().connections
    }

    /// Holds the answer to the next request of this kind back.
    pub fn hold(&self, kind: Kind) {
        self.shared.change(|state| state.holds = Some(kind));
    }

    /// Waits until such a request went to the server.
    pub fn wait_held(&self) {
        let is_held = |state: &State| state.held.is_some();
        self.shared.wait("a request to hold", is_held);
    }

    /// Has the server fail the last part of the next request that ends so.
    pub fn spoil(&self, what: Spoiled) {
        self.shared.change(|state| state.spoils = Some(what));
    }

    /// Whether there was one since. If not, none is spoiled any more.
    pub fn has_spoiled(&self) -> bool {
        self.shared.state().spoils.take().is_none()
    }

    /// Ends the connection, with whatever is held back.
    pub fn cut(&self) {
        let client = self.shared.state().client.take();
        let client = client.unwrap_or_else(|| fail("no connection to cut"));
        let ended = client.stream.lock().unwrap().shutdown(Shutdown::Both);
        must(ended, "the end of a connection");
    }

    /// Has the server restart once the client asks for writes to be safe. None
    /// is safe before, whatever the client asks for with it.
    pub fn will_restart(&self) {
        self.shared.change(|state| state.restart = Restart::Soon);
    }

    /// Waits for that time, when `restart` makes the server one that has lost
    /// the writes. Nothing goes there meanwhile, and what it says afterwards
    /// names another start.
    pub fn restart(&self, restart: impl FnOnce()) {
        let is_now = |state: &State| state.restart == Restart::Now;
        self.shared.wait("a COMMIT", is_now);
        // An answer from before that came later would name the other start.
        self.shared.wait("the answers to all before it", |state| {
            let client = state.client.as_ref();
            client.is_none_or(|client| client.asked.load(Ordering::Acquire) == 0)
        });
        restart();
        self.shared.change(|state| state.restart = Restart::Over);
    }

    pub fn release(&self) {
        self.shared.change(|state| state.held = None);
    }

    /// Says `what` until the connection ends, and tells how long that took.
    pub fn flood(&self, what: Flood, most: Duration) -> Duration {
        let client = self.shared.state().client.clone();
        let client = client.unwrap_or_else(|| fail("no connection to flood"));
        if what == Flood::Calls {
            self.shared.change(|state| state.is_deaf = true);
        }
        let piece = record(&message(what)).repeat(TOGETHER);
        let start = Instant::now();
        while client.flood(&piece).is_ok() {
            if start.elapsed() > most {
                fail(format!("{what:?} are still taken after {most:?}"));
            }
        }
        self.shared.change(|state| state.is_deaf = false);
        start.elapsed()
    }
}

/// How long a server takes that is far away or has slow disks, in milliseconds:
/// for every answer, and for that to a COMMIT.
#[derive(Default)]
pub struct Slow {
    pub answers: AtomicU64,
    pub commits: AtomicU64,
}

impl Slow {
    /// Takes connections for the server at `address`, which hears each request
    /// that much later.
    pub fn pass_on(&self, listener: &TcpListener, address: &str) {
        thread::scope(|scope| {
            for client in listener.incoming() {
                let client = must(client, "a client");
                // There may be none for now.
                let Ok(server) = TcpStream::connect(address) else {
                    continue;
                };
                must(server.set_nodelay(true), "TCP_NODELAY");
                must(client.set_nodelay(true), "TCP_NODELAY");
                let mut answers = must(server.try_clone(), "the server");
                let mut to_client = must(client.try_clone(), "the client");
                scope.spawn(move || {
                    let _ = io::copy(&mut answers, &mut to_client);
                    let _ = to_client.shutdown(Shutdown::Both);
                });
                scope.spawn(move || self.requests(client, &Mutex::new(server)));
            }
        });
    }

    /// They may overtake each other, which a session allows for.
    fn requests(&self, mut client: TcpStream, server: &Mutex<TcpStream>) {
        thread::scope(|scope| {
            while let Ok(request) = read(&mut client) {
                let commits = about_file(&request).and_then(|mut rest| word(&mut rest));
                let time = match commits {
                    Some(COMMIT) => &self.commits,
                    _ => &self.answers,
                };
                let time = Duration::from_millis(time.load(Ordering::Relaxed));
                scope.spawn(move || {
                    thread::sleep(time);
                    let _ = server.lock().unwrap().write_all(&record(&request));
                });
            }
        });
        let _ = server.lock().unwrap().shutdown(Shutdown::Both);
    }
}

/// A call to a program that nobody has, which takes an answer that says so, or
/// an answer to no question.
fn message(what: Flood) -> Vec<u8> {
    let words: &[u32] = match what {
        Flood::Calls => &[u32::MAX, 0, 2, 0x4000_0000, 1, 0, 0, 0, 0, 0],
        Flood::Answers => &[u32::MAX, 1, 0, 0, 0, 0],
    };
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

fn record(message: &[u8]) -> Vec<u8> {
    let length = (message.len() as u32 | LAST).to_be_bytes();
    [&length, message].concat()
}

/// Both sides send each message as one piece.
fn read(from: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length);
    assert!(length & LAST != 0, "a message in pieces");
    let mut message = vec![0; (length & !LAST) as usize];
    from.read_exact(&mut message)?;
    Ok(message)
}

fn word(rest: &mut &[u8]) -> Option<u32> {
    let (word, after) = rest.split_first_chunk()?;
    *rest = after;
    Some(u32::from_be_bytes(*word))
}

/// Whether a message is a [`CALL`] or a [`REPLY`], as both sides ask.
fn is_of(message: &[u8], direction: u32) -> bool {
    let mut rest = message.get(4..).unwrap_or_default();
    word(&mut rest) == Some(direction)
}

fn is_kind(request: &[u8], kind: Kind) -> bool {
    let first = match kind {
        Kind::Attributes => GETATTR,
        Kind::Open => OPEN,
    };
    let done = about_file(request).and_then(|mut rest| word(&mut rest));
    done == Some(first)
}

/// Where the last operation of a request begins, if that is what `spoiled` says.
fn last_of(request: &[u8], spoiled: Spoiled) -> Option<usize> {
    let (len, operation) = match spoiled {
        Spoiled::Rights => (8, ACCESS),
        Spoiled::Reading => (32, READ),
    };
    let at = request.len().checked_sub(len)?;
    let is_last = word(&mut &request[at..]) == Some(operation);
    let mut rest = about_file(request)?;
    let is_meant = match (spoiled, word(&mut rest)?) {
        (Spoiled::Reading, OPEN) => true,
        // Behind which attributes.
        (Spoiled::Rights, GETATTR) => {
            let words = word(&mut rest)?;
            (0..words).try_for_each(|_| word(&mut rest).map(drop))?;
            word(&mut rest)? == LOOKUP
        }
        _ => false,
    };
    (is_last && is_meant).then_some(at)
}

/// What a request does with the one file that it is about.
fn about_file(request: &[u8]) -> Option<&[u8]> {
    let mut rest = request;
    fn skip(rest: &mut &[u8], count: usize) -> Option<()> {
        *rest = rest.get(count.next_multiple_of(4)..)?;
        Some(())
    }
    // Up to the credential and the verifier.
    skip(&mut rest, 24)?;
    for _ in 0..2 {
        word(&mut rest)?;
        let len = word(&mut rest)?;
        skip(&mut rest, len as usize)?;
    }
    let tag = word(&mut rest)?;
    skip(&mut rest, tag as usize)?;
    // The version, how many operations there are, and SEQUENCE.
    skip(&mut rest, 8)?;
    skip(&mut rest, 36)?;
    if word(&mut rest)? != PUTFH {
        return None;
    }
    let handle = word(&mut rest)?;
    skip(&mut rest, handle as usize)?;
    Some(rest)
}

/// Has a WRITE ask for no more than that the server takes it.
fn keep_unsafe(request: &mut [u8]) {
    // Behind the operation, what names the open file, and the offset.
    let at = about_file(request).map(|rest| request.len() - rest.len() + 4 + 16 + 8);
    let how = at.and_then(|at| request.get_mut(at..at + 4));
    let how = how.unwrap_or_else(|| fail("a short request"));
    how.copy_from_slice(&UNSTABLE.to_be_bytes());
}

/// Has the answer to a WRITE or a COMMIT name another start of the server.
fn rename_start(answer: &mut [u8]) {
    let Some(result) = answer.get_mut(RESULTS + BEFORE_THIRD..) else {
        return;
    };
    // The start follows the operation and its status, for a WRITE also how much
    // was written and whether it is safe.
    let done = |operation: u32| u64::from(operation).rotate_left(32).to_be_bytes();
    let at = if result.starts_with(&done(COMMIT)) {
        8
    } else if result.starts_with(&done(WRITE)) {
        16
    } else {
        return;
    };
    let start = result.get_mut(at..at + 8);
    let start = start.unwrap_or_else(|| fail("a short answer"));
    start.iter_mut().for_each(|byte| *byte ^= 0x55);
}

/// Passes on what `client` and `server` say until one of them ends that.
fn connect(shared: &Arc<Shared>, mut client: TcpStream, mut server: TcpStream) {
    for stream in [&client, &server] {
        must(stream.set_nodelay(true), "TCP_NODELAY");
    }
    // Ends the connection while somebody waits for room in it.
    let end = must(client.try_clone(), "a stream");
    let to_client = Arc::new(Client {
        stream: Mutex::new(must(client.try_clone(), "a stream")),
        waiting: AtomicUsize::new(0),
        asked: AtomicUsize::new(0),
    });
    let mut to_server = must(server.try_clone(), "a stream");
    shared.change(|state| {
        state.client = Some(to_client.clone());
        state.connections += 1;
        (state.is_deaf, state.held) = (false, None);
    });
    let (own, asks) = (shared.clone(), to_client.clone());
    thread::spawn(move || {
        while let Ok(mut request) = read(&mut client) {
            let mut state = own.state();
            while state.is_deaf {
                state = own.news.wait(state).unwrap();
            }
            let operation = about_file(&request).and_then(|mut rest| word(&mut rest));
            if state.restart == Restart::Soon && operation == Some(COMMIT) {
                state.restart = Restart::Now;
                own.news.notify_all();
                while state.restart == Restart::Now {
                    state = own.news.wait(state).unwrap();
                }
            }
            if state.restart == Restart::Soon && operation == Some(WRITE) {
                keep_unsafe(&mut request);
            }
            let spoils = state.spoils.and_then(|what| last_of(&request, what));
            if let Some(at) = spoils {
                state.spoils = None;
                request[at..at + 4].copy_from_slice(&NONE.to_be_bytes());
            }
            if state.holds.is_some_and(|kind| is_kind(&request, kind)) {
                state.holds = None;
                state.held = request.first_chunk().copied();
                own.news.notify_all();
            }
            if is_of(&request, CALL) {
                asks.asked.fetch_add(1, Ordering::AcqRel);
            }
            drop(state);
            if to_server.write_all(&record(&request)).is_err() {
                break;
            }
        }
        let _ = to_server.shutdown(Shutdown::Both);
    });
    let own = shared.clone();
    thread::spawn(move || {
        while let Ok(mut answer) = read(&mut server) {
            let (held, restart) = {
                let state = own.state();
                if is_of(&answer, REPLY) {
                    to_client.asked.fetch_sub(1, Ordering::AcqRel);
                    own.news.notify_all();
                }
                (state.held, state.restart)
            };
            let is_held = held.is_some_and(|xid| answer.starts_with(&xid));
            if restart == Restart::Over {
                rename_start(&mut answer);
            }
            let (own, to_client) = (own.clone(), to_client.clone());
            let pass = move || {
                if is_held {
                    own.wait("the word to go on", |state| state.held.is_none());
                }
                to_client.say(&answer).is_ok()
            };
            if is_held {
                thread::spawn(pass);
            } else if !pass() {
                break;
            }
        }
        let _ = end.shutdown(Shutdown::Both);
    });
}
