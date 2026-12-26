//! Something between an NFS client and its server, which passes on what they say
//! and does what a server must not or seldom does: answers late, talks without
//! end, never listens.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::fail;
use crate::namespaces::must;
use crate::net::{set_int, SOL_SOCKET, SO_RCVBUF};

const LAST: u32 = 1 << 31;
const PUTFH: u32 = 22;
const GETATTR: u32 = 9;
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

/// The way to the client, for whole records.
struct Client {
    stream: Mutex<TcpStream>,
    /// How many have something to say beside a flood, which lets them go first.
    waiting: AtomicUsize,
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
    /// The answer to the next question for attributes is to be held back.
    holds: bool,
    /// The number of that question once it came.
    held: Option<[u8; 4]>,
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

    /// Holds the answer to the next question for the attributes of a file back.
    pub fn hold(&self) {
        self.shared.change(|state| state.holds = true);
    }

    /// Waits until such a question went to the server.
    pub fn wait_held(&self) {
        let is_held = |state: &State| state.held.is_some();
        self.shared.wait("a question for attributes", is_held);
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

/// Whether a request asks for the attributes of a file and nothing else.
fn is_look(request: &[u8]) -> bool {
    look(request).unwrap_or(false)
}

fn look(request: &[u8]) -> Option<bool> {
    let mut rest = request;
    fn word(rest: &mut &[u8]) -> Option<u32> {
        let (word, after) = rest.split_first_chunk()?;
        *rest = after;
        Some(u32::from_be_bytes(*word))
    }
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
    // The version, then SEQUENCE.
    word(&mut rest)?;
    if word(&mut rest)? != 3 {
        return Some(false);
    }
    skip(&mut rest, 36)?;
    if word(&mut rest)? != PUTFH {
        return Some(false);
    }
    let handle = word(&mut rest)?;
    skip(&mut rest, handle as usize)?;
    Some(word(&mut rest)? == GETATTR)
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
    });
    let mut to_server = must(server.try_clone(), "a stream");
    shared.change(|state| {
        state.client = Some(to_client.clone());
        state.connections += 1;
        (state.is_deaf, state.held) = (false, None);
    });
    let own = shared.clone();
    thread::spawn(move || {
        while let Ok(request) = read(&mut client) {
            let mut state = own.state();
            while state.is_deaf {
                state = own.news.wait(state).unwrap();
            }
            if state.holds && is_look(&request) {
                state.holds = false;
                state.held = request.first_chunk().copied();
                own.news.notify_all();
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
        while let Ok(answer) = read(&mut server) {
            let is_held = own
                .state()
                .held
                .as_ref()
                .is_some_and(|xid| answer.starts_with(xid));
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
