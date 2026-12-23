//! The tools that talk to the manager, each over a connection of its own.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use unit::journalctl::Reading;
use unit::manager::{Clock, JobResult};
use unit::name::Name;
use unit::quota::{Place, Quota};
use unit::systemctl::{self, Reply, Showing};

use super::cgroups::Headroom;
use super::log::Log;
use crate::wire::{self, END, ERR, OUT};
use crate::{sys, users};

/// How much of an answer is made before its reader takes some.
const AHEAD: usize = 64 * 1024;

pub struct Client {
    pub socket: OwnedFd,
    pub is_root: bool,
    pub journal_link: bool,
    gid: u32,
    input: Vec<u8>,
    output: Vec<u8>,
    pub state: State,
    _place: Place,
}

pub enum State {
    /// The request has not arrived in full.
    Asking,
    /// Its reload waits for the generators.
    Reloading,
    Journal,
    /// Its jobs have not all ended.
    Waiting {
        problems: Vec<String>,
        results: Vec<(Name, JobResult)>,
        /// It hears of their end, and not only that they are planned.
        wait: bool,
        quiet: bool,
    },
    /// It reads the journal. `next` is the number of the entry to print next.
    Reading {
        reading: Reading,
        next: u64,
        last: Option<(u64, Clock)>,
    },
    /// `systemctl show` prints it a unit at a time.
    Showing(Box<Showing>, Headroom),
    /// All of the answer is made.
    Answered,
}

impl Client {
    /// Nothing if its user has as many as `places` allows.
    pub fn new(socket: OwnedFd, places: &Quota) -> Option<Client> {
        let peer = sys::peer(&socket).ok()?;
        let place = places.take(peer.uid)?;
        Some(Client {
            socket,
            is_root: peer.uid == 0,
            journal_link: false,
            gid: peer.gid,
            input: Vec::new(),
            output: Vec::new(),
            state: State::Asking,
            _place: place,
        })
    }

    pub fn can_read_journal(&self) -> bool {
        self.is_root
            || users::group("systemd-journal").is_some_and(|gid| {
                self.gid == gid
                    || sys::peer_groups(&self.socket).is_ok_and(|groups| groups.contains(&gid))
            })
    }

    /// Reads what has arrived. Gives the request once it is whole, and an
    /// error when the client is gone or makes no sense.
    pub fn read(&mut self) -> Result<Option<Vec<String>>, ()> {
        let mut buffer = [0; 4096];
        loop {
            match sys::receive(&self.socket, &mut buffer) {
                Ok(message) if message.length == 0 => return Err(()),
                Ok(message) => self.input.extend(&buffer[..message.length]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return Err(()),
            }
            if self.input.len() > wire::REQUEST_MAX + 4 {
                return Err(());
            }
        }
        match self.state {
            State::Asking if self.journal_link => {
                let Some(end) = self.input.iter().position(|b| *b == 0) else {
                    return Ok(None);
                };
                let request = unit::varlink::Request::parse(&self.input[..end]);
                match request.ok().as_ref().and_then(journal_method) {
                    Some(method) => Ok(Some(vec!["journalctl".into(), method.into()])),
                    None => {
                        self.journal_result(libc::EINVAL);
                        Ok(None)
                    }
                }
            }
            State::Asking => wire::parse_request(&self.input),
            _ => Ok(None),
        }
    }

    /// Whether it has not taken all that was made for it.
    pub fn is_blocked(&self) -> bool {
        !self.output.is_empty()
    }

    pub fn journal_result(&mut self, error: i32) {
        if !self.journal_link {
            let reply = match error {
                0 => Reply::default(),
                libc::EACCES => Reply::refused("Access denied"),
                code => Reply::refused(io::Error::from_raw_os_error(code).to_string()),
            };
            return self.answer(&reply);
        }
        let response = match error {
            0 => r#"{"parameters":{}}"#.into(),
            libc::EACCES | libc::EPERM => r#"{"error":"io.systemd.PermissionDenied"}"#.into(),
            libc::EINVAL => r#"{"error":"org.varlink.service.InvalidParameter","parameters":{"parameter":"parameters"}}"#.into(),
            code => format!(r#"{{"error":"io.systemd.System","parameters":{{"errno":{code}}}}}"#),
        };
        self.output.extend(response.as_bytes());
        self.output.push(0);
        self.state = State::Answered;
    }

    /// Adds the next unit to the answer.
    pub fn show(&mut self, text: &str) {
        if !text.is_empty() {
            wire::frame(OUT, text.as_bytes(), &mut self.output);
        }
    }

    pub fn answer(&mut self, reply: &Reply) {
        for (kind, text) in [(OUT, &reply.out), (ERR, &reply.err)] {
            if !text.is_empty() {
                wire::frame(kind, text.as_bytes(), &mut self.output);
            }
        }
        wire::frame(END, &reply.status.to_le_bytes(), &mut self.output);
        self.state = State::Answered;
    }

    /// Answers a request whose jobs have ended.
    pub fn finish(&mut self) {
        if let State::Waiting {
            problems,
            results,
            quiet,
            ..
        } = &self.state
        {
            let reply = systemctl::finished(problems, results, *quiet);
            self.answer(&reply);
        }
    }

    /// Makes more of the answer of a client that reads the journal.
    fn print(&mut self, log: &Log) {
        let State::Reading {
            reading,
            next,
            last,
        } = &mut self.state
        else {
            return;
        };
        let journal = &log.journal;
        let range = journal.range();
        *next = (*next).max(range.start);
        let mut text = String::new();
        let mut done = !reading.follow;
        let reverse = reading.reverse;
        let backwards = *next..reading.reverse_end(journal);
        let style = reading.style();
        let mut print = |number: u64| {
            if let Some(entry) = journal.get(number).filter(|entry| reading.takes(entry)) {
                reading
                    .output
                    .print_on(&style, entry, &log.identity, number, &mut text);
                *last = Some((number, entry.clock));
            }
            (text.len(), reading.is_spent())
        };
        if reverse {
            // All at once: what comes first is what changes.
            for number in backwards.rev() {
                print(number);
            }
        } else {
            while *next < range.end {
                let (length, spent) = print(*next);
                *next += 1;
                if spent {
                    break;
                }
                if length >= AHEAD {
                    done = false;
                    break;
                }
            }
        }
        if done && reading.show_cursor {
            if let Some((number, clock)) = *last {
                let cursor = unit::journal::cursor(&log.identity.boot.to_string(), number, clock);
                text.push_str(&format!("-- cursor: {cursor}\n"));
            }
        }
        if !text.is_empty() {
            wire::frame(OUT, text.as_bytes(), &mut self.output);
        }
        if done {
            self.answer(&Reply::default());
        }
    }

    /// Writes as much of the answer as the client takes. Returns whether some
    /// is left to write, and an error when it is over.
    pub fn write(&mut self, log: &Log) -> Result<bool, ()> {
        loop {
            if self.output.is_empty() {
                self.print(log);
            }
            if self.output.is_empty() {
                return match self.state {
                    State::Answered => Err(()),
                    _ => Ok(false),
                };
            }
            // SAFETY: the pointer and length are those of `output`.
            let count = unsafe {
                libc::send(
                    self.socket.as_raw_fd(),
                    self.output.as_ptr().cast(),
                    self.output.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            match usize::try_from(count) {
                Ok(count) => drop(self.output.drain(..count)),
                Err(_) => match io::Error::last_os_error().kind() {
                    io::ErrorKind::WouldBlock => return Ok(true),
                    io::ErrorKind::Interrupted => {}
                    _ => return Err(()),
                },
            }
        }
    }
}

fn journal_method(request: &unit::varlink::Request) -> Option<&'static str> {
    use unit::json::Value;
    if request.more || request.oneway || request.upgrade {
        return None;
    }
    match (
        request.method.strip_prefix("io.systemd.Journal.")?,
        request.parameters.as_slice(),
    ) {
        ("FlushToVar", []) => Some("--flush"),
        ("Rotate", []) => Some("--rotate"),
        ("RelinquishVar", []) => Some("--relinquish-var"),
        ("Synchronize", []) => Some("--sync"),
        ("Synchronize", [(key, Value::Bool(value))]) if key == "offline" => {
            Some(if *value { "--offline" } else { "--publish" })
        }
        _ => None,
    }
}
