//! Calls about unit files. The directories they are in can be slow, so a
//! child carries out each call and PID 1 only passes the answer on. The
//! calls run one at a time, in the order they came, and the next call of
//! the same client waits for its answer. Other clients are served meanwhile.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, DirBuilder, File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{symlink, DirBuilderExt, FileTypeExt};

use abi::Errno;
use dbus::{Limits, Message};
use unit::bus::{Error, FileCall};
use unit::install::{Disk, Stat};
use unit::load::Files;
use unit::manager::{Event, Manager, Pid};

use super::{Init, Source};
use crate::sys;

/// How many calls can wait for an answer, over all clients.
const WAITING_MAX: usize = 256;
/// How many calls behind an unanswered one, and descriptors with them.
const HELD_MAX: usize = 64;

/// Where the answer to a call goes.
pub(super) struct Return {
    pub token: u64,
    pub client: u64,
    pub destination: Option<String>,
    pub wanted: bool,
}

struct Job {
    to: Return,
    call: FileCall,
}

/// A call as it came, from a client with an unanswered call before it.
pub(super) struct Held {
    pub token: u64,
    pub client: u64,
    pub uid: Option<u32>,
    pub pid: Pid,
    pub call: Message,
    pub descriptors: Vec<OwnedFd>,
}

#[derive(Default)]
pub(super) struct FileCalls {
    /// The first has a child at work on it if `running`.
    jobs: VecDeque<Job>,
    running: bool,
    /// By the question to polkit whose answer they need.
    asking: HashMap<u32, Job>,
    held: VecDeque<Held>,
}

impl FileCalls {
    fn waits(&self, client: u64) -> bool {
        self.jobs
            .iter()
            .chain(self.asking.values())
            .any(|job| job.to.client == client)
    }

    /// Whether a call must be kept back until the ones before it have their
    /// answers. `None` if too many wait.
    pub(super) fn holds(&self, call: &Held) -> Option<bool> {
        if !self.waits(call.client) {
            return Some(false);
        }
        let descriptors: usize = self.held.iter().map(|h| h.descriptors.len()).sum();
        let room = self.held.len() < HELD_MAX && descriptors + call.descriptors.len() <= HELD_MAX;
        room.then_some(true)
    }

    pub(super) fn hold(&mut self, call: Held) {
        self.held.push_back(call);
    }

    /// A client that left gets no answers. What it asked for is done if it
    /// was allowed to ask.
    pub(super) fn forget(&mut self, client: u64) {
        self.asking.retain(|_, job| job.to.client != client);
        self.held.retain(|held| held.client != client);
    }
}

/// What the child of a call wrote so far.
pub(super) struct Report {
    pipe: File,
    bytes: Vec<u8>,
}

impl AsRawFd for Report {
    fn as_raw_fd(&self) -> i32 {
        self.pipe.as_raw_fd()
    }
}

impl Report {
    /// Whether more can come.
    pub(super) fn read(&mut self) -> bool {
        match (&self.pipe).read_to_end(&mut self.bytes) {
            Err(error) => error.kind() == io::ErrorKind::WouldBlock,
            Ok(_) => false,
        }
    }

    /// Whether files changed, and the reply. `None` if the child died.
    fn finish(self) -> Option<(bool, Message)> {
        let (changed, reply) = self.bytes.split_first()?;
        Some((*changed != 0, Message::parse(reply, LIMITS).ok()?))
    }
}

const LIMITS: Limits = Limits {
    max_message: super::bus::OUTPUT_MAX,
    max_fds: 0,
};

/// Starts the child that carries a call out.
fn start<F: Files>(call: &FileCall, manager: &mut Manager<F>) -> io::Result<Report> {
    let (reader, writer) = sys::pipe()?;
    sys::set_non_blocking(reader.as_raw_fd(), true)?;
    let kept = vec![writer.as_raw_fd()];
    let work = move || {
        // SAFETY: umask takes only permission bits.
        unsafe { libc::umask(0o022) };
        let answer = manager.work(call, &System);
        if let Ok(reply) = answer.message.encode(LIMITS) {
            let report = [&[u8::from(answer.changed)], reply.as_slice()].concat();
            let _ = File::from(writer).write_all(&report);
        }
    };
    // SAFETY: PID 1 is single threaded. The child uses the pipe and what the
    // manager knows of the directories, which has no descriptor.
    unsafe { sys::aside(kept, work) }?;
    Ok(Report {
        pipe: File::from(reader),
        bytes: Vec::new(),
    })
}

impl Init {
    pub(super) fn file_call(
        &mut self,
        to: Return,
        uid: Option<u32>,
        call: FileCall,
        raw: &Message,
    ) {
        let files = &self.file_calls;
        if files.jobs.len() + files.asking.len() >= WAITING_MAX {
            let refusal = call.refuse(
                Error::LimitsExceeded.name(),
                "Too many outstanding bus requests.",
            );
            return self.file_reply(to, refusal);
        }
        let job = Job { to, call };
        if uid == Some(0) || !job.call.privileged() {
            self.file_calls.jobs.push_back(job);
            return self.next_file_call();
        }
        match self.ask_polkit(raw) {
            Some(question) => {
                self.file_calls.asking.insert(question, job);
            }
            None => {
                let refusal = job
                    .call
                    .refuse(Error::AccessDenied.name(), "Permission denied");
                self.file_reply(job.to, refusal);
            }
        }
    }

    pub(super) fn polkit_says(&mut self, question: u32, refusal: Option<(String, String)>) {
        let Some(job) = self.file_calls.asking.remove(&question) else {
            return;
        };
        if let Some((name, text)) = refusal {
            let client = job.to.client;
            let refusal = job.call.refuse(&name, &text);
            self.file_reply(job.to, refusal);
            return self.serve_held(client);
        }
        self.file_calls.jobs.push_back(job);
        self.next_file_call();
    }

    fn next_file_call(&mut self) {
        while !self.file_calls.running {
            let Some(job) = self.file_calls.jobs.front() else {
                return;
            };
            let started = start(&job.call, &mut self.manager)
                .and_then(|report| self.add(Source::FileCall(Box::new(report))));
            match started {
                Ok(_) => self.file_calls.running = true,
                Err(error) => self.end_file_call(None, &format!("Cannot start a child: {error}")),
            }
        }
    }

    pub(super) fn file_call_done(&mut self, report: Report) {
        self.file_calls.running = false;
        let result = report.finish();
        if matches!(result, Some((true, _))) {
            self.handle(Event::UnitFilesChanged);
        }
        self.end_file_call(
            result.map(|(_, reply)| reply),
            "The child for the call died.",
        );
        self.next_file_call();
    }

    /// Answers the first call, with an error if it has no reply.
    fn end_file_call(&mut self, reply: Option<Message>, problem: &str) {
        let Some(job) = self.file_calls.jobs.pop_front() else {
            return;
        };
        let reply = reply.unwrap_or_else(|| job.call.refuse(Error::Failed.name(), problem));
        let client = job.to.client;
        self.file_reply(job.to, reply);
        self.serve_held(client);
    }

    fn file_reply(&mut self, to: Return, reply: Message) {
        if to.wanted {
            self.send_reply(to.token, to.destination, reply);
        }
    }

    /// Serves what a client sent after a call that has its answer.
    fn serve_held(&mut self, client: u64) {
        while !self.file_calls.waits(client) {
            let held = &mut self.file_calls.held;
            let Some(place) = held.iter().position(|held| held.client == client) else {
                return;
            };
            if let Some(held) = held.remove(place) {
                self.bus_call(held);
                self.catch_up();
            }
        }
    }
}

/// The machine's filesystem.
struct System;

fn errno(error: io::Error) -> Errno {
    let number = error.raw_os_error().and_then(|n| u16::try_from(n).ok());
    number.and_then(Errno::from_raw).unwrap_or(Errno::EIO)
}

fn stat(data: &Metadata) -> Stat {
    let kind = data.file_type();
    if kind.is_symlink() {
        Stat::Link
    } else if kind.is_dir() {
        Stat::Directory
    } else if kind.is_char_device() || kind.is_block_device() || kind.is_file() && data.len() == 0 {
        Stat::Empty
    } else if kind.is_file() {
        Stat::File
    } else {
        Stat::Other
    }
}

impl Disk for System {
    fn stat(&self, path: &str) -> Result<Stat, Errno> {
        fs::symlink_metadata(path).map(|d| stat(&d)).map_err(errno)
    }

    fn read(&self, path: &str) -> Result<String, Errno> {
        let bytes = fs::read(path).map_err(errno)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn list(&self, path: &str) -> Result<Vec<(String, Stat)>, Errno> {
        let mut names = Vec::new();
        for entry in fs::read_dir(path).map_err(errno)? {
            let entry = entry.map_err(errno)?;
            // No unit has a name that is not text, and one that went
            // meanwhile is not there.
            if let (Ok(name), Ok(data)) = (entry.file_name().into_string(), entry.metadata()) {
                names.push((name, stat(&data)));
            }
        }
        Ok(names)
    }

    fn link(&self, path: &str) -> Result<String, Errno> {
        let target = fs::read_link(path).map_err(errno)?;
        target
            .into_os_string()
            .into_string()
            .map_err(|_| Errno::EINVAL)
    }

    fn make_directory(&self, path: &str) -> Result<(), Errno> {
        DirBuilder::new().mode(0o755).create(path).map_err(errno)
    }

    fn make_link(&self, target: &str, path: &str) -> Result<(), Errno> {
        symlink(target, path).map_err(errno)
    }

    fn replace_link(&self, target: &str, path: &str) -> Result<(), Errno> {
        let (parent, name) = path.rsplit_once('/').ok_or(Errno::EINVAL)?;
        let temporary = format!("{parent}/.#{name}.{}", std::process::id());
        symlink(target, &temporary).map_err(errno)?;
        fs::rename(&temporary, path).map_err(|error| {
            let _ = fs::remove_file(&temporary);
            errno(error)
        })
    }

    fn remove(&self, path: &str) -> Result<(), Errno> {
        fs::remove_file(path).map_err(errno)
    }

    fn remove_directory(&self, path: &str) -> Result<(), Errno> {
        fs::remove_dir(path).map_err(errno)
    }
}
