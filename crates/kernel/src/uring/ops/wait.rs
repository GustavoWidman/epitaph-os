//! Waiting for what is no file: futexes and children. And for `epoll`, which
//! is one, but hands out what it found.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::pin::Pin;

use abi::{uring::*, Errno};
use vfs::{PollEvents, PollHead, WatchPlace, Watcher};

use super::{plain, Action, Context, Flow, How, Operation, Outcome};
use crate::{
    epoll::Epoll,
    futex::{self, Ticket},
    process::{current, Process},
    syscall::{event, process::Waitid},
    uaccess,
    uring::Result,
};

/// The only size of a futex.
const FUTEX2_SIZE_U32: u32 = 2;
const FUTEX2_PRIVATE: u32 = 128;
/// `FUTEX_WAITV_MAX`
const MOST: u32 = 128;

pub(super) fn read(op: Op, sqe: &Sqe) -> Result<Action> {
    match op {
        Op::EPOLL_WAIT => Ok(Action::Other(Box::new(EpollWait {
            address: sqe.addr,
            most: match sqe.len as i32 {
                1.. => sqe.len as usize,
                _ => return Err(Errno::EINVAL),
            },
        }))),
        Op::WAITID => Ok(Action::Other(Box::new(Wait {
            child: Waitid::new(sqe.len, sqe.fd, sqe.file_index)?,
            info: sqe.off,
            of: None,
            place: Box::pin(WatchPlace::new()),
        }))),
        Op::FUTEX_WAKE => {
            let word = Word::read(sqe)?;
            let most = sqe.off as i32;
            plain(How::Here, move |_| {
                futex::wake(word.key()?, most.max(0) as u32, word.bits)
            })
        }
        Op::FUTEX_WAIT => {
            let mut word = Word::read(sqe)?;
            word.expected = u32::try_from(sqe.off).map_err(|_| Errno::EINVAL)?;
            Ok(Futex::action(Vec::from([word])))
        }
        _ => {
            if sqe.fd != 0 || sqe.len == 0 || sqe.len > MOST {
                return Err(Errno::EINVAL);
            }
            let words = (0..u64::from(sqe.len))
                .map(|at| Word::read_one(sqe.addr.wrapping_add(at * 24)))
                .collect::<Result<Vec<Word>>>()?;
            Ok(Futex::action(words))
        }
    }
}

struct EpollWait {
    address: u64,
    most: usize,
}

impl Operation for EpollWait {
    fn run(&mut self, context: &Context) -> Flow {
        let Some(epoll) = context.file().ops_as::<Epoll>() else {
            return Flow::Done(Outcome::error(Errno::EINVAL));
        };
        match event::collect(&epoll, context.ring.abi, self.address, self.most) {
            Ok(0) => Flow::Ready(PollEvents::IN),
            result => Flow::Done(result.into()),
        }
    }
}

struct Wait {
    child: Waitid,
    info: u64,
    /// The process whose children the request hears of.
    of: Option<Arc<Process>>,
    /// Among those that hear of them.
    place: Pin<Box<WatchPlace>>,
}

impl Operation for Wait {
    fn run(&mut self, _context: &Context) -> Flow {
        match self.child.look(self.info) {
            Ok(false) => Flow::Enlist,
            result => Flow::Done(result.map(|_| 0).into()),
        }
    }

    fn enlist(&mut self, watcher: Arc<dyn Watcher>) -> Option<Outcome> {
        if self.of.is_some() {
            return None;
        }
        let process = current().process().clone();
        process
            .child_head()
            .watch(self.place.as_ref(), watcher, PollEvents::IN);
        self.of = Some(process);
        // What came before the watch called nobody.
        match self.child.look(self.info) {
            Ok(false) => None,
            result => Some(result.map(|_| 0).into()),
        }
    }

    fn call_off(&mut self) -> Option<Outcome> {
        if let Some(process) = self.of.take() {
            process.child_head().unwatch(self.place.as_ref());
        }
        None
    }
}

/// A word that a futex operation is about.
struct Word {
    address: u64,
    expected: u32,
    bits: u32,
    is_private: bool,
}

impl Word {
    fn new(address: u64, bits: u64, flags: u32) -> Result<Word> {
        let bits = u32::try_from(bits).map_err(|_| Errno::EINVAL)?;
        if flags & !FUTEX2_PRIVATE != FUTEX2_SIZE_U32 || bits == 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Word {
            address,
            expected: 0,
            bits,
            is_private: flags & FUTEX2_PRIVATE != 0,
        })
    }

    fn read(sqe: &Sqe) -> Result<Word> {
        Word::new(sqe.addr, sqe.addr3, sqe.fd as u32)
    }

    /// The `struct futex_waitv` at `address`.
    fn read_one(address: u64) -> Result<Word> {
        let [expected, word, flags]: [u64; 3] = uaccess::read(address)?;
        let expected = u32::try_from(expected).map_err(|_| Errno::EINVAL)?;
        // What the flags leave of their word is reserved.
        let flags = u32::try_from(flags).map_err(|_| Errno::EINVAL)?;
        Ok(Word {
            expected,
            ..Word::new(word, futex::MATCH_ANY.into(), flags)?
        })
    }

    fn key(&self) -> Result<futex::Key> {
        futex::key(self.address, self.is_private)
    }
}

/// `FUTEX_WAIT` and `FUTEX_WAITV`.
struct Futex {
    words: Vec<Word>,
    /// What is in the queue of each word, once it waits.
    tickets: Vec<Arc<Ticket>>,
}

impl Futex {
    fn action(words: Vec<Word>) -> Action {
        let tickets = Vec::new();
        Action::Other(Box::new(Futex { words, tickets }))
    }

    /// The first word that was woken.
    fn woken(&self) -> Option<Outcome> {
        let at = self.tickets.iter().position(|ticket| !ticket.is_queued())?;
        Some(Outcome::ok(at as u64))
    }

    fn wait(&mut self, watcher: &Arc<dyn Watcher>) -> Result<()> {
        for word in &self.words {
            let key = word.key()?;
            let ticket =
                futex::enlist(word.address, key, word.expected, word.bits, watcher.clone())?;
            self.tickets.push(ticket);
        }
        Ok(())
    }
}

impl Operation for Futex {
    fn run(&mut self, _context: &Context) -> Flow {
        match self.woken() {
            Some(outcome) => Flow::Done(outcome),
            None => Flow::Enlist,
        }
    }

    fn enlist(&mut self, watcher: Arc<dyn Watcher>) -> Option<Outcome> {
        if !self.tickets.is_empty() {
            return self.woken();
        }
        let error = self.wait(&watcher).err()?;
        Some(self.call_off().unwrap_or(Outcome::error(error)))
    }

    fn call_off(&mut self) -> Option<Outcome> {
        let mut woken = None;
        for (at, ticket) in self.tickets.drain(..).enumerate() {
            if !futex::dequeue(&ticket) {
                woken.get_or_insert(Outcome::ok(at as u64));
            }
        }
        woken
    }
}
