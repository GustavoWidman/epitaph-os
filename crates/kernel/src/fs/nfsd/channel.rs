//! What the server asks a program, and what that says: a cache, and the file
//! `channel` over which both go. The program is `rpc.mountd`.

use alloc::{sync::Arc, vec::Vec};
use core::{
    hash::Hash,
    sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use nfsd::{
    address::Place,
    cache::{Cache, Found, Now},
    export::Told,
    line::{Line, MOST},
    Outcome, Status,
};
use vfs::{FileOps, OpenFile, PollEvents, PollHead, Result};

use super::patience::Patience;
use crate::{
    fs::{
        served::WRITABLE,
        text::Reading,
        written::{Left, Written},
    },
    kexec::memory::make_room,
    namespace::Net,
    poll::Head,
    random,
    sched::WaitQueue,
    sync::Mutex,
    time,
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
/// How long somebody still counts as there who had the channel open. It may
/// be about to open it again.
const ABSENCE: u64 = Duration::from_secs(30).as_nanos() as u64;

/// A kind of question.
pub trait Topic: 'static {
    /// Its directory in `/proc/net/rpc`.
    const NAME: &'static str;
    /// The first line of `content`.
    const HEAD: &'static str;
    type Key: Clone + Eq + Hash + Send;
    type Value: Clone + Send;

    /// The line with the question.
    fn ask(key: &Self::Key) -> Outcome<Vec<u8>>;

    /// Reads a line with an answer from the calling program.
    fn told(line: &[u8]) -> Result<Told<Self::Key, Self::Value>>;

    /// Whose the entry is that the program made without a question.
    fn place(key: &Self::Key) -> Place;

    /// Writes a line of `content`.
    fn show(key: &Self::Key, value: Option<&Self::Value>, line: &mut Line);
}

pub struct Channel<T: Topic> {
    cache: Mutex<Cache<T::Key, T::Value>>,
    /// How often the program has said something. Requests wait for a change.
    told: AtomicU64,
    waits: WaitQueue,
    /// Of the file `channel`.
    head: Arc<Head>,
    /// How many have it open to answer.
    listeners: AtomicUsize,
    /// When the last of them went, in nanoseconds. 0 if there never was one.
    left: AtomicU64,
    /// When everything was forgotten last, in seconds since 1970.
    flushed: AtomicI64,
}

fn now() -> u64 {
    time::now().as_nanos()
}

/// The error of a line that says nothing of use.
pub fn errno(status: Status) -> Errno {
    match status {
        Status::DELAY => Errno::ENOMEM,
        _ => Errno::EINVAL,
    }
}

impl<T: Topic> Channel<T> {
    pub fn new() -> Channel<T> {
        let mut secret = [[0; 8]; 2];
        secret.iter_mut().for_each(|part| random::fill(part));
        Channel {
            cache: Mutex::new(Cache::new(secret.map(u64::from_ne_bytes))),
            told: AtomicU64::new(0),
            waits: WaitQueue::new(),
            head: Arc::new(Head::new()),
            listeners: AtomicUsize::new(0),
            left: AtomicU64::new(0),
            flushed: AtomicI64::new(0),
        }
    }

    /// See [`Files::had_listener`].
    fn had_listener(&self) -> bool {
        self.listeners.load(Ordering::Acquire) > 0 || self.left.load(Ordering::Acquire) != 0
    }

    /// Whether anybody may answer.
    fn has_listener(&self) -> bool {
        if self.listeners.load(Ordering::Acquire) > 0 {
            return true;
        }
        let left = self.left.load(Ordering::Acquire);
        left != 0 && now().saturating_sub(left) < ABSENCE
    }

    /// Looks something up for a client at `from`, and asks the program if it is
    /// not known. The client is told to come again if there is no answer before
    /// the end of its `patience`, and finds it then. `None` if there is no such
    /// thing, or nobody who could be asked.
    pub fn look_up(
        &self,
        key: &T::Key,
        from: Place,
        patience: &Patience,
    ) -> Outcome<Option<T::Value>> {
        if !self.had_listener() {
            return Ok(None);
        }
        loop {
            let told = self.told.load(Ordering::Acquire);
            match self.find(key, from) {
                Found::Is(value) => return Ok(Some(value)),
                Found::Nothing => return Ok(None),
                Found::Asked if !self.has_listener() => return Ok(None),
                Found::Asked => {}
            }
            let _seat = patience.sit()?;
            let is_news = || self.told.load(Ordering::Acquire) != told;
            if !patience.wait(&self.waits, is_news) {
                return Err(Status::DELAY);
            }
        }
    }

    fn find(&self, key: &T::Key, from: Place) -> Found<T::Value> {
        let (found, is_asked) = {
            let mut cache = self.cache.lock();
            let before = cache.asked();
            let found = cache.look_up(now(), key.clone(), from);
            (found, cache.asked() != before)
        };
        if is_asked {
            self.head.notify(READABLE);
        }
        found
    }

    /// Those who wait look again.
    fn tell_news(&self) {
        self.told.fetch_add(1, Ordering::AcqRel);
        self.waits.wake_all();
    }

    /// Calls `each` with everything that there is.
    pub fn for_each(&self, mut each: impl FnMut(&T::Key, &T::Value)) {
        let cache = self.cache.lock();
        let known = cache.iter(now());
        known
            .filter_map(|(key, value, _)| Some((key, value?)))
            .for_each(|(key, value)| each(key, value));
    }

    /// Forgets everything that the program said.
    pub fn flush(&self) {
        self.cache.lock().flush();
        let now = time::timestamp().as_secs() as i64;
        self.flushed.store(now, Ordering::Release);
        self.tell_news();
    }
}

/// A channel, whatever it is about.
pub trait Files: Send + Sync {
    fn name(&self) -> &'static str;
    /// Opens the file `channel`, which is that of `net`. The first read gets the
    /// `rest` of a question.
    fn open(self: Arc<Self>, net: Net, rest: Vec<u8>) -> Arc<dyn FileOps>;
    fn forget(&self);
    /// See [`Channel::flushed`].
    fn flushed(&self) -> i64;
    /// Whether anybody ever could answer. `rpc.mountd` leaves out what it is not
    /// to answer, and then nothing is to be found.
    fn had_listener(&self) -> bool;
    /// Somebody could under the last kernel, and may yet open it here. All that
    /// was said there is forgotten.
    fn has_answered(&self);
    /// Has those look up who wait, whether they have reason to go on.
    fn wake_waiting(&self);
    /// Whether the program has yet to answer something.
    fn is_asked(&self) -> bool;
    /// All that is known, for the file `content`.
    fn content(&self) -> Result<Vec<u8>>;
}

impl<T: Topic> Files for Channel<T> {
    fn name(&self) -> &'static str {
        T::NAME
    }

    fn open(self: Arc<Self>, net: Net, rest: Vec<u8>) -> Arc<dyn FileOps> {
        Arc::new(Opening {
            channel: self,
            net,
            rest: Mutex::new(rest),
            listens: AtomicBool::new(false),
            has_read: AtomicBool::new(false),
        })
    }

    fn forget(&self) {
        self.flush();
    }

    fn flushed(&self) -> i64 {
        self.flushed.load(Ordering::Acquire)
    }

    fn had_listener(&self) -> bool {
        Channel::had_listener(self)
    }

    fn has_answered(&self) {
        self.left.store(now(), Ordering::Release);
        Channel::flush(self);
    }

    fn wake_waiting(&self) {
        self.waits.wake_all();
    }

    fn is_asked(&self) -> bool {
        self.has_listener() && self.cache.lock().is_asked()
    }

    fn content(&self) -> Result<Vec<u8>> {
        let mut all = Vec::new();
        let mut add = |line: &[u8]| {
            all.try_reserve(line.len()).map_err(|_| Errno::ENOMEM)?;
            all.extend_from_slice(line);
            Ok(())
        };
        add(T::HEAD.as_bytes())?;
        let cache = self.cache.lock();
        for (key, value, _) in cache.iter(now()) {
            let mut line = Line::new();
            if value.is_none() {
                line.plain("#");
            }
            T::show(key, value, &mut line);
            add(&line.finish().map_err(errno)?)?;
        }
        Ok(all)
    }
}

/// One opening of the file `channel`.
struct Opening<T: Topic> {
    channel: Arc<Channel<T>>,
    /// Not held, as that of an open setting of the network.
    net: Net,
    /// What the last read left of a question.
    rest: Mutex<Vec<u8>>,
    /// It is open for writing, and so counts among those who answer.
    listens: AtomicBool,
    /// It has got a question.
    has_read: AtomicBool,
}

impl<T: Topic> Opening<T> {
    fn listen(&self, file: &OpenFile) {
        let may_answer = file.access().is_some_and(|access| access.writable());
        if may_answer && !self.listens.swap(true, Ordering::AcqRel) {
            self.channel.listeners.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn next_question(&self) -> Result<Vec<u8>> {
        let mut cache = self.channel.cache.lock();
        let Some(question) = cache.next_question().map(T::ask) else {
            return Ok(Vec::new());
        };
        if question.is_err() {
            cache.ask_again();
        }
        drop(cache);
        self.has_read.store(true, Ordering::Release);
        question.map_err(errno)
    }

    fn answer(&self, line: &[u8]) -> Result<()> {
        if line.is_empty() || line.len() > MOST {
            return Err(Errno::EINVAL);
        }
        let Told { key, until, value } = T::told(line)?;
        let now = Now {
            wall: time::seconds(),
            steady: now(),
        };
        // Whether something can be exported is tried with an answer that has
        // never held.
        if until <= now.wall {
            return Ok(());
        }
        let place = T::place(&key);
        let told = (self.channel.cache.lock()).tell(now, key, place, until, value);
        told.map_err(errno)?;
        self.channel.tell_news();
        Ok(())
    }
}

/// What `file` is an opening of, if it is the `channel` of this topic.
pub fn written<T: Topic>(file: &OpenFile) -> Option<Arc<dyn Written>> {
    file.ops_as::<Opening<T>>().map(|it| it as _)
}

/// The next kernel asks everything anew. An answer to what this one asked is as
/// good there as one that nobody asked for.
impl<T: Topic> Written for Opening<T> {
    fn why_not_left(&self) -> Option<&'static str> {
        why_not_left(&self.net)
    }

    fn leave(&self) -> Result<Left> {
        let mut unread = Vec::new();
        let rest = self.rest.lock();
        make_room(&mut unread, rest.len())?;
        unread.extend_from_slice(&rest);
        Ok(Left {
            reading: Reading {
                unread,
                ..Reading::default()
            },
            net: self.net.try_hold(),
            ..Left::default()
        })
    }

    /// Nobody is told that there is nothing to be found while the program has
    /// yet to run.
    fn is_open_again(&self, file: &OpenFile) {
        self.listen(file);
    }
}

/// Why the next kernel cannot go on with an opening of a file of `net`.
pub fn why_not_left(net: &Net) -> Option<&'static str> {
    let is_gone = net.try_hold().is_none();
    is_gone.then_some("of a network namespace that is gone")
}

impl<T: Topic> FileOps for Opening<T> {
    /// One question for each read, or the rest of the last one. Nothing if
    /// there is none.
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.listen(file);
        if buf.is_empty() {
            return Ok(0);
        }
        let mut rest = self.rest.lock();
        if rest.is_empty() {
            *rest = self.next_question()?;
        }
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        rest.drain(..len);
        Ok(len)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.listen(file);
        self.answer(buf).map(|()| buf.len())
    }

    fn poll(&self, file: &OpenFile) -> PollEvents {
        self.listen(file);
        let has_question = !self.rest.lock().is_empty() || self.channel.cache.lock().has_question();
        match has_question {
            true => READABLE | WRITABLE,
            false => WRITABLE,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.channel.head.clone())
    }

    /// What this one was asked and has not answered is for another one.
    fn release(&self, _file: &OpenFile) {
        let channel = &self.channel;
        if self.has_read.load(Ordering::Acquire) {
            channel.cache.lock().ask_again();
            channel.head.notify(READABLE);
        }
        if self.listens.load(Ordering::Acquire) {
            channel.left.store(now(), Ordering::Release);
            channel.listeners.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
