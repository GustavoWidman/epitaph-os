//! The list of clients that may have something back after the server
//! restarted.
//!
//! It has to outlive the machine, so a program keeps it, `nfsdcld`. The server
//! asks that over the file `nfsd/cld` of rpc_pipefs, which is there for as long
//! as the server runs. If nobody opens it when the server starts there is no
//! list, and nobody has anything back.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    mem,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use ::nfsd::{
    cld::{self, Answer, Command},
    serve::List,
    Outcome, Status,
};
use abi::{Errno, WatchMask};
use handover::parts::NfsClientList;
use spin::Once;
use vfs::{
    notify::{self, Happened},
    FileOps, Inode, OpenFile, PollEvents, PollHead, Result,
};

use super::{
    channel::why_not_left,
    nodes::{Directory, Entry, Id, Special},
    patience::Patience,
};
use crate::{
    fs::{
        served::WRITABLE,
        text::Reading,
        written::{Left, Written},
    },
    log,
    namespace::Net,
    poll::Head,
    sched::WaitQueue,
    sync::Mutex,
    time::{self, Instant},
};

const NAME: &str = "cld";
/// The number of the directory, below those of the files that it had.
const DIRECTORY: u64 = 3;
const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
/// How long the program has to open the file once that is there.
const START: Duration = Duration::from_secs(1);
/// How long it may say nothing before nobody waits for it any more. What it is
/// asked meanwhile is kept for it.
const SILENCE: Duration = Duration::from_secs(10);
/// How much that may be.
const QUESTIONS: usize = 1024;

struct Question {
    number: u32,
    message: Vec<u8>,
    /// How much of that the program has read.
    read: usize,
    answer: Option<Result<u8>>,
}

impl Question {
    /// What it is, and the name that it is about.
    fn parts(&self) -> (u8, &[u8]) {
        let command = self.message.get(1).copied().unwrap_or_default();
        (command, self.message.get(8..).unwrap_or_default())
    }
}

/// What is said between the server and the program.
struct Talk {
    /// The form of the messages.
    version: u8,
    /// The number of the last question.
    number: u32,
    /// That of the last one of another kernel, whose answers may still come.
    /// Nobody waits for them.
    before: Option<u32>,
    /// Those without an answer, and those whose answer nobody has seen yet.
    questions: Vec<Question>,
    /// The clients that it told of.
    names: Vec<Vec<u8>>,
    /// How many have the file open.
    openings: usize,
    /// When it said something, or was asked something after it had answered
    /// all.
    heard: Instant,
    /// Something went wrong since the last thing that did not, and the log says
    /// so.
    has_failed: bool,
    /// The program rests, and nobody waits for it.
    rests: bool,
    is_over: bool,
}

impl Talk {
    fn is_awaited(&self) -> bool {
        self.questions.iter().any(|one| one.answer.is_none())
    }

    fn is_silent(&self) -> bool {
        self.is_awaited() && time::now() >= self.heard + SILENCE
    }

    /// Asks something, or finds the question that is the same and has not been
    /// overtaken by another one about this name. Returns its number.
    fn ask(&mut self, command: &Command<'_>) -> Result<u32> {
        let number = self.number.wrapping_add(1);
        let message = cld::question(self.version, number, command).ok_or(Errno::ENOMEM)?;
        let new = Question {
            number,
            message,
            read: 0,
            answer: None,
        };
        let (what, name) = new.parts();
        let mut last = self.questions.iter().rev();
        let last = last.find(|one| one.parts().1 == name);
        if let Some(last) = last.filter(|last| last.parts().0 == what) {
            return Ok(last.number);
        }
        // Nobody asked again after these.
        self.questions
            .retain(|one| one.answer.is_none() || one.parts().1 != name);
        if self.questions.len() >= QUESTIONS {
            self.questions.retain(|one| one.answer.is_none());
        }
        if self.questions.len() >= QUESTIONS {
            return Err(Errno::ENOBUFS);
        }
        self.questions.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        if !self.is_awaited() {
            self.heard = time::now();
        }
        self.questions.push(new);
        self.number = number;
        Ok(number)
    }

    fn take_answer(&mut self, number: u32) -> Option<Result<u8>> {
        let place = self.questions.iter().position(|one| one.number == number);
        let Some(place) = place else {
            // Somebody who asked the same has seen it.
            return Some(Ok(0));
        };
        let answer = self.questions[place].answer;
        if answer.is_some() {
            self.questions.remove(place);
        }
        answer
    }

    /// The next message for the program, or the rest of one.
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let mut unread = self.questions.iter_mut();
        let next = unread.find(|one| one.answer.is_none() && one.read < one.message.len());
        let Some(next) = next else {
            return 0;
        };
        let rest = &next.message[next.read..];
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        next.read += len;
        len
    }

    fn has_unread(&self) -> bool {
        let mut all = self.questions.iter();
        all.any(|one| one.answer.is_none() && one.read < one.message.len())
    }

    /// The program says something.
    fn hear(&mut self, message: &[u8]) -> Result<()> {
        let (number, said) = cld::answer(self.version, message)?;
        let mut open = self.questions.iter_mut().filter(|one| one.answer.is_none());
        let question = open.find(|one| one.number == number);
        let Some(question) = question else {
            let is_of_before = self.before.is_some_and(|last| {
                // The numbers begin anew after the last one there is.
                last.wrapping_sub(number) < u32::MAX / 2
            });
            return is_of_before.then_some(()).ok_or(Errno::EINVAL);
        };
        match said {
            Answer::Name(name) => {
                let mut copy = Vec::new();
                copy.try_reserve_exact(name.len())
                    .map_err(|_| Errno::ENOMEM)?;
                copy.extend_from_slice(name);
                self.names.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
                self.names.push(copy);
            }
            Answer::Done(value) => question.answer = Some(Ok(value)),
            Answer::Failed(error) => question.answer = Some(Err(error)),
        }
        self.heard = time::now();
        Ok(())
    }
}

pub struct ClientList {
    /// The number of the file, another one for each server.
    ino: u64,
    talk: Mutex<Talk>,
    /// How often something happened that somebody may wait for.
    news: AtomicU64,
    waits: WaitQueue,
    head: Arc<Head>,
}

/// The number of the file of the last server.
static LAST: AtomicU64 = AtomicU64::new(DIRECTORY);

impl ClientList {
    /// The list of a server that is about to start. Whoever looks finds the file
    /// once the namespace has the server.
    pub fn new() -> Arc<ClientList> {
        let ino = LAST.fetch_add(1, Ordering::Relaxed) + 1;
        ClientList::with(ino, 1, 0, None)
    }

    /// The list of a server of another kernel. The program has the file open.
    pub fn go_on(left: &NfsClientList) -> Arc<ClientList> {
        let NfsClientList {
            inode,
            version,
            number,
        } = *left;
        LAST.fetch_max(inode, Ordering::Relaxed);
        ClientList::with(inode, version, number, Some(number))
    }

    /// What the next kernel has to know of it, unless there is none any more. It
    /// asks anew what has no answer.
    pub fn leave(&self) -> Option<NfsClientList> {
        let talk = self.talk.lock();
        (!talk.is_over).then_some(NfsClientList {
            inode: self.ino,
            version: talk.version,
            number: talk.number,
        })
    }

    fn with(ino: u64, version: u8, number: u32, before: Option<u32>) -> Arc<ClientList> {
        Arc::new(ClientList {
            ino,
            talk: Mutex::new(Talk {
                version,
                number,
                before,
                questions: Vec::new(),
                names: Vec::new(),
                openings: 0,
                heard: time::now(),
                has_failed: false,
                rests: false,
                is_over: false,
            }),
            news: AtomicU64::new(0),
            waits: WaitQueue::new(),
            head: Arc::new(Head::new()),
        })
    }

    /// That of a server that is gone.
    pub fn gone() -> Arc<ClientList> {
        let list = ClientList::new();
        list.talk.lock().is_over = true;
        list
    }

    /// Finds the program, and has it say who may have something back. An error
    /// means that there is no list.
    pub fn begin(&self) -> Result<Vec<Vec<u8>>> {
        tell(WatchMask::IN_CREATE);
        let names = self.ask_for_names();
        if names.is_err() {
            self.end();
        }
        names
    }

    fn ask_for_names(&self) -> Result<Vec<Vec<u8>>> {
        let start = time::now() + START;
        self.wait_for(start, |talk| (talk.openings > 0).then_some(()))
            .ok_or(Errno::ETIMEDOUT)?;
        match self.ask(&Command::Version, None) {
            Ok(newest) => self.talk.lock().version = cld::version(newest),
            Err(error @ Errno::ETIMEDOUT) => return Err(error),
            // It knows only the first form.
            Err(_) => {}
        }
        self.ask(&Command::BeginGrace, None)?;
        Ok(mem::take(&mut self.talk.lock().names))
    }

    /// The server is gone, and the file with it.
    pub fn end(&self) {
        if mem::replace(&mut self.talk.lock().is_over, true) {
            return;
        }
        self.tell_news();
        tell(WatchMask::IN_DELETE);
    }

    fn is_over(&self) -> bool {
        self.talk.lock().is_over
    }

    fn tell_news(&self) {
        self.news.fetch_add(1, Ordering::AcqRel);
        self.waits.wake_all();
    }

    /// Whether the program has yet to answer something.
    pub fn is_asked(&self) -> bool {
        let talk = self.talk.lock();
        !talk.is_over && talk.is_awaited()
    }

    /// Says whether the program rests. Whoever waits for it comes back then, and
    /// has to ask again.
    pub fn set_rests(&self, rests: bool) {
        self.talk.lock().rests = rests;
        self.tell_news();
    }

    /// Waits for `find` to find something, or up to `until`.
    fn wait_for<T>(&self, until: Instant, find: impl Fn(&mut Talk) -> Option<T>) -> Option<T> {
        loop {
            let news = self.news.load(Ordering::Acquire);
            if let Some(found) = find(&mut self.talk.lock()) {
                return Some(found);
            }
            let is_new = || (self.news.load(Ordering::Acquire) != news).then_some(());
            self.waits.wait_until_deadline(Some(until), is_new)?;
        }
    }

    /// Asks the program, and waits for the answer: up to `until`, after which
    /// the same question finds it, or as long as the program is not silent.
    fn ask(&self, command: &Command<'_>, until: Option<Instant>) -> Result<u8> {
        let number = self.talk.lock().ask(command)?;
        self.head.notify(READABLE);
        loop {
            let silent = self.talk.lock().heard + SILENCE;
            let until = until.map_or(silent, |until| until.min(silent));
            let answer = self.wait_for(until, |talk| match talk.take_answer(number) {
                None if talk.is_over => Some(Err(Errno::EPIPE)),
                None if talk.rests => Some(Err(Errno::EINTR)),
                None if talk.is_silent() => Some(Err(Errno::ETIMEDOUT)),
                answer => answer,
            });
            match answer {
                Some(answer) => return answer,
                None if self.talk.lock().is_silent() => return Err(Errno::ETIMEDOUT),
                // It said something else meanwhile.
                None if until == silent => {}
                None => return Err(Errno::EAGAIN),
            }
        }
    }

    /// Whether something was written. If not the server goes on all the same,
    /// and the log says so once.
    fn check(&self, written: Result<u8>) {
        let has_failed = written.is_err();
        let had_failed = mem::replace(&mut self.talk.lock().has_failed, has_failed);
        match written {
            Err(error) if !had_failed => log!(
                Warning,
                "nfsd: the list of clients cannot be written ({error:?})"
            ),
            _ => {}
        }
    }

    /// Puts a client on the list. It has to ask again if that takes too long.
    pub fn remember(&self, name: &[u8], patience: &Patience) -> Outcome<()> {
        if self.is_over() {
            return Ok(());
        }
        let seat = patience.sit();
        let until = match &seat {
            Ok(_) => patience.until,
            Err(_) => time::now(),
        };
        match self.ask(&Command::Create(name), Some(until)) {
            Err(Errno::EAGAIN | Errno::ENOMEM | Errno::EINTR) => Err(Status::DELAY),
            written => {
                self.check(written);
                Ok(())
            }
        }
    }

    /// Returns whether that is done, or no use.
    fn write(&self, command: &Command<'_>) -> bool {
        if self.is_over() {
            return true;
        }
        match self.ask(command, None) {
            Err(Errno::EINTR) => return false,
            written => self.check(written),
        }
        true
    }
}

impl List for ClientList {
    fn forget(&self, name: &[u8]) -> bool {
        self.write(&Command::Remove(name))
    }

    fn end_grace(&self) -> bool {
        self.write(&Command::EndGrace)
    }
}

/// The directory `nfsd` of rpc_pipefs, which is the same one for all. Everybody
/// finds the file there that is of their own network namespace.
pub fn directory() -> Arc<Directory> {
    static SHARED: Once<Arc<Directory>> = Once::new();
    let new = || Arc::new(Directory::new(id(DIRECTORY), files));
    SHARED.call_once(new).clone()
}

/// All are of the one directory.
fn id(ino: u64) -> Id {
    static PLACE: u8 = 0;
    Id::new(&PLACE, ino)
}

fn files() -> Result<Vec<Entry>> {
    let net = Net::current();
    let server = net.nfsd.get().and_then(|nfsd| nfsd.server());
    let list = server.map(|server| server.list.clone());
    let list = list.filter(|list| !list.is_over());
    let file = list.map(|list| {
        let id = id(list.ino);
        let net = Net::clone(&net);
        let open = Box::new(move || Opening::begin(&list, &net));
        Entry::new(NAME, Special { id, open })
    });
    Ok(file.into_iter().collect())
}

/// The program watches the directory for the file.
fn tell(event: WatchMask) {
    let directory = directory();
    let directory: &dyn Inode = &*directory;
    notify::tell(event, || Happened::in_directory(directory, NAME.as_bytes()));
}

/// One opening of the file.
struct Opening(Arc<ClientList>, Net);

impl Opening {
    fn begin(list: &Arc<ClientList>, net: &Net) -> Arc<dyn FileOps> {
        list.talk.lock().openings += 1;
        list.tell_news();
        Arc::new(Opening(list.clone(), net.clone()))
    }
}

/// What `file` is an opening of, if it is the file of a list.
pub fn written(file: &OpenFile) -> Option<Arc<dyn Written>> {
    file.ops_as::<Opening>().map(|it| it as _)
}

/// An opening of the file of `net` as the last kernel had it. If the server was
/// gone, so is this.
pub fn go_on(net: &Net, is_over: bool) -> Arc<dyn FileOps> {
    let server = net.nfsd.get().and_then(|nfsd| nfsd.server());
    let list = server
        .filter(|_| !is_over)
        .map(|server| server.list.clone());
    Opening::begin(&list.unwrap_or_else(ClientList::gone), net)
}

/// The next kernel asks anew whatever has no answer.
impl Written for Opening {
    fn why_not_left(&self) -> Option<&'static str> {
        why_not_left(&self.1)
    }

    fn leave(&self) -> Result<Left> {
        Ok(Left {
            reading: Reading {
                is_over: self.0.is_over(),
                ..Reading::default()
            },
            net: self.1.try_hold(),
            ..Left::default()
        })
    }
}

impl Drop for Opening {
    /// What it was asked and has not answered is for the next one.
    fn drop(&mut self) {
        let talk = &mut *self.0.talk.lock();
        talk.openings -= 1;
        talk.questions.iter_mut().for_each(|one| one.read = 0);
    }
}

impl FileOps for Opening {
    /// One question for each read. Nothing if there is none.
    fn read(&self, _: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        let talk = &mut *self.0.talk.lock();
        match talk.is_over {
            true => Err(Errno::EPIPE),
            false => Ok(talk.read(buf)),
        }
    }

    fn write(&self, _: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.0.talk.lock().hear(buf)?;
        self.0.tell_news();
        Ok(buf.len())
    }

    /// Says nothing of the end: the program would ask again and again.
    fn poll(&self, _: &OpenFile) -> PollEvents {
        match self.0.talk.lock().has_unread() {
            true => READABLE | WRITABLE,
            false => WRITABLE,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.0.head.clone())
    }
}
