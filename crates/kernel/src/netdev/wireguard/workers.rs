//! The threads that seal, open and shake hands, for every interface of the
//! machine: as many of each kind as there are CPUs. They start with the first
//! interface.
//!
//! None of it happens in an interrupt. What comes there is put into a queue,
//! which takes no more than so much. Between two packets a worker lets others
//! run whose turn it is.

use alloc::{collections::VecDeque, sync::Arc};
use core::time::Duration;

use net::Instant;
use spin::Once;
use wireguard::limit::{Limiter, Load, WAITING};

use super::{
    crypt::{self, Opened, Sealed, ToOpen, ToSeal},
    handshake::{self, Message},
    line::Slot,
    peer::Peer,
    Wireguard,
};
use crate::{
    inet, log,
    netdev::Count,
    percpu,
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
    time,
};

/// How often the sources of handshakes are gone through, and how many in one
/// go, which takes some tens of microseconds.
const SWEEP: Duration = Duration::from_secs(1);
const SWEPT: usize = 1024;

/// What a worker does with a packet.
pub enum Work {
    Seal(Arc<Peer>, Arc<Slot<ToSeal, Sealed>>),
    Open(Arc<Peer>, Arc<Slot<ToOpen, Opened>>),
    /// Goes on with a line in the place of who had it for long.
    DrainSealed(Arc<Peer>),
    DrainOpened(Arc<Peer>),
}

impl Work {
    fn run(self) {
        match self {
            Work::Seal(peer, slot) => {
                if let Some(work) = slot.take() {
                    let messages = work.messages();
                    let sealed = crypt::seal(work);
                    if sealed.is_none() {
                        peer.count(Count::SendError, messages);
                    }
                    slot.finish(sealed);
                    peer.drain_sealed(false);
                }
            }
            Work::Open(peer, slot) => {
                if let Some(work) = slot.take() {
                    slot.finish(crypt::open(work));
                    peer.drain_opened(false);
                }
            }
            Work::DrainSealed(peer) => peer.drain_sealed(true),
            Work::DrainOpened(peer) => peer.drain_opened(true),
        }
    }
}

/// What takes a thread besides packets, as it may sleep or takes long.
pub enum Job {
    Initiate(Arc<Peer>),
    Wipe(Arc<Peer>),
    /// The interface came up or went down.
    Follow(Arc<Wireguard>),
    /// The interface is gone.
    End(Arc<Wireguard>),
}

impl Job {
    fn run(self) {
        match self {
            Job::Initiate(peer) => handshake::initiate(&peer),
            Job::Wipe(peer) => peer.wipe(),
            Job::Follow(device) => device.follow_state(),
            Job::End(device) => device.finish(),
        }
    }
}

struct Crypt {
    waiting: IrqSpinLock<VecDeque<Work>>,
    come: WaitQueue,
}

static CRYPT: Crypt = Crypt {
    waiting: IrqSpinLock::new(VecDeque::new()),
    come: WaitQueue::new(),
};

/// Has `work` done. The lines say how much there may be.
pub fn crypt(work: Work) {
    CRYPT.waiting.lock().push_back(work);
    CRYPT.come.wake_one();
}

struct Asked {
    /// What this machine wants, which goes first.
    jobs: VecDeque<Job>,
    messages: VecDeque<Message>,
    load: Load,
}

struct Shake {
    asked: IrqSpinLock<Asked>,
    come: WaitQueue,
    sources: Mutex<Sources>,
}

/// The sources of handshakes, while there are too many.
struct Sources {
    limiter: Limiter,
    /// When they were gone through to the end.
    swept: Option<time::Instant>,
}

static SHAKE: Shake = Shake {
    asked: IrqSpinLock::new(Asked {
        jobs: VecDeque::new(),
        messages: VecDeque::new(),
        load: Load::new(),
    }),
    come: WaitQueue::new(),
    sources: Mutex::new(Sources {
        limiter: Limiter::new(),
        swept: None,
    }),
};

/// Has `job` done.
pub fn shake(job: Job) {
    SHAKE.asked.lock().jobs.push_back(job);
    SHAKE.come.wake_one();
}

/// Has a message of a handshake looked at, unless there are too many.
pub fn receive(message: Message) -> bool {
    {
        let mut asked = SHAKE.asked.lock();
        if asked.messages.len() >= WAITING {
            return false;
        }
        asked.messages.push_back(message);
    }
    SHAKE.come.wake_one();
    true
}

/// Whether there are so many messages that who sends one has to prove its
/// address.
pub fn is_busy(now: Instant) -> bool {
    let mut asked = SHAKE.asked.lock();
    let waiting = asked.messages.len();
    asked.load.is_high(waiting, now)
}

/// Whether `source` may have one more message looked at.
pub fn allow(source: core::net::IpAddr, now: Instant) -> bool {
    SHAKE.sources.lock().limiter.allow(source, now)
}

/// Forgets the sources that sent nothing for some time, if it is time to.
/// Returns when it is the next time, if there are any.
fn sweep() -> Option<time::Instant> {
    loop {
        let mut sources = SHAKE.sources.lock();
        if sources.limiter.is_empty() {
            return None;
        }
        let now = time::now();
        let due = sources.swept.map(|swept| swept + SWEEP);
        if let Some(due) = due.filter(|due| now < *due) {
            return Some(due);
        }
        if sources.limiter.sweep(inet::now(), SWEPT) {
            sources.swept = Some(now);
        }
        drop(sources);
        sched::reschedule_if_needed();
    }
}

fn run_shake() -> ! {
    enum Next {
        Job(Job),
        Message(Message),
    }
    loop {
        let next = SHAKE.come.wait_until_deadline(sweep(), || {
            let mut asked = SHAKE.asked.lock();
            let job = asked.jobs.pop_front().map(Next::Job);
            job.or_else(|| asked.messages.pop_front().map(Next::Message))
        });
        match next {
            Some(Next::Job(job)) => job.run(),
            Some(Next::Message(message)) => message.run(),
            None => {}
        }
        sched::reschedule_if_needed();
    }
}

fn run_crypt() -> ! {
    loop {
        let next = || CRYPT.waiting.lock().pop_front();
        CRYPT.come.wait_until(next).run();
        sched::reschedule_if_needed();
    }
}

/// Starts the threads, the first time.
pub fn start() {
    static STARTED: Once<()> = Once::new();
    STARTED.call_once(|| {
        for _ in percpu::online().iter() {
            let started = sched::spawn("wg-crypt", || run_crypt())
                .and_then(|_| sched::spawn_large("wg-kex", || run_shake()));
            if let Err(error) = started {
                log!(Error, "Epitaph cannot start a WireGuard thread: {error:?}");
            }
        }
    });
}
