//! Contexts of `io_setup` in the record of the programs that the next kernel
//! goes on with. A ring stays where it is, with the events that nobody has
//! taken. What a disk works on is over before a program rests, so the only
//! requests that go on are those that wait for a file to be ready. The next
//! kernel looks at each of those files anew.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{PollRequest, Requests},
    ByKey, Record, Why,
};
use uring::aio::Events;
use vfs::OpenFile;

use super::{Context, Contexts, Share, State, REQUESTS};
use crate::{
    eventfd::EventFd,
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    mm::user::{arrive, KernelPages},
    poll::Head,
    process::{leave::shared::Shared, work, Mm, Thread},
    sched::Task,
    signalfd::SignalFd,
    sync::IrqSpinLock,
    uring::User,
};

/// Of a context where more than [`Requests::MOST`] wait.
pub const TOO_MANY: &str = "a context of io_setup has too many requests that wait";

/// What waits for a file to be ready.
pub struct Waiting {
    pub file: Arc<OpenFile>,
    /// The address of its `iocb`, and what that has for its event.
    pub block: u64,
    pub data: u64,
    pub events: u32,
    /// Hears of its end.
    pub signal: Option<Arc<EventFd>>,
    /// The thread that submitted it. `None` if that ended under the last kernel.
    pub owner: Option<Arc<Task>>,
}

impl Waiting {
    /// The number of the thread that submitted it, or 0 if that has ended.
    fn thread(&self) -> i32 {
        let owner = self.owner.as_ref().filter(|owner| !work::is_over(owner));
        let thread = owner.and_then(|owner| owner.user());
        thread.map_or(0, Thread::tid)
    }

    /// What the record has no place for in it, besides what its file leads to.
    pub fn why_not(&self) -> Option<&'static str> {
        let has_nobody = self.file.is_ops::<SignalFd>() && self.thread() == 0;
        has_nobody.then_some("waits for the signals of a thread that has ended")
    }

    fn recorded(
        &self,
        files: &Shared<OpenFile>,
        eventfds: &Shared<EventFd>,
    ) -> Result<PollRequest, Errno> {
        if let Some(why) = self.why_not() {
            return Err(refused(&format_args!("a request of io_submit {why}")));
        }
        // Nobody reads one that no file is of.
        let signal = self.signal.as_ref();
        let eventfd = signal.and_then(|signal| eventfds.number_of(signal).ok());
        Ok(PollRequest {
            block: self.block,
            data: self.data,
            file: files.number_of(&self.file)?,
            events: self.events,
            eventfd: eventfd.unwrap_or(0),
            thread: self.thread(),
        })
    }
}

/// Adds the contexts of all `spaces` to `record`, which has their open `files`
/// and what they map. Whose number is a place in `spaces`, counted from 1, and
/// `ring` has those of the rings.
pub fn leave(
    spaces: &[Arc<Mm>],
    files: &Shared<OpenFile>,
    ring: impl Fn(&KernelPages) -> Option<u32>,
    record: &mut Record,
) -> Result<(), Errno> {
    let mut eventfds = None;
    for (space, mm) in (1..).zip(spaces) {
        for (address, context) in mm.aio.all()? {
            let eventfds = match &mut eventfds {
                Some(eventfds) => eventfds,
                // In the order that they have in the record.
                none => none.insert(Shared::of(
                    files.all().filter_map(|(_, file)| file.ops_as()),
                )?),
            };
            let waiting = context.waiting()?;
            let mut polls = list_of(waiting.len())?;
            for one in &waiting {
                polls.push(one.recorded(files, eventfds)?);
            }
            let ring = ring(&context.pages).ok_or(Errno::EAGAIN)?;
            let recorded = context.recorded(space, address, ring, polls)?;
            push(&mut record.requests, recorded)?;
        }
    }
    Ok(())
}

/// A context, and the address that its programs know it by, if they still do.
pub type Named = (Option<u64>, Arc<Context>);

/// The contexts of a record by the numbers of their rings.
pub type Arrived = BTreeMap<u32, Arc<Context>>;

/// The contexts of a record by the numbers of their spaces.
pub type OfSpaces<'a> = ByKey<u32, &'a Requests>;

pub fn of_spaces(record: &Record) -> Result<OfSpaces<'_>, Why> {
    ByKey::of(record.requests.iter().map(|left| (left.space, left)))
}

/// Gives `mm`, which is `space` of a record, its contexts among `all`, and adds
/// them to `arrived`. They have none of their requests yet.
pub fn arrive(
    all: &OfSpaces<'_>,
    space: u32,
    mm: &Mm,
    objects: &arrive::Objects,
    arrived: &mut Arrived,
) -> Result<(), Why> {
    for left in all.with(space) {
        let ring = objects.ring(left.ring).ok_or(Why::Value("no such ring"))?;
        let context = Arc::new(Context::arrived(left, ring)?);
        mm.aio.take_back(left.address, context.clone());
        arrived.insert(left.ring, context);
    }
    Ok(())
}

impl Contexts {
    pub fn all(&self) -> Result<Vec<Named>, Errno> {
        let mut all = Vec::new();
        gather(&mut all, |take| {
            let names = self.0.lock();
            for (&address, context) in &names.known {
                take(&(Some(address), context.clone()));
            }
            for context in &names.lost {
                take(&(None, context.clone()));
            }
        })?;
        Ok(all)
    }

    fn take_back(&self, address: Option<u64>, context: Arc<Context>) {
        let mut names = self.0.lock();
        match address {
            Some(address) => names.insert(address, context),
            None => names.lost.push(context),
        }
    }
}

impl Context {
    pub fn ring(&self) -> &Arc<KernelPages> {
        &self.pages
    }

    /// The requests that wait for a file.
    pub fn waiting(&self) -> Result<Vec<Waiting>, Errno> {
        let mut requests = Vec::new();
        gather(&mut requests, |take| {
            self.state.lock().cancellable.values().for_each(take);
        })?;
        let mut waiting = list_of(requests.len())?;
        // One may end meanwhile.
        waiting.extend(requests.iter().filter_map(|request| request.waiting()));
        Ok(waiting)
    }

    /// The context, whose requests are `polls`.
    pub fn recorded(
        &self,
        space: u32,
        address: Option<u64>,
        ring: u32,
        polls: Vec<PollRequest>,
    ) -> Result<Requests, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            // They are the object `ring`.
            pages: _,
            user,
            state,
            // Those who wait there make their calls again.
            head: _,
        } = self;
        let (tail, under_way, wanted) = {
            let State {
                events,
                under_way,
                // They are in `polls`.
                cancellable: _,
                share,
            } = &*state.lock();
            (events.tail(), *under_way, share.as_ref().map(|own| own.0))
        };
        let wanted = wanted.ok_or_else(|| refused(&"a context of io_setup that is gone"))?;
        if polls.len() > Requests::MOST {
            return Err(refused(&TOO_MANY));
        }
        if under_way as usize != polls.len() {
            return Err(refused(&"a request of io_submit that is under way"));
        }
        Ok(Requests {
            space,
            address,
            ring,
            tail,
            wanted,
            user: user.uid(),
            is_privileged: user.is_privileged(),
            polls,
        })
    }

    /// The context `left` with its ring, but without its requests.
    pub fn arrived(left: &Requests, pages: Arc<KernelPages>) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Requests {
            // The caller finds it there.
            space: _,
            address: _,
            ring: _,
            tail,
            wanted,
            user,
            is_privileged,
            // They come once their files do.
            polls: _,
        } = left;
        let events = Events::arrived(pages.len(), *tail);
        Ok(Self {
            user: User::of(*user, *is_privileged),
            head: Head::new(),
            state: IrqSpinLock::new(State {
                events: events.ok_or(Why::Value("no such ring"))?,
                under_way: 0,
                cancellable: BTreeMap::new(),
                share: Some(Share::insisted(*wanted)),
            }),
            pages,
        })
    }
}

impl Share {
    /// `wanted` even if that is more than there may be, as somebody has them.
    fn insisted(wanted: u32) -> Self {
        REQUESTS.fetch_add(wanted, core::sync::atomic::Ordering::Relaxed);
        Self(wanted)
    }
}
