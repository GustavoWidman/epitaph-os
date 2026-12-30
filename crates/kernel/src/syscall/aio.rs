//! Linux AIO: the calls, and the requests they start.
//!
//! An `O_DIRECT` transfer goes to the disk in the submitting call, and the
//! thread that submitted it finishes it when the disk is done. What cannot
//! end that way, such as an `fsync`, is done by a worker of the process.
//! Other reads and writes are made in the call, as on Linux.

use alloc::sync::Arc;
use core::{
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use abi::{aio::*, Errno, Pod};
use cred::Capability;
use order::store_first;
use vfs::{OpenFile, PollEvents, PollHead, WatchPlace, Watcher};

use super::{
    between_steps,
    direct::Direct,
    poll::with_sigmask,
    rw::{self, Manner, Vectors},
    time::read_duration,
    Result,
};
use crate::{
    aio::{record::Waiting, Cancel, Context},
    eventfd::EventFd,
    poll::ALWAYS,
    process::{
        capable, current, pass_gate_first, passes_gate_with,
        signal::{self, Restart},
        slack,
        work::{self, By, Expected, Work},
        workers::{Class, Identity, Job, WAITING_BYTES},
    },
    sched,
    sync::IrqSpinLock,
    time::{wall::Deadline, Instant},
    uaccess,
    uring::Room,
};

pub fn io_setup(requests: u32, context: u64) -> Result {
    let old: u64 = uaccess::read(context)?;
    if old != 0 || requests == 0 {
        return Err(Errno::EINVAL);
    }
    let id = Context::create(requests)?;
    if let Err(err) = uaccess::write(context, &id) {
        io_destroy(id)?;
        return Err(err);
    }
    Ok(0)
}

pub fn io_destroy(id: u64) -> Result {
    let context = current().thread().mm().aio.remove(id)?;
    context.destroy(id);
    Ok(0)
}

pub fn io_submit(id: u64, count: i64, iocbs: u64) -> Result {
    if count < 0 {
        return Err(Errno::EINVAL);
    }
    pass_gate_first();
    let context = current().thread().mm().aio.get(id)?;
    let count = (count as u64).min(context.slots().into());
    for at in 0..count {
        let submitted =
            uaccess::read(iocbs.wrapping_add(at * 8)).and_then(|iocb| submit(&context, iocb));
        match submitted {
            Ok(()) => {}
            Err(err) if at == 0 => return Err(err),
            Err(_) => return Ok(at),
        }
        if between_steps().is_err() {
            return Ok(at + 1);
        }
    }
    Ok(count)
}

pub fn io_cancel(id: u64, iocb: u64) -> Result {
    let key: u32 = uaccess::read(iocb.wrapping_add(core::mem::offset_of!(Iocb, aio_key) as u64))?;
    if key != KIOCB_KEY {
        return Err(Errno::EINVAL);
    }
    let context = current().thread().mm().aio.get(id)?;
    match context.cancel(iocb) {
        // The event comes through the ring.
        true => Err(Errno::EINPROGRESS),
        false => Err(Errno::EINVAL),
    }
}

pub fn io_getevents(id: u64, least: i64, most: i64, events: u64, timeout: u64) -> Result {
    let timeout = read_timeout(timeout)?;
    get_events(id, least, most, events, timeout, Restart::Never)
}

/// `io_pgetevents`: `io_getevents` under the signal mask that the two words
/// at `mask`, its address and its size, describe.
pub fn io_pgetevents(
    id: u64,
    least: i64,
    most: i64,
    events: u64,
    timeout: u64,
    mask: u64,
) -> Result {
    let timeout = read_timeout(timeout)?;
    let (mask, size) = match mask {
        0 => (0, 0),
        address => (
            uaccess::read(address)?,
            uaccess::read(address.wrapping_add(8))?,
        ),
    };
    with_sigmask(mask, size, || {
        get_events(id, least, most, events, timeout, Restart::NoHandler)
    })
}

fn read_timeout(address: u64) -> Result<Option<Duration>> {
    match address {
        0 => Ok(None),
        address => read_duration(address).map(Some),
    }
}

fn get_events(
    id: u64,
    least: i64,
    most: i64,
    events: u64,
    timeout: Option<Duration>,
    restart: Restart,
) -> Result {
    let Some(timeout) = timeout else {
        return get_events_until(id, least, most, events, None, restart);
    };
    let began = signal::began();
    let result = get_events_until(id, least, most, events, Some(began + timeout), restart);
    signal::keep(|left| left.began = Some(began));
    result
}

fn get_events_until(
    id: u64,
    least: i64,
    most: i64,
    events: u64,
    deadline: Option<Instant>,
    restart: Restart,
) -> Result {
    let context = current().thread().mm().aio.get(id)?;
    if least < 0 || least > most {
        return Err(Errno::EINVAL);
    }
    let mut got = 0;
    loop {
        work::run();
        got += copy_events(&context, most as u64 - got, events.wrapping_add(got * 32))
            .or_else(|err| if got > 0 { Ok(0) } else { Err(err) })?;
        if got >= least as u64 || got > 0 && between_steps().is_err() {
            return Ok(got);
        }
        let more = work::through(|| {
            let end = Deadline::from(deadline).within(slack::own());
            context.head().wait_until(PollEvents::IN, end, restart, || {
                (context.is_destroyed() || context.unread() > 0).then_some(())
            })
        });
        match more {
            Ok(Some(())) if context.unread() > 0 => {}
            Ok(Some(())) if got == 0 => return Err(Errno::EINVAL),
            Err(err) if got == 0 => return Err(err),
            _ => return Ok(got),
        }
    }
}

/// Copies the events there are, up to `most`, to user memory at `to`, and
/// returns how many: no more than the ring has slots, as the program may set
/// its head back at any time.
fn copy_events(context: &Context, most: u64, to: u64) -> Result {
    const BATCH: usize = 16;
    let most = most.min(context.slots().into());
    let mut copied = 0;
    while copied < most {
        let mut batch = [IoEvent::zeroed(); BATCH];
        let wanted = (most - copied).min(BATCH as u64) as usize;
        let (count, head) = context.take(&mut batch[..wanted]);
        let mut bytes = [0; BATCH * size_of::<IoEvent>()];
        let slots = bytes.as_chunks_mut::<{ size_of::<IoEvent>() }>().0;
        for (slot, event) in slots.iter_mut().zip(&batch) {
            slot.copy_from_slice(event.as_bytes());
        }
        let bytes = &bytes[..count * size_of::<IoEvent>()];
        let at = to.wrapping_add(copied * size_of::<IoEvent>() as u64);
        if let Err(err) = uaccess::copy_to_user(at, bytes) {
            context.give_back(head, count);
            return if copied > 0 { Ok(copied) } else { Err(err) };
        }
        copied += count as u64;
        if count < wanted || between_steps().is_err() {
            break;
        }
    }
    Ok(copied)
}

/// Where the result of a request goes. Dropped without one, the request
/// never was.
struct Reply {
    context: Arc<Context>,
    iocb: u64,
    data: u64,
    signal: Option<Arc<EventFd>>,
    sent: bool,
}

impl Reply {
    fn send(mut self, result: Result) {
        let event = IoEvent {
            data: self.data,
            obj: self.iocb,
            res: match result {
                Ok(value) => value as i64,
                Err(errno) => -(errno as i64),
            },
            res2: 0,
        };
        self.sent = true;
        self.context.post(&event, self.signal.as_deref());
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        if !self.sent {
            self.context.forget();
        }
    }
}

/// Sets memory aside for a request that waits: a `T` and what others keep to
/// find it. `EAGAIN` if there is none left, as Linux says of a request that it
/// has no memory for.
fn waiting<T>(reply: &Reply) -> Result<Room> {
    let room = reply.context.room(waiting_bytes::<T>());
    room.map_err(|_| Errno::EAGAIN)
}

const fn waiting_bytes<T>() -> u64 {
    size_of::<T>() as u64 + WAITING_BYTES
}

/// Starts the request at `address`. An error is the call's, not an event.
fn submit(context: &Arc<Context>, address: u64) -> Result<()> {
    let iocb: Iocb = uaccess::read(address)?;
    if iocb.aio_reserved2 != 0 || i64::try_from(iocb.aio_nbytes).is_err() {
        return Err(Errno::EINVAL);
    }
    context.begin()?;
    let mut reply = Reply {
        context: context.clone(),
        iocb: address,
        data: iocb.aio_data,
        signal: None,
        sent: false,
    };
    let files = current().thread().files();
    let file = files.get(iocb.aio_fildes as i32)?;
    passes_gate_with(&file);
    if iocb.aio_flags & IOCB_FLAG_RESFD != 0 {
        let signal = files.get(iocb.aio_resfd as i32)?.ops_as::<EventFd>();
        reply.signal = Some(signal.ok_or(Errno::EINVAL)?);
    }
    let key = address.wrapping_add(core::mem::offset_of!(Iocb, aio_key) as u64);
    uaccess::write(key, &KIOCB_KEY)?;
    match iocb.aio_lio_opcode {
        IOCB_CMD_PREAD | IOCB_CMD_PREADV => transfer(reply, file, &iocb, false),
        IOCB_CMD_PWRITE | IOCB_CMD_PWRITEV => transfer(reply, file, &iocb, true),
        IOCB_CMD_FSYNC => sync(reply, file, &iocb, false),
        IOCB_CMD_FDSYNC => sync(reply, file, &iocb, true),
        IOCB_CMD_POLL => poll(reply, file, &iocb),
        _ => Err(Errno::EINVAL),
    }
}

/// A read or a write.
struct Transfer {
    file: Arc<OpenFile>,
    vectors: Vectors,
    /// `None` for a stream.
    offset: Option<i64>,
    manner: Manner,
    is_write: bool,
    /// For the vectors.
    _room: Option<Room>,
    /// For itself, if the disk may take it.
    _waits: Option<Room>,
}

impl Transfer {
    /// Starts it on the disk, if that is how it goes.
    fn start(&self) -> Result<Option<Direct>> {
        match self.offset {
            None => Ok(None),
            Some(offset) if self.is_write => {
                Direct::write(&self.file, offset, self.manner, &self.vectors)
            }
            Some(offset) => Direct::read(&self.file, offset, &self.vectors),
        }
    }

    /// Starts it as a worker does, which leaves the disk alone with a write.
    /// What a read brings is the submitter's to take.
    fn start_write(&self) -> Result<Option<Direct>> {
        match self.is_write {
            true => self.start(),
            false => Ok(None),
        }
    }

    /// Makes it, waiting as it must.
    fn run(&self) -> Result {
        self.manner.run(|| match self.is_write {
            true => rw::write_vectors(&self.file, self.offset, self.manner, &self.vectors),
            false => rw::read_vectors(&self.file, self.offset, &self.vectors),
        })
    }
}

fn transfer(reply: Reply, file: Arc<OpenFile>, iocb: &Iocb, is_write: bool) -> Result<()> {
    let manner = Manner::with_flags(&file, iocb.aio_rw_flags, is_write)?;
    if iocb.aio_flags & IOCB_FLAG_IOPRIO != 0 {
        ::uring::check_priority(iocb.aio_reqprio as u16, || {
            capable(Capability::SysNice) || capable(Capability::SysAdmin)
        })?;
    }
    let access = file.access().ok_or(Errno::EBADF)?;
    let allowed = match is_write {
        true => access.writable(),
        false => access.readable(),
    };
    if !allowed {
        return Err(Errno::EBADF);
    }
    let vectors = match iocb.aio_lio_opcode {
        IOCB_CMD_PREADV | IOCB_CMD_PWRITEV => Vectors::read(iocb.aio_buf, iocb.aio_nbytes)?,
        _ => Vectors::one(iocb.aio_buf, iocb.aio_nbytes),
    };
    let held = vectors.held();
    let room = (held > 0).then(|| reply.context.room(held)).transpose()?;
    let offset = file.has_offsets().then_some(iocb.aio_offset);
    if offset.is_some_and(|offset| offset < 0) {
        return Err(Errno::EINVAL);
    }
    let is_direct = file.direct_alignment().is_some();
    let waits = is_direct.then(|| waiting::<Started>(&reply)).transpose()?;
    let transfer = Transfer {
        file,
        vectors,
        offset,
        manner,
        is_write,
        _room: room,
        _waits: waits,
    };
    match sched::attempt(|| transfer.start()) {
        Ok(Some(direct)) => Started::watch(reply, transfer, direct, Expected::new()),
        // The disk alone cannot do it, and the caller is not to wait.
        Ok(None) if is_direct && !manner.nowait => {
            Handed::hand_in(reply, Task::Transfer(transfer))?;
        }
        Ok(None) => reply.send(work::through(|| transfer.run())),
        Err(err) => reply.send(Err(err)),
    }
    Ok(())
}

/// A transfer between the disk and the kernel's memory.
struct Started {
    transfer: Transfer,
    /// The thread that submitted it.
    owner: Arc<sched::Task>,
    /// `None` once it is over.
    rest: IrqSpinLock<Option<(Direct, Reply, Expected)>>,
    place: work::Place,
}

impl Started {
    fn watch(reply: Reply, transfer: Transfer, direct: Direct, expected: Expected) {
        let started = Arc::new(Started {
            transfer,
            owner: expected.task().clone(),
            rest: IrqSpinLock::new(Some((direct, reply, expected))),
            place: work::Place::new(),
        });
        let watched = {
            let rest = started.rest.lock();
            let (direct, ..) = rest.as_ref().expect("nobody has ended it");
            direct.watch(started.clone())
        };
        if !watched {
            started.finish();
        }
    }

    fn finish(&self) {
        let Some((direct, reply, _expected)) = self.rest.lock().take() else {
            return;
        };
        reply.send(direct.finish(&self.transfer.file, &self.transfer.vectors));
    }
}

impl Watcher for Started {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        work::leave(&self.owner.clone(), self);
    }
}

impl Work for Started {
    /// The owner is there to do it, as it has not ended while it is expected.
    fn run(self: Arc<Self>, _by: By) {
        self.finish();
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: `watch` makes each in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

/// What a worker does.
enum Task {
    Transfer(Transfer),
    Sync { file: Arc<OpenFile>, data: bool },
}

struct Handed {
    rest: IrqSpinLock<Option<(Task, Reply, Expected)>>,
    _room: Room,
}

impl Handed {
    fn hand_in(reply: Reply, task: Task) -> Result<()> {
        let job = Arc::new(Handed {
            _room: waiting::<Handed>(&reply)?,
            rest: IrqSpinLock::new(Some((task, reply, Expected::new()))),
        });
        let current = current();
        let workers = current.process().workers();
        workers.hand_in(Class::Awaited, Identity::own(), job);
        Ok(())
    }
}

impl Job for Handed {
    fn perform(self: Arc<Self>) {
        let Some((task, reply, expected)) = self.rest.lock().take() else {
            return;
        };
        let result = match task {
            Task::Transfer(transfer) => match transfer.start_write() {
                Ok(Some(direct)) => return Started::watch(reply, transfer, direct, expected),
                Ok(None) => transfer.run(),
                Err(err) => Err(err),
            },
            Task::Sync { file, data } => super::attr::sync_file(&file, data),
        };
        reply.send(result);
    }

    fn withdrawn(self: Arc<Self>) {
        if let Some((_, reply, _expected)) = self.rest.lock().take() {
            reply.send(Err(Errno::ENOMEM));
        }
    }
}

fn sync(reply: Reply, file: Arc<OpenFile>, iocb: &Iocb, data: bool) -> Result<()> {
    if iocb.aio_buf != 0 || iocb.aio_offset != 0 || iocb.aio_nbytes != 0 || iocb.aio_rw_flags != 0 {
        return Err(Errno::EINVAL);
    }
    if !file.has_offsets() {
        return Err(Errno::EINVAL);
    }
    Handed::hand_in(reply, Task::Sync { file, data })
}

/// Waits for a file to be ready, with no thread.
pub struct Poll {
    iocb: u64,
    data: u64,
    file: Arc<OpenFile>,
    /// What announces that.
    head: Arc<dyn PollHead>,
    events: PollEvents,
    /// `None` if it ended under the last kernel.
    owner: Option<Arc<sched::Task>>,
    /// Whoever sets it ends the request, or clears it again.
    claimed: AtomicBool,
    /// What the file announced when that set `claimed`.
    announced: AtomicU32,
    reply: IrqSpinLock<Option<Reply>>,
    /// Among the watchers of the file.
    place: WatchPlace,
    /// Among the work left for a thread.
    work_place: work::Place,
    _room: Room,
}

fn poll(reply: Reply, file: Arc<OpenFile>, iocb: &Iocb) -> Result<()> {
    let events = u16::try_from(iocb.aio_buf).map_err(|_| Errno::EINVAL)?;
    if iocb.aio_offset != 0 || iocb.aio_nbytes != 0 || iocb.aio_rw_flags != 0 {
        return Err(Errno::EINVAL);
    }
    let events = PollEvents(events.into()) | ALWAYS;
    let Some(head) = file.poll_head() else {
        return match (file.poll() & events).0 {
            0 => Err(Errno::EINVAL),
            ready => {
                reply.send(Ok(ready.into()));
                Ok(())
            }
        };
    };
    let context = reply.context.clone();
    let room = waiting::<Poll>(&reply)?;
    let owner = Some(current().task().clone());
    let poll = Poll::new(reply, file, head, events, owner, room);
    if !context.allow_cancel(poll.clone()) {
        return Err(Errno::EINVAL);
    }
    poll.listen();
    poll.look_first();
    Ok(())
}

impl Poll {
    fn new(
        reply: Reply,
        file: Arc<OpenFile>,
        head: Arc<dyn PollHead>,
        events: PollEvents,
        owner: Option<Arc<sched::Task>>,
        room: Room,
    ) -> Arc<Poll> {
        Arc::new(Poll {
            iocb: reply.iocb,
            data: reply.data,
            file,
            head,
            events,
            owner,
            claimed: AtomicBool::new(false),
            announced: AtomicU32::new(0),
            reply: IrqSpinLock::new(Some(reply)),
            place: WatchPlace::new(),
            work_place: work::Place::new(),
            _room: room,
        })
    }

    /// The request of `context` that was `left`, which `head` calls. It waits
    /// for nothing before [`Poll::go_on`].
    pub fn arrived(
        context: &Arc<Context>,
        left: Waiting,
        head: Arc<dyn PollHead>,
    ) -> Option<Arc<Poll>> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Waiting {
            file,
            block,
            data,
            events,
            signal,
            owner,
        } = left;
        context.begin_again();
        let reply = Reply {
            context: context.clone(),
            iocb: block,
            data,
            signal,
            sent: false,
        };
        let room = context.room_insisted(waiting_bytes::<Poll>());
        let poll = Poll::new(reply, file, head, PollEvents(events), owner, room);
        context.allow_cancel(poll.clone()).then_some(poll)
    }

    /// Waits from now on. The thread that submitted it has not run yet, and
    /// looks at the file itself, as that may depend on who does.
    pub fn go_on(self: &Arc<Self>) {
        self.listen();
        match &self.owner {
            Some(owner) => {
                let look = FirstLook {
                    poll: self.clone(),
                    place: work::Place::new(),
                };
                work::leave_ahead(owner, Arc::new(look));
            }
            None => self.look_first(),
        }
    }

    /// Hears of the file from now on, unless somebody ended the request since it
    /// could be called off.
    fn listen(self: &Arc<Self>) {
        self.head.watch(self.place(), self.clone(), self.events);
        // Who ends it takes the reply first, and then leaves the head.
        if self.reply.lock().is_none() {
            self.head.unwatch(self.place());
        }
    }

    /// Looks whether the file was ready before anybody announced it.
    fn look_first(self: &Arc<Self>) {
        if self.claim() {
            self.look();
        }
    }

    fn place(&self) -> Pin<&WatchPlace> {
        // SAFETY: `new` makes each in an `Arc`, which none leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }

    fn claim(&self) -> bool {
        !self.claimed.swap(true, Ordering::AcqRel)
    }

    /// Ends the claimed request if the file is ready, and lets go of it if
    /// not.
    fn look(self: &Arc<Self>) {
        loop {
            let ready = self.file.poll() & self.events;
            if ready.0 != 0 {
                return self.end(ready);
            }
            // What was announced meanwhile found it claimed. What is announced
            // after the next look must not.
            store_first(&self.claimed, false);
            if (self.file.poll() & self.events).0 == 0 || !self.claim() {
                return;
            }
        }
    }

    fn end(self: &Arc<Self>, ready: PollEvents) {
        let reply = self.reply.lock().take();
        // After that, as `listen` may be on its way.
        self.head.unwatch(self.place());
        if let Some(reply) = reply {
            let request: Arc<dyn Cancel> = self.clone();
            reply.context.disallow_cancel(&request);
            reply.send(Ok(ready.0.into()));
        }
    }
}

impl Watcher for Poll {
    fn wake(self: Arc<Self>, events: PollEvents) {
        if self.claim() {
            self.announced.store(events.0, Ordering::Relaxed);
            match self.owner.clone() {
                Some(owner) => work::leave(&owner, self),
                None => work::orphan(self),
            }
        }
    }
}

impl Work for Poll {
    fn run(self: Arc<Self>, by: By) {
        match by {
            By::Owner | By::Leaver => self.look(),
            By::Kernel => {
                let announced = PollEvents(self.announced.load(Ordering::Relaxed));
                self.end(announced & self.events);
            }
        }
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: `new` makes each in an `Arc`, which none leaves.
        unsafe { Pin::new_unchecked(&self.work_place) }
    }
}

/// Has the thread that submitted a request look at its file.
struct FirstLook {
    poll: Arc<Poll>,
    place: work::Place,
}

impl Work for FirstLook {
    fn run(self: Arc<Self>, _by: By) {
        self.poll.look_first();
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: each is made in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

impl Cancel for Poll {
    fn name(&self) -> u64 {
        self.iocb
    }

    fn cancel(self: Arc<Self>) -> bool {
        let claimed = self.claim();
        if claimed {
            self.end(PollEvents(0));
        }
        claimed
    }

    fn waiting(&self) -> Option<Waiting> {
        let signal = self.reply.lock().as_ref()?.signal.clone();
        Some(Waiting {
            file: self.file.clone(),
            block: self.iocb,
            data: self.data,
            events: self.events.0,
            signal,
            owner: self.owner.clone(),
        })
    }
}
