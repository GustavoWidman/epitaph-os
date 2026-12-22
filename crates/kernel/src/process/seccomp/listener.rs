//! System calls that a filter leaves to another process. The filter has a
//! listener then, a file through which a supervisor takes each such call
//! and answers it, while the thread that made the call waits. The supervisor
//! may also put files into the thread's descriptor table.

use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
    vec::Vec,
};

use abi::{
    seccomp::{
        NotifyIoctl, SeccompCall, SeccompNotif, SeccompNotifAddfd, SeccompNotifResp,
        SECCOMP_ADDFD_FLAG_SEND, SECCOMP_ADDFD_FLAG_SETFD, SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP,
        SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    },
    Errno, OpenFlags, Pod,
};
use bpf::SeccompData;
use vfs::{FileOps, OpenFile, PollEvents, PollHead, Watcher};

use crate::{
    cgroup::memory,
    mm::PAGE_SIZE,
    poll::{self, Head},
    process::{
        self, current,
        signal::{self, Restart},
    },
    random,
    sched::{self, Task},
    sync::IrqSpinLock,
    uaccess,
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// What comes of a call.
#[derive(Clone, Copy)]
pub enum Answer {
    /// It runs.
    Continue,
    /// It does not, and returns this.
    Return(u64),
}

impl Answer {
    fn error(errno: Errno) -> Answer {
        Answer::Return(abi::syscall_return(Err(errno)))
    }
}

enum Stage {
    /// No supervisor has seen the call.
    New,
    Taken,
    Answered(Answer),
}

/// A call whose thread waits.
struct Waiting {
    task: Arc<Task>,
    call: SeccompData,
    stage: Stage,
    /// Files for the thread to take, which it does before anything else.
    files: VecDeque<Arc<Handover>>,
}

/// A file that a supervisor gives to the thread of a call.
struct Handover {
    file: Arc<OpenFile>,
    /// The descriptor it takes the place of.
    at: Option<i32>,
    cloexec: bool,
    /// The new descriptor is what the call returns.
    answers: bool,
    supervisor: Arc<Task>,
    /// The descriptor, once the thread has it.
    result: IrqSpinLock<Option<Result<i32, Errno>>>,
}

impl Handover {
    fn finish(&self, result: Result<i32, Errno>) {
        *self.result.lock() = Some(result);
        rouse(&self.supervisor);
    }
}

struct Calls {
    next_id: u64,
    /// By id, so that the oldest comes first.
    waiting: BTreeMap<u64, Waiting>,
    /// Nobody has the listener open.
    closed: bool,
    /// No thread has the filter.
    unused: bool,
}

/// What the filter and its listener share.
pub struct Notifier {
    calls: IrqSpinLock<Calls>,
    /// Supervisors watch it: for `IN` there is a call to take, for `OUT` one
    /// to answer.
    head: Arc<Head>,
    /// `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`: once a supervisor has taken
    /// a call, only `SIGKILL` ends the wait of its thread.
    patient: bool,
}

/// What the thread of a call has to do next.
enum Step {
    Done(Answer),
    Take(Arc<Handover>),
    Wait {
        /// Only `SIGKILL` counts.
        patient: bool,
    },
}

/// Has `task` look again at what it waits for.
fn rouse(task: &Arc<Task>) {
    task.clone().wake(PollEvents(0));
}

impl Notifier {
    pub fn new(patient: bool) -> Arc<Notifier> {
        let mut seed = [0; 8];
        random::fill(&mut seed);
        Arc::new(Notifier {
            calls: IrqSpinLock::new(Calls {
                // With room to count up from.
                next_id: u64::from_ne_bytes(seed) >> 1,
                waiting: BTreeMap::new(),
                closed: false,
                unused: false,
            }),
            head: Arc::new(Head::new()),
            patient,
        })
    }

    pub fn is_closed(&self) -> bool {
        self.calls.lock().closed
    }

    /// The last thread with the filter is gone.
    pub(super) fn end(&self) {
        self.calls.lock().unused = true;
        self.head.notify(PollEvents::HUP);
    }

    /// Leaves `call` of the calling thread to the supervisor, and waits for
    /// the answer. A signal interrupts that.
    pub fn ask(&self, call: &SeccompData) -> Result<Answer, Errno> {
        memory::settle_before_sleep();
        let current = current();
        let task = current.task();
        let id = {
            let mut calls = self.calls.lock();
            if calls.closed {
                return Ok(Answer::error(Errno::ENOSYS));
            }
            let id = calls.next_id;
            calls.next_id += 1;
            let waiting = Waiting {
                task: task.clone(),
                call: *call,
                stage: Stage::New,
                files: VecDeque::new(),
            };
            calls.waiting.insert(id, waiting);
            id
        };
        self.head.notify(READABLE);
        loop {
            // Cleared before the look, so a wake during it is kept.
            task.take_woken();
            let patient = match self.step(id) {
                Step::Done(answer) => return Ok(answer),
                Step::Take(handover) => {
                    self.take_file(id, &handover);
                    continue;
                }
                Step::Wait { patient } => patient,
            };
            let interrupted = || match patient {
                true => signal::is_killed(current.thread()),
                false => signal::pending(),
            };
            if !interrupted() {
                sched::sleep_until_woken(None, || task.is_woken() || interrupted());
            } else if self.withdraw(id, patient) {
                return Err(signal::interrupted(Restart::Sys));
            }
        }
    }

    fn step(&self, id: u64) -> Step {
        let mut calls = self.calls.lock();
        let waiting = calls.waiting.get_mut(&id).expect("its thread takes it out");
        if let Some(handover) = waiting.files.pop_front() {
            return Step::Take(handover);
        }
        match waiting.stage {
            Stage::Answered(answer) => {
                calls.waiting.remove(&id);
                Step::Done(answer)
            }
            Stage::New => Step::Wait { patient: false },
            Stage::Taken => Step::Wait {
                patient: self.patient,
            },
        }
    }

    /// Takes back call `id` of the calling thread. `false` if a supervisor
    /// has taken it in the meantime and the thread has to be patient.
    fn withdraw(&self, id: u64, was_patient: bool) -> bool {
        let waiting = {
            let mut calls = self.calls.lock();
            let waiting = calls.waiting.get(&id).expect("its thread takes it out");
            if self.patient && !was_patient && matches!(waiting.stage, Stage::Taken) {
                return false;
            }
            calls.waiting.remove(&id)
        };
        for handover in waiting.into_iter().flat_map(|waiting| waiting.files) {
            handover.finish(Err(Errno::ESRCH));
        }
        true
    }

    /// Puts a file into the descriptor table of the calling thread, which
    /// made call `id`.
    fn take_file(&self, id: u64, handover: &Handover) {
        let files = current().thread().files();
        let file = handover.file.clone();
        let result = match handover.at {
            Some(fd) => files.insert_at(fd, file, handover.cloexec),
            None => files.insert(file, handover.cloexec),
        };
        if handover.answers {
            let mut calls = self.calls.lock();
            if let Some(waiting) = calls.waiting.get_mut(&id) {
                waiting.stage = match result {
                    Ok(fd) => Stage::Answered(Answer::Return(fd as u64)),
                    // The supervisor may try again.
                    Err(_) => Stage::Taken,
                };
            }
        }
        handover.finish(result);
    }

    /// `SECCOMP_IOCTL_NOTIF_RECV`: the oldest call that no supervisor has
    /// taken, for which it waits.
    fn receive(&self, address: u64) -> Result<(), Errno> {
        const SIZE: usize = size_of::<SeccompNotif>();
        let mut bytes = [0; SIZE];
        uaccess::copy_from_user(address, &mut bytes)?;
        if bytes != [0; SIZE] {
            return Err(Errno::EINVAL);
        }
        let taken = (self.head).wait(READABLE, None, Restart::Sys, || self.take())?;
        let (notice, task) = taken.flatten().ok_or(Errno::ENOENT)?;
        self.head.notify(WRITABLE);
        if self.patient {
            rouse(&task);
        }
        uaccess::write(address, &notice).inspect_err(|_| {
            if let Some(waiting) = self.calls.lock().waiting.get_mut(&notice.id) {
                if matches!(waiting.stage, Stage::Taken) {
                    waiting.stage = Stage::New;
                }
            }
            self.head.notify(READABLE);
        })
    }

    /// The oldest new call, or `None` in the place of one if there will be
    /// none.
    fn take(&self) -> Option<Option<(SeccompNotif, Arc<Task>)>> {
        let mut calls = self.calls.lock();
        let mut new =
            (calls.waiting.iter_mut()).filter(|(_, waiting)| matches!(waiting.stage, Stage::New));
        let Some((&id, waiting)) = new.next() else {
            return calls.unused.then_some(None);
        };
        waiting.stage = Stage::Taken;
        let thread = waiting.task.user().expect("a user thread makes calls");
        let notice = SeccompNotif {
            id,
            pid: process::shown(thread.tid()) as u32,
            flags: 0,
            data: SeccompCall::read_from(waiting.call.as_bytes()).expect("of the same size"),
        };
        Some(Some((notice, waiting.task.clone())))
    }

    /// `SECCOMP_IOCTL_NOTIF_SEND`.
    fn answer(&self, response: &SeccompNotifResp) -> Result<(), Errno> {
        let goes_on = response.flags & SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0;
        if response.flags & !SECCOMP_USER_NOTIF_FLAG_CONTINUE != 0
            || goes_on && (response.error != 0 || response.val != 0)
        {
            return Err(Errno::EINVAL);
        }
        let answer = match (goes_on, response.error) {
            (true, _) => Answer::Continue,
            (false, 0) => Answer::Return(response.val as u64),
            (false, error) => Answer::Return(i64::from(error) as u64),
        };
        let task = self.with_taken(response.id, |waiting| {
            waiting.stage = Stage::Answered(answer);
            Ok(waiting.task.clone())
        })?;
        rouse(&task);
        Ok(())
    }

    /// Runs `f` on call `id`, which a supervisor has taken and nobody has
    /// answered.
    fn with_taken<T>(
        &self,
        id: u64,
        f: impl FnOnce(&mut Waiting) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let mut calls = self.calls.lock();
        let waiting = calls.waiting.get_mut(&id).ok_or(Errno::ENOENT)?;
        match waiting.stage {
            Stage::Taken => f(waiting),
            _ => Err(Errno::EINPROGRESS),
        }
    }

    /// `SECCOMP_IOCTL_NOTIF_ADDFD`: has the thread of a call take a file of
    /// the calling process, and returns the descriptor.
    fn add_file(&self, request: &SeccompNotifAddfd) -> Result<i32, Errno> {
        const FLAGS: u32 = SECCOMP_ADDFD_FLAG_SEND | SECCOMP_ADDFD_FLAG_SETFD;
        let has = |flag: u32| request.flags & flag != 0;
        let sets = has(SECCOMP_ADDFD_FLAG_SETFD);
        if request.newfd_flags & !OpenFlags::O_CLOEXEC.0 != 0
            || request.flags & !FLAGS != 0
            || request.newfd != 0 && !sets
        {
            return Err(Errno::EINVAL);
        }
        let current = current();
        let handover = Arc::new(Handover {
            file: current.thread().files().get(request.srcfd as i32)?,
            at: sets.then_some(request.newfd as i32),
            cloexec: request.newfd_flags != 0,
            answers: has(SECCOMP_ADDFD_FLAG_SEND),
            supervisor: current.task().clone(),
            result: IrqSpinLock::new(None),
        });
        let task = self.with_taken(request.id, |waiting| {
            if handover.answers {
                // The answer would come before the files on their way.
                if !waiting.files.is_empty() {
                    return Err(Errno::EBUSY);
                }
                waiting.stage = Stage::Answered(Answer::error(Errno::ENOSYS));
            }
            waiting.files.push_back(handover.clone());
            Ok(waiting.task.clone())
        })?;
        rouse(&task);
        let done = || *handover.result.lock();
        match poll::block(None, Some(Restart::Sys), done) {
            Ok(result) => result.expect("an untimed wait ends with a value"),
            Err(_) if !self.take_back(request.id, &handover) => {
                // The thread is at it.
                let result = poll::block(None, None, done).expect("nothing interrupts it");
                result.expect("an untimed wait ends with a value")
            }
            Err(interrupted) => Err(interrupted),
        }
    }

    /// Takes `handover` back from the thread of call `id`. `false` if the
    /// thread has it already.
    fn take_back(&self, id: u64, handover: &Arc<Handover>) -> bool {
        let mut calls = self.calls.lock();
        let Some(waiting) = calls.waiting.get_mut(&id) else {
            return false;
        };
        let place = (waiting.files.iter()).position(|other| Arc::ptr_eq(other, handover));
        let Some(place) = place else {
            return false;
        };
        waiting.files.remove(place);
        if handover.answers {
            waiting.stage = Stage::Taken;
        }
        true
    }

    fn poll(&self) -> PollEvents {
        let calls = self.calls.lock();
        let mut events = PollEvents(0);
        for waiting in calls.waiting.values() {
            match waiting.stage {
                Stage::New => events = events | READABLE,
                Stage::Taken => events = events | WRITABLE,
                Stage::Answered(_) => {}
            }
        }
        if calls.unused {
            events = events | PollEvents::HUP;
        }
        events
    }

    /// Nobody is left to answer.
    fn close(&self) {
        let tasks: Vec<_> = {
            let mut calls = self.calls.lock();
            calls.closed = true;
            (calls.waiting.values_mut())
                .filter(|waiting| !matches!(waiting.stage, Stage::Answered(_)))
                .map(|waiting| {
                    waiting.stage = Stage::Answered(Answer::error(Errno::ENOSYS));
                    waiting.task.clone()
                })
                .collect()
        };
        tasks.iter().for_each(rouse);
    }
}

/// The file of a supervisor.
pub struct Listener(Arc<Notifier>);

impl Listener {
    /// Opens the listener of `notifier` in the calling process.
    pub fn install(notifier: Arc<Notifier>) -> Result<i32, Errno> {
        let file = OpenFile::anonymous(Arc::new(Listener(notifier)), OpenFlags::O_RDWR)?;
        process::install(file, true)
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl FileOps for Listener {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        /// The request that the kernel headers had with the directions the
        /// wrong way around.
        const ID_VALID_OLD: NotifyIoctl = NotifyIoctl(0x8008_2102);
        match NotifyIoctl(cmd) {
            NotifyIoctl::SECCOMP_IOCTL_NOTIF_RECV => self.0.receive(arg).map(|()| 0),
            NotifyIoctl::SECCOMP_IOCTL_NOTIF_SEND => {
                self.0.answer(&uaccess::read(arg)?).map(|()| 0)
            }
            NotifyIoctl::SECCOMP_IOCTL_NOTIF_ID_VALID | ID_VALID_OLD => {
                let id: u64 = uaccess::read(arg)?;
                let valid = self.0.with_taken(id, |_| Ok(0));
                valid.map_err(|_| Errno::ENOENT)
            }
            // One thread runs per response either way.
            NotifyIoctl::SECCOMP_IOCTL_NOTIF_SET_FLAGS => {
                match arg & !SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP {
                    0 => Ok(0),
                    _ => Err(Errno::EINVAL),
                }
            }
            _ => {
                let size = add_file_size(cmd).ok_or(Errno::EINVAL)?;
                let request = read_growing(arg, size)?;
                self.0.add_file(&request).map(|fd| fd as u64)
            }
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.0.poll()
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.0.head.clone())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:seccomp notify".to_vec()
    }
}

/// The size of the structure that `cmd` names, if it is an `ADDFD`, whose
/// structure may grow.
fn add_file_size(cmd: u32) -> Option<usize> {
    const SIZE: u32 = 0x3fff << 16;
    const DIRECTION: u32 = 3 << 30;
    let kind = |cmd: u32| cmd & !(SIZE | DIRECTION);
    (kind(cmd) == kind(NotifyIoctl::SECCOMP_IOCTL_NOTIF_ADDFD.0))
        .then_some(((cmd & SIZE) >> 16) as usize)
}

/// Reads a structure of `size` bytes, of which those that the kernel does not
/// know have to be zero.
fn read_growing(address: u64, size: usize) -> Result<SeccompNotifAddfd, Errno> {
    const KNOWN: usize = size_of::<SeccompNotifAddfd>();
    if !(KNOWN..PAGE_SIZE).contains(&size) {
        return Err(Errno::EINVAL);
    }
    let bytes = uaccess::read_vec(address, size)?;
    if bytes[KNOWN..].iter().any(|&byte| byte != 0) {
        return Err(Errno::E2BIG);
    }
    SeccompNotifAddfd::read_from(&bytes[..KNOWN]).ok_or(Errno::EINVAL)
}
