//! The objects of System V on their way to the next kernel. It has the memory
//! of a segment with the other files that have no name, and those that attach
//! one find it by its number. Whoever waited for a semaphore is in the line of its
//! set all the time, and whoever waited for a message or for room asks again.

use alloc::{sync::Arc, vec::Vec};

use ::ipc::{
    msg::{Message, Queue},
    sem::{Attempt, Caller, Op, Owner, Semaphore, Set},
    Ids, Next, Perm,
};
use abi::Errno;
use handover::{
    parts::{
        self, Change, Granted, Holder, Ipc, Letter, MessageQueue, Operation, Place, SemaphoreSet,
        SemaphoreUndo, SemaphoreWait, Table, WaitNow, Waited,
    },
    sort_by_key,
    waiting::{Reader, Writer},
    Record, Why,
};
use vfs::Path;

use super::{
    msg, sem,
    shm::{Attachment, Segment},
    Limit, Namespace,
};
use crate::{
    fs::places::Places,
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    mm::user::{AddressSpace, VmaName},
    process::{leave::shared::Shared, Pid, Thread},
    sched::reschedule_if_needed,
    sync::IrqSpinLock,
};

const TOO_MANY_SEMAPHORES: &str = "a semaphore set with more than 65536 semaphores";
const TOO_MANY_MESSAGES: &str = "a message queue with more than 65536 messages";

/// An object with its id and who may use it.
type Listed<T> = (i32, Perm, T);

/// The numbers of the segments, by the address of their namespace and their ids.
#[derive(Default)]
pub struct Segments(Vec<((usize, i32), u32)>);

impl Segments {
    pub fn number_of(&self, attached: &Attachment) -> Result<u32, Errno> {
        let key = (Arc::as_ptr(&attached.namespace).addr(), attached.id);
        let place = self.0.binary_search_by_key(&key, |(key, _)| *key);
        // It came after the segments were looked at.
        place.map(|at| self.0[at].1).map_err(|_| Errno::EAGAIN)
    }
}

impl Namespace {
    /// Why the next kernel cannot have what is in there, if it cannot.
    pub fn in_the_way(&self) -> Option<&'static str> {
        let table = self.sem.table.lock();
        if table.ids.iter().any(|(_, _, set)| has_too_many(set)) {
            return Some(TOO_MANY_SEMAPHORES);
        }
        drop(table);
        let table = self.msg.table.lock();
        let is_long = |queue: &msg::Shared| queue.state.lock().queue.len() > MessageQueue::MOST;
        let is_there = table.iter().any(|(_, _, queue)| is_long(queue));
        is_there.then_some(TOO_MANY_MESSAGES)
    }
}

fn has_too_many(set: &sem::Shared) -> bool {
    set.count > SemaphoreSet::MOST
}

/// Who rests with operations that wait in a set, by the address of the waiter.
struct Waiting(Vec<(usize, Pid)>);

impl Waiting {
    /// Those of `threads`. The ones whose operations wait no more get into
    /// `record`.
    fn of<'a>(
        threads: impl Iterator<Item = &'a Thread>,
        record: &mut Record,
    ) -> Result<Self, Errno> {
        let mut all = Vec::new();
        for thread in threads {
            let look = |wait: &sem::Wait| {
                let outcome = *wait.waiter.outcome.lock();
                (Arc::as_ptr(&wait.waiter).addr(), outcome)
            };
            let now = match thread.look_at_semaphore_wait(look) {
                None => continue,
                Some((waiter, None)) => {
                    push(&mut all, (waiter, thread.tid()))?;
                    continue;
                }
                Some((_, Some(Ok(())))) => WaitNow::Done,
                Some((_, Some(Err(why)))) => WaitNow::Failed(why as i32),
            };
            let thread = thread.tid();
            push(&mut record.semaphore_waits, SemaphoreWait { thread, now })?;
        }
        sort_by_key(&mut all, |(waiter, _)| *waiter);
        Ok(Self(all))
    }

    /// Adds those in the line of `set`, which has this `number`, to `record`.
    fn add(&self, set: &sem::Shared, number: u32, record: &mut Record) -> Result<(), Errno> {
        // The operations of one after those of another.
        let mut line = Vec::new();
        gather(&mut line, |take| {
            let state = set.state.lock();
            let all = state.set.iter().flat_map(Set::line);
            for (waiter, ops) in all {
                let waiter = Arc::as_ptr(waiter).addr();
                ops.iter().for_each(|op| take(&(waiter, *op)));
            }
        })?;
        for own in line.chunk_by(|(one, _), (next, _)| one == next) {
            let known = self
                .0
                .binary_search_by_key(&own[0].0, |(waiter, _)| *waiter);
            // Whoever waits is at rest.
            let (_, thread) = self.0[known.map_err(|_| Errno::EAGAIN)?];
            let mut operations = list_of(own.len())?;
            operations.extend(own.iter().map(|(_, op)| operation(op)));
            let now = WaitNow::For(Waited {
                set: number,
                operations,
            });
            push(&mut record.semaphore_waits, SemaphoreWait { thread, now })?;
            reschedule_if_needed();
        }
        Ok(())
    }
}

fn operation(op: &Op) -> Operation {
    let Op {
        semaphore,
        change,
        nowait,
        undo,
    } = *op;
    Operation {
        // No set has as many.
        semaphore: semaphore as u32,
        change,
        is_hasty: nowait,
        is_undone: undo,
    }
}

/// Adds what is in the `namespaces`, which are in the order of their numbers, to
/// `record`. What `SEM_UNDO` takes back belongs to those in `undos`, and `threads`
/// are those that may wait in there.
pub fn add<'a, 'b>(
    namespaces: impl Iterator<Item = (u32, &'a Arc<Namespace>)>,
    undos: &Shared<sem::Undo>,
    threads: impl Iterator<Item = &'b Thread>,
    places: &mut Places<'_>,
    record: &mut Record,
) -> Result<Segments, Errno> {
    let mut owners = list_of(undos.len())?;
    owners.extend(undos.all().map(|(number, undo)| (undo.owner, number)));
    sort_by_key(&mut owners, |(owner, _)| *owner);
    let waiting = Waiting::of(threads, record)?;
    let before = record.semaphore_waits.len();
    let mut segments = Segments::default();
    for (number, namespace) in namespaces {
        push(&mut record.ipc, tables(number, namespace))?;
        add_segments(number, namespace, places, record, &mut segments)?;
        add_sets(number, namespace, &owners, &waiting, record)?;
        add_queues(number, namespace, record)?;
    }
    if record.semaphore_waits.len() - before != waiting.0.len() {
        // One is in no set that the next kernel has.
        return Err(Errno::EAGAIN);
    }
    sort_by_key(&mut segments.0, |(key, _)| *key);
    Ok(segments)
}

fn tables(number: u32, namespace: &Namespace) -> Ipc {
    // Without `..`, as whoever adds a field has to see to it here.
    let Namespace {
        // Those of the namespace.
        origin: _,
        shm,
        sem,
        msg,
        mqueue,
        queues_root: _,
    } = namespace;
    Ipc {
        namespace: number,
        segments: table(shm.table.lock().ids.next()),
        sets: table(sem.table.lock().ids.next()),
        queues: table(msg.table.lock().next()),
        segment_limits: [&shm.max, &shm.all, &shm.count].map(Limit::get),
        set_limits: [&sem.per_set, &sem.all, &sem.ops, &sem.count].map(Limit::get),
        queue_limits: [&msg.message, &msg.room, &msg.count].map(Limit::get),
        posix_limits: mqueue.limits().map(Limit::get),
    }
}

fn table(next: Next) -> Table {
    let Next {
        place,
        requested,
        last,
        sequence,
    } = next;
    Table {
        place,
        requested,
        last,
        sequence,
    }
}

fn granted(namespace: u32, id: i32, perm: Perm) -> Granted {
    let Perm {
        key,
        uid,
        gid,
        cuid,
        cgid,
        mode,
    } = perm;
    Granted {
        namespace,
        id,
        key,
        user: uid,
        group: gid,
        creator_user: cuid,
        creator_group: cgid,
        mode,
    }
}

/// All objects in a table, which `each` locks.
fn listed<T: Clone>(
    mut each: impl FnMut(&mut dyn FnMut(&Ids<T>)),
) -> Result<Vec<Listed<T>>, Errno> {
    let mut all = Vec::new();
    gather(&mut all, |take| {
        each(&mut |ids| {
            ids.iter()
                .for_each(|(id, perm, object)| take(&(id, *perm, object.clone())));
        });
    })?;
    Ok(all)
}

fn add_segments(
    number: u32,
    namespace: &Arc<Namespace>,
    places: &mut Places<'_>,
    record: &mut Record,
    segments: &mut Segments,
) -> Result<(), Errno> {
    let address = Arc::as_ptr(namespace).addr();
    for (id, perm, segment) in listed(|see| see(&namespace.shm.table.lock().ids))? {
        // Without `..`, as whoever adds a field has to see to it here.
        let Segment {
            file,
            size,
            // The mappings of the next kernel come to as many.
            attached: _,
            creator,
            last,
            attach_time,
            detach_time,
            change_time,
        } = segment;
        let own = record.segments.last().map_or(1, |last| last.number + 1);
        let segment = parts::Segment {
            number: own,
            granted: granted(number, id, perm),
            file: places.place(&file)?,
            size,
            creator,
            last,
            times: [attach_time, detach_time, change_time],
        };
        push(&mut record.segments, segment)?;
        push(&mut segments.0, ((address, id), own))?;
        reschedule_if_needed();
    }
    Ok(())
}

fn add_sets(
    number: u32,
    namespace: &Namespace,
    owners: &[(Owner, u32)],
    waiting: &Waiting,
    record: &mut Record,
) -> Result<(), Errno> {
    for (id, perm, set) in listed(|see| see(&namespace.sem.table.lock().ids))? {
        if has_too_many(&set) {
            return Err(refused(&TOO_MANY_SEMAPHORES));
        }
        let own = record
            .semaphore_sets
            .last()
            .map_or(1, |last| last.number + 1);
        let mut semaphores = list_of(set.count)?;
        let mut its_owners = Vec::new();
        gather(&mut its_owners, |take| {
            let state = set.state.lock();
            let all = state.set.iter().flat_map(Set::owners);
            all.for_each(|owner| take(&owner));
        })?;
        let times = {
            let state = set.state.lock();
            let sem::State {
                set,
                operated,
                changed,
            } = &*state;
            // Whoever changes it does not rest before that has settled.
            let set = set.as_ref().filter(|set| set.is_settled());
            let set = set.ok_or(Errno::EAGAIN)?;
            for number in 0..set.len() {
                semaphores.push(parts::Semaphore {
                    value: set.value(number)? as u16,
                    changer: set.pid(number)?,
                });
            }
            [*operated, *changed]
        };
        let recorded = SemaphoreSet {
            number: own,
            granted: granted(number, id, perm),
            times,
            semaphores,
        };
        push(&mut record.semaphore_sets, recorded)?;
        let first = record.semaphore_undos.len();
        for owner in its_owners {
            let changes = changes(&set.state, owner)?;
            let known = owners.binary_search_by_key(&owner, |(owner, _)| *owner);
            let owner = owners[known.map_err(|_| Errno::EAGAIN)?].1;
            let undo = SemaphoreUndo {
                set: own,
                owner,
                changes,
            };
            push(&mut record.semaphore_undos, undo)?;
            reschedule_if_needed();
        }
        sort_by_key(&mut record.semaphore_undos[first..], |undo| undo.owner);
        waiting.add(&set, own, record)?;
        reschedule_if_needed();
    }
    Ok(())
}

/// What the end of `owner` changes.
fn changes(state: &IrqSpinLock<sem::State>, owner: Owner) -> Result<Vec<Change>, Errno> {
    let mut changes = Vec::new();
    gather(&mut changes, |take| {
        let state = state.lock();
        let undo = state.set.as_ref().and_then(|set| set.undo_of(owner));
        for (semaphore, &by) in (0..).zip(undo.unwrap_or_default()) {
            if by != 0 {
                take(&Change { semaphore, by });
            }
        }
    })?;
    Ok(changes)
}

fn add_queues(number: u32, namespace: &Namespace, record: &mut Record) -> Result<(), Errno> {
    for (id, perm, queue) in listed(|see| see(&namespace.msg.table.lock()))? {
        let own = record
            .message_queues
            .last()
            .map_or(1, |last| last.number + 1);
        let (count, times) = {
            let state = queue.state.lock();
            (state.queue.len(), state.times)
        };
        if count > MessageQueue::MOST {
            return Err(refused(&TOO_MANY_MESSAGES));
        }
        let mut letters = list_of(count)?;
        let mut writer = Writer::new(&mut record.waiting, Holder::messages(own));
        for at in 0..count {
            // The memory for its bytes is there before the lock is taken.
            let len = |state: &msg::State| state.queue.get(at).map(|own| own.data.len());
            let room = list_of(len(&queue.state.lock()).ok_or(Errno::EAGAIN)?)?;
            let message = queue.state.lock().queue.copy(at, usize::MAX, room);
            let Message { kind, data } = message.map_err(|_| Errno::EAGAIN)?;
            let len = u32::try_from(data.len()).map_err(|_| Errno::EFBIG)?;
            writer.add(&data).map_err(|_| Errno::ENOMEM)?;
            letters.push(Letter { kind, len });
            reschedule_if_needed();
        }
        // Without `..`, as whoever adds a field has to see to it here.
        let msg::Times {
            room,
            sender,
            receiver,
            sent,
            received,
            changed,
        } = times;
        let recorded = MessageQueue {
            number: own,
            granted: granted(number, id, perm),
            room,
            sender,
            receiver,
            times: [sent, received, changed],
            letters,
        };
        push(&mut record.message_queues, recorded)?;
    }
    Ok(())
}

/// The namespaces whose segments `space` maps. One comes once for all mappings
/// with none of another between them, so mostly once.
pub fn shown_in(space: &AddressSpace) -> impl Iterator<Item = &Arc<Namespace>> {
    let mut last: Option<&Arc<Namespace>> = None;
    space.vmas().filter_map(move |vma| {
        let VmaName::Segment(attached) = &vma.name else {
            return None;
        };
        let own = attached.namespace();
        let is_again = last.replace(own).is_some_and(|last| Arc::ptr_eq(last, own));
        (!is_again).then_some(own)
    })
}

/// What the last kernel had in its IPC namespaces.
pub struct Arrived {
    /// Where each segment is, in the order of their numbers.
    segments: Vec<(u32, Arc<Namespace>, i32)>,
    sets: Vec<(u32, Arc<sem::Shared>)>,
}

impl Arrived {
    /// Puts all that `record` has into the namespace that `find` has for its
    /// number. The files of segments are at the places that `file` knows.
    pub fn of(
        record: &Record,
        find: impl Fn(u32) -> Result<Arc<Namespace>, Why>,
        mut file: impl FnMut(&Place) -> Result<Path, Why>,
    ) -> Result<Self, Why> {
        for left in &record.ipc {
            find(left.namespace)?.go_on(left);
        }
        let mut segments = list_of(record.segments.len()).map_err(|_| Why::NoMemory)?;
        for left in &record.segments {
            let namespace = find(left.granted.namespace)?;
            namespace.put_segment(left, file(&left.file)?)?;
            segments.push((left.number, namespace, left.granted.id));
            reschedule_if_needed();
        }
        let mut sets = list_of(record.semaphore_sets.len()).map_err(|_| Why::NoMemory)?;
        for left in &record.semaphore_sets {
            let set = find(left.granted.namespace)?.put_set(left)?;
            sets.push((left.number, set));
            reschedule_if_needed();
        }
        for left in &record.message_queues {
            let messages = record.waiting_in(&Holder::messages(left.number));
            find(left.granted.namespace)?.put_queue(left, messages)?;
            reschedule_if_needed();
        }
        Ok(Self { segments, sets })
    }

    /// What a mapping of the segment with this number has of it.
    pub fn attach(&self, number: u32) -> Result<Attachment, Errno> {
        let at = self.segments.binary_search_by_key(&number, |own| own.0);
        let (_, namespace, id) = &self.segments[at.map_err(|_| Errno::EINVAL)?];
        Attachment::arrived(namespace, *id)
    }

    /// Has the end of `undo` take back what the last kernel `left`.
    pub fn take_back(&self, left: &SemaphoreUndo, undo: &sem::Undo) -> Result<(), Why> {
        let SemaphoreUndo {
            set,
            owner: _,
            changes,
        } = left;
        let at = self.sets.binary_search_by_key(set, |own| own.0);
        let set = &self.sets[at.map_err(|_| Why::Value("no such set"))?].1;
        let mut room = list_of(set.count).map_err(|_| Why::NoMemory)?;
        room.resize(set.count, 0);
        let mut state = set.state.lock();
        let set = state.set.as_mut().ok_or(Why::Value("a set that is gone"))?;
        set.give_undo(undo.owner, room);
        for Change { semaphore, by } in changes {
            set.set_undo(undo.owner, *semaphore as usize, *by)
                .map_err(|_| Why::Value("a change that no semaphore has"))?;
        }
        Ok(())
    }

    /// What a thread of process `pid` waits for as it did when the last kernel
    /// `left`, and has its end `undo`. All that this [takes
    /// back](Self::take_back) is there by now, and so is whoever comes before the
    /// thread in the line.
    pub fn wait(
        &self,
        left: &SemaphoreWait,
        pid: Pid,
        undo: Option<&sem::Undo>,
    ) -> Result<sem::Wait, Why> {
        let waiter = Arc::new(sem::Waiter::new());
        let waited = match &left.now {
            WaitNow::For(waited) => waited,
            WaitNow::Done => {
                waiter.finish(Ok(()));
                return Ok(sem::Wait { set: None, waiter });
            }
            WaitNow::Failed(why) => {
                waiter.finish(Err(error_again(*why)?));
                return Ok(sem::Wait { set: None, waiter });
            }
        };
        let mut ops = list_of(waited.operations.len()).map_err(|_| Why::NoMemory)?;
        ops.extend(waited.operations.iter().map(op));
        let owner = match ops.iter().any(|op| op.undo) {
            true => undo.map(|undo| undo.owner),
            false => Some(0),
        };
        let caller = Caller {
            pid,
            owner: owner.ok_or(Why::Value("operations that nobody takes back"))?,
        };
        let at = self.sets.binary_search_by_key(&waited.set, |own| own.0);
        let own = &self.sets[at.map_err(|_| Why::Value("no such set"))?].1;
        let mut state = own.state.lock();
        let set = state.set.as_mut().ok_or(Why::Value("a set that is gone"))?;
        match set.operate(&ops, caller, &mut Vec::new()) {
            Ok(Attempt::Blocked(blocking)) => set.wait(ops, caller, blocking, waiter.clone()),
            _ => return Err(Why::Value("operations that need not wait")),
        }
        let set = Some(own.clone());
        Ok(sem::Wait { set, waiter })
    }
}

/// Whether this kernel has what the thread of `left` hears of its wait.
pub fn check(left: &SemaphoreWait) -> Result<(), Why> {
    match left.now {
        WaitNow::Failed(why) => error_again(why).map(drop),
        WaitNow::For(_) | WaitNow::Done => Ok(()),
    }
}

fn error_again(number: i32) -> Result<Errno, Why> {
    let known = Errno::ALL.into_iter().find(|own| *own as i32 == number);
    known.ok_or(Why::Value("no such error"))
}

fn op(left: &Operation) -> Op {
    let Operation {
        semaphore,
        change,
        is_hasty,
        is_undone,
    } = *left;
    Op {
        semaphore: semaphore as usize,
        change,
        nowait: is_hasty,
        undo: is_undone,
    }
}

/// The error for an object that finds no place in its table.
fn no_place(_: Errno) -> Why {
    Why::Value("a place that is taken")
}

fn perm(left: &Granted) -> Perm {
    // Without `..`, as whoever adds a field has to see to it here.
    let Granted {
        namespace: _,
        id: _,
        key,
        user,
        group,
        creator_user,
        creator_group,
        mode,
    } = *left;
    Perm {
        key,
        uid: user,
        gid: group,
        cuid: creator_user,
        cgid: creator_group,
        mode,
    }
}

fn next(left: &Table) -> Next {
    let Table {
        place,
        requested,
        last,
        sequence,
    } = *left;
    Next {
        place,
        requested,
        last,
        sequence,
    }
}

impl Namespace {
    fn go_on(&self, left: &Ipc) {
        let Ipc {
            namespace: _,
            segments,
            sets,
            queues,
            segment_limits,
            set_limits,
            queue_limits,
            posix_limits,
        } = left;
        let Self { shm, sem, msg, .. } = self;
        shm.table.lock().ids.go_on_with(next(segments));
        sem.table.lock().ids.go_on_with(next(sets));
        msg.table.lock().go_on_with(next(queues));
        let limits = [&shm.max, &shm.all, &shm.count].into_iter();
        let limits = limits.chain([&sem.per_set, &sem.all, &sem.ops, &sem.count]);
        let limits = limits.chain([&msg.message, &msg.room, &msg.count]);
        let limits = limits.chain(self.mqueue.limits());
        let left = segment_limits.iter().chain(set_limits);
        let left = left.chain(queue_limits).chain(posix_limits);
        limits.zip(left).for_each(|(limit, left)| limit.set(*left));
    }

    fn put_segment(&self, left: &parts::Segment, file: Path) -> Result<(), Why> {
        let parts::Segment {
            number: _,
            granted,
            file: _,
            size,
            creator,
            last,
            times: [attach_time, detach_time, change_time],
        } = left;
        let segment = Segment {
            file,
            size: *size,
            attached: 0,
            creator: *creator,
            last: *last,
            attach_time: *attach_time,
            detach_time: *detach_time,
            change_time: *change_time,
        };
        let pages = segment.pages();
        let mut table = self.shm.table.lock();
        let put = table.ids.put(granted.id, perm(granted), segment);
        put.map_err(no_place)?;
        table.pages = table.pages.saturating_add(pages);
        Ok(())
    }

    fn put_set(&self, left: &SemaphoreSet) -> Result<Arc<sem::Shared>, Why> {
        let SemaphoreSet {
            number: _,
            granted,
            times: [operated, changed],
            semaphores,
        } = left;
        let count = semaphores.len();
        let mut own = list_of(count).map_err(|_| Why::NoMemory)?;
        for left in semaphores {
            let semaphore = Semaphore::new(left.value.into(), left.changer);
            own.push(semaphore.ok_or(Why::Value("a value that no semaphore has"))?);
        }
        let set = Arc::new(sem::Shared {
            count,
            state: IrqSpinLock::new(sem::State {
                set: Some(Set::in_pieces(own, sem::PIECE)),
                operated: *operated,
                changed: *changed,
            }),
        });
        let mut table = self.sem.table.lock();
        let put = table.ids.put(granted.id, perm(granted), set.clone());
        put.map_err(no_place)?;
        table.semaphores += count;
        Ok(set)
    }

    fn put_queue(&self, left: &MessageQueue, mut bytes: Reader<'_>) -> Result<(), Why> {
        let MessageQueue {
            number: _,
            granted,
            room,
            sender,
            receiver,
            times: [sent, received, changed],
            letters,
        } = left;
        let mut queue = Queue::default();
        for Letter { kind, len } in letters {
            let len = *len as usize;
            let mut data = list_of(len).map_err(|_| Why::NoMemory)?;
            data.resize(len, 0);
            bytes.take(&mut data)?;
            // Nobody waits for one yet.
            queue.send(Message { kind: *kind, data }, &mut Vec::new());
            reschedule_if_needed();
        }
        let times = msg::Times {
            room: *room,
            sender: *sender,
            receiver: *receiver,
            sent: *sent,
            received: *received,
            changed: *changed,
        };
        let queue = msg::Shared::new(queue, times);
        let put = self.msg.table.lock().put(granted.id, perm(granted), queue);
        put.map_err(no_place)
    }
}
