//! The message queues of POSIX on their way to the next kernel. It makes each
//! directory with the filesystem that it is, before anybody looks for a name in
//! there, and has a queue tell its process of messages once that is there.
//! Whoever waited for a message or for room asks again.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::Bound,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use ::ipc::mq;
use abi::{Errno, Signal};
use handover::{
    parts::{self, Holder, PosixLetter, PosixQueue, QueueDirectory, Signalled},
    sort_by_key,
    waiting::{Reader, Writer},
    Record, Why,
};
use vfs::{Dev, FileSystem, OpenFile, NAME_MAX};

use super::{How, Letter, Queue, Queues, Room, State, Told};
use crate::{
    fs::{attributes::Attributes, places::Places},
    ipc::Namespace,
    kexec::{
        memory::{bytes_of, list_of, push},
        programs::refused,
    },
    poll::Head,
    process::{leave::shared::Shared, Process, QUEUE_BYTES},
    sched::reschedule_if_needed,
    sync::IrqSpinLock,
};

const OF_NOBODY: &str = "the message queues of an IPC namespace that nobody is in";
const TELLS_A_THREAD: &str = "a message queue that tells a thread of messages";

/// The numbers of the queues, by their addresses.
#[derive(Default)]
pub struct Numbers(Vec<(usize, u32)>);

impl Numbers {
    pub fn number_of(&self, queue: &Arc<Queue>) -> Result<u32, Errno> {
        let address = Arc::as_ptr(queue).addr();
        let place = self.0.binary_search_by_key(&address, |(own, _)| *own);
        place
            .map(|at| self.0[at].1)
            .map_err(|_| refused(&OF_NOBODY))
    }

    /// Adds `queue` of `namespace` to `record`, with a number.
    fn add(
        &mut self,
        queue: &Queue,
        namespace: u32,
        name: Option<&[u8]>,
        record: &mut Record,
    ) -> Result<(), Errno> {
        let last = record.posix_queues.last();
        let number = last.map_or(1, |last| last.number + 1);
        push(&mut self.0, (ptr::from_ref(queue).addr(), number))?;
        let recorded = queue.recorded(number, namespace, name, record)?;
        push(&mut record.posix_queues, recorded)?;
        reschedule_if_needed();
        Ok(())
    }
}

/// Adds the queues of the `namespaces`, which are in the order of their numbers,
/// to `record`, among them those that only `files` lead to.
pub fn add<'a>(
    namespaces: impl Iterator<Item = (u32, &'a Arc<Namespace>)>,
    files: &Shared<OpenFile>,
    places: &mut Places<'_>,
    record: &mut Record,
) -> Result<Numbers, Errno> {
    let open = files.all().filter_map(|(_, file)| file.ops_as::<Queue>());
    let open = Shared::of(open)?;
    let mut numbers = Numbers::default();
    for (namespace, own) in namespaces {
        let queues = &own.mqueue;
        if !queues.was_seen() {
            continue;
        }
        let filesystem: Arc<dyn FileSystem> = queues.clone();
        let filesystem = places.number_of_made(&filesystem)?;
        push(
            &mut record.queue_directories,
            queues.recorded(namespace, filesystem),
        )?;
        let mut name = list_of(NAME_MAX)?;
        while let Some(queue) = queues.after(&mut name) {
            numbers.add(&queue, namespace, Some(&name), record)?;
        }
        let nameless = open.list().iter().filter(|queue| {
            queue.unlinked.load(Ordering::Relaxed)
                && ptr::eq(queue.queues.as_ptr(), Arc::as_ptr(queues))
        });
        for queue in nameless {
            numbers.add(queue, namespace, None, record)?;
        }
    }
    sort_by_key(&mut numbers.0, |(address, _)| *address);
    Ok(numbers)
}

/// Why the next kernel cannot make `queues` again, if it cannot.
pub fn why_not_left(queues: &Queues) -> Option<&'static str> {
    let is_nobodys = queues.is_nobodys.load(Ordering::Relaxed);
    is_nobodys.then_some(OF_NOBODY)
}

impl Queues {
    /// Whether anybody could tell it from a new one.
    fn was_seen(&self) -> bool {
        self.dev.get().is_some() || self.next_ino.load(Ordering::Relaxed) > super::ROOT_INO + 1
    }

    /// The first queue whose name comes after `name`, which is that name then.
    /// It has room for any, as nothing asks for memory under the lock.
    fn after(&self, name: &mut Vec<u8>) -> Option<Arc<Queue>> {
        let names = self.names.lock();
        let later = (Bound::Excluded(&name[..]), Bound::Unbounded);
        let (next, queue) = names.range::<[u8], _>(later).next()?;
        name.clear();
        name.extend_from_slice(next);
        Some(queue.clone())
    }

    /// Why the next kernel cannot have what is in there, if it cannot.
    pub fn in_the_way(&self) -> Option<&'static str> {
        let names = self.names.lock();
        let mut all = names.values();
        all.any(|queue| queue.tells_a_thread())
            .then_some(TELLS_A_THREAD)
    }

    fn recorded(&self, namespace: u32, filesystem: u32) -> QueueDirectory {
        // Without `..`, as whoever adds a field has to see to it here.
        let Queues {
            // The filesystem has it.
            dev: _,
            root,
            name_lock: _,
            // Each has a place of its own in the record.
            names: _,
            next_ino,
            // Follows from those.
            existing: _,
            // The tables of the namespace have the limits.
            most_messages: _,
            most_size: _,
            messages: _,
            size: _,
            count: _,
            is_nobodys: _,
        } = self;
        QueueDirectory {
            namespace,
            filesystem,
            root: root.attributes.recorded(),
            next_inode: next_ino.load(Ordering::Relaxed),
        }
    }

    /// Has these be the ones that the last kernel `left`, as a filesystem with
    /// the number `dev`. The queues of `record` that are in there join `all`, by
    /// their numbers. Nobody hears of messages yet.
    pub fn go_on_as(
        self: &Arc<Self>,
        left: &QueueDirectory,
        dev: Dev,
        record: &Record,
        all: &mut BTreeMap<u32, Arc<Queue>>,
    ) -> Result<(), Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let QueueDirectory {
            namespace,
            filesystem: _,
            root,
            next_inode,
        } = left;
        self.dev.call_once(|| dev);
        self.root.attributes.go_on_as(root);
        self.next_ino.store(*next_inode, Ordering::Relaxed);
        let own = record.posix_queues.iter();
        for left in own.filter(|own| own.namespace == *namespace) {
            let bytes = record.waiting_in(&Holder::posix_messages(left.number));
            all.insert(left.number, self.put(left, bytes)?);
            reschedule_if_needed();
        }
        Ok(())
    }

    fn put(self: &Arc<Self>, left: &PosixQueue, mut bytes: Reader<'_>) -> Result<Arc<Queue>, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let PosixQueue {
            number: _,
            namespace: _,
            inode,
            name,
            file,
            counts_for,
            most_messages,
            most_bytes,
            // Its process is not there yet.
            told: _,
            letters,
        } = left;
        let room = Room {
            messages: *most_messages,
            size: *most_bytes,
        };
        let mut queue = mq::Queue::new(room);
        for PosixLetter { priority, len } in letters {
            let mut data = list_of(*len as usize).map_err(|_| Why::NoMemory)?;
            data.resize(*len as usize, 0);
            bytes.take(&mut data)?;
            queue.send(Letter {
                priority: *priority,
                data,
            });
            reschedule_if_needed();
        }
        // It was within the limit once.
        let counted = QUEUE_BYTES.add(*counts_for, room.cost(), u64::MAX);
        let queue = Arc::new_cyclic(|this| Queue {
            this: this.clone(),
            queues: Arc::downgrade(self),
            ino: *inode,
            attributes: Attributes::arrived(file),
            unlinked: AtomicBool::new(name.is_none()),
            state: IrqSpinLock::new(State { queue, told: None }),
            head: Arc::new(Head::new()),
            counted: counted.expect("no limit"),
        });
        self.existing.fetch_add(1, Ordering::Relaxed);
        if let Some(name) = name {
            self.names.lock().insert(name.0.clone(), queue.clone());
        }
        Ok(queue)
    }
}

impl Queue {
    pub fn is_unlinked(&self) -> bool {
        self.unlinked.load(Ordering::Relaxed)
    }

    fn tells_a_thread(&self) -> bool {
        let state = self.state.lock();
        let told = state.told.as_ref();
        told.is_some_and(|told| matches!(told.how, How::Cookie(..)))
    }

    /// Why the next kernel cannot have it for who has it open, unless a name
    /// leads to it, where [`Queues::in_the_way`] says so.
    pub fn why_not_left(&self) -> Option<&'static str> {
        (self.is_unlinked() && self.tells_a_thread()).then_some(TELLS_A_THREAD)
    }

    /// It with this number in the record, which gets the bytes of its messages.
    pub fn recorded(
        &self,
        number: u32,
        namespace: u32,
        name: Option<&[u8]>,
        record: &mut Record,
    ) -> Result<PosixQueue, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Queue {
            this: _,
            queues: _,
            ino,
            attributes,
            // It has no name then.
            unlinked: _,
            state,
            // Those who wait ask again.
            head: _,
            counted,
        } = self;
        if self.tells_a_thread() {
            return Err(refused(&TELLS_A_THREAD));
        }
        let (room, len, told) = {
            let state = state.lock();
            let told = state.told.clone();
            (state.queue.room(), state.queue.len() as usize, told)
        };
        // Without the lock, as this may be the last to have the process.
        let told = told.and_then(|told| told.recorded());
        let mut letters = list_of(len)?;
        let mut writer = Writer::new(&mut record.waiting, Holder::posix_messages(number));
        let mut last = None;
        for _ in 0..len {
            // The memory for its bytes is there before the lock is taken.
            let next = state
                .lock()
                .queue
                .following(last)
                .map(|(_, data)| data.len());
            let mut data: Vec<u8> = list_of(next.ok_or(Errno::EAGAIN)?)?;
            let place = {
                let state = state.lock();
                let (place, own) = state.queue.following(last).ok_or(Errno::EAGAIN)?;
                if own.len() > data.capacity() {
                    return Err(Errno::EAGAIN);
                }
                data.extend_from_slice(own);
                place
            };
            writer.add(&data).map_err(|_| Errno::ENOMEM)?;
            letters.push(PosixLetter {
                priority: place.0,
                len: data.len() as u32,
            });
            last = Some(place);
            reschedule_if_needed();
        }
        Ok(PosixQueue {
            number,
            namespace,
            inode: *ino,
            name: name.map(bytes_of).transpose()?,
            file: attributes.recorded(),
            counts_for: counted.uid(),
            most_messages: room.messages,
            most_bytes: room.size,
            told,
            letters,
        })
    }

    /// Has it tell `process` of the next message, which the last kernel `left`.
    pub fn go_on_telling(&self, left: &parts::Told, process: &Arc<Process>) {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Told {
            process: _,
            is_another_program,
            signal,
        } = left;
        let how = match signal {
            Some(Signalled { signal, value }) => super::with_signal(Signal(*signal), *value),
            None => How::Nothing,
        };
        self.state.lock().told = Some(Told {
            process: Arc::downgrade(process),
            // The number of a program that is over never comes back.
            execs: process.execs().wrapping_sub((*is_another_program).into()),
            how,
        });
    }
}

impl Told {
    /// Nothing if the process is gone.
    fn recorded(&self) -> Option<parts::Told> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Told {
            process,
            execs,
            how,
        } = self;
        let process = Weak::upgrade(process).filter(|process| process.is_there())?;
        let signal = match how {
            How::Signal(info) => Some(Signalled {
                signal: info.si_signo as u32,
                value: info._sifields[1],
            }),
            How::Nothing | How::Cookie(..) => None,
        };
        Some(parts::Told {
            process: process.pid(),
            is_another_program: process.execs() != *execs,
            signal,
        })
    }
}
