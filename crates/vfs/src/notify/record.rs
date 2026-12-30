//! What an instance of `inotify` watches and heard, on its way to another
//! kernel.

use alloc::{
    boxed::Box,
    collections::VecDeque,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{ops::Bound, result::Result, sync::atomic::Ordering};

use abi::WatchMask;
use handover::{
    parts::{self, Heard, Watch, Watcher, Watches},
    Bytes, Record, Why,
};

use super::{with, Event, Held, Identity, Instance, Mark, Queue, State, COOKIE, KEPT};
use crate::{pause, FileSystem, Inode, NAME_MAX};

/// A file with the filesystem that it is in.
pub type Watched = (Arc<dyn FileSystem>, Arc<dyn Inode>);

/// Finds a file for [`Instance::take_watches`]: by the number of its filesystem
/// in the record, and by its own there.
pub type FileOf<'a> = dyn FnMut(u32, u64) -> Result<Watched, Why> + 'a;

/// How many watches are read with the registry locked. They lie on the stack, of
/// which a thread that starts another kernel has little.
const AT_ONCE: usize = 16;

impl Instance {
    /// Calls `visit` for each filesystem that it watches files of, once for all
    /// watches in a row that are on the same one. Leaves out one that is gone.
    /// Ends with the first error.
    pub fn visit_filesystems<E>(
        &self,
        mut visit: impl FnMut(&Arc<dyn FileSystem>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut last = Bound::Unbounded;
        let mut known = None;
        loop {
            let mut seen = 0;
            let other = with(|registry, _| {
                let state = self.queue.state.lock();
                let rest = state.watches.range((last, Bound::Unbounded));
                for (&wd, &identity) in rest.take(AT_ONCE) {
                    seen += 1;
                    last = Bound::Excluded(wd);
                    let filesystem = &registry.mark(identity, &self.queue).filesystem;
                    let is_same = |known| Weak::ptr_eq(known, filesystem);
                    if !known.as_ref().is_some_and(is_same) {
                        return Some(filesystem.clone());
                    }
                }
                None
            });
            if let Some(filesystem) = &other {
                if let Some(filesystem) = filesystem.upgrade() {
                    visit(&filesystem)?;
                }
                known = other;
            } else if seen < AT_ONCE {
                return Ok(());
            }
            pause();
        }
    }

    /// Calls `visit` for each file that it watches, with its filesystem, in the
    /// order of the watches. Leaves out one whose filesystem is gone, which is
    /// about to end. Ends with the first error.
    fn visit<E>(
        &self,
        mut visit: impl FnMut(i32, WatchMask, &Arc<dyn FileSystem>, &Arc<dyn Inode>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut last = Bound::Unbounded;
        loop {
            let mut some = [const { None }; AT_ONCE];
            with(|registry, _| {
                let state = self.queue.state.lock();
                let rest = state.watches.range((last, Bound::Unbounded));
                for (place, (&wd, &identity)) in some.iter_mut().zip(rest) {
                    let mark = registry.mark(identity, &self.queue);
                    let filesystem = mark.filesystem.clone();
                    *place = Some((wd, mark.mask, filesystem, Arc::clone(&mark.inode)));
                }
            });
            for (wd, mask, filesystem, inode) in some.iter_mut().filter_map(Option::take) {
                last = Bound::Excluded(wd);
                if let Some(filesystem) = filesystem.upgrade() {
                    visit(wd, mask, &filesystem, &inode)?;
                }
            }
            let is_over = {
                let state = self.queue.state.lock();
                state
                    .watches
                    .range((last, Bound::Unbounded))
                    .next()
                    .is_none()
            };
            if is_over {
                return Ok(());
            }
            pause();
        }
    }

    /// The instance that is open as `file`, whose watches and events go to
    /// `record`. `number_of` has the number that the filesystem of each file has
    /// in there. Nobody uses it meanwhile.
    pub fn recorded(
        &self,
        file: u32,
        mut number_of: impl FnMut(&Arc<dyn FileSystem>, &Arc<dyn Inode>) -> Result<u32, Why>,
        record: &mut Record,
    ) -> Result<Watcher, Why> {
        let mut watches = Vec::new();
        let mut count = 0;
        self.visit(|descriptor, mask, filesystem, inode| {
            if watches.len() == Watches::MOST {
                let watches = core::mem::take(&mut watches);
                push(&mut record.watches, Watches { file, watches })?;
            }
            count += 1;
            let watch = Watch {
                descriptor,
                mask: mask.0,
                filesystem: number_of(filesystem, inode)?,
                inode: inode.kept_number(),
            };
            push(&mut watches, watch)
        })?;
        if !watches.is_empty() {
            push(&mut record.watches, Watches { file, watches })?;
        }
        // Without `..`, as whoever adds a field has to see to it here.
        let Queue {
            state,
            user,
            ready: _,
        } = &*self.queue;
        let (watched, limit, last) = {
            let State {
                // Each is read below.
                events: _,
                // These follow from the events.
                bytes: _,
                share: _,
                overflowed: _,
                limit,
                last,
                watches,
            } = &*state.lock();
            (watches.len(), *limit, *last)
        };
        if count != watched {
            return Err(Why::Value("its filesystem is gone"));
        }
        let mut copy = crate::room(NAME_MAX).map_err(|_| Why::NoMemory)?;
        for place in 0.. {
            copy.clear();
            // One at a time, and what asks for memory after that, as others
            // wait for the lock.
            let event = state.lock().events.get(place).map(|event| {
                let Event {
                    wd,
                    mask,
                    cookie,
                    name,
                } = event;
                copy.extend_from_slice(name);
                (*wd, mask.0, *cookie)
            });
            let Some((watch, mask, cookie)) = event else {
                break;
            };
            let event = parts::Event {
                watch,
                mask,
                cookie,
                name: Bytes(copy_of(&copy)?),
            };
            let has_room = |own: &&mut Heard| own.file == file && own.events.len() < Heard::MOST;
            match record.heard.last_mut().filter(has_room) {
                Some(own) => push(&mut own.events, event)?,
                None => {
                    let mut events = Vec::new();
                    push(&mut events, event)?;
                    push(&mut record.heard, Heard { file, events })?;
                }
            }
        }
        Ok(Watcher {
            user: *user,
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            last,
        })
    }

    /// The instance `left`, which calls `ready` as one from [`Instance::new`]
    /// does. Its user has it even if that is more than they may have by the
    /// limits, which may have changed since they made it.
    pub fn go_on(left: &Watcher, ready: impl Fn() + Send + Sync + 'static) -> Instance {
        // Without `..`, as whoever adds a field has to see to it here.
        let Watcher { user, limit, last } = *left;
        let of_user = with(|registry, _| {
            let count = registry.user(user);
            count.instances += 1;
            count.memory.clone()
        });
        let state = State {
            limit: limit as usize,
            last,
            ..State::new(of_user)
        };
        Instance {
            queue: Arc::new(Queue {
                state: lock::Mutex::new(state),
                user,
                ready: Box::new(ready),
            }),
        }
    }

    /// Watches what it `left`, with the same descriptors.
    pub fn take_watches(&self, left: &Watches, file_of: &mut FileOf<'_>) -> Result<(), Why> {
        for watch in &left.watches {
            // Without `..`, as whoever adds a field has to see to it here.
            let Watch {
                descriptor,
                mask,
                filesystem,
                inode,
            } = *watch;
            let (filesystem, inode) = file_of(filesystem, inode)?;
            let identity: Identity = inode.identity();
            let mark = Mark {
                queue: self.queue.clone(),
                wd: descriptor,
                mask: WatchMask(mask) & KEPT,
                inode: Held::new(inode),
                filesystem: Arc::downgrade(&filesystem),
                dev: filesystem.dev(),
            };
            with(|registry, _| {
                let marks = registry.marks.get(&identity).into_iter().flatten();
                if marks
                    .into_iter()
                    .any(|own| Arc::ptr_eq(&own.queue, &self.queue))
                {
                    return Err(Why::Value("two watches on one file"));
                }
                registry.insert(identity, mark);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Has these events for its reader, after those that it has.
    pub fn take_events(&self, left: &Heard) -> Result<(), Why> {
        // No list grows under the lock.
        let has = self.queue.state.lock().events.len();
        let mut room = VecDeque::new();
        let reserved = room.try_reserve(has + left.events.len());
        reserved.map_err(|_| Why::NoMemory)?;
        {
            let mut state = self.queue.state.lock();
            if room.capacity() - left.events.len() < state.events.len() {
                return Err(Why::Value("events before those of the record"));
            }
            room.append(&mut state.events);
            core::mem::swap(&mut room, &mut state.events);
        }
        drop(room);
        for event in &left.events {
            // Without `..`, as whoever adds a field has to see to it here.
            let parts::Event {
                watch,
                mask,
                cookie,
                name,
            } = event;
            // Its other half may not be read yet either, and no later rename
            // is to look like one of the two.
            COOKIE.fetch_max(*cookie, Ordering::Relaxed);
            let event = Event {
                wd: *watch,
                mask: WatchMask(*mask),
                cookie: *cookie,
                name: copy_of(&name.0)?,
            };
            self.queue.state.lock().add(event);
        }
        Ok(())
    }
}

fn copy_of(bytes: &[u8]) -> Result<Vec<u8>, Why> {
    let mut copy = crate::room(bytes.len()).map_err(|_| Why::NoMemory)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

fn push<T>(list: &mut Vec<T>, item: T) -> Result<(), Why> {
    asked::push(list, item).map_err(|_| Why::NoMemory)
}
