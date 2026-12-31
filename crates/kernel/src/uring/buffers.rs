//! Groups of buffers that a program provides, of which a request takes one,
//! or several, only once there is something to put in.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};

use abi::{uring::*, Errno, Iovec};
use uring::buffers::{completion_flags, Queue, TAIL};

use super::{Result, Ring, Room, User};
use crate::{mm::user::Area, sync::IrqSpinLock, uaccess};

/// The most buffers in a group without a ring of its own.
const MOST: usize = 1 << 16;

/// A buffer, which an incremental ring may have used the first part of.
#[derive(Clone, Copy, Debug)]
pub(super) struct Provided {
    pub address: u64,
    pub length: u32,
    pub id: u16,
}

enum Source {
    /// Buffers that `PROVIDE_BUFFERS` gave.
    List,
    /// A ring that the program fills.
    Ring {
        area: Area,
        queue: Queue,
        /// With how much left a buffer that was used in part is used again.
        /// `None` if none is.
        leftover: Option<u32>,
    },
}

struct State {
    source: Source,
    /// The buffers of a list, or those taken from a ring that came back.
    ready: VecDeque<Provided>,
    /// What the group has set aside for itself, by how many buffers it has
    /// had at most.
    room: Room,
    most: usize,
}

pub(super) struct Group {
    state: IrqSpinLock<State>,
    /// Whether the kernel made the memory of the ring.
    pub is_mapped: bool,
}

impl Group {
    fn list(user: &Arc<User>) -> Result<Group> {
        let room = Room::take(user, size_of::<Group>() as u64)?;
        Ok(Group {
            state: IrqSpinLock::new(State {
                source: Source::List,
                ready: VecDeque::new(),
                room,
                most: 0,
            }),
            is_mapped: false,
        })
    }

    pub fn ring(
        area: Area,
        queue: Queue,
        leftover: Option<u32>,
        is_mapped: bool,
        room: Room,
    ) -> Group {
        Group {
            state: IrqSpinLock::new(State {
                source: Source::Ring {
                    area,
                    queue,
                    leftover,
                },
                ready: VecDeque::new(),
                room,
                most: 0,
            }),
            is_mapped,
        }
    }

    /// Whether it has no buffers of its own.
    pub fn is_empty(&self) -> bool {
        self.state.lock().ready.is_empty()
    }

    pub fn is_ring(&self) -> bool {
        matches!(self.state.lock().source, Source::Ring { .. })
    }

    /// The memory of the ring, for the program to map.
    pub fn pages(&self) -> Option<Arc<crate::mm::user::KernelPages>> {
        match &self.state.lock().source {
            Source::Ring { area, .. } => Some(area.pages().clone()),
            Source::List => None,
        }
    }

    /// Which buffer of the ring is the next.
    pub fn head(&self) -> Option<u16> {
        let state = self.state.lock();
        match &state.source {
            Source::Ring { queue, .. } => Some(queue.head.wrapping_sub(state.ready.len() as u16)),
            Source::List => None,
        }
    }

    /// Takes the next buffer, or with `bundle` as many as `most` bytes need.
    pub fn take(self: &Arc<Self>, most: u64, bundle: bool) -> Option<Taken> {
        /// The most buffers of one bundle.
        const BUNDLE: usize = 256;
        let mut state = self.state.lock();
        let first = state.next()?;
        let mut rest = Vec::new();
        let mut length = u64::from(first.length);
        while bundle && length < most && rest.len() + 1 < BUNDLE {
            let Some(next) = state.next() else {
                break;
            };
            length += u64::from(next.length);
            rest.push(next);
        }
        drop(state);
        Some(Taken {
            group: self.clone(),
            first: Some(first),
            rest,
        })
    }

    fn give_back(&self, buffers: impl DoubleEndedIterator<Item = Provided>) {
        let mut state = self.state.lock();
        for buffer in buffers.rev() {
            state.ready.push_front(buffer);
        }
    }

    fn leftover(&self) -> Option<u32> {
        match self.state.lock().source {
            Source::Ring { leftover, .. } => leftover,
            Source::List => None,
        }
    }
}

impl State {
    fn next(&mut self) -> Option<Provided> {
        if let Some(buffer) = self.ready.pop_front() {
            return Some(buffer);
        }
        let Source::Ring { area, queue, .. } = &mut self.source else {
            return None;
        };
        let tail = area.half(TAIL).load(core::sync::atomic::Ordering::Acquire);
        if queue.filled(tail) == 0 {
            return None;
        }
        let entry: Buf = area.read(queue.place(0));
        queue.advance(1);
        Some(Provided {
            address: entry.addr,
            length: entry.len,
            id: entry.bid,
        })
    }
}

/// Buffers that a request has from a group. Those it does not use go back.
pub(super) struct Taken {
    group: Arc<Group>,
    first: Option<Provided>,
    rest: Vec<Provided>,
}

impl Taken {
    /// The buffers as vectors of no more than `most` bytes in all.
    pub fn vectors(&self, most: u64) -> Vec<Iovec> {
        let mut left = most;
        self.first
            .iter()
            .chain(&self.rest)
            .map(|buffer| {
                let iov_len = u64::from(buffer.length).min(left);
                left -= iov_len;
                Iovec {
                    iov_base: buffer.address,
                    iov_len,
                }
            })
            .collect()
    }

    /// Whether all of them are where a program's memory can be.
    pub fn are_in_reach(&self) -> bool {
        let mut buffers = self.first.iter().chain(&self.rest);
        buffers.all(|buffer| uaccess::user_range(buffer.address, buffer.length as usize))
    }

    /// The only buffer, as a vector of no more than `most` bytes.
    pub fn one(&self, most: u64) -> Option<Iovec> {
        let first = self.first.filter(|_| self.rest.is_empty())?;
        Some(Iovec {
            iov_base: first.address,
            iov_len: u64::from(first.length).min(most),
        })
    }

    /// Gives back what `used` bytes did not need, and returns what the
    /// completion says about the buffers.
    pub fn used(mut self, used: u64) -> u32 {
        let first = self.first.take().expect("a request has one at least");
        let mut flags = completion_flags(first.id);
        let leftover = self.group.leftover();
        let mut left = used;
        let mut unused = Vec::new();
        let rest = core::mem::take(&mut self.rest);
        for (at, buffer) in core::iter::once(first).chain(rest).enumerate() {
            let used = left.min(buffer.length.into()) as u32;
            left -= u64::from(used);
            let rest = buffer.length - used;
            let is_over = match leftover {
                None => used > 0 || at == 0,
                Some(least) => rest == 0 || used > 0 && rest < least,
            };
            if is_over {
                continue;
            }
            if used > 0 || at == 0 {
                flags |= IORING_CQE_F_BUF_MORE;
            }
            unused.push(Provided {
                address: buffer.address + u64::from(used),
                length: rest,
                id: buffer.id,
            });
        }
        if !unused.is_empty() {
            self.group.give_back(unused.into_iter());
        }
        flags
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        if let Some(first) = self.first.take() {
            let rest = core::mem::take(&mut self.rest);
            self.group.give_back(core::iter::once(first).chain(rest));
        }
    }
}

impl Ring {
    /// Takes from group `id` what a request of `most` bytes needs.
    pub(super) fn take_buffer(&self, id: u16, most: u64, bundle: bool) -> Result<Taken> {
        let group = self.groups.lock().get(&id).cloned();
        group
            .and_then(|group| group.take(most, bundle))
            .ok_or(Errno::ENOBUFS)
    }

    /// Adds `count` buffers of `length` bytes each, the first at `address`
    /// and of number `id`, to group `group`.
    pub(super) fn provide(
        &self,
        group: u16,
        count: u32,
        address: u64,
        length: u32,
        id: u16,
    ) -> Result {
        let known = self.groups.lock().get(&group).cloned();
        let group = match known {
            Some(known) => known,
            None => {
                let new = Arc::new(Group::list(&self.user)?);
                self.groups.lock().entry(group).or_insert(new).clone()
            }
        };
        let mut state = group.state.lock();
        if !matches!(state.source, Source::List) {
            return Err(Errno::EINVAL);
        }
        let kept = state.ready.len() + count as usize;
        if kept > MOST {
            return Err(Errno::EOVERFLOW);
        }
        if kept > state.most {
            let more = (kept - state.most) * size_of::<Provided>();
            state.room.grow(more as u64)?;
            state.most = kept;
        }
        let buffers = (0..count).map(|at| Provided {
            address: address + u64::from(at) * u64::from(length),
            length,
            id: id.wrapping_add(at as u16),
        });
        state.ready.extend(buffers);
        Ok(0)
    }

    /// Takes up to `count` buffers out of group `group`, and returns how many
    /// there were.
    pub(super) fn unprovide(&self, group: u16, count: u32) -> Result {
        let group = self.groups.lock().get(&group).cloned();
        let group = group.ok_or(Errno::ENOENT)?;
        let mut state = group.state.lock();
        if !matches!(state.source, Source::List) {
            return Err(Errno::EINVAL);
        }
        let count = state.ready.len().min(count as usize);
        state.ready.drain(..count);
        Ok(count as u64)
    }
}
