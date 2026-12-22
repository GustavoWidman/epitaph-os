//! `io_uring_register`: what a program tells a ring once, so that its
//! requests need not say it again.

use alloc::{
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::sync::atomic::Ordering;

use abi::{uring::*, Errno, Iovec, Pod};
use uring::{buffers::Queue, entry, restrict::Restrictions, setup::at};
use vfs::OpenFile;

use super::{
    buffers::Group,
    memory::Area,
    ops::Message,
    resources::{Buffer, Node, Table, MAX_BUFFERS, MAX_FILES},
    submit::find,
    Result, Ring, RingFile,
};
use crate::{
    eventfd::EventFd,
    mm::{asked, PAGE_SIZE},
    percpu::CpuSet,
    poll::BY_RING,
    process::{self, cred, current},
    sched,
    syscall::{between_steps, fs::opened},
    uaccess,
};

/// The rings that a thread can register.
const MAX_RINGS: usize = 16;
/// The most restrictions of a ring.
const MAX_RESTRICTIONS: u32 = 128;
const CLOCK_MONOTONIC: u32 = 1;
const CLOCK_BOOTTIME: u32 = 7;

/// The eventfd that results are announced with.
pub(super) struct Announcer {
    eventfd: Arc<EventFd>,
    /// Where its open file lies.
    file: usize,
    /// Not for results of the call that submits.
    only_late: bool,
    /// How many results there were when it last was.
    last: u32,
}

pub fn io_uring_register(fd: i32, raw_opcode: u32, address: u64, count: u32) -> Result {
    let is_registered = raw_opcode & IORING_REGISTER_USE_REGISTERED_RING != 0;
    let opcode = raw_opcode & !IORING_REGISTER_USE_REGISTERED_RING;
    if opcode >= IORING_REGISTER_LAST {
        return Err(Errno::EINVAL);
    }
    if fd == -1 {
        return match opcode {
            IORING_REGISTER_QUERY => query(address, count),
            IORING_REGISTER_SEND_MSG_RING => send_message(address, count),
            _ => Err(Errno::EINVAL),
        };
    }
    let (_file, ring) = find(fd, is_registered)?;
    if ring.has(IORING_SETUP_SINGLE_ISSUER) {
        let issuer = ring.issuer.lock().clone();
        let is_other = !core::ptr::eq(issuer.as_ptr(), Arc::as_ptr(&sched::current()));
        if !issuer.ptr_eq(&Weak::new()) && is_other {
            return Err(Errno::EEXIST);
        }
    }
    if ring.is_restricted.load(Ordering::Acquire) {
        let limits = ring.limits.lock();
        if !limits
            .as_ref()
            .is_some_and(|limits| limits.allows_register(opcode))
        {
            return Err(Errno::EACCES);
        }
    }
    ring.register(opcode, address, count)
}

/// Reads the `count` values at `address`.
fn read_all<T: Pod>(address: u64, count: u32) -> Result<Vec<T>> {
    let bytes = uaccess::read_vec(address, count as usize * size_of::<T>())?;
    asked::list(count as usize, T::all_from(&bytes))
}

/// What `make` makes of every one of `items`. Of one that cannot be made,
/// nobody hears that those before it are gone.
fn all_or_none<I, T>(
    items: impl ExactSizeIterator<Item = I>,
    make: impl Fn(I) -> Result<Option<Arc<Node<T>>>>,
) -> Result<Vec<Option<Arc<Node<T>>>>> {
    let mut made = asked::room(items.len())?;
    for item in items {
        match make(item) {
            Ok(node) => made.push(node),
            Err(err) => {
                made.iter().flatten().for_each(|node| node.silence());
                return Err(err);
            }
        }
    }
    Ok(made)
}

/// `Ok` if the call has no argument, as it should not.
fn nothing(address: u64, count: u32) -> Result<()> {
    match address == 0 && count == 0 {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

fn one(address: u64, count: u32) -> Result<()> {
    match address != 0 && count == 1 {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

impl Ring {
    fn register(self: &Arc<Self>, opcode: u32, address: u64, count: u32) -> Result {
        match opcode {
            IORING_REGISTER_QUERY => query(address, count),
            IORING_REGISTER_BUFFERS => self.set_buffers(address, count, 0, false),
            IORING_REGISTER_FILES => self.set_files(address, count, 0, false),
            IORING_REGISTER_BUFFERS2 | IORING_REGISTER_FILES2 => {
                let is_files = opcode == IORING_REGISTER_FILES2;
                self.set_tagged(is_files, address, count)
            }
            IORING_UNREGISTER_BUFFERS => {
                nothing(address, count)?;
                let old = self.buffers.lock().clear();
                if old.len() > 0 {
                    Ok(0)
                } else {
                    Err(Errno::ENXIO)
                }
            }
            IORING_UNREGISTER_FILES => {
                nothing(address, count)?;
                let old = self.files.lock().clear();
                if old.len() > 0 {
                    Ok(0)
                } else {
                    Err(Errno::ENXIO)
                }
            }
            IORING_REGISTER_FILES_UPDATE => {
                let update: RsrcUpdate = uaccess::read(address)?;
                if update.resv != 0 || count == 0 {
                    return Err(Errno::EINVAL);
                }
                self.update_files(update.offset, update.data, 0, count)
            }
            IORING_REGISTER_FILES_UPDATE2 | IORING_REGISTER_BUFFERS_UPDATE => {
                if count as usize != size_of::<RsrcUpdate2>() {
                    return Err(Errno::EINVAL);
                }
                let update: RsrcUpdate2 = uaccess::read(address)?;
                if update.resv != 0 || update.resv2 != 0 || update.nr == 0 {
                    return Err(Errno::EINVAL);
                }
                let RsrcUpdate2 {
                    offset,
                    data,
                    tags,
                    nr,
                    ..
                } = update;
                match opcode {
                    IORING_REGISTER_FILES_UPDATE2 => self.update_files(offset, data, tags, nr),
                    _ => self.update_buffers(offset, data, tags, nr),
                }
            }
            IORING_REGISTER_EVENTFD | IORING_REGISTER_EVENTFD_ASYNC => {
                one(address, count)?;
                self.set_announcer(address, opcode == IORING_REGISTER_EVENTFD_ASYNC)
            }
            IORING_UNREGISTER_EVENTFD => {
                nothing(address, count)?;
                let old = self.announcer.lock().take();
                self.look_for_listeners();
                old.map(|_| 0).ok_or(Errno::ENXIO)
            }
            IORING_REGISTER_PROBE => probe(address, count),
            IORING_REGISTER_PERSONALITY => {
                nothing(address, count)?;
                self.add_personality()
            }
            IORING_UNREGISTER_PERSONALITY => {
                let id = u16::try_from(count).map_err(|_| Errno::EINVAL)?;
                let old = match address {
                    0 => self.personalities.lock().remove(&id),
                    _ => None,
                };
                old.map(|_| 0).ok_or(Errno::EINVAL)
            }
            IORING_REGISTER_RESTRICTIONS => self.restrict(address, count),
            IORING_REGISTER_ENABLE_RINGS => {
                nothing(address, count)?;
                self.enable()
            }
            IORING_REGISTER_IOWQ_AFF => set_worker_cpus(address, count),
            IORING_UNREGISTER_IOWQ_AFF => {
                nothing(address, count)?;
                current().process().workers().set_cpus(CpuSet::ALL);
                Ok(0)
            }
            IORING_REGISTER_IOWQ_MAX_WORKERS => {
                if address == 0 || count != 2 {
                    return Err(Errno::EINVAL);
                }
                let limits: [u32; 2] = uaccess::read(address)?;
                if limits.iter().any(|&limit| limit > i32::MAX as u32) {
                    return Err(Errno::EINVAL);
                }
                let old = current().process().workers().set_limits(limits);
                uaccess::write(address, &old)?;
                Ok(0)
            }
            IORING_REGISTER_RING_FDS => register_rings(address, count),
            IORING_UNREGISTER_RING_FDS => unregister_rings(address, count),
            IORING_REGISTER_PBUF_RING => {
                one(address, count)?;
                self.add_buffer_ring(address)
            }
            IORING_UNREGISTER_PBUF_RING => {
                one(address, count)?;
                self.remove_buffer_ring(address)
            }
            IORING_REGISTER_PBUF_STATUS => {
                one(address, count)?;
                self.describe_buffer_ring(address)
            }
            IORING_REGISTER_SYNC_CANCEL => {
                one(address, count)?;
                self.cancel_and_wait(address)
            }
            IORING_REGISTER_FILE_ALLOC_RANGE => {
                if address == 0 || count != 0 {
                    return Err(Errno::EINVAL);
                }
                let range: FileIndexRange = uaccess::read(address)?;
                let end = range.off.checked_add(range.len).ok_or(Errno::EOVERFLOW)?;
                if range.resv != 0 {
                    return Err(Errno::EINVAL);
                }
                self.files.lock().set_range(range.off..end)?;
                Ok(0)
            }
            IORING_REGISTER_CLOCK => {
                if address == 0 || count != 0 {
                    return Err(Errno::EINVAL);
                }
                let clock: ClockRegister = uaccess::read(address)?;
                // Both show the same, as the machine never sleeps.
                let known = [CLOCK_MONOTONIC, CLOCK_BOOTTIME].contains(&clock.clockid);
                match known && clock.resv == [0; 3] {
                    true => Ok(0),
                    false => Err(Errno::EINVAL),
                }
            }
            IORING_REGISTER_CLONE_BUFFERS => {
                one(address, count)?;
                self.clone_buffers(address)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// `FILES2` and `BUFFERS2`, whose argument has a place for tags.
    fn set_tagged(self: &Arc<Self>, is_files: bool, address: u64, size: u32) -> Result {
        if size as usize != size_of::<RsrcRegister>() {
            return Err(Errno::EINVAL);
        }
        let RsrcRegister {
            nr,
            flags,
            resv2,
            data,
            tags,
        } = uaccess::read(address)?;
        let is_sparse = flags & IORING_RSRC_REGISTER_SPARSE != 0;
        if nr == 0
            || resv2 != 0
            || flags & !IORING_RSRC_REGISTER_SPARSE != 0
            || is_sparse && data != 0
        {
            return Err(Errno::EINVAL);
        }
        match is_files {
            true => self.set_files(data, nr, tags, is_sparse),
            false => self.set_buffers(data, nr, tags, is_sparse),
        }
    }

    fn set_files(self: &Arc<Self>, data: u64, count: u32, tags: u64, is_sparse: bool) -> Result {
        if self.files.lock().len() > 0 {
            return Err(Errno::EBUSY);
        }
        if count == 0 {
            return Err(Errno::EINVAL);
        }
        if count > MAX_FILES.min(current().thread().files().limit()) {
            return Err(Errno::EMFILE);
        }
        let room = self.room(u64::from(count) * 64)?;
        let fds = match is_sparse || data == 0 {
            true => asked::filled(-1, count as usize)?,
            false => read_all::<i32>(data, count)?,
        };
        let tags = read_tags(tags, count)?;
        let slots = all_or_none(fds.into_iter().zip(tags), |(fd, tag)| {
            Ok(match fd {
                -1 if tag != 0 => return Err(Errno::EINVAL),
                -1 => None,
                fd => {
                    let file = opened(fd)?;
                    Some(self.registered(file, tag)?)
                }
            })
        })?;
        let old = core::mem::replace(&mut *self.files.lock(), Table::of(slots, room));
        drop(old);
        Ok(0)
    }

    fn set_buffers(self: &Arc<Self>, data: u64, count: u32, tags: u64, is_sparse: bool) -> Result {
        if self.buffers.lock().len() > 0 {
            return Err(Errno::EBUSY);
        }
        if count == 0 || count > MAX_BUFFERS {
            return Err(Errno::EINVAL);
        }
        let room = self.room(u64::from(count) * 64)?;
        let vectors = match is_sparse || data == 0 {
            true => asked::filled(Iovec::zeroed(), count as usize)?,
            false => read_all::<Iovec>(data, count)?,
        };
        let tags = read_tags(tags, count)?;
        let slots = all_or_none(vectors.into_iter().zip(tags), |(vector, tag)| {
            self.registered_buffer(vector, tag)
        })?;
        let old = core::mem::replace(&mut *self.buffers.lock(), Table::of(slots, room));
        drop(old);
        Ok(0)
    }

    fn registered_buffer(
        self: &Arc<Self>,
        vector: Iovec,
        tag: u64,
    ) -> Result<Option<Arc<Node<Buffer>>>> {
        match Buffer::new(vector)? {
            None if tag != 0 => Err(Errno::EINVAL),
            buffer => Ok(buffer.map(|buffer| Node::new(self, buffer, tag))),
        }
    }

    /// Replaces `count` files from `offset` on by those whose descriptors are
    /// at `data`, and returns how many it got to.
    pub(super) fn update_files(
        self: &Arc<Self>,
        offset: u32,
        data: u64,
        tags: u64,
        count: u32,
    ) -> Result {
        let there = self.files.lock().len();
        check_update(there, offset, count)?;
        let update = |at: u32| -> Result<()> {
            let fd: i32 = uaccess::read(data.wrapping_add(u64::from(at) * 4))?;
            let tag = read_tag(tags, at)?;
            if fd == IORING_REGISTER_FILES_SKIP || fd == -1 {
                if tag != 0 {
                    return Err(Errno::EINVAL);
                }
                if fd == IORING_REGISTER_FILES_SKIP {
                    return Ok(());
                }
            }
            let node = match fd {
                -1 => None,
                fd => {
                    let file = opened(fd)?;
                    Some(self.registered(file, tag)?)
                }
            };
            let old = self.files.lock().put(offset + at, &node)?;
            drop(old);
            Ok(())
        };
        as_many(count, update)
    }

    fn update_buffers(self: &Arc<Self>, offset: u32, data: u64, tags: u64, count: u32) -> Result {
        let there = self.buffers.lock().len();
        check_update(there, offset, count)?;
        as_many(count, |at| {
            let vector: Iovec = uaccess::read(data.wrapping_add(u64::from(at) * 16))?;
            let node = self.registered_buffer(vector, read_tag(tags, at)?)?;
            let old = self.buffers.lock().put(offset + at, &node)?;
            drop(old);
            Ok(())
        })
    }

    /// Registers the `count` files whose descriptors are at `data` wherever
    /// there is room, and writes where in place of the descriptors.
    pub(super) fn add_files(self: &Arc<Self>, data: u64, count: u32) -> Result {
        if self.files.lock().len() == 0 {
            return Err(Errno::ENXIO);
        }
        as_many(count, |at| {
            let address = data.wrapping_add(u64::from(at) * 4);
            let fd: i32 = uaccess::read(address)?;
            let file = opened(fd)?;
            let node = self.registered(file, 0)?;
            let slot = self.files.lock().add(&node)?;
            uaccess::write(address, &slot).inspect_err(|_| {
                let _ = self.close_registered(slot);
            })
        })
    }

    fn set_announcer(&self, address: u64, only_late: bool) -> Result {
        let fd: i32 = uaccess::read(address)?;
        let file = process::file(fd)?;
        let eventfd = file.ops_as::<EventFd>().ok_or(Errno::EINVAL)?;
        {
            let mut announcer = self.announcer.lock();
            if announcer.is_some() {
                return Err(Errno::EBUSY);
            }
            *announcer = Some(Announcer {
                eventfd,
                file: Arc::as_ptr(&file) as usize,
                only_late,
                last: self.completions.posted(),
            });
        }
        self.look_for_listeners();
        Ok(0)
    }

    /// Whether results are announced with `file`. What reads it through the
    /// ring itself has been told.
    pub(super) fn is_announced_by(&self, file: Option<usize>) -> bool {
        let announcer = self.announcer.lock();
        file.is_some() && announcer.as_ref().map(|announcer| announcer.file) == file
    }

    /// Announces new results with the eventfd, if there is one.
    /// `from_elsewhere` is whether another than the call that submitted
    /// posted them.
    pub(super) fn signal(&self, from_elsewhere: bool) {
        let flags = self.rings.word(at::CQ_FLAGS).load(Ordering::Relaxed);
        if flags & IORING_CQ_EVENTFD_DISABLED != 0 {
            return;
        }
        let eventfd = {
            let mut announcer = self.announcer.lock();
            let Some(announcer) = announcer.as_mut() else {
                return;
            };
            if announcer.only_late && !from_elsewhere {
                return;
            }
            let posted = self.completions.posted();
            let is_new = core::mem::replace(&mut announcer.last, posted) != posted;
            match is_new || !self.left.lock().work.is_empty() {
                true => announcer.eventfd.clone(),
                false => return,
            }
        };
        eventfd.signal(BY_RING);
    }

    fn add_personality(&self) -> Result {
        let room = self.room(64)?;
        let mut all = self.personalities.lock();
        let next = match all.last_key_value() {
            Some((&last, _)) if last < u16::MAX => last + 1,
            Some(_) => (1..=u16::MAX)
                .find(|id| !all.contains_key(id))
                .ok_or(Errno::ENOSPC)?,
            None => 1,
        };
        all.insert(next, (cred(), room));
        Ok(next.into())
    }

    fn restrict(&self, address: u64, count: u32) -> Result {
        if self.is_enabled.load(Ordering::Acquire) {
            return Err(Errno::EBADFD);
        }
        if self.limits.lock().is_some() {
            return Err(Errno::EBUSY);
        }
        if address == 0 || count > MAX_RESTRICTIONS {
            return Err(Errno::EINVAL);
        }
        let limits = Restrictions::new(&read_all::<Restriction>(address, count)?)?;
        *self.limits.lock() = Some(limits);
        Ok(0)
    }

    fn enable(self: &Arc<Self>) -> Result {
        if self.is_enabled.load(Ordering::Acquire) {
            return Err(Errno::EBADFD);
        }
        *self.issuer.lock() = Arc::downgrade(&sched::current());
        let is_restricted = self.limits.lock().is_some();
        self.is_restricted.store(is_restricted, Ordering::Release);
        self.is_enabled.store(true, Ordering::Release);
        if let Some(poller) = &self.poller {
            poller.wake();
        }
        Ok(0)
    }

    fn add_buffer_ring(&self, address: u64) -> Result {
        let BufReg {
            ring_addr,
            ring_entries,
            bgid,
            flags,
            min_left,
            resv,
        } = uaccess::read(address)?;
        let is_mapped = flags & IOU_PBUF_RING_MMAP != 0;
        let leftover = (flags & IOU_PBUF_RING_INC != 0).then_some(min_left);
        if resv != [0; 5]
            || flags & !(IOU_PBUF_RING_MMAP | IOU_PBUF_RING_INC) != 0
            || is_mapped && ring_addr != 0
            || leftover.is_none() && min_left != 0
        {
            return Err(Errno::EINVAL);
        }
        let queue = Queue::new(ring_entries)?;
        let exists = |ring: &Ring| {
            let groups = ring.groups.lock();
            let group = groups.get(&bgid);
            group.is_some_and(|group| group.is_ring() || !group.is_empty())
        };
        if exists(self) {
            return Err(Errno::EEXIST);
        }
        let pages = (queue.bytes() as usize).div_ceil(PAGE_SIZE);
        let room = self.room((pages * PAGE_SIZE) as u64)?;
        let area = match is_mapped {
            true => Area::new(pages)?,
            false => Area::of_user(ring_addr, pages)?,
        };
        let group = Group::ring(area, queue, leftover, is_mapped, room);
        let old = self.groups.lock().insert(bgid, Arc::new(group));
        drop(old);
        Ok(0)
    }

    fn remove_buffer_ring(&self, address: u64) -> Result {
        let request: BufReg = uaccess::read(address)?;
        if request.resv != [0; 5] || request.flags != 0 {
            return Err(Errno::EINVAL);
        }
        let old = {
            let mut groups = self.groups.lock();
            let group = groups.get(&request.bgid).ok_or(Errno::ENOENT)?;
            match group.is_ring() {
                true => groups.remove(&request.bgid),
                false => return Err(Errno::EINVAL),
            }
        };
        drop(old);
        Ok(0)
    }

    fn describe_buffer_ring(&self, address: u64) -> Result {
        let mut status: BufStatus = uaccess::read(address)?;
        if status.resv != [0; 8] {
            return Err(Errno::EINVAL);
        }
        let id = u16::try_from(status.buf_group).map_err(|_| Errno::ENOENT)?;
        let group = self.groups.lock().get(&id).cloned();
        let head = group.ok_or(Errno::ENOENT)?.head().ok_or(Errno::EINVAL)?;
        status.head = head.into();
        uaccess::write(address, &status)?;
        Ok(0)
    }

    /// Takes over registered buffers of another ring.
    fn clone_buffers(self: &Arc<Self>, address: u64) -> Result {
        let CloneBuffers {
            src_fd,
            flags,
            src_off,
            dst_off,
            nr,
            pad,
        } = uaccess::read(address)?;
        let known = IORING_REGISTER_SRC_REGISTERED | IORING_REGISTER_DST_REPLACE;
        if flags & !known != 0 || pad != [0; 3] {
            return Err(Errno::EINVAL);
        }
        let replaces = flags & IORING_REGISTER_DST_REPLACE != 0;
        let there = self.buffers.lock().len();
        if !replaces && there > 0 {
            return Err(Errno::EBUSY);
        }
        let (_file, source) = find(src_fd as i32, flags & IORING_REGISTER_SRC_REGISTERED != 0)?;
        let has = source.buffers.lock().len();
        if has == 0 {
            return Err(Errno::ENXIO);
        }
        let count = if nr == 0 { has } else { nr };
        let end = src_off.checked_add(count).ok_or(Errno::EOVERFLOW)?;
        if end > has {
            return Err(Errno::EINVAL);
        }
        let new_end = dst_off.checked_add(count).ok_or(Errno::EOVERFLOW)?;
        if new_end > MAX_BUFFERS {
            return Err(Errno::EINVAL);
        }
        let room = self.room(u64::from(new_end.max(there)) * 64)?;
        let mut slots = asked::room(new_end.max(there) as usize)?;
        {
            let own = self.buffers.lock();
            slots.extend((0..new_end.max(there)).map(|at| own.get(at)));
        }
        for at in 0..count {
            let node = source.buffers.lock().get(src_off + at);
            slots[(dst_off + at) as usize] =
                node.map(|node| Node::new(self, node.value.again(), 0));
        }
        let old = core::mem::replace(&mut *self.buffers.lock(), Table::of(slots, room));
        drop(old);
        Ok(0)
    }
}

/// `EINVAL` unless a table of `there` slots has `count` from `offset` on, and
/// `ENXIO` if there is none.
fn check_update(there: u32, offset: u32, count: u32) -> Result<()> {
    let end = offset.checked_add(count).ok_or(Errno::EOVERFLOW)?;
    match () {
        () if there == 0 => Err(Errno::ENXIO),
        () if end > there => Err(Errno::EINVAL),
        () => Ok(()),
    }
}

/// Runs `step` for each number below `count`, and returns how many went well
/// before one did not, or its error if that was the first. Others run in
/// between, so the caller holds nothing.
fn as_many(count: u32, mut step: impl FnMut(u32) -> Result<()>) -> Result {
    const AT_ONCE: u32 = 256;
    for at in 0..count {
        let may_go_on = match at > 0 && at % AT_ONCE == 0 {
            true => between_steps(),
            false => Ok(()),
        };
        match may_go_on.and_then(|()| step(at)) {
            Ok(()) => {}
            Err(err) if at == 0 => return Err(err),
            Err(_) => return Ok(at.into()),
        }
    }
    Ok(count.into())
}

/// The tag at index `at` of those at `tags`, 0 without any.
fn read_tag(tags: u64, at: u32) -> Result {
    match tags {
        0 => Ok(0),
        tags => uaccess::read(tags.wrapping_add(u64::from(at) * 8)),
    }
}

fn read_tags(tags: u64, count: u32) -> Result<Vec<u64>> {
    match tags {
        0 => asked::filled(0, count as usize),
        tags => read_all(tags, count),
    }
}

/// `IORING_REGISTER_PROBE`: which operations there are.
fn probe(address: u64, count: u32) -> Result {
    const HEADER: usize = size_of::<Probe>();
    const ENTRY: usize = size_of::<ProbeOp>();
    if address == 0 || count > 256 {
        return Err(Errno::EINVAL);
    }
    let count = (count as usize).min(Op::ALL.len());
    let mut bytes = uaccess::read_vec(address, HEADER + count * ENTRY)?;
    if bytes.iter().any(|&byte| byte != 0) {
        return Err(Errno::EINVAL);
    }
    let header = Probe {
        last_op: Op::ALL.len() as u8 - 1,
        ops_len: count as u8,
        ..Probe::zeroed()
    };
    bytes[..HEADER].copy_from_slice(header.as_bytes());
    let entries = bytes[HEADER..].as_chunks_mut::<ENTRY>().0;
    for (place, &(_, op)) in entries.iter_mut().zip(Op::ALL) {
        let entry = ProbeOp {
            op: op as u8,
            flags: match entry::rules(op) {
                Some(_) => IO_URING_OP_SUPPORTED,
                None => 0,
            },
            ..ProbeOp::zeroed()
        };
        place.copy_from_slice(entry.as_bytes());
    }
    uaccess::copy_to_user(address, &bytes)?;
    Ok(0)
}

fn set_worker_cpus(address: u64, len: u32) -> Result {
    if address == 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    let mut bytes = [0; 8];
    let len = (len as usize).min(bytes.len());
    uaccess::copy_from_user(address, &mut bytes[..len])?;
    let cpus = CpuSet(u64::from_ne_bytes(bytes));
    let granted = current().task().granted();
    if cpus.intersect(crate::percpu::online()).is_empty() || cpus.intersect(granted) != cpus {
        return Err(Errno::EINVAL);
    }
    current().process().workers().set_cpus(cpus);
    Ok(0)
}

/// Has the calling thread know the ring `file` by a number, `at` or any that
/// is free, which it returns.
pub(super) fn register_ring(file: Arc<OpenFile>, at: Option<u32>) -> Result<u32> {
    let current = current();
    let mut slots = current.thread().rings.registered.lock();
    if slots.is_empty() {
        slots.resize(MAX_RINGS, None);
    }
    let at = match at {
        Some(at) => at as usize,
        None => {
            let free = slots.iter().position(|slot| slot.is_none());
            free.ok_or(Errno::EBUSY)?
        }
    };
    match slots.get_mut(at).ok_or(Errno::EINVAL)? {
        Some(_) => Err(Errno::EBUSY),
        slot => {
            *slot = Some(file);
            Ok(at as u32)
        }
    }
}

fn register_rings(address: u64, count: u32) -> Result {
    if count == 0 || count as usize > MAX_RINGS {
        return Err(Errno::EINVAL);
    }
    as_many(count, |at| {
        let address = address.wrapping_add(u64::from(at) * 16);
        let request: RsrcUpdate = uaccess::read(address)?;
        if request.resv != 0 {
            return Err(Errno::EINVAL);
        }
        let file = process::file(request.data as i32)?;
        RingFile::of(&file).ok_or(Errno::EOPNOTSUPP)?;
        let wanted = Some(request.offset).filter(|&at| at != u32::MAX);
        let offset = register_ring(file, wanted)?;
        uaccess::write(address, &offset).inspect_err(|_| {
            let _ = unregister_ring(offset);
        })
    })
}

fn unregister_ring(at: u32) -> Result<()> {
    let old = {
        let current = current();
        let mut slots = current.thread().rings.registered.lock();
        match at as usize {
            at if at >= MAX_RINGS => return Err(Errno::EINVAL),
            at => slots.get_mut(at).and_then(Option::take),
        }
    };
    drop(old);
    Ok(())
}

fn unregister_rings(address: u64, count: u32) -> Result {
    if count == 0 || count as usize > MAX_RINGS {
        return Err(Errno::EINVAL);
    }
    as_many(count, |at| {
        let request: RsrcUpdate = uaccess::read(address.wrapping_add(u64::from(at) * 16))?;
        match request.resv == 0 && request.data == 0 {
            true => unregister_ring(request.offset),
            false => Err(Errno::EINVAL),
        }
    })
}

/// `IORING_REGISTER_SEND_MSG_RING`: a message to a ring from a thread that
/// has none.
fn send_message(address: u64, count: u32) -> Result {
    one(address, count)?;
    let sqe: Sqe = uaccess::read(address)?;
    if sqe.flags != 0 || sqe.opcode != Op::MSG_RING as u8 {
        return Err(Errno::EINVAL);
    }
    let message = Message::read(&sqe)?;
    let file = process::file(sqe.fd)?;
    let target = RingFile::of(&file).ok_or(Errno::EBADFD)?;
    message.send(None, &target)
}

/// Each query reports its own status. Only a fault or a bound on the
/// number or size of entries stops the walk through the caller's list.
fn query(mut address: u64, count: u32) -> Result {
    use uring::setup;
    if count != 0 {
        return Err(Errno::EINVAL);
    }
    for _ in 0..1000 {
        if address == 0 {
            return Ok(0);
        }
        let mut header: QueryHeader = uaccess::read(address)?;
        let size = header.size as usize;
        if size > PAGE_SIZE {
            return Err(Errno::E2BIG);
        }
        let mut data = vec![0u8; size];
        let mut written = 0;
        header.result = if !matches!(header.query_op, 0 | 2) {
            -(Errno::EOPNOTSUPP as i32)
        } else if size == 0 || header.reserved != [0; 3] || header.result != 0 {
            -(Errno::EINVAL as i32)
        } else {
            let ops = QueryOpcodes {
                requests: Op::ALL.len() as u32,
                registrations: IORING_REGISTER_LAST,
                features: setup::FEATURES.into(),
                setup: setup::FLAGS.into(),
                enter: super::submit::ENTER_FLAGS.into(),
                sqe: entry::FLAGS.into(),
                queries: 4,
                pad: 0,
            };
            uaccess::copy_from_user(
                header.query_data,
                &mut data[..size.min(size_of::<QueryOpcodes>())],
            )?;
            data.fill(0);
            let rings = [at::CQES.to_le_bytes(), 64u64.to_le_bytes()].concat();
            let answer = if header.query_op == 0 {
                ops.as_bytes()
            } else {
                &rings
            };
            written = size.min(answer.len());
            data[..written].copy_from_slice(&answer[..written]);
            0
        };
        header.size = written as u32;
        uaccess::copy_to_user(header.query_data, &data)?;
        uaccess::write(address, &header)?;
        address = header.next_entry;
    }
    Err(Errno::ERANGE)
}
