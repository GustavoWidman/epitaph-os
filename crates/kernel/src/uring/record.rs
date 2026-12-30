//! Rings of `io_uring` in the record of the programs that the next kernel goes
//! on with. Their memory stays where it is, with the requests that nobody
//! submitted and the results that nobody took. What a disk works on is over
//! before a program rests, and a ring with any other request stays with this
//! kernel, as does one that has more than its memory.

use alloc::{format, string::String, sync::Arc};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::{uring::IORING_SETUP_SQPOLL, Errno};
use handover::{
    parts::{IoRing, RingMemory},
    Record, Why,
};
use uring::setup::Layout;
use vfs::{FileOps, OpenFile};

use super::{
    completion::Completions, memory::Area, submit::Submissions, Ring, RingFile, Room, User,
};
use crate::{
    exec::HOST_PERSONALITY,
    kexec::{memory::push, programs::refused},
    mm::{
        user::{KernelPages, MemoryObject},
        PAGE_SIZE,
    },
    process::{leave::shared::Shared, signal::Timeouts, work, Thread},
    sched::{reschedule_if_needed, Task},
    sync::IrqSpinLock,
};

/// The bytes of a ring without its pages.
pub const BYTES: usize = size_of::<Ring>() + size_of::<RingFile>();

/// The ring that `file` is, if it is one.
pub fn of(file: &OpenFile) -> Option<Arc<Ring>> {
    RingFile::of(file)
}

/// The objects that `file` has its memory in, if it is a ring.
pub fn memory_of(file: &OpenFile) -> impl Iterator<Item = Arc<dyn MemoryObject>> {
    let ring = RingFile::of(file);
    let areas = ring.map(|ring| [&ring.rings, &ring.sqes].map(|area| area.pages().clone()));
    let objects = areas.into_iter().flatten();
    objects.filter_map(|pages| Some(place_of(&pages).ok()?.0))
}

/// Adds the rings among `files` to `record`. `number` has those of the objects
/// that they have their memory in.
pub fn leave(
    files: &Shared<OpenFile>,
    number: impl Fn(&dyn MemoryObject) -> Option<u32>,
    record: &mut Record,
) -> Result<(), Errno> {
    // In the order that their files know.
    let rings = Shared::of(files.all().filter_map(|(_, file)| of(file)))?;
    for (own, ring) in rings.all() {
        push(&mut record.io_rings, ring.recorded(own, &number)?)?;
        reschedule_if_needed();
    }
    Ok(())
}

/// Whether another timeout has ended in the ring of `known`, which is one of
/// `rings` unless it is closed.
pub fn has_ended(rings: &Shared<Ring>, known: Timeouts) -> bool {
    let number = rings.number_at(known.ring.get());
    let ring = number.map(|number| &rings.list()[number as usize - 1]);
    ring.is_some_and(|ring| ring.ended_timeouts() != known.ended)
}

/// What the record has no place for in `ring`, whose program may run. What ends
/// before that rests is not in the way.
pub fn in_the_way(ring: &Ring) -> Option<String> {
    let waits = {
        let pending = ring.pending.lock();
        let mut waiting = pending.named(None).filter(|one| !one.ends_by_itself());
        waiting.next().map(|request| request.op())
    };
    if let Some(op) = waits {
        return Some(format!("with a request of {op:?} that waits"));
    }
    ring.why_not_left().map(String::from)
}

/// Whether this kernel can go on with what the last one `left`.
pub fn check(left: &IoRing) -> Result<(), Why> {
    layout_of(left).map(drop)
}

fn layout_of(left: &IoRing) -> Result<Layout, Why> {
    if left.flags & IORING_SETUP_SQPOLL != 0 {
        return Err(Why::Value("a thread that submits for its program"));
    }
    let layout = Layout::again(left.flags, left.entries, left.results);
    let layout = layout.ok_or(Why::Value("no such setup"))?;
    let pages = [left.shared.pages, left.requests.pages].map(|pages| pages as usize);
    match pages == [layout.ring_pages(), layout.sqe_pages()] {
        true => Ok(layout),
        false => Err(Why::Value("memory of another size")),
    }
}

/// The object that has `pages`, and which page there is their first one. If the
/// record has no place for that, says why.
fn place_of(pages: &Arc<KernelPages>) -> Result<(Arc<dyn MemoryObject>, u64), &'static str> {
    let (object, first) = pages.place().ok_or("whose memory is in pieces")?;
    let Some(memory) = object.memory() else {
        return match object.ring() {
            Some(_) => Ok((object, first)),
            None => Err("whose memory is a file"),
        };
    };
    // The program may have others there by now.
    let mut next = 0;
    memory.frames_in(first..first + pages.len() as u64, &mut |index, frame| {
        if index == first + next as u64 && frame == pages.frame(next) {
            next += 1;
        }
    });
    match next == pages.len() {
        true => Ok((object, first)),
        false => Err("whose memory its program gave back"),
    }
}

impl Ring {
    /// What the record has no place for in it.
    pub fn why_not_left(&self) -> Option<&'static str> {
        let of_memory = |area: &Area| place_of(area.pages()).err();
        self.has_more()
            .or_else(|| of_memory(&self.rings))
            .or_else(|| of_memory(&self.sqes))
    }

    /// What it has besides its memory and its requests.
    fn has_more(&self) -> Option<&'static str> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            layout: _,
            rings: _,
            sqes: _,
            // See `Ring::is_at_work`.
            submissions: _,
            pending: _,
            unfinished: _,
            is_draining: _,
            left: _,
            completions,
            // Those who wait there make their calls again.
            head: _,
            is_watched: _,
            drain: _,
            files,
            buffers,
            groups,
            announcer,
            has_listeners: _,
            limits,
            counted: _,
            is_enabled: _,
            is_restricted,
            abi,
            personalities,
            issuer: _,
            poller,
            cred,
            is_closed,
            user: _,
            stock: _,
            _room: _,
        } = self;
        if is_closed.load(Ordering::Acquire) {
            return Some("that is closed");
        }
        if *abi != HOST_PERSONALITY {
            return Some("of another architecture");
        }
        if poller.is_some() || cred.is_some() {
            return Some("with a thread that submits for its program");
        }
        if files.lock().len() > 0 {
            return Some("with registered files");
        }
        if buffers.lock().len() > 0 {
            return Some("with registered buffers");
        }
        if !groups.lock().is_empty() {
            return Some("with buffers for it to choose from");
        }
        if announcer.lock().is_some() {
            return Some("with an eventfd");
        }
        if limits.lock().is_some() || is_restricted.load(Ordering::Acquire) {
            return Some("with restrictions");
        }
        if !personalities.lock().is_empty() {
            return Some("with registered credentials");
        }
        if completions.kept() > IoRing::MOST {
            return Some("with more results than a record has room for");
        }
        None
    }

    /// Whether there is a request that is not over.
    fn is_at_work(&self) -> bool {
        let is_submitted_to = self.submissions.lock().is_busy();
        let has_pending = self.pending.lock().len() > 0;
        let has_left = !self.left.lock().work.is_empty();
        is_submitted_to
            || has_pending
            || has_left
            || self.unfinished.load(Ordering::Acquire) > 0
            || self.is_draining.load(Ordering::Acquire)
    }

    pub fn recorded(
        &self,
        number: u32,
        object: impl Fn(&dyn MemoryObject) -> Option<u32>,
    ) -> Result<IoRing, Errno> {
        if self.is_at_work() {
            return Err(refused(&"an io_uring with a request that is not over"));
        }
        if let Some(why) = self.why_not_left() {
            return Err(refused(&format_args!("an io_uring {why}")));
        }
        let memory = |area: &Area| {
            let pages = area.pages();
            let place = place_of(pages);
            let (own, first_page) =
                place.map_err(|why| refused(&format_args!("an io_uring {why}")))?;
            Ok::<_, Errno>(RingMemory {
                object: object(&*own).ok_or(Errno::EAGAIN)?,
                first_page,
                pages: pages.len() as u32,
            })
        };
        let next_request = self.submissions.lock().head();
        let had_silent = self.drain.lock().is_impossible;
        let issuer = self.issuer.lock().upgrade();
        let issuer = issuer.filter(|issuer| !work::is_over(issuer));
        let issuer = issuer.as_ref().and_then(|issuer| issuer.user());
        let (next_result, kept) = self.completions.recorded()?;
        let Layout {
            flags,
            sq_entries,
            cq_entries,
        } = self.layout;
        Ok(IoRing {
            number,
            flags,
            entries: sq_entries,
            results: cq_entries,
            shared: memory(&self.rings)?,
            requests: memory(&self.sqes)?,
            next_request,
            next_result,
            is_enabled: self.is_enabled.load(Ordering::Acquire),
            issuer: issuer.map_or(0, Thread::tid),
            had_silent,
            user: self.user.uid(),
            is_privileged: self.user.is_privileged(),
            kept,
        })
    }

    /// The ring that the last kernel `left`, with its memory and that of its
    /// requests. The thread that submits is not known yet.
    pub fn arrived(
        left: &IoRing,
        memory: Arc<KernelPages>,
        entries: Arc<KernelPages>,
    ) -> Result<Arc<Ring>, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let IoRing {
            number: _,
            // They are in the layout.
            flags: _,
            entries: _,
            results: _,
            // The caller has found them.
            shared: _,
            requests: _,
            next_request,
            next_result,
            is_enabled,
            // See `Ring::is_submitted_to_by`.
            issuer: _,
            had_silent,
            user,
            is_privileged,
            kept,
        } = left;
        let layout = layout_of(left)?;
        let user = User::of(*user, *is_privileged);
        let areas = (Area::arrived(memory), Area::arrived(entries));
        let room = Room::insisted(&user, Ring::bytes(layout.ring_pages() + layout.sqe_pages()));
        let mut ring = Ring::bare(HOST_PERSONALITY, layout, areas, &user, room);
        ring.submissions = IrqSpinLock::new(Submissions::arrived(*next_request));
        ring.completions = Completions::arrived(&user, *next_result, kept)?;
        ring.is_enabled = AtomicBool::new(*is_enabled);
        ring.drain.lock().is_impossible = *had_silent;
        Ok(Arc::new(ring))
    }

    /// `thread` is the one that submits, as it was under the last kernel.
    pub fn is_submitted_to_by(&self, thread: &Arc<Task>) {
        *self.issuer.lock() = Arc::downgrade(thread);
    }

    /// What its file leads to.
    pub fn into_ops(self: Arc<Self>) -> Arc<dyn FileOps> {
        Arc::new(RingFile(self))
    }

    /// What one with `pages` takes.
    pub(super) fn bytes(pages: usize) -> u64 {
        (pages * PAGE_SIZE + size_of::<Ring>()) as u64
    }
}
