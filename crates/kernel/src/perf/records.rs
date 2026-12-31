//! Records of what threads do beside what is counted: the memory that they map,
//! their names, and that they begin, end and take turns. From these a program
//! knows which code an address of a sample was in, and whose.

use alloc::vec::Vec;
use core::{ops::Range, sync::atomic::Ordering};

use ::perf::{
    record::{self, misc, Kind, Origin, Out},
    Flags,
};
use abi::MapFlags;
use vfs::Dev;

use super::{
    output::Writer,
    sample::{numbers, At, Moment},
    Event, OF_RECORDS, WHOLE,
};
use crate::{
    mm::{
        user::{Protection, Sharing, Vma},
        VirtAddr,
    },
    percpu,
    process::{Mm, Thread},
    procfs::describe,
    sched::{self, Task},
    time,
};

/// Whether some event wants any of these.
#[inline]
pub(super) fn are_wanted() -> bool {
    OF_RECORDS.load(Ordering::Relaxed) != 0
}

/// The fields of a record, which each event has written for itself: it numbers
/// threads in its own way.
trait Record {
    fn is_for(&self, event: &Event) -> bool;

    /// Its type, the bits of its header and the bytes of its own fields.
    fn shape(&self, event: &Event) -> (Kind, u16, usize);

    fn write(&self, event: &Event, origin: &Origin, out: &mut Writer<'_>);
}

/// Has every event that is for the thread or the CPU of `moment` and wants
/// `record` write it.
fn tell(record: &impl Record, moment: &Moment<'_>) {
    let write = |event: &Event| write(record, event, moment);
    if let Some(thread) = moment.task.user() {
        thread.perf.each(write);
    }
    WHOLE[moment.cpu].each(write);
}

fn write(record: &impl Record, event: &Event, moment: &Moment<'_>) {
    if !record.is_for(event) || !event.counts() || !event.is_for_cpu(moment.cpu) {
        return;
    }
    let origin = moment.origin(&event.attr, event.id(), event.pids());
    let fields = event.attr.sample_type;
    let has_trailer = event.attr.has(Flags::SAMPLE_ID_ALL);
    let after = if has_trailer { Origin::len(fields) } else { 0 };
    let (kind, bits, own) = record.shape(event);
    let len = record::HEADER + own + after;
    event.write_record(len, &origin, |out| {
        record::header(kind, bits, len, out);
        record.write(event, &origin, out);
        if has_trailer {
            origin.write(fields, out);
        }
    });
}

/// The moment of a call that `task`, the caller, makes.
fn in_call(task: &Task) -> Moment<'_> {
    Moment {
        task,
        cpu: percpu::this().id,
        at: At::Program,
        address: 0,
        has_memory: false,
        now: time::now().as_nanos(),
    }
}

/// Bytes with a NUL after them, made up to whole words with more of these.
fn text_len(text: &[u8]) -> usize {
    (text.len() + 1).next_multiple_of(8)
}

fn put_text(text: &[u8], out: &mut Writer<'_>) {
    out.put(text);
    out.put(&[0; 8][..text_len(text) - text.len()]);
}

/// A mapping that is new, or whose program may run from now on.
struct Mapped {
    start: u64,
    len: u64,
    /// Where it begins in the file, in bytes.
    offset: u64,
    device: Dev,
    inode: u64,
    protection: Protection,
    is_shared: bool,
    name: Vec<u8>,
}

impl Mapped {
    fn of(vma: &Vma, root: &vfs::Path) -> Mapped {
        let (offset, device, inode, mut name) = describe(vma, root);
        if name.is_empty() {
            name.extend(b"//anon");
        }
        Mapped {
            start: vma.start.as_u64(),
            len: vma.end.as_u64() - vma.start.as_u64(),
            offset,
            device,
            inode,
            protection: vma.protection,
            is_shared: vma.sharing == Sharing::Shared,
            name,
        }
    }

    fn holds_code(&self) -> bool {
        self.protection.contains(Protection::EXEC)
    }
}

impl Record for Mapped {
    /// One without code is only for those that ask for data too.
    fn is_for(&self, event: &Event) -> bool {
        match self.holds_code() {
            true => event.attr.has(Flags::MMAP) || event.attr.has(Flags::MMAP2),
            false => event.attr.has(Flags::MMAP_DATA),
        }
    }

    fn shape(&self, event: &Event) -> (Kind, u16, usize) {
        let data = if self.holds_code() {
            0
        } else {
            misc::MMAP_DATA
        };
        let bits = misc::USER | data;
        let name = text_len(&self.name);
        match event.attr.has(Flags::MMAP2) {
            true => (Kind::Mmap2, bits, 64 + name),
            false => (Kind::Mmap, bits, 32 + name),
        }
    }

    fn write(&self, event: &Event, origin: &Origin, out: &mut Writer<'_>) {
        out.halves(origin.pid, origin.tid);
        out.word(self.start);
        out.word(self.len);
        out.word(self.offset);
        if event.attr.has(Flags::MMAP2) {
            out.halves(self.device.major, self.device.minor);
            out.word(self.inode);
            // The generation of the inode, which no filesystem here tells.
            out.word(0);
            let sharing = match self.is_shared {
                true => MapFlags::MAP_SHARED,
                false => MapFlags::MAP_PRIVATE,
            };
            out.halves(self.protection.to_prot().into(), sharing.0);
        }
        put_text(&self.name, out);
    }
}

/// The calling thread has new mappings, or such that hold code from now on, in
/// `range` of `mm`, its memory.
#[inline]
pub fn mapped(thread: &Thread, mm: &Mm, range: Range<u64>) {
    if are_wanted() {
        tell_of_mappings(thread, mm, range);
    }
}

/// Lets go of the address space after each of them, as there may be many: what
/// changes meanwhile shows or not, as it comes.
#[cold]
fn tell_of_mappings(thread: &Thread, mm: &Mm, range: Range<u64>) {
    let root = thread.fs().root();
    let mut next = range.start;
    while next < range.end {
        let mapped = mm.with(|space| {
            let vma = space.mapping_from(VirtAddr::new(next))?;
            (vma.start.as_u64() < range.end).then(|| Mapped::of(vma, &root))
        });
        let Some(mapped) = mapped else {
            return;
        };
        sched::with_current(|task| tell(&mapped, &in_call(task)));
        next = mapped.start + mapped.len;
        vfs::pause();
    }
}

struct Named {
    name: Vec<u8>,
    is_by_exec: bool,
}

impl Record for Named {
    fn is_for(&self, event: &Event) -> bool {
        event.attr.has(Flags::COMM)
    }

    fn shape(&self, _event: &Event) -> (Kind, u16, usize) {
        let bits = if self.is_by_exec { misc::COMM_EXEC } else { 0 };
        (Kind::Comm, bits, 8 + text_len(&self.name))
    }

    fn write(&self, _event: &Event, origin: &Origin, out: &mut Writer<'_>) {
        out.halves(origin.pid, origin.tid);
        put_text(&self.name, out);
    }
}

/// `task`, the caller, has another name, which it gave itself or, if
/// `is_by_exec`, has from the program that it now runs.
#[inline]
pub fn named(task: &Task, is_by_exec: bool) {
    if are_wanted() {
        let name = task.user().map(Thread::comm).unwrap_or_default();
        tell(&Named { name, is_by_exec }, &in_call(task));
    }
}

/// A thread that began or ended, and the one that made it or made its process.
struct Lived<'a> {
    kind: Kind,
    thread: &'a Thread,
    maker: Option<&'a Thread>,
}

impl Record for Lived<'_> {
    /// Whoever wants to know of mappings or names has to know whose they are.
    fn is_for(&self, event: &Event) -> bool {
        let wanted = [
            Flags::TASK,
            Flags::MMAP,
            Flags::MMAP2,
            Flags::MMAP_DATA,
            Flags::COMM,
        ];
        wanted.iter().any(|&flag| event.attr.has(flag))
    }

    fn shape(&self, _event: &Event) -> (Kind, u16, usize) {
        (self.kind, 0, 24)
    }

    fn write(&self, event: &Event, origin: &Origin, out: &mut Writer<'_>) {
        let (pid, tid) = numbers(self.thread, event.pids());
        let (parent, maker) = match self.maker {
            Some(maker) => numbers(maker, event.pids()),
            None => {
                let parent = self.thread.process().parent();
                let parent = parent.map_or(0, |parent| event.pids().shown(parent.pid()) as u32);
                (parent, parent)
            }
        };
        out.halves(pid, parent);
        out.halves(tid, maker);
        out.word(origin.time);
    }
}

/// `task`, the caller, made `child`, which has yet to run.
#[inline]
pub fn made(task: &Task, child: &Task) {
    if are_wanted() {
        let (Some(maker), Some(thread)) = (task.user(), child.user()) else {
            return;
        };
        let lived = Lived {
            kind: Kind::Fork,
            thread,
            maker: Some(maker),
        };
        tell(&lived, &in_call(task));
    }
}

/// `task`, the caller, ends.
#[inline]
pub fn ended(task: &Task, thread: &Thread) {
    if are_wanted() {
        let lived = Lived {
            kind: Kind::Exit,
            thread,
            maker: None,
        };
        tell(&lived, &in_call(task));
    }
}

/// A CPU goes from one thread to another.
struct Switched<'a> {
    /// The other one, of a record for a whole CPU.
    other: Option<&'a Thread>,
    /// The record is about the thread that stops.
    is_out: bool,
    /// That one could go on, and has to wait.
    is_forced: bool,
}

impl Record for Switched<'_> {
    fn is_for(&self, event: &Event) -> bool {
        event.attr.has(Flags::CONTEXT_SWITCH)
    }

    fn shape(&self, event: &Event) -> (Kind, u16, usize) {
        let bits = match (self.is_out, self.is_forced) {
            (false, _) => 0,
            (true, false) => misc::SWITCH_OUT,
            (true, true) => misc::SWITCH_OUT | misc::SWITCH_OUT_PREEMPT,
        };
        match event.is_whole() {
            true => (Kind::SwitchCpuWide, bits, 8),
            false => (Kind::Switch, bits, 0),
        }
    }

    fn write(&self, event: &Event, _origin: &Origin, out: &mut Writer<'_>) {
        if event.is_whole() {
            let other = self.other.map(|thread| numbers(thread, event.pids()));
            let (pid, tid) = other.unwrap_or((0, 0));
            out.halves(pid, tid);
        }
    }
}

/// The thread of `moment` stops if `is_out`, or else goes on. The CPU goes to
/// `other`, or comes from that.
pub(super) fn switched(moment: &Moment<'_>, other: &Task, is_out: bool, is_forced: bool) {
    if are_wanted() {
        let other = other.user();
        let switched = Switched {
            other,
            is_out,
            is_forced,
        };
        tell(&switched, moment);
    }
}
