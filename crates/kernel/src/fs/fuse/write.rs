//! Writing files: to the server at once, or to pages that it gets later.
//!
//! No writer has anything of a page to itself while it waits for the server.
//! A page that it brings into memory and that the server has not taken yet is
//! there for others if all of it is new, and otherwise arrives when the write
//! is over, one way or the other.

use alloc::{boxed::Box, sync::Arc};
use core::ops::Range;

use ::fuse::{
    answer,
    proto::{
        flags, fopen, CopyIn, FallocateIn, LseekIn, Opcode, WriteIn, WRITE_CACHE,
        WRITE_KILL_SUIDGID, WRITE_LOCKOWNER,
    },
    queue::Failure,
    request::Request,
};
use abi::{Errno, FallocFlags};
use cred::Capability;
use vfs::{Inode, Page, WriteAt, PAGE_SIZE};

use super::{
    connection::{Body, Reply},
    node::{own_table, Node, STATX_MODE, STATX_SIZE},
    open::View,
    read::{pages_of, Row},
};
use crate::{
    block::pages::Lookup,
    cgroup::memory,
    fs::served::{wait_for, Arriving, Data, OpenFile, Served, Span, PAGE},
    mm::contents,
    process,
};

type Result<T> = core::result::Result<T, Errno>;
pub type Fill<'a> = &'a mut dyn FnMut(usize, &mut [u8]) -> Result<usize>;

/// The part of a request that one page has.
#[derive(Clone)]
struct Part {
    index: u64,
    /// The bytes of the page.
    within: Range<usize>,
}

impl Part {
    fn len(&self) -> usize {
        self.within.len()
    }

    fn is_whole(&self) -> bool {
        self.len() == PAGE_SIZE
    }

    /// Copies the bytes from `done` on into `page`: from the page that `had`
    /// them before, as `fill` brings each byte only once, or else with `fill`.
    fn fill(&self, page: &Arc<Page>, done: usize, had: &Had, fill: Fill<'_>) -> Result<usize> {
        let Some((from, copied)) = had else {
            let filled = contents::fill(page, self.within.clone(), |bytes| fill(done, bytes))?;
            return Ok(filled.min(self.len()));
        };
        let within = self.within.start..self.within.start + copied;
        contents::fill(page, within.clone(), |to| {
            to.copy_from_slice(contents::bytes(from, within));
        });
        Ok(*copied)
    }
}

/// A page that the bytes of a part were copied to and that did not get into
/// memory, or not for long, and how many there are.
type Had = Option<(Arc<Page>, usize)>;

/// The parts of `range`, in bytes, page by page.
fn parts(range: Range<u64>) -> impl Iterator<Item = Part> {
    pages_of(range.clone()).map(move |index| {
        let start = index * PAGE;
        let from = range.start.max(start) - start;
        let to = (range.end - start).min(PAGE);
        Part {
            index,
            within: from as usize..to as usize,
        }
    })
}

/// Bytes in pages, for one request.
#[derive(Default)]
struct Filled {
    pages: Row,
    len: usize,
    /// The last of them, if it has nothing but these bytes.
    partial: Option<Arriving>,
}

/// What takes bytes out of a file that were there.
const EMPTIES: FallocFlags =
    FallocFlags(FallocFlags::FALLOC_FL_PUNCH_HOLE.0 | FallocFlags::FALLOC_FL_ZERO_RANGE.0);

impl View {
    /// Whether the server wants every read and write itself.
    pub fn goes_past(&self) -> bool {
        self.said & fopen::DIRECT_IO != 0
    }

    /// Writes `len` bytes that `fill` copies, and returns how many it wrote
    /// and where they end.
    pub fn write_somehow(
        self: &Arc<Self>,
        at: WriteAt,
        len: usize,
        fill: Fill<'_>,
    ) -> Result<(usize, u64)> {
        if self.goes_past() {
            return self.write_past(at, len, fill);
        }
        let node = &self.node;
        let data = node.data()?;
        let mut is_kept = false;
        if node.keeps_own() {
            node.update(STATX_SIZE | STATX_MODE, self.handle)?;
            let sheds = node.connection.has(flags::HANDLE_KILLPRIV_V2) && node.has_set_id();
            is_kept = !sheds;
        }
        if is_kept {
            node.connection.wait_for_room()?;
        }
        let _turn = data.turns.change()?;
        node.wait_for_end(data, at)?;
        let range = node.range_at(at, len)?;
        if range.is_empty() {
            return Ok((0, range.start));
        }
        let written = match is_kept {
            true => self.write_kept(data, range.clone(), fill),
            false => self.write_through(data, range.clone(), fill),
        }?;
        Ok((written, range.start + written as u64))
    }

    /// Writes to the pages in memory and to the server, and waits for it.
    fn write_through(
        self: &Arc<Self>,
        data: &Data,
        range: Range<u64>,
        fill: Fill<'_>,
    ) -> Result<usize> {
        let node = &self.node;
        let session = node.connection.session()?;
        let sheds =
            session.has(flags::HANDLE_KILLPRIV_V2) && !process::cred().capable(Capability::Fsetid);
        let _unstable = node.unsettle(range.end);
        let mut at = range.start;
        let result = loop {
            if at == range.end {
                break Ok(());
            }
            let most = session.write_limit() - (at % PAGE) as usize;
            let next = at..range.end.min(at + most as u64);
            let base = (at - range.start) as usize;
            let filled = self.fill_pages(data, next, &mut |done, dst| fill(base + done, dst));
            let filled = match filled {
                Ok(filled) if filled.len == 0 => break Err(Errno::EFAULT),
                Ok(filled) => filled,
                Err(err) => break Err(err),
            };
            let len = filled.len;
            let write = WriteIn {
                fh: self.handle(),
                offset: at,
                size: len as u32,
                write_flags: if sheds { WRITE_KILL_SUIDGID } else { 0 },
                flags: self.flags,
                ..WriteIn::default()
            };
            match self.send_filled(data, write, filled) {
                Ok(written) => {
                    at += written as u64;
                    if written < len {
                        break Err(Errno::EIO);
                    }
                }
                Err(err) => break Err(err),
            }
        };
        let written = (at - range.start) as usize;
        node.was_written(at, written);
        match result {
            Err(err) if written == 0 => Err(err),
            _ => Ok(written),
        }
    }

    /// Copies the bytes of `range` into the pages in memory, up to the first
    /// that `fill` cannot. An error is only one if there are none.
    fn fill_pages(
        self: &Arc<Self>,
        data: &Data,
        range: Range<u64>,
        fill: Fill<'_>,
    ) -> Result<Filled> {
        let mut filled = Filled::default();
        for part in parts(range) {
            let copied = match self.fill_part(data, &part, &mut filled, fill) {
                Ok(copied) => copied,
                Err(err) if filled.len == 0 => return Err(err),
                Err(_) => break,
            };
            filled.len += copied;
            // A page that others wait for is the last one, as the bytes for
            // the next may come from a mapping of it.
            if copied < part.len() || filled.partial.is_some() {
                break;
            }
        }
        Ok(filled)
    }

    fn fill_part(
        self: &Arc<Self>,
        data: &Data,
        part: &Part,
        filled: &mut Filled,
        fill: Fill<'_>,
    ) -> Result<usize> {
        let mut had = None;
        loop {
            match data.pages.get(part.index) {
                Lookup::Loading(_, done) => wait_for(&done)?,
                Lookup::Ready(page) => {
                    let copied = part.fill(&page, filled.len, &had, fill)?;
                    filled.pages.push(page);
                    return Ok(copied);
                }
                // Filled before others see it, as the bytes may come from a
                // mapping of the same page. If that brought the page in, they
                // are copied on to there.
                Lookup::Absent => {
                    let page = Arc::new(memory::patiently(Page::uninit)?);
                    let copied = part.fill(&page, filled.len, &had, fill)?;
                    if copied == 0 {
                        return Ok(0);
                    }
                    let is_in = if copied == PAGE_SIZE {
                        data.pages.insert(part.index, page.clone())
                    } else {
                        filled.partial = data.enter_part(part.index, &page);
                        filled.partial.is_some()
                    };
                    if is_in {
                        filled.pages.push(page);
                        return Ok(copied);
                    }
                    had = Some((page, copied));
                }
            }
        }
    }

    /// Has the server write what is in `filled`, and returns how much of it
    /// did. The pages in memory have no more than the server then.
    fn send_filled(self: &Arc<Self>, data: &Data, write: WriteIn, filled: Filled) -> Result<usize> {
        let node = &self.node;
        let Filled {
            pages,
            len,
            partial,
        } = filled;
        let range = write.offset..write.offset + len as u64;
        let within = pages_of(range.clone());
        let sent = pages.clone();
        let answer = data.wait_for_spans(range.clone()).and_then(|()| {
            let body = Body {
                pages,
                start: (range.start % PAGE) as usize,
                len,
            };
            let request = Request::write(node.connection.session()?, node.id, write);
            let span = node.begin(range);
            node.connection.ask_with(request, body, span)
        });
        let written = answer.and_then(|answer| answer::written(&answer, len));
        drop(partial);
        if written != Ok(len) {
            node.drop_pages(within);
            return written;
        }
        for (index, page) in within.zip(&sent) {
            // Another took its place, and may be from before.
            let is_other = data.pages.with_ready(index, |there| {
                there.is_some_and(|there| there.as_ptr() != page.as_ptr())
            });
            if is_other {
                node.drop_pages(index..index + 1);
            }
        }
        written
    }

    /// Writes to the pages in memory alone.
    fn write_kept(
        self: &Arc<Self>,
        data: &Data,
        range: Range<u64>,
        fill: Fill<'_>,
    ) -> Result<usize> {
        let node = &self.node;
        let old = node.size();
        if range.start > old {
            node.zero_rest(old);
        }
        let mut done = 0;
        let mut result = Err(Errno::EFAULT);
        for part in parts(range) {
            match self.keep_part(data, &part, done, fill) {
                Ok(copied) => {
                    done += copied;
                    if copied < part.len() {
                        break;
                    }
                }
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
        }
        if done == 0 {
            return result;
        }
        node.touched();
        Ok(done)
    }

    /// Copies one part, from byte `done` of the write on, and counts its page
    /// as changed.
    fn keep_part(
        self: &Arc<Self>,
        data: &Data,
        part: &Part,
        done: usize,
        fill: Fill<'_>,
    ) -> Result<usize> {
        let node = &self.node;
        let start = part.index * PAGE;
        let mut had = None;
        loop {
            let (page, is_new) = match data.pages.get(part.index) {
                Lookup::Ready(page) => (page, false),
                Lookup::Loading(_, end) => {
                    wait_for(&end)?;
                    continue;
                }
                // Nothing of it is the server's to say.
                Lookup::Absent if part.is_whole() || start >= node.size() => {
                    (Arc::new(memory::patiently(Page::new)?), true)
                }
                Lookup::Absent => (self.page(part.index, part.index..part.index + 1)?, false),
            };
            let copied = part.fill(&page, done, &had, fill)?;
            // The rest of a whole page is not known.
            if copied == 0 || is_new && part.is_whole() && copied < PAGE_SIZE {
                return Ok(0);
            }
            // The size first, as nothing past it is written back.
            node.grows_to(start + (part.within.start + copied) as u64);
            let is_in = !is_new || data.pages.insert(part.index, page.clone());
            if is_in && node.mark(data, self, part.index, Some(&page)) {
                return Ok(copied);
            }
            // Somebody brought it in first, or it was dropped meanwhile, as
            // the server had it.
            had = Some((page, copied));
        }
    }

    /// Writes to the server, past the pages in memory.
    pub fn write_past(
        self: &Arc<Self>,
        at: WriteAt,
        len: usize,
        fill: Fill<'_>,
    ) -> Result<(usize, u64)> {
        let node = &self.node;
        let data = node.data()?;
        let WriteAt::Offset(offset) = at else {
            let _turn = data.turns.change()?;
            node.wait_for_end(data, at)?;
            return self.write_past_in(data, node.range_at(at, len)?, fill);
        };
        let range = node.range_at(at, len)?;
        // Several at once only of what is there, and with no pages about.
        let is_shared = || {
            self.said & fopen::PARALLEL_DIRECT_WRITES != 0
                && offset.saturating_add(len as u64) <= node.size()
                && data.pages.is_empty()
        };
        if is_shared() {
            let _turn = data.turns.look()?;
            if is_shared() {
                return self.write_past_in(data, range, fill);
            }
        }
        let _turn = data.turns.change()?;
        self.write_past_in(data, range, fill)
    }

    fn write_past_in(
        self: &Arc<Self>,
        data: &Data,
        range: Range<u64>,
        fill: Fill<'_>,
    ) -> Result<(usize, u64)> {
        let (node, connection) = (&self.node, &self.node.connection);
        if range.is_empty() {
            return Ok((0, range.start));
        }
        let session = connection.session()?;
        let mut write_flags = WRITE_LOCKOWNER;
        if !process::cred().capable(Capability::Fsetid) {
            write_flags |= WRITE_KILL_SUIDGID;
        }
        let lock_owner = connection.lock_owner(own_table());
        let most = session.max_payload().min(session.max_write as usize) as u64;
        node.write_back_range(range.clone())?;
        node.drop_pages(pages_of(range.clone()));
        let mut at = range.start;
        let mut result = Ok(());
        while at < range.end {
            let len = (range.end - at).min(most) as usize;
            let base = (at - range.start) as usize;
            let copied = Body::fill(len, &mut |done, dst| fill(base + done, dst));
            let sent = copied.and_then(|(body, filled)| {
                data.wait_for_spans(at..at + filled as u64)?;
                let write = WriteIn {
                    fh: self.handle(),
                    offset: at,
                    size: filled as u32,
                    write_flags,
                    lock_owner,
                    flags: self.flags,
                    ..WriteIn::default()
                };
                let request = Request::write(session, node.id, write);
                let span = node.begin(at..at + filled as u64);
                let answer = connection.ask_with(request, body, span)?;
                answer::written(&answer, filled)
            });
            match sent {
                Ok(written) => {
                    at += written as u64;
                    if written < len {
                        break;
                    }
                }
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
        }
        // Somebody may have read them while they were on their way.
        node.drop_pages(pages_of(range.clone()));
        let written = (at - range.start) as usize;
        node.was_written(at, written);
        match result {
            Err(err) if written == 0 => Err(err),
            _ => Ok((written, at)),
        }
    }

    /// Sends `pages`, which start with page `first` of the file and changed,
    /// to the server. Waits for nothing.
    pub fn send_pages(self: &Arc<Self>, first: u64, mut pages: Row, span: Span<Node>) {
        let (node, connection) = (&self.node, &self.node.connection);
        let offset = first * PAGE;
        let left = node.size().saturating_sub(offset);
        let len = left.min((pages.len() * PAGE_SIZE) as u64) as usize;
        if len == 0 {
            // The file ends before.
            return span.end(Ok(()));
        }
        pages.truncate(len.div_ceil(PAGE_SIZE));
        let Some(session) = connection.session_now() else {
            return;
        };
        let write = WriteIn {
            fh: self.handle(),
            offset,
            size: len as u32,
            write_flags: WRITE_CACHE,
            ..WriteIn::default()
        };
        let request = Request::write(session, node.id, write);
        let body = Body {
            pages,
            start: 0,
            len,
        };
        let view = self.clone();
        let then = move |_: &Arc<_>, answer: Reply| {
            let node = &view.node;
            if !node.keeps_own() {
                node.modified();
            }
            if answer == Err(Failure::Unstored) {
                return span.goes_again();
            }
            // One that is not whole is lost as well as one that failed.
            let written = answer.map_err(Failure::errno);
            let written = written.and_then(|answer| answer::written(&answer, len));
            span.end(written.and_then(|written| match written == len {
                true => Ok(()),
                false => Err(Errno::EIO),
            }));
        };
        // Without a server they are lost, which the span tells.
        let _ = connection.send(request, body, true, Some(Box::new(then)));
    }

    /// A shared mapping is about to store to page `index`.
    pub fn ready_store(self: &Arc<Self>, index: u64) -> Result<()> {
        let node = &self.node;
        let data = node.data()?;
        node.connection.wait_for_room()?;
        loop {
            if index >= node.size().div_ceil(PAGE) {
                return Err(Errno::ENXIO);
            }
            if node.mark(data, self, index, None) {
                break;
            }
            self.page(index, index..index + 1)?;
        }
        node.touched();
        Ok(())
    }

    pub fn allocate(self: &Arc<Self>, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        let (node, connection) = (&self.node, &self.node.connection);
        let data = node.data()?;
        let keeps_size = mode.contains(FallocFlags::FALLOC_FL_KEEP_SIZE);
        let empties = mode.intersects(EMPTIES);
        let known = FallocFlags::FALLOC_FL_KEEP_SIZE
            | FallocFlags::FALLOC_FL_PUNCH_HOLE
            | FallocFlags::FALLOC_FL_ZERO_RANGE;
        if mode & !known != FallocFlags(0) || connection.lacks(Opcode::Fallocate) {
            return Err(Errno::EOPNOTSUPP);
        }
        let end = offset
            .checked_add(len)
            .filter(|&end| end <= i64::MAX as u64);
        let end = end.ok_or(Errno::EFBIG)?;
        let _turn = data.turns.change()?;
        if empties {
            node.write_back_range(offset..u64::MAX)?;
        }
        // Nothing is written back until the bytes are gone here too: they would
        // get to the server after it took them away.
        let _hold = empties.then(|| node.hold());
        data.wait_for_spans(offset..u64::MAX)?;
        let _unstable = (!keeps_size).then(|| node.unsettle(end));
        let range = FallocateIn {
            fh: self.handle(),
            offset,
            length: len,
            mode: mode.0,
            ..FallocateIn::default()
        };
        let span = node.begin(offset..end);
        let request = Request::fallocate(node.id, range);
        connection
            .ask_with(request, Body::default(), span)
            .inspect_err(|_| node.drop_pages(pages_of(offset..end)))?;
        node.was_allocated(mode, offset..end);
        Ok(())
    }

    /// Where the server has the first data from `offset` on, or the first
    /// hole. `None` for one that does not know.
    pub fn seek(self: &Arc<Self>, offset: u64, hole: bool) -> Option<Result<u64>> {
        const SEEK_DATA: u32 = 3;
        const SEEK_HOLE: u32 = 4;
        let connection = &self.node.connection;
        if self.node.is_dir() || connection.lacks(Opcode::Lseek) {
            return None;
        }
        let seek = LseekIn {
            fh: self.handle(),
            offset,
            whence: if hole { SEEK_HOLE } else { SEEK_DATA },
            ..LseekIn::default()
        };
        // The server knows of no data that it does not have yet.
        if let Err(err) = self.node.write_back() {
            return Some(Err(err));
        }
        match connection.ask(Request::lseek(self.node.id, seek)) {
            Err(Errno::ENOSYS) => None,
            answer => Some(answer.and_then(|answer| answer::offset(&answer))),
        }
    }

    /// Has the server copy between two of its files.
    pub fn copy(
        self: &Arc<Self>,
        offset: u64,
        to: &dyn Inode,
        at: u64,
        len: usize,
    ) -> Result<usize> {
        let to = View::of(to).ok_or(Errno::EXDEV)?;
        let connection = &self.node.connection;
        if !Arc::ptr_eq(connection, &to.node.connection) {
            return Err(Errno::EXDEV);
        }
        if connection.lacks(Opcode::CopyFileRange) || len == 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let limit = i64::MAX as u64;
        let end = at.checked_add(len as u64).filter(|&end| end <= limit);
        let end = end.ok_or(Errno::EFBIG)?;
        {
            let data = self.node.data()?;
            let _turn = data.turns.change()?;
            self.node.write_back_range(offset..u64::MAX)?;
        }
        let node = &to.node;
        let data = node.data()?;
        let _turn = data.turns.change()?;
        node.write_back_range(at..u64::MAX)?;
        let _unstable = node.unsettle(end);
        let copy = CopyIn {
            fh_in: self.handle(),
            off_in: offset,
            nodeid_out: node.id,
            fh_out: to.handle(),
            off_out: at,
            len: len as u64,
            flags: 0,
        };
        let ask = |wide: bool| {
            let request = Request::copy(self.node.id, copy, wide);
            connection.ask_with(request, Body::default(), node.begin(at..end))
        };
        let wide = match connection.lacks(Opcode::CopyFileRange64) {
            true => Err(Errno::ENOSYS),
            false => ask(true),
        };
        let copied = match wide {
            Err(Errno::ENOSYS) => ask(false).and_then(|answer| answer::written(&answer, len)),
            answer => answer.and_then(|answer| answer::copied(&answer, len)),
        };
        // Nobody knows how far one got that was given up.
        node.drop_pages(pages_of(at..at + copied.unwrap_or(len) as u64));
        let done = copied.unwrap_or(0);
        node.was_written(at + done as u64, done);
        node.touched();
        self.node.was_read();
        copied
    }
}

impl Node {
    /// The server did what `mode` stands for with the bytes of `range`.
    pub fn was_allocated(self: &Arc<Self>, mode: FallocFlags, range: Range<u64>) {
        let (end, len) = (range.end, range.end - range.start);
        if mode.intersects(EMPTIES) {
            self.punch(range);
        }
        match mode.contains(FallocFlags::FALLOC_FL_KEEP_SIZE) {
            true => self.modified(),
            false => self.was_written(end, len as usize),
        }
        self.touched();
    }

    /// Waits until nothing that a killed caller asked for may move the end of
    /// the file, for one who holds the turn to change it and writes at `at`.
    /// Only a write that goes there needs to know the end, and any if the
    /// kernel keeps it, as the server hears of the write later.
    fn wait_for_end(&self, data: &Data, at: WriteAt) -> Result<()> {
        match self.keeps_own() || matches!(at, WriteAt::End) {
            true => data.wait_for_asked(),
            false => Ok(()),
        }
    }

    /// The bytes that a write of `len` at `at` goes to: `EFBIG` past the
    /// longest a file can be.
    fn range_at(&self, at: WriteAt, len: usize) -> Result<Range<u64>> {
        let start = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => self.size(),
        };
        let limit = i64::MAX as u64;
        if len > 0 && start >= limit {
            return Err(Errno::EFBIG);
        }
        Ok(start..limit.min(start.saturating_add(len as u64)).max(start))
    }
}
