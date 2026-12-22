//! Reading files: through the pages in memory, or straight from the server.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{ops::Range, sync::atomic::Ordering};

use ::fuse::{
    proto::{flags, ReadIn, READ_LOCKOWNER},
    request::Request,
};
use abi::Errno;
use vfs::{ahead::Nearby, DirectIo, Page, Watcher, PAGE_SIZE};

use super::{
    connection::Reply,
    data::{wait_for, Arriving, Data, PAGE},
    node::{own_table, Node, STATX_SIZE},
    open::View,
};
use crate::{
    block::pages::Lookup,
    mm::{asked, contents},
};

/// How many pages a reader has asked for at once, at most.
const MOST_WANTED: u64 = 256;

type Result<T> = core::result::Result<T, Errno>;
pub type Sink<'a> = &'a mut dyn FnMut(&[u8]) -> Result<usize>;

/// Pages that a request reads, with what the answer is about.
struct Reading {
    node: Arc<Node>,
    /// It stays open until the server has answered.
    _view: Arc<View>,
    pages: Arriving,
    /// The last change to attributes when it was asked.
    asked_at: u64,
}

impl Reading {
    /// Fills the pages with what the server has of them. It ends early at the
    /// end of the file, or at a hole if there are pages that it does not have
    /// yet.
    fn take(self, answer: &[u8]) {
        let Reading {
            node,
            pages: arriving,
            asked_at,
            ..
        } = self;
        let mut rest = answer;
        for page in &arriving.pages {
            let (now, later) = rest.split_at(rest.len().min(PAGE_SIZE));
            contents::fill(page, 0..PAGE_SIZE, |bytes| {
                bytes[..now.len()].copy_from_slice(now);
                bytes[now.len()..].fill(0);
            });
            rest = later;
        }
        if answer.len() < arriving.pages.len() * PAGE_SIZE {
            node.ends_at(arriving.first * PAGE + answer.len() as u64, asked_at);
        }
        node.was_read();
        arriving.are_there();
    }
}

impl View {
    /// How much one request reads at most, in whole pages.
    fn read_limit(&self) -> Result<usize> {
        let connection = &self.node.connection;
        let most = connection.session()?.max_payload();
        Ok(most.min(connection.rules.options.read_limit() as usize))
    }

    /// The request for `pages`, which goes with what it is about.
    fn request_pages(self: &Arc<Self>, pages: Arriving) -> (Request, Reading) {
        let offset = pages.first * PAGE;
        let end = offset.saturating_add((pages.pages.len() * PAGE_SIZE) as u64);
        let read = ReadIn {
            fh: self.handle(),
            offset,
            size: (end.min(i64::MAX as u64) - offset) as u32,
            flags: self.flags,
            ..ReadIn::default()
        };
        let reading = Reading {
            node: self.node.clone(),
            _view: self.clone(),
            pages,
            asked_at: self.node.connection.last_change(),
        };
        (Request::read(self.node.id, read), reading)
    }

    /// Starts to read the pages of `range` that are not in memory. Those that
    /// a change is on its way to are left for who wants them.
    fn load(self: &Arc<Self>, range: Range<u64>) -> Result<()> {
        let (node, connection) = (&self.node, &self.node.connection);
        let data = node.data()?;
        let range = range.start..range.end.min(node.size().div_ceil(PAGE));
        if range.is_empty() || data.has_span(&(range.start * PAGE..range.end * PAGE)) {
            return Ok(());
        }
        let most = (self.read_limit()? / PAGE_SIZE).max(1);
        let mut next = range.start;
        while let Some(pages) = data.claim(next..range.end, most)? {
            next = pages.first + pages.pages.len() as u64;
            let (request, reading) = self.request_pages(pages);
            if connection.has(flags::ASYNC_READ) {
                let then = move |_: &Arc<_>, answer: Reply| {
                    if let Ok(answer) = answer {
                        reading.take(&answer);
                    }
                };
                connection.send_ahead(request, Box::new(then))?;
            } else {
                reading.take(&connection.ask(request)?);
            }
        }
        Ok(())
    }

    /// Starts to read pages that somebody may want soon, unless the server is
    /// behind already. One that cannot be read fails who wants it.
    pub fn load_ahead(self: &Arc<Self>, range: Range<u64>) {
        let connection = &self.node.connection;
        if !connection.with(|queue| queue.is_congested()) {
            let _ = self.load(range);
        }
    }

    /// The page at `index`, which is read with others of `wanted` if it is
    /// not in memory.
    pub fn page(self: &Arc<Self>, index: u64, wanted: Range<u64>) -> Result<Arc<Page>> {
        let data = self.node.data()?;
        let mut was_tried = false;
        loop {
            match data.pages.get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => {
                    wait_for(&done)?;
                    if done.succeeded() {
                        return Ok(page);
                    }
                }
                Lookup::Absent => {
                    let end = wanted.end.clamp(index + 1, index + MOST_WANTED);
                    data.wait_for_spans(index * PAGE..end.saturating_mul(PAGE))?;
                    // What the server says to one request alone is the error.
                    if was_tried {
                        if let Some(page) = self.read_page(data, index)? {
                            return Ok(page);
                        }
                    } else if let Err(err @ (Errno::EINTR | Errno::ENOMEM)) = self.load(index..end)
                    {
                        return Err(err);
                    }
                    was_tried = true;
                }
            }
        }
    }

    /// Reads one page, and waits for it. `None` if somebody else does.
    fn read_page(self: &Arc<Self>, data: &Data, index: u64) -> Result<Option<Arc<Page>>> {
        let Some(pages) = data.claim(index..index + 1, 1)? else {
            return Ok(None);
        };
        let page = pages.pages.first().cloned();
        let (request, reading) = self.request_pages(pages);
        reading.take(&self.node.connection.ask(request)?);
        Ok(page)
    }

    /// Reads through the pages in memory.
    fn read_cached(self: &Arc<Self>, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        let node = &self.node;
        let data = node.data()?;
        let session = node.connection.session()?;
        if session.has(flags::AUTO_INVAL_DATA) || offset.saturating_add(len as u64) > node.size() {
            node.update(STATX_SIZE, self.handle)?;
        }
        let size = node.size();
        if offset >= size || len == 0 {
            return Ok(0);
        }
        let len = len.min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        let (first, last) = (offset / PAGE, (offset + len as u64 - 1) / PAGE);
        let most = u64::from(session.readahead) / PAGE;
        let (wanted, ahead) = data.reads.lock().plan_within(first, last, most);
        if let Some(ahead) = ahead {
            // First what is wanted now, for a server that does one at a time.
            let _ = self.load(wanted.clone());
            self.load_ahead(ahead);
        }
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let piece = self.page(index, wanted.clone()).and_then(|page| {
                // The server may have said by now that the file ends before.
                let left = node.size().saturating_sub(at);
                let most = (PAGE_SIZE - within).min(len - done);
                let chunk = most.min(usize::try_from(left).unwrap_or(usize::MAX));
                if chunk == 0 {
                    return Ok((0, true));
                }
                sink(contents::bytes(&page, within..within + chunk))
                    .map(|taken| (taken, taken < chunk))
            });
            match piece {
                Ok((taken, is_over)) => {
                    done += taken;
                    if is_over {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Reads from the server, past the pages in memory.
    pub fn read_past(self: &Arc<Self>, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        let (node, connection) = (&self.node, &self.node.connection);
        node.check()?;
        let end = offset.saturating_add(len as u64).min(i64::MAX as u64);
        node.write_back_range(offset..end)?;
        let (mut at, most) = (offset, self.read_limit()?);
        let lock_owner = connection.lock_owner(own_table());
        while at < end {
            let read = ReadIn {
                fh: self.handle(),
                offset: at,
                size: (end - at).min(most as u64) as u32,
                read_flags: READ_LOCKOWNER,
                lock_owner,
                flags: self.flags,
                ..ReadIn::default()
            };
            let answer = connection.ask(Request::read(node.id, read));
            node.was_read();
            let taken = answer.and_then(|answer| match answer.is_empty() {
                true => Ok(0),
                false => sink(&answer),
            });
            match taken {
                Ok(taken) => {
                    at += taken as u64;
                    if taken < read.size as usize {
                        break;
                    }
                }
                Err(err) if at == offset => return Err(err),
                Err(_) => break,
            }
        }
        Ok((at - offset) as usize)
    }

    /// Reads for `O_DIRECT` on a file that others may have pages of.
    pub fn read_direct_at(
        self: &Arc<Self>,
        offset: u64,
        len: usize,
        sink: Sink<'_>,
    ) -> Result<usize> {
        if self.goes_past() {
            return self.read_past(offset, len, sink);
        }
        let node = &self.node;
        if offset.saturating_add(len as u64) > node.size() {
            node.update(STATX_SIZE, self.handle)?;
        }
        if offset >= node.size() {
            return Ok(0);
        }
        let done = self.read_past(offset, len, sink)?;
        // The server may not know yet how far the file goes, if what was
        // written past its end is still on the way.
        let rest = offset + done as u64;
        if done == len || rest >= node.size() {
            return Ok(done);
        }
        Ok(done + self.read_cached(rest, len - done, sink).unwrap_or(0))
    }

    pub fn read_somehow(
        self: &Arc<Self>,
        offset: u64,
        len: usize,
        sink: Sink<'_>,
    ) -> Result<usize> {
        match self.goes_past() {
            true => self.read_past(offset, len, sink),
            false => self.read_cached(offset, len, sink),
        }
    }

    /// Brings the page at `index` into memory for a mapping, with some around
    /// it.
    pub fn load_mapped(self: &Arc<Self>, index: u64, nearby: Nearby) -> Result<()> {
        let node = &self.node;
        let data = node.data()?;
        if index >= node.size().div_ceil(PAGE) {
            return Err(Errno::ENXIO);
        }
        let mut wanted = index..index + 1;
        if matches!(data.pages.get(index), Lookup::Absent) {
            let runs = data.runs.load(Ordering::Relaxed);
            let (around, _) = {
                let mut faults = data.faults.lock();
                let (marks, faults) = &mut *faults;
                faults.plan(marks, index, nearby, runs)
            };
            let most = u64::from(node.connection.session()?.readahead) / PAGE;
            if around.end - around.start <= most {
                wanted = around;
            }
            let _ = self.load(wanted.clone());
        }
        self.page(index, index..index + 1).map(drop)
    }
}

/// The pages that `range`, in bytes, has a part of.
pub fn pages_of(range: Range<u64>) -> Range<u64> {
    range.start / PAGE..range.end.div_ceil(PAGE)
}

/// Pages in the order of the file, for a request.
pub type Row = Vec<Arc<Page>>;

/// A direct read that is over.
pub struct Done(Vec<u8>);

impl Done {
    /// Reads up to `len` bytes at `offset` through `view`.
    pub fn read(view: &Arc<View>, offset: u64, len: usize) -> Result<Done> {
        let mut bytes = asked::room(len)?;
        view.read_direct_at(offset, len, &mut |piece| {
            bytes.extend_from_slice(piece);
            Ok(piece.len())
        })?;
        Ok(Done(bytes))
    }
}

impl DirectIo for Done {
    fn watch(&self, _watcher: Arc<dyn Watcher>) -> bool {
        false
    }

    fn finish(self: Box<Self>, sink: Sink<'_>) -> Result<usize> {
        match self.0.is_empty() {
            true => Ok(0),
            false => sink(&self.0),
        }
    }
}
