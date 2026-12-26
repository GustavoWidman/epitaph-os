//! Reading files: through the pages in memory, or straight from the server.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::ops::Range;

use ::fuse::{
    proto::{flags, ReadIn, READ_LOCKOWNER},
    request::Request,
};
use abi::Errno;
use vfs::{DirectIo, Page, Watcher, PAGE_SIZE};

use super::{
    connection::Reply,
    node::{own_table, Node, STATX_SIZE},
    open::View,
};
use crate::{
    fs::served::{Arriving, OpenFile, Served, Sink, PAGE},
    mm::{asked, contents},
};

type Result<T> = core::result::Result<T, Errno>;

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

    /// Has the server read `pages`. Only a caller that `waits` hears from the
    /// result how that went.
    pub fn read_pages(self: &Arc<Self>, pages: Arriving, waits: bool) -> Result<()> {
        let connection = &self.node.connection;
        let (request, reading) = self.request_pages(pages);
        if waits || !connection.has(flags::ASYNC_READ) {
            reading.take(&connection.ask(request)?);
            return Ok(());
        }
        let then = move |_: &Arc<_>, answer: Reply| {
            if let Ok(answer) = answer {
                reading.take(&answer);
            }
        };
        connection.send_ahead(request, Box::new(then))
    }

    /// Reads through the pages in memory, once it is known how far the file
    /// goes.
    fn read_kept(self: &Arc<Self>, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        let node = &self.node;
        node.check()?;
        let session = node.connection.session()?;
        if session.has(flags::AUTO_INVAL_DATA) || offset.saturating_add(len as u64) > node.size() {
            node.update(STATX_SIZE, self.handle)?;
        }
        self.read_cached(offset, len, sink)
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
        Ok(done + self.read_kept(rest, len - done, sink).unwrap_or(0))
    }

    pub fn read_somehow(
        self: &Arc<Self>,
        offset: u64,
        len: usize,
        sink: Sink<'_>,
    ) -> Result<usize> {
        match self.goes_past() {
            true => self.read_past(offset, len, sink),
            false => self.read_kept(offset, len, sink),
        }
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
