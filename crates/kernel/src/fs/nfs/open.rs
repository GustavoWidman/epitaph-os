//! Open files: what a program reads, by way of the pages in memory or past
//! them.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ops::{ControlFlow, Range},
};

use abi::{Errno, Statx};
use cred::Cred;
use nfs::{
    attr::Attributes,
    client::{owner_name, Opening},
    opens::OpenId,
    ops::{share, Claim, Open, Operation},
};
use vfs::{
    ahead::Nearby, notify::Identity, Access, Arrival, Cached, Dev, DirectIo, FileUsage, Inode,
    Metadata, Page, Refresh, SetAttr, Shown, Tag, Watcher, PAGE_SIZE,
};

use super::{
    mount::{read_end, Export},
    node::Node,
};
use crate::{
    fs::served::{Arriving, OpenFile, Served, Sink, Span, PAGE},
    mm::{asked, contents},
    process,
};

type Result<T> = core::result::Result<T, Errno>;

/// The least and the most that is read ahead of a reader.
const AHEAD: Range<u64> = (128 << 10)..(4 << 20);

/// One opening of a regular file.
pub struct View {
    this: Weak<View>,
    node: Arc<Node>,
    /// Who opened it, and reads.
    cred: Arc<Cred>,
    open: OpenId,
}

/// Pages in the order of the file, filled one after the other.
struct Filling {
    pages: Arriving,
    done: usize,
}

impl Filling {
    fn len(&self) -> usize {
        self.pages.pages.len() * PAGE_SIZE
    }

    fn put(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let within = self.done % PAGE_SIZE;
            let count = bytes.len().min(PAGE_SIZE - within);
            let page = &self.pages.pages[self.done / PAGE_SIZE];
            contents::fill(page, within..within + count, |to| {
                to.copy_from_slice(&bytes[..count]);
            });
            bytes = &bytes[count..];
            self.done += count;
        }
    }

    /// They have their contents, and zeros behind them.
    fn finish(self, node: &Arc<Node>, change: u64) {
        let Filling { pages, done } = self;
        let range = pages.first..pages.first + pages.pages.len() as u64;
        for (index, page) in pages.pages.iter().enumerate().skip(done / PAGE_SIZE) {
            let start = done.saturating_sub(index * PAGE_SIZE);
            contents::fill(page, start..PAGE_SIZE, |rest| rest.fill(0));
        }
        pages.are_there();
        // Nobody knows whether they are of the file before or after.
        if node.change() != change {
            node.drop_pages(range);
        }
    }
}

impl View {
    /// Has the server open `node` for the caller to read. What was written
    /// before others closed it is there then.
    pub fn open(node: Arc<Node>) -> Result<Arc<View>> {
        let cred = process::cred();
        let opening = Opening {
            owner: u64::from(cred.fsuid),
            access: share::READ,
        };
        let asked = node.export.next_ask();
        let opened = node.export.try_ask(
            &cred,
            Some(opening),
            |compound| {
                compound.put(&node.handle);
                compound.open(&Open {
                    access: opening.access | share::NO_DELEGATION,
                    owner: &owner_name(opening.owner),
                    making: None,
                    claim: Claim::Current,
                });
                compound.handle();
                compound.attributes(Attributes::ALL);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.open()?;
                answers.handle()?;
                answers.attributes()
            },
        )?;
        let (attributes, open) = opened.map_err(|status| status.errno())?;
        // The client had no memory for it.
        let open = open.ok_or(Errno::ENOMEM)?;
        let view = Arc::new_cyclic(|this| View {
            this: this.clone(),
            node,
            cred,
            open,
        });
        view.node.take(&attributes, asked);
        Ok(view)
    }

    fn arc(&self) -> Result<Arc<View>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    fn export(&self) -> &Arc<Export> {
        &self.node.export
    }

    /// Has the server read up to `count` bytes at `offset`, and hands them to
    /// `take`. Returns whether the file ends behind them.
    fn read_some(&self, offset: u64, count: u32, take: &mut dyn FnMut(&[u8])) -> Result<bool> {
        let export = self.export();
        loop {
            let state = export.server.state(self.open)?;
            let answer = export.try_ask(
                &self.cred,
                None,
                |compound| {
                    compound.put(&self.node.handle);
                    compound.read(state, offset, count);
                },
                |answers| {
                    answers.done(Operation::PUTFH)?;
                    let data = answers.data(count)?;
                    data.bytes.slices().for_each(&mut *take);
                    Ok(data.is_end)
                },
            )?;
            match answer {
                Ok((is_end, _)) => return Ok(is_end),
                Err(status) if status.has_lost_state() => {
                    if !export.server.doubt(self.open, state) {
                        return Err(Errno::EIO);
                    }
                }
                Err(status) => return Err(status.errno()),
            }
        }
    }

    /// Reads `pages`, and waits for them.
    fn read_now(&self, pages: Arriving) -> Result<()> {
        let (change, start) = (self.node.change(), pages.first * PAGE);
        let mut filling = Filling { pages, done: 0 };
        let most = self.export().agreed.read_size as usize;
        while filling.done < filling.len() {
            let (offset, before) = (start + filling.done as u64, filling.done);
            let count = (filling.len() - before).min(most) as u32;
            let is_end = self.read_some(offset, count, &mut |bytes| filling.put(bytes))?;
            if is_end {
                self.node.ends_at(start + filling.done as u64, change);
                break;
            }
            if filling.done == before {
                // A server that goes nowhere and says that there is more.
                return Err(Errno::EIO);
            }
        }
        filling.finish(&self.node, change);
        Ok(())
    }

    /// Has the server read `pages`. If that does not work out they are not
    /// there, and who wants one asks for it alone.
    fn read_later(self: &Arc<Self>, pages: Arriving) -> Result<()> {
        let export = self.export();
        let state = export.server.state(self.open)?;
        let (change, start) = (self.node.change(), pages.first * PAGE);
        let mut filling = Filling { pages, done: 0 };
        let (view, len) = (self.clone(), filling.len());
        let then = move |end| {
            let is_whole = read_end(end, |answers| {
                answers.done(Operation::PUTFH)?;
                let data = answers.data(len as u32)?;
                data.bytes.slices().for_each(|piece| filling.put(piece));
                Ok(data.is_end || filling.done == len)
            });
            if is_whole != Some(true) {
                return;
            }
            if filling.done < len {
                view.node.ends_at(start + filling.done as u64, change);
            }
            filling.finish(&view.node, change);
        };
        export.start(
            &self.cred,
            |compound| {
                compound.put(&self.node.handle);
                compound.read(state, start, len as u32);
            },
            Box::new(then),
        )
    }

    /// Reads from the server, past the pages in memory.
    fn read_past(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        let most = self.export().agreed.read_size as usize;
        let mut done = 0;
        while done < len {
            let count = (len - done).min(most);
            let mut bytes = asked::room(count)?;
            let read = self.read_some(offset + done as u64, count as u32, &mut |piece| {
                bytes.extend_from_slice(piece)
            });
            let step = read.and_then(|is_end| {
                if bytes.is_empty() {
                    return Ok(ControlFlow::Break(0));
                }
                let taken = sink(&bytes)?;
                Ok(match is_end || taken < bytes.len() {
                    true => ControlFlow::Break(taken),
                    false => ControlFlow::Continue(taken),
                })
            });
            match step {
                Ok(ControlFlow::Continue(taken)) => done += taken,
                Ok(ControlFlow::Break(taken)) => return Ok(done + taken),
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(done)
    }
}

impl Drop for View {
    fn drop(&mut self) {
        self.export().server.close(self.open, share::READ);
    }
}

impl OpenFile for View {
    type File = Node;

    fn file(&self) -> &Arc<Node> {
        &self.node
    }

    fn read_limit(&self) -> Result<usize> {
        Ok(self.export().agreed.read_size as usize)
    }

    fn readahead(&self) -> Result<u64> {
        let size = u64::from(self.export().agreed.read_size);
        Ok((size * 2).clamp(AHEAD.start, AHEAD.end))
    }

    fn is_congested(&self) -> bool {
        self.export().server.is_busy()
    }

    fn read(self: &Arc<Self>, pages: Arriving, waits: bool) -> Result<()> {
        // A server may read less at once than a page has.
        let is_one = pages.pages.len() * PAGE_SIZE <= self.export().agreed.read_size as usize;
        match waits || !is_one {
            true => self.read_now(pages),
            false => self.read_later(pages),
        }
    }

    fn write_pages(self: &Arc<Self>, _first: u64, _pages: Vec<Arc<Page>>, span: Span<Node>) {
        // The mount is read-only.
        span.end(Err(Errno::EROFS));
    }
}

/// A direct read that is over.
struct Done(Vec<u8>);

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

impl Inode for View {
    fn metadata(&self) -> Metadata {
        self.node.metadata()
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        self.node.refresh(mask, how)
    }

    fn statx_fields(&self, mask: u32, stat: &mut Statx) {
        self.node.statx_fields(mask, stat);
    }

    fn dev(&self) -> Option<Dev> {
        self.node.dev()
    }

    fn block_size(&self) -> u32 {
        self.node.block_size()
    }

    fn identity(&self) -> Identity {
        self.node.identity()
    }

    fn tag(&self) -> Option<&Tag> {
        self.node.tag()
    }

    fn usage(&self) -> Option<&FileUsage> {
        self.node.usage()
    }

    fn decides(&self, cred: &Cred, access: Access) -> Option<Result<()>> {
        self.node.decides(cred, access)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.node.setattr(attr)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mut done = 0;
        self.read_to(offset, buf.len(), &mut |piece| {
            buf[done..done + piece.len()].copy_from_slice(piece);
            done += piece.len();
            Ok(piece.len())
        })
    }

    fn read_to(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.node.freshen()?;
        self.arc()?.read_cached(offset, len, sink)
    }

    fn direct_alignment(&self) -> Option<u64> {
        // The server takes any.
        Some(1)
    }

    fn read_direct(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.read_past(offset, len, sink)
    }

    fn start_direct_read(&self, offset: u64, len: usize) -> Result<Box<dyn DirectIo>> {
        let mut bytes = asked::room(len)?;
        self.read_past(offset, len, &mut |piece| {
            bytes.extend_from_slice(piece);
            Ok(piece.len())
        })?;
        Ok(Box::new(Done(bytes)))
    }

    fn copies_direct(&self) -> bool {
        true
    }

    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        self.node.arrival(offset, watcher)
    }

    fn with_page(
        &self,
        index: u64,
        create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        self.node.with_page(index, create, visit)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        self.node.with_pages(range, visit)
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        self.arc()?.load_mapped(index, nearby)
    }

    fn will_map(&self, shared: bool) -> Result<()> {
        self.node.freshen()?;
        self.node.will_map(shared)
    }

    fn will_run(&self) {
        self.node.will_run();
    }

    fn will_need(&self, range: Range<u64>) {
        if let Ok(view) = self.arc() {
            view.load_ahead(range);
        }
    }

    fn wont_need(&self, range: Range<u64>) {
        self.node.wont_need(range);
    }

    fn cached(&self, range: Range<u64>) -> Result<Cached> {
        self.node.cached(range)
    }
}

impl View {
    /// The open file behind `inode`, if it is one.
    pub fn of(inode: &dyn Inode) -> Option<&View> {
        let any: &dyn Any = inode;
        any.downcast_ref::<View>()
    }

    pub fn node(&self) -> &Node {
        &self.node
    }
}
