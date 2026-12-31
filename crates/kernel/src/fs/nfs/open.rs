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
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use abi::{Errno, OpenFlags, Statx};
use cred::Cred;
use nfs::{
    answer::{Answer, Answers},
    attr::{Attribute, Attributes, Changes, NewTime},
    client::{owner_name, Opening},
    handle::{Handle, StateId},
    opens::OpenId,
    ops::{share, Claim, Making, Open, Operation, Verifier},
    status::{Failure, Status},
};
use vfs::{
    ahead::Nearby, notify::Identity, Access, Arrival, By, Cached, Created, Dev, DirectIo,
    FileUsage, Inode, KnownLocks, Lock, LockRequest, Metadata, NewNode, Page, Refresh, SetAttr,
    Shown, Tag, Told, Watcher, WriteAt, WriteErrors, PAGE_SIZE,
};

use super::{
    mount::{read_end, read_found, Export},
    names::next_attributes,
    node::{Node, Seen},
    server::Aside,
};
use crate::{
    fs::served::{Arriving, Fill, OpenFile, Served, Sink, Span, PAGE},
    mm::{asked, contents},
    process, random,
};

type Result<T> = core::result::Result<T, Errno>;

/// The least and the most that is read ahead of a reader.
const AHEAD: Range<u64> = (128 << 10)..(4 << 20);
/// A file of up to so many bytes is read by the request that opens it.
const SMALL: u64 = 16 << 10;

/// One opening of a regular file.
pub struct View {
    this: Weak<View>,
    pub node: Arc<Node>,
    /// Who opened it, and reads and writes.
    pub cred: Arc<Cred>,
    pub open: OpenId,
    /// What the server has it open for, of [`share`].
    access: u32,
    /// The server emptied the file as it opened it.
    is_emptied: bool,
    /// How many took a lock through this that the server did not keep, and have
    /// not let go of it yet.
    pub losses_of_locks: Arc<AtomicUsize>,
    /// How many writes of the file had failed when it was opened, or when a
    /// program was told last through this opening.
    heard: AtomicUsize,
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

    /// Where they are in the file, and how many bytes they have.
    fn range(&self) -> (u64, u32) {
        (self.pages.first * PAGE, self.len() as u32)
    }

    /// Takes what the server read. Returns whether that is all that there is
    /// for them.
    fn take(&mut self, answers: &mut Answers<'_>) -> Answer<bool> {
        let data = answers.data(self.len() as u32)?;
        self.done = 0;
        data.bytes.slices().for_each(|piece| self.put(piece));
        Ok(data.is_end || self.done == self.len())
    }

    /// They have all that there is for them, which the server read when the file
    /// was as `seen` or later.
    fn are_read(self, node: &Arc<Node>, seen: Seen) {
        if self.done < self.len() {
            node.ends_at(self.pages.first * PAGE + self.done as u64, seen);
        }
        self.finish(node, seen);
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
    fn finish(self, node: &Arc<Node>, seen: Seen) {
        let Filling { pages, done } = self;
        let range = pages.first..pages.first + pages.pages.len() as u64;
        for (index, page) in pages.pages.iter().enumerate().skip(done / PAGE_SIZE) {
            let start = done.saturating_sub(index * PAGE_SIZE);
            contents::fill(page, start..PAGE_SIZE, |rest| rest.fill(0));
        }
        pages.are_there();
        // Nobody knows whether they are of the file before or after.
        if node.is_other_since(seen) {
            node.drop_pages(range);
        }
    }
}

/// Claims the pages of `node` if it is small, as far as that is known, and
/// nothing of it is in memory or changes.
fn claim_small(node: &Node) -> Option<Arriving> {
    let data = node.contents()?;
    let pages = node.size().div_ceil(PAGE);
    let most = SMALL.min(node.export.agreed.read_size.into());
    let is_idle = data.pages.is_empty() && !data.has_span(&(0..u64::MAX));
    let is_meant = is_idle && pages * PAGE <= most;
    // Without memory for them it is opened all the same.
    is_meant.then(|| data.claim(0..pages, pages as usize).ok())??
}

/// Whether the name that the server looked up last leads to the file with
/// `handle`, as far as it says.
fn leads_to(answers: &mut Answers<'_>, handle: &Handle) -> Answer<bool> {
    let found = answers
        .done(Operation::SAVEFH)
        .and_then(|()| answers.done(Operation::PUTFH))
        .and_then(|()| answers.done(Operation::LOOKUP))
        .and_then(|()| answers.handle());
    match found {
        Ok(found) => Ok(found == *handle),
        Err(Failure::Status(status)) => Ok(!matches!(status, Status::NOENT | Status::STALE)),
        Err(error) => Err(error),
    }
}

/// What the server said to an opening: what `T` has of it, whether it is open,
/// and for what.
type Outcome<T> = Result<core::result::Result<(T, Option<OpenId>), Status>>;

/// Has `ask` open a file with `flags` for `cred`. One that is only written is
/// opened to be read as well if the server permits it, as part of a page can
/// only change once the rest is there.
fn open_with<T>(
    cred: &Cred,
    flags: OpenFlags,
    mut ask: impl FnMut(Opening) -> Outcome<T>,
) -> Result<(T, OpenId, u32)> {
    let (mut access, mut other) = match flags & OpenFlags::O_ACCMODE {
        OpenFlags::O_RDONLY => (share::READ, None),
        OpenFlags::O_WRONLY => (share::BOTH, Some(share::WRITE)),
        _ => (share::BOTH, None),
    };
    loop {
        let owner = u64::from(cred.fsuid);
        match (ask(Opening { owner, access })?, other.take()) {
            // The client may have had no memory for it.
            (Ok((value, open)), _) => return Ok((value, open.ok_or(Errno::ENOMEM)?, access)),
            (Err(Status::ACCESS), Some(less)) => access = less,
            (Err(status), _) => return Err(status.errno()),
        }
    }
}

impl View {
    /// Has the server open `node` for the caller. What was written before
    /// others closed it is there then.
    ///
    /// The name [by](By) which it was found may be older than that. The server
    /// says in the same answer what it leads to, and if that is another file the
    /// name is forgotten.
    ///
    /// A small file of which nothing is in memory is read in the same request
    /// if `flags` only have it read, and not past the memory. What is read is at
    /// least as new as the attributes, which come before it. If that does not
    /// work out the file is open all the same, and who reads it asks for itself.
    pub fn open(node: Arc<Node>, flags: OpenFlags, by: By<'_>) -> Result<Arc<View>> {
        let cred = process::cred();
        let by = by().filter(|(dir, name)| {
            let dir = Node::of(&**dir);
            dir.is_some_and(|dir| dir.names.lead_to(name, &node))
        });
        let by = by
            .as_ref()
            .and_then(|(dir, name)| Some((Node::of(&**dir)?, &name[..])));
        let is_read = flags & OpenFlags::O_ACCMODE == OpenFlags::O_RDONLY;
        let mut whole = match is_read && !flags.contains(OpenFlags::O_DIRECT) {
            true => claim_small(&node).map(|pages| Filling { pages, done: 0 }),
            false => None,
        };
        let range = whole.as_ref().map(Filling::range);
        let ask = |opening: Opening| {
            node.export.try_ask(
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
                    if let Some((dir, name)) = by {
                        compound.save();
                        compound.put(&dir.handle);
                        compound.look_up(name);
                        compound.handle();
                    }
                    if let Some((offset, count)) = range {
                        if by.is_some() {
                            // With the state that it was opened with.
                            compound.restore();
                        }
                        compound.read(StateId::CURRENT, offset, count);
                    }
                },
                |answers| {
                    answers.done(Operation::PUTFH)?;
                    answers.open()?;
                    answers.handle()?;
                    let attributes = answers.attributes()?;
                    let is_there = by.is_none() || leads_to(answers, &node.handle)?;
                    let read = whole.as_mut().map_or(Ok(false), |whole| {
                        if by.is_some() {
                            answers.done(Operation::RESTOREFH)?;
                        }
                        whole.take(answers)
                    });
                    let is_whole = match read {
                        Err(Failure::Status(_)) => false,
                        read => read?,
                    };
                    Ok((attributes, is_there, is_whole))
                },
            )
        };
        let asked = node.export.next_ask();
        let opened = node.heard(open_with(&cred, flags, ask))?;
        let ((attributes, is_there, is_whole), open, access) = opened;
        let view = View::new(node.clone(), cred, open, access, false);
        node.take(&attributes, asked);
        let seen = node.seen_at(attributes.change).filter(|_| is_whole);
        if let Some((whole, seen)) = whole.zip(seen) {
            whole.are_read(&node, seen);
        }
        if let Some((dir, name)) = by.filter(|_| !is_there) {
            dir.names.forget(name);
            return Err(Errno::ESTALE);
        }
        Ok(view)
    }

    fn new(
        node: Arc<Node>,
        cred: Arc<Cred>,
        open: OpenId,
        access: u32,
        is_emptied: bool,
    ) -> Arc<View> {
        node.was_opened();
        let losses = node.contents().map_or(0, |data| data.losses());
        Arc::new_cyclic(|this| View {
            this: this.clone(),
            node,
            cred,
            open,
            access,
            is_emptied,
            losses_of_locks: Arc::default(),
            heard: AtomicUsize::new(losses),
        })
    }

    /// An opening that the last kernel had, of `open` for `access`. If it
    /// `is_unheard` that changes were lost, the next write tells of it.
    pub fn arrived(
        node: Arc<Node>,
        cred: Arc<Cred>,
        open: OpenId,
        access: u32,
        is_unheard: bool,
    ) -> Arc<View> {
        node.export.server.join(open, access);
        let view = View::new(node, cred, open, access, false);
        if is_unheard {
            view.heard.store(0, Ordering::Release);
        }
        view
    }

    /// What the server has it open for, of [`share`].
    pub fn access(&self) -> u32 {
        self.access
    }

    /// Whether the next write fails, as changes were lost.
    pub fn is_unheard(&self) -> bool {
        self.loss().is_some()
    }

    fn arc(&self) -> Result<Arc<View>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    pub fn export(&self) -> &Arc<Export> {
        &self.node.export
    }

    pub fn may_read(&self) -> bool {
        self.access & share::READ != 0
    }

    fn may_write(&self) -> bool {
        self.access & share::WRITE != 0
    }

    /// How many writes of the file failed so far, and the error of the last, if
    /// there is one that no program was told of through this opening.
    fn loss(&self) -> Option<(usize, Errno)> {
        let data = self.node.contents()?;
        let losses = data.losses();
        let error = data.lost.unheard(&Told::default())?;
        (losses != self.heard.load(Ordering::Acquire)).then_some((losses, error))
    }

    /// Fails once if changes of the file were lost. A program that never asks
    /// for them to be safe would go on for nothing.
    pub fn tell_loss(&self) -> Result<()> {
        self.check_locks()?;
        let Some((losses, error)) = self.loss() else {
            return Ok(());
        };
        self.heard.store(losses, Ordering::Release);
        self.close_failed();
        Err(error)
    }

    /// Has the server read up to `count` bytes at `offset`, and hands them to
    /// `take`. Returns whether the file ends behind them.
    fn read_some(&self, offset: u64, count: u32, take: &mut dyn FnMut(&[u8])) -> Result<bool> {
        let export = self.export();
        loop {
            self.check_own_locks()?;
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
                Err(status) => return self.node.heard(Err(status.errno())),
            }
        }
    }

    /// Reads `pages`, and waits for them.
    fn read_now(&self, pages: Arriving) -> Result<()> {
        let (seen, start) = (self.node.seen(), pages.first * PAGE);
        let mut filling = Filling { pages, done: 0 };
        let most = self.export().agreed.read_size as usize;
        while filling.done < filling.len() {
            let (offset, before) = (start + filling.done as u64, filling.done);
            let count = (filling.len() - before).min(most) as u32;
            let is_end = self.read_some(offset, count, &mut |bytes| filling.put(bytes))?;
            if is_end {
                self.node.ends_at(start + filling.done as u64, seen);
                break;
            }
            if filling.done == before {
                // A server that goes nowhere and says that there is more.
                return Err(Errno::EIO);
            }
        }
        filling.finish(&self.node, seen);
        Ok(())
    }

    /// Has the server read `pages`. If that does not work out they are not
    /// there, and who wants one asks for it alone.
    fn read_later(self: &Arc<Self>, pages: Arriving) -> Result<()> {
        let export = self.export();
        let state = export.server.state(self.open)?;
        let (view, seen) = (self.clone(), self.node.seen());
        let aside = Aside {
            brings: Some(pages.end()),
            ..Default::default()
        };
        let mut filling = Filling { pages, done: 0 };
        let (offset, count) = filling.range();
        let then = move |end| {
            let is_whole = read_end(end, |answers| {
                answers.done(Operation::PUTFH)?;
                filling.take(answers)
            });
            if matches!(is_whole, Ok(true)) {
                filling.are_read(&view.node, seen);
            }
        };
        export.start_as(
            aside,
            &self.cred,
            |compound| {
                compound.put(&self.node.handle);
                compound.read(state, offset, count);
            },
            Box::new(then),
        );
        Ok(())
    }

    /// Reads from the server, past the pages in memory.
    fn read_past(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        let end = offset.saturating_add(len as u64);
        self.node.write_back_range(offset..end)?;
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
        self.export().server.close(self.open, self.access);
        self.node.was_closed();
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

    const LETS_GO: bool = true;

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

    fn write_pages(self: &Arc<Self>, first: u64, pages: Vec<Arc<Page>>, span: Span<Node>) {
        self.send_pages(first, pages, span);
    }
}

/// Brings the bytes of `buf` to a write.
fn from(buf: &[u8]) -> impl FnMut(usize, &mut [u8]) -> Result<usize> + '_ {
    |done, to| {
        to.copy_from_slice(&buf[done..done + to.len()]);
        Ok(to.len())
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

    fn kept_number(&self) -> u64 {
        self.node.kept_number()
    }

    fn goes_on(&self) -> bool {
        true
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
        // Who may write to the open file may cut it, whatever its mode is.
        let has_right = attr.size.is_some() && self.may_write();
        self.node.set(attr, has_right.then_some(self))
    }

    fn heeds_owner(&self) -> bool {
        self.node.heeds_owner()
    }

    fn sheds_itself(&self) -> bool {
        self.node.sheds_itself()
    }

    fn is_removed(&self) -> bool {
        self.node.is_removed()
    }

    fn opened_empty(&self) -> bool {
        self.is_emptied
    }

    /// The server has everything once the file is closed, so that who opens it
    /// elsewhere finds it.
    fn descriptor_closed(&self, _table: u64) -> Result<()> {
        if !self.may_write() {
            return Ok(());
        }
        let node = &self.node;
        match node.write_back() {
            // Who is to end does not wait for it, nor who owes too much memory.
            // The server gets it all.
            Err(Errno::EINTR) => {}
            Err(Errno::ENOMEM) => return Err(Errno::ENOMEM),
            outcome => outcome?,
        }
        // Each descriptor of the opening tells, as others may have it from a
        // process that made this one.
        self.loss().map_or(Ok(()), |(_, error)| Err(error))
    }

    /// Many a program takes no notice of that, so who syncs the file later
    /// hears of the loss all the same, as on Linux.
    fn close_failed(&self) {
        self.node.loss_was_told();
    }

    fn fsync_told(&self, _datasync: bool, told: &Told) -> Result<()> {
        self.check_locks()?;
        self.node.write_back()?;
        let data = self.node.data()?;
        // Counted first: one that fails meanwhile is told once more.
        let losses = data.losses();
        data.lost
            .tell(told)
            .inspect_err(|_| self.heard.store(losses, Ordering::Release))
    }

    fn lost(&self) -> Option<&WriteErrors> {
        self.node.lost()
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.write_from(at, buf.len(), &mut from(buf))
    }

    fn write_from(&self, at: WriteAt, len: usize, fill: Fill<'_>) -> Result<(usize, u64)> {
        self.arc()?.write_somehow(at, len, fill)
    }

    fn write_direct(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.write_direct_from(at, buf.len(), &mut from(buf))
    }

    fn write_direct_from(&self, at: WriteAt, len: usize, fill: Fill<'_>) -> Result<(usize, u64)> {
        self.arc()?.write_past(at, len, fill)
    }

    fn map_writable(&self) -> Result<()> {
        self.node.map_writable()
    }

    fn unmap_writable(&self) {
        self.node.unmap_writable();
    }

    fn tracks_writes(&self) -> bool {
        self.node.tracks_writes()
    }

    fn page_writable(&self, index: u64) -> bool {
        self.node.page_writable(index)
    }

    fn page_stored(&self, index: u64) -> bool {
        self.node.page_stored(index)
    }

    fn page_mkwrite(&self, index: u64) -> Result<()> {
        self.check_own_locks()?;
        self.arc()?.ready_store(index)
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
        self.check_locks()?;
        self.node.freshen()?;
        self.arc()?.read_cached(offset, len, sink)
    }

    fn direct_alignment(&self) -> Option<u64> {
        // The server takes any.
        Some(1)
    }

    fn read_direct(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.check_locks()?;
        self.read_past(offset, len, sink)
    }

    fn start_direct_read(&self, offset: u64, len: usize) -> Result<Box<dyn DirectIo>> {
        self.check_locks()?;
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
        self.check_own_locks()?;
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

    fn will_map_again(&self, shared: bool) -> Result<()> {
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

    fn shares_locks(&self, whole: bool) -> bool {
        !self.export().options.local_lock.has(whole)
    }

    fn share_lock(
        &self,
        lock: &LockRequest,
        waits: Option<&mut Duration>,
        known: &dyn KnownLocks,
    ) -> Result<()> {
        self.change_lock(lock, waits, known)
    }

    fn leave_locks(&self, all: &LockRequest, known: Option<&dyn KnownLocks>) {
        self.node.leave_locks(all, known);
    }

    fn lock_conflict(&self, wanted: &LockRequest) -> Result<Option<Lock<i32>>> {
        self.ask_conflict(wanted)
    }
}

impl View {
    /// The open file behind `inode`, if it is one.
    pub fn of(inode: &dyn Inode) -> Option<&View> {
        let any: &dyn Any = inode;
        any.downcast_ref::<View>()
    }
}

impl Node {
    /// Makes the regular file `name` in the directory and opens it. If somebody
    /// else made it just now it is opened as it is, or not at all with `O_EXCL`.
    pub fn make_open(&self, name: &[u8], new: &NewNode<'_>, flags: OpenFlags) -> Result<Created> {
        self.check_dir()?;
        let cred = process::cred();
        let limits = &self.export.limits;
        // The server knows by it that a request is the same one once more.
        let verifier = flags.contains(OpenFlags::O_EXCL).then(|| {
            let mut verifier = Verifier::default();
            random::fill(&mut verifier);
            verifier
        });
        let empties = verifier.is_none() && flags.contains(OpenFlags::O_TRUNC);
        let mut changes = self.changes_for(new.perm);
        if verifier.is_some() && !changes.bitmap().without(limits.exclusive).is_empty() {
            // They come afterwards.
            changes = Changes::default();
        }
        changes.size = empties.then_some(0);
        let making = match verifier {
            Some(verifier) => Making::Exclusive(verifier, &changes),
            None => Making::IfMissing(&changes),
        };
        let ask = |opening: Opening| {
            self.export.try_ask(
                &cred,
                Some(opening),
                |compound| {
                    compound.put(&self.handle);
                    compound.open(&Open {
                        access: opening.access | share::NO_DELEGATION,
                        owner: &owner_name(opening.owner),
                        making: Some(making),
                        claim: Claim::Name(name),
                    });
                    compound.handle();
                    compound.attributes(Attributes::ALL);
                    compound.put(&self.handle);
                    compound.attributes(Attributes::ALL);
                },
                |answers| {
                    answers.done(Operation::PUTFH)?;
                    let opened = answers.open()?;
                    let found = read_found(answers)?;
                    let own = next_attributes(answers, Operation::PUTFH)?;
                    // On the way through all the results it would take KiB of
                    // the stack that is still needed.
                    Ok(Box::new((opened, found, own)))
                },
            )
        };
        let asked = self.export.next_ask();
        let made = self
            .heard(open_with(&cred, flags, ask))
            .inspect_err(|_| self.doubt_name(name));
        let (made, open, access) = made?;
        let (opened, found, own) = &*made;
        let node = match self.take_made(name, &opened.directory, *own, found, asked) {
            Ok(node) => node,
            Err(error) => {
                self.export.server.close(open, access);
                return Err(error);
            }
        };
        let view = View::new(node.clone(), cred, open, access, empties);
        if verifier.is_some() {
            // The server may have kept the verifier in the place of the times.
            let has_mode = opened.set.has(Attribute::MODE) || opened.set.has(Attribute::MODE_UMASK);
            let rest = Changes {
                mode: (!has_mode).then(|| self.masked(new.perm)),
                accessed: Some(NewTime::Now),
                modified: Some(NewTime::Now),
                ..Changes::default()
            };
            node.send_changes(&rest, Some(&view))?;
        }
        Ok(Created {
            inode: node,
            view: Some(view),
        })
    }
}
