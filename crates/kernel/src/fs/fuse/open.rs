//! Files and directories that a server has open, one for each time that a
//! program opened them.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
};

use ::fuse::{
    answer::{self, Opened},
    dirents::{Entries, Record},
    proto::{
        flags, fopen, Opcode, OpenIn, ReadIn, ReleaseIn, OPEN_KILL_SUIDGID, RELEASE_FLOCK_UNLOCK,
    },
    request::Request,
};
use abi::{Errno, FallocFlags, OpenFlags, Personality};
use cred::{Capability, Cred};
use handover::parts::{FuseLockFile, FuseOpen};
use spin::Once;
use vfs::{
    ahead::Nearby, notify::Identity, Access, Acl, AclKind, Arrival, Cached, Created, DirEntry,
    DirectIo, FileType, FileUsage, Flow, Inode, Lock, LockRequest, Metadata, Page, PollEvents,
    PollHead, Refresh, SetAttr, Shown, Tag, Told, Watcher, WriteAt, PAGE_SIZE,
};

use super::{
    node::{Node, STATX_BLOCKS},
    poll::Watch,
    read::{Done, Row},
};
use crate::{
    fs::served::{Arriving, Fill, OpenFile, Served, Sink, Span},
    process,
};

type Result<T> = core::result::Result<T, Errno>;

/// How much of a directory one request asks for if all of it is wanted, as
/// much as the C library asks the kernel for.
const LISTING: usize = 32 << 10;

pub struct View {
    this: Weak<View>,
    pub node: Arc<Node>,
    /// What the server calls the open file; `None` for one that does not want
    /// to hear of openings.
    pub handle: Option<u64>,
    /// Those that the server was told.
    pub flags: u32,
    /// What the server said of it, of [`fopen`].
    pub said: u32,
    /// The server emptied the file as it opened it.
    is_emptied: bool,
    /// Who took a lock of the whole file through it, for servers that keep
    /// those; 0 if nobody did.
    pub flock_owner: AtomicU64,
    /// Who waits for events of it, once somebody has.
    pub watch: Once<Arc<Watch>>,
}

/// The flags of an open file as servers know them, which are those of the
/// machine.
pub fn open_flags(flags: OpenFlags) -> u32 {
    let personality = match cfg!(target_arch = "aarch64") {
        true => Personality::LinuxAarch64,
        false => Personality::LinuxX86_64,
    };
    let shown = flags & !OpenFlags::O_CLOEXEC | OpenFlags::O_LARGEFILE;
    shown.encode(personality)
}

impl View {
    /// Has the server open `node`.
    pub fn open(node: Arc<Node>, flags: OpenFlags) -> Result<Arc<View>> {
        node.check()?;
        let connection = &node.connection;
        connection.session()?;
        let mut left_out = OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_NOCTTY;
        let empties = connection.has(flags::ATOMIC_O_TRUNC) && flags.contains(OpenFlags::O_TRUNC);
        if !empties {
            left_out |= OpenFlags::O_TRUNC;
        }
        let sheds = empties
            && connection.has(flags::HANDLE_KILLPRIV_V2)
            && !process::cred().capable(Capability::Fsetid);
        let is_dir = node.is_dir();
        let told = OpenIn {
            flags: open_flags(flags & !left_out),
            open_flags: if sheds { OPEN_KILL_SUIDGID } else { 0 },
        };
        let request = Request::open(node.id, is_dir, told);
        // Nothing is written to a file while the server empties it.
        let (_turn, _hold, span) = match node.data.as_ref().filter(|_| empties) {
            None => (None, None, None),
            Some(data) => {
                let turn = data.turns.change()?;
                let hold = node.hold();
                data.wait_for_spans(0..u64::MAX)?;
                (Some(turn), hold, node.begin(0..u64::MAX))
            }
        };
        let (handle, said) = match connection.ask_for_change(request, span, answer::opened) {
            Ok(opened) => (Some(opened.handle), opened.flags),
            Err(Errno::ENOSYS) => (None, fopen::KEEP_CACHE),
            Err(err) => return Err(err),
        };
        let is_emptied = empties && handle.is_some();
        node.is_opened(is_emptied, said);
        Ok(View::new(
            node.clone(),
            handle,
            told.flags,
            said,
            is_emptied,
        ))
    }

    pub fn new(
        node: Arc<Node>,
        handle: Option<u64>,
        flags: u32,
        said: u32,
        is_emptied: bool,
    ) -> Arc<View> {
        Arc::new_cyclic(|this| View {
            this: this.clone(),
            node,
            handle,
            flags,
            said,
            is_emptied,
            flock_owner: AtomicU64::new(0),
            watch: Once::new(),
        })
    }

    /// The open file with the number `file` as a record has it.
    pub fn recorded(&self, file: u32) -> FuseOpen {
        FuseOpen {
            file,
            of: self.node.place(),
            handle: self.handle,
            flags: self.flags,
            said: self.said,
            is_emptied: self.is_emptied,
            watch: self.watch.get().map(|watch| watch.number()),
        }
    }

    /// The open file with the number `file`, which is at `address`, as a record
    /// has it if the server may have locks that go with it.
    pub fn lock_owner(&self, file: u32, address: u64) -> Option<FuseLockFile> {
        let is_whole = self.flock_owner.load(Ordering::Relaxed) != 0;
        let is_owner = is_whole || self.has_own_locks(false);
        is_owner.then(|| FuseLockFile {
            file,
            name: self.node.connection.lock_owner(address),
            is_whole,
        })
    }

    /// Of `node`, which the server has open since the last kernel.
    pub fn arrived(node: &Arc<Node>, left: &FuseOpen) -> Arc<View> {
        // Without `..`, as whoever adds a field has to see to it here.
        let FuseOpen {
            file: _,
            of: _,
            handle,
            flags,
            said,
            is_emptied,
            watch,
        } = *left;
        let view = View::new(node.clone(), handle, flags, said, is_emptied);
        if let Some(number) = watch {
            let watches = &node.connection.watches;
            view.watch.call_once(|| watches.add_as(number));
        }
        view
    }

    /// The open file behind `inode`, if it is one.
    pub fn of(inode: &dyn Inode) -> Option<&View> {
        let any: &dyn Any = inode;
        any.downcast_ref::<View>()
    }

    fn arc(&self) -> Result<Arc<View>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    /// Of `node`, which the server made and opened with `flags` in one step.
    pub fn of_made(node: Arc<Node>, opened: Opened, flags: OpenFlags) -> Created {
        let empties =
            node.connection.has(flags::ATOMIC_O_TRUNC) && flags.contains(OpenFlags::O_TRUNC);
        // Others may have had the file before, if it was there already.
        node.is_opened(empties, opened.flags);
        let handle = Some(opened.handle);
        let told = open_flags(flags);
        let view = View::new(node.clone(), handle, told, opened.flags, true);
        Created {
            inode: node,
            view: Some(view),
        }
    }

    /// The number that requests about the open file have.
    pub fn handle(&self) -> u64 {
        self.handle.unwrap_or(0)
    }

    /// Asks for the names from `offset` on that `room` bytes hold, and hands
    /// them to `emit` until it returns `false`. Returns where the listing goes
    /// on, or `None` at its end.
    fn list(
        &self,
        offset: u64,
        room: usize,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<Option<u64>> {
        let node = &self.node;
        let connection = &node.connection;
        let session = connection.session()?;
        let plus = connection.has(flags::DO_READDIRPLUS)
            && (!connection.has(flags::READDIRPLUS_AUTO)
                || node.names.takes_advice()
                || offset == 0);
        let read = ReadIn {
            fh: self.handle(),
            offset,
            size: room.min(session.max_pages as usize * PAGE_SIZE) as u32,
            flags: self.flags,
            ..ReadIn::default()
        };
        let answer = {
            let _turn = node.look()?;
            let (asked_at, era) = (connection.last_change(), node.era());
            let answer = connection.ask(Request::read_dir(plus, node.id, read))?;
            node.take_listed(&answer, plus, asked_at, era);
            answer
        };
        node.was_read();
        let mut next = None;
        for record in Entries::new(&answer, plus) {
            let record = match record {
                Err(err) if next.is_none() => return Err(err),
                Err(_) => break,
                Ok(record) => record,
            };
            if !emit(shown(&record)) {
                return Ok(None);
            }
            next = Some(record.next);
        }
        Ok(next)
    }

    /// Lists all from `offset` on, without `.` and `..`, until `emit` returns
    /// `false`.
    pub fn list_all(
        &self,
        mut offset: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        let mut plain = |entry: DirEntry<'_>| matches!(entry.name, b"." | b"..") || emit(entry);
        while let Some(next) = self.list(offset, LISTING, &mut plain)? {
            offset = next;
        }
        Ok(())
    }
}

impl OpenFile for View {
    type File = Node;

    fn file(&self) -> &Arc<Node> {
        &self.node
    }

    fn read_limit(&self) -> Result<usize> {
        let connection = &self.node.connection;
        let most = connection.session()?.max_payload();
        Ok(most.min(connection.rules.options.read_limit() as usize))
    }

    fn readahead(&self) -> Result<u64> {
        Ok(u64::from(self.node.connection.session()?.readahead))
    }

    /// A program behind the gate has its answer before it rests.
    const LETS_GO: bool = false;

    fn is_congested(&self) -> bool {
        self.node.connection.with(|queue| queue.is_congested())
    }

    fn read(self: &Arc<Self>, pages: Arriving, waits: bool) -> Result<()> {
        self.read_pages(pages, waits)
    }

    fn write_pages(self: &Arc<Self>, first: u64, pages: Row, span: Span<Node>) {
        self.send_pages(first, pages, span);
    }
}

impl Node {
    /// The server opened the file, and emptied it if it `is_emptied`. What the
    /// pages have may be old, unless it `said` otherwise.
    fn is_opened(self: &Arc<Self>, is_emptied: bool, said: u32) {
        if is_emptied {
            self.was_emptied();
            self.cut(0);
        } else if self.data.is_some() && said & fopen::KEEP_CACHE == 0 {
            // A page that cannot be written stays until that is found out.
            let _ = self.write_back();
            self.drop_pages(0..u64::MAX);
        }
    }
}

fn shown<'a>(record: &Record<'a>) -> DirEntry<'a> {
    DirEntry {
        ino: record.ino,
        file_type: FileType::from_mode(u32::from(record.kind) << 12),
        name: record.name,
        next: record.next,
    }
}

impl Drop for View {
    fn drop(&mut self) {
        if let Some(watch) = self.watch.get() {
            self.node.connection.watches.remove(watch);
        }
        if let Some(handle) = self.handle {
            let node = &self.node;
            let mut release = ReleaseIn {
                fh: handle,
                flags: self.flags,
                ..ReleaseIn::default()
            };
            let owner = self.flock_owner.load(Ordering::Relaxed);
            if owner != 0 {
                release.release_flags = RELEASE_FLOCK_UNLOCK;
                release.lock_owner = node.connection.lock_owner(owner);
            }
            let node = node.clone();
            let connection = node.connection.clone();
            connection.release(node.id, node.is_dir(), release, Some(node));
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

    fn block_size(&self) -> u32 {
        self.node.block_size()
    }

    fn statx_fields(&self, mask: u32, stat: &mut abi::Statx) {
        self.node.statx_fields(mask, stat);
    }

    fn kept_number(&self) -> u64 {
        self.node.kept_number()
    }

    fn goes_on(&self) -> bool {
        true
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

    fn is_removed(&self) -> bool {
        self.node.is_removed()
    }

    fn privileged(&self) -> bool {
        self.node.privileged()
    }

    fn sheds_itself(&self) -> bool {
        self.node.sheds_itself()
    }

    fn acl(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        self.node.list(kind)
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.node.value(name)
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        self.node.value_names()
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.node.set_value(name, value, flags)
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        self.node.remove_value(name)
    }

    fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64> {
        self.control(cmd, arg)
    }

    fn poll(&self) -> PollEvents {
        self.events()
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        // As on Linux, a directory cannot be watched.
        match self.node.is_dir() {
            true => None,
            false => Some(self.watch().head.clone()),
        }
    }

    fn keeps_locks(&self, whole: bool) -> bool {
        self.has_own_locks(whole)
    }

    fn lock_conflict(&self, wanted: &LockRequest) -> Result<Option<Lock<i32>>> {
        self.ask_conflict(wanted)
    }

    fn set_lock(&self, lock: &LockRequest, waits: bool) -> Result<()> {
        self.ask_lock(lock, waits)
    }

    fn above(&self) -> Result<Arc<dyn Inode>> {
        self.node.above()
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        // Only a new size is asked for through the open file.
        let handle = self.handle.filter(|_| attr.size.is_some());
        self.node.change(attr, handle)
    }

    fn opened_empty(&self) -> bool {
        self.is_emptied
    }

    fn descriptor_closed(&self, table: u64) -> Result<()> {
        let node = &self.node;
        let Some(data) = &node.data else {
            return Ok(());
        };
        node.check()?;
        let keeps_own = node.keeps_own();
        if self.said & fopen::NOFLUSH != 0 && !keeps_own {
            return Ok(());
        }
        // Who is to end does not wait for it, nor who owes too much memory.
        // The server gets it all.
        let saved = node.save(self.handle);
        let is_short = saved == Err(Errno::ENOMEM);
        match saved {
            Err(Errno::EINTR | Errno::ENOMEM) => node.send_times(),
            saved => saved?,
        }
        // Closing tells of a full disk, and of nothing else more closely.
        match data.lost_at_close.lock().take() {
            None => {}
            Some(Errno::ENOSPC) => return Err(Errno::ENOSPC),
            Some(_) => return Err(Errno::EIO),
        }
        // The server lets go of all that the table has locked.
        let owner = node.connection.lock_owner(table);
        let request = Request::flush(node.id, self.handle(), owner);
        let answer = node.connection.ask_at_close(request, !is_short);
        if is_short {
            return Err(Errno::ENOMEM);
        }
        answer?;
        if keeps_own {
            node.invalidate(STATX_BLOCKS);
        }
        Ok(())
    }

    fn fsync_told(&self, datasync: bool, told: &Told) -> Result<()> {
        let node = &self.node;
        node.check()?;
        let _turn = match &node.data {
            None => None,
            Some(data) => {
                let turn = data.turns.change()?;
                node.write_back()?;
                if let Err(err) = data.lost.tell(told) {
                    *data.lost_at_close.lock() = None;
                    return Err(err);
                }
                node.flush_times(self.handle)?;
                Some(turn)
            }
        };
        let opcode = match node.is_dir() {
            true => Opcode::Fsyncdir,
            false => Opcode::Fsync,
        };
        if node.connection.lacks(opcode) {
            return Ok(());
        }
        let request = Request::fsync(node.id, node.is_dir(), self.handle(), datasync);
        node.connection.ask(request).map(drop)
    }

    fn told(&self) -> Told {
        self.node.told()
    }

    fn flow(&self) -> Flow {
        match self.said {
            said if said & fopen::STREAM != 0 => Flow::Stream,
            said if said & fopen::NONSEEKABLE != 0 => Flow::InOrder,
            _ => Flow::Anywhere,
        }
    }

    fn seek_data(&self, offset: u64, hole: bool) -> Option<Result<u64>> {
        self.arc()
            .map_or_else(|err| Some(Err(err)), |view| view.seek(offset, hole))
    }

    fn copy_range(&self, offset: u64, to: &dyn Inode, at: u64, len: usize) -> Result<usize> {
        self.arc()?.copy(offset, to, at, len)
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
        self.arc()?.read_somehow(offset, len, sink)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.write_from(at, buf.len(), &mut |done, dst| {
            dst.copy_from_slice(&buf[done..done + dst.len()]);
            Ok(dst.len())
        })
    }

    fn write_from(&self, at: WriteAt, len: usize, fill: Fill<'_>) -> Result<(usize, u64)> {
        self.arc()?.write_somehow(at, len, fill)
    }

    fn direct_alignment(&self) -> Option<u64> {
        // The server takes any.
        self.node.data.as_ref().map(|_| 1)
    }

    fn read_direct(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.arc()?.read_direct_at(offset, len, sink)
    }

    fn start_direct_read(&self, offset: u64, len: usize) -> Result<Box<dyn DirectIo>> {
        Ok(Box::new(Done::read(&self.arc()?, offset, len)?))
    }

    fn write_direct(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.arc()?.write_past(at, buf.len(), &mut |done, dst| {
            dst.copy_from_slice(&buf[done..done + dst.len()]);
            Ok(dst.len())
        })
    }

    fn copies_direct(&self) -> bool {
        true
    }

    fn write_direct_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        self.arc()?.write_past(at, len, fill)
    }

    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        self.arc()?.allocate(mode, offset, len)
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
        let node = &self.node;
        if self.goes_past() {
            if shared && !node.connection.has(flags::DIRECT_IO_ALLOW_MMAP) {
                return Err(Errno::ENODEV);
            }
            node.write_back()?;
            node.drop_pages(0..u64::MAX);
        }
        node.will_map(shared)
    }

    fn will_run(&self) {
        self.node.will_run();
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
        self.arc()?.ready_store(index)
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

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.node.check()?;
        self.list_all(cookie, emit)
    }

    fn list_itself(
        &self,
        offset: u64,
        room: usize,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Option<Result<()>> {
        // Once, as the reader takes less than all for what there is. A server
        // works for each name that the reader has no room for.
        let alive = self.node.check();
        let listed = alive.and_then(|()| self.list(offset, room.max(PAGE_SIZE), emit));
        Some(listed.map(drop))
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        self.node.readlink()
    }
}
