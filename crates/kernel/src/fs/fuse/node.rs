//! The files and directories of a server that the kernel remembers: what it
//! knows of each, for how long, and who may do what with them.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    sync::atomic::{AtomicBool, Ordering},
};

use ::fuse::{
    answer::{self, Attributes, Entry, Time, STATX_BASIC_STATS, STATX_BTIME},
    proto::{fattr, flags, Forget, Opcode, SetattrIn, ROOT},
    queue::Ticket,
    request::Request,
};
use abi::{Errno, OpenFlags, Timespec};
use cred::{Capability, Cred};
use vfs::{
    Access, Created, Dev, DirEntry, FileType, FileUsage, Inode, Metadata, NewNode, Refresh,
    RenameMode, SetAttr, Shown, TimeSet, S_ISGID, S_ISUID,
};

use super::{
    connection::Connection,
    names::{Children, Names},
    open::View,
};
use crate::{process, sched, sync::SpinLock, time};

type Result<T> = core::result::Result<T, Errno>;

const STATX_MODE: u32 = 0x2;
const STATX_UID: u32 = 0x8;
const STATX_GID: u32 = 0x10;
const STATX_ATIME: u32 = 0x20;
const STATX_MTIME: u32 = 0x40;
const STATX_CTIME: u32 = 0x80;
const STATX_SIZE: u32 = 0x200;
const STATX_BLOCKS: u32 = 0x400;
/// What the permission checks go by.
const RIGHTS: u32 = STATX_MODE | STATX_UID | STATX_GID;

pub struct Node {
    this: Weak<Node>,
    pub connection: Arc<Connection>,
    /// What the server calls it, and which of those that had the number.
    pub id: u64,
    generation: u64,
    pub file_type: FileType,
    state: SpinLock<State>,
    /// The server says something else of it than when it was found: it
    /// serves nothing any more.
    is_bad: AtomicBool,
    /// Of a directory.
    pub names: Names,
    usage: FileUsage,
    /// The next one of those that go away together with a directory.
    next_gone: SpinLock<Option<Arc<Node>>>,
}

/// What the kernel knows of a file.
struct State {
    attr: Attributes,
    birth: Option<Time>,
    /// How long the attributes hold, on the clock of [`time::now`].
    until: u64,
    /// The `STATX_*` fields that do not hold any more.
    stale: u32,
    /// The number of the change that the attributes come from.
    version: u64,
    /// How many lookups the server counts.
    lookups: u64,
    /// For the message that they are over. The root needs none.
    ticket: Option<Ticket>,
}

/// The time until which something holds that holds for `valid` nanoseconds.
pub fn until(valid: u64) -> u64 {
    match valid {
        0 => 0,
        _ => time::now().as_nanos().saturating_add(valid),
    }
}

/// Whether what holds until `until` still does.
pub fn holds(until: u64) -> bool {
    until != 0 && time::now().as_nanos() <= until
}

fn timespec(time: Time) -> Timespec {
    Timespec {
        tv_sec: time.sec,
        tv_nsec: i64::from(time.nsec),
    }
}

impl Node {
    pub fn new(connection: &Arc<Connection>, entry: &Entry) -> Arc<Node> {
        // The answers were checked for a type that exists.
        let file_type = FileType::from_mode(entry.attr.mode).unwrap_or(FileType::Regular);
        Arc::new_cyclic(|this| Node {
            this: this.clone(),
            connection: connection.clone(),
            id: entry.node,
            generation: entry.generation,
            file_type,
            state: SpinLock::new(State {
                attr: entry.attr,
                birth: None,
                until: 0,
                stale: 0,
                version: 0,
                lookups: 0,
                ticket: (entry.node != ROOT).then(Ticket::default),
            }),
            is_bad: AtomicBool::new(false),
            names: Names::new(),
            usage: FileUsage::default(),
            next_gone: SpinLock::new(None),
        })
    }

    /// The node behind `inode`, if it is one.
    pub fn of(inode: &dyn Inode) -> Option<&Node> {
        let any: &dyn Any = inode;
        any.downcast_ref::<Node>()
    }

    pub fn arc(&self) -> Result<Arc<Node>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    /// Whether `entry`, which has its number, is of the same file.
    pub fn is_same(&self, entry: &Entry) -> bool {
        self.generation == entry.generation
            && entry.attr.same_type(self.file_type.mode_bits())
            && !self.is_bad.load(Ordering::Acquire)
    }

    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Directory
    }

    pub fn go_bad(&self) {
        self.is_bad.store(true, Ordering::Release);
    }

    pub fn is_bad(&self) -> bool {
        self.is_bad.load(Ordering::Acquire)
    }

    /// `EIO` for one that serves nothing any more.
    pub fn check(&self) -> Result<()> {
        match self.is_bad() {
            true => Err(Errno::EIO),
            false => Ok(()),
        }
    }

    pub fn count_lookup(&self) {
        self.state.lock().lookups += 1;
    }

    /// Takes `attr`, which hold for `valid` nanoseconds and are as old as
    /// change number `asked_at`. Those that a later change made old are left;
    /// 0 is for some that nothing can be newer than.
    pub fn take_attributes(&self, attr: &Attributes, valid: u64, asked_at: u64) {
        let until = until(valid);
        let mut state = self.state.lock();
        if asked_at == 0 || state.version <= asked_at {
            state.take(attr, until, self.connection.changed());
        }
    }

    /// Has the `STATX_*` fields of `mask` asked for before they are used
    /// again.
    pub fn invalidate(&self, mask: u32) {
        self.state.lock().stale |= mask;
    }

    /// Something in the directory changed.
    pub fn entries_changed(&self) {
        self.invalidate(STATX_BASIC_STATS);
    }

    /// The file was read, if only for its names.
    pub fn was_read(&self) {
        self.invalidate(STATX_ATIME);
    }

    pub fn status_changed(&self) {
        self.invalidate(STATX_CTIME);
    }

    /// A name of the file went away.
    pub fn lost_name(&self) {
        let mut state = self.state.lock();
        state.version = self.connection.changed();
        state.attr.nlink = match self.is_dir() {
            true => 0,
            false => state.attr.nlink.saturating_sub(1),
        };
        state.stale |= STATX_CTIME;
    }

    /// The server emptied the file as it opened it.
    pub fn was_emptied(&self) {
        let mut state = self.state.lock();
        state.version = self.connection.changed();
        state.attr.size = 0;
        state.stale |= STATX_MTIME | STATX_CTIME | STATX_SIZE | STATX_BLOCKS;
    }

    fn has_fresh(&self, mask: u32) -> bool {
        let state = self.state.lock();
        state.stale & mask == 0 && holds(state.until)
    }

    /// Asks the server for the attributes.
    fn ask_attributes(&self) -> Result<()> {
        let connection = &self.connection;
        let asked_at = connection.last_change();
        let request = Request::getattr(connection.session()?, self.id, None);
        let answer = connection.ask(request)?;
        let (attr, valid) = answer::attributes(&answer, self.file_type.mode_bits())
            .inspect_err(|_| self.go_bad())?;
        self.take_attributes(&attr, valid, asked_at);
        Ok(())
    }

    /// Asks for the time the file was made, with the attributes: `false` if
    /// the server does not know the request.
    fn ask_birth(&self, mask: u32) -> Result<bool> {
        let connection = &self.connection;
        let asked_at = connection.last_change();
        connection.session()?;
        let answer = match connection.ask(Request::statx(self.id, None, mask)) {
            Err(Errno::ENOSYS) => return Ok(false),
            answer => answer?,
        };
        let all =
            answer::extended(&answer, self.file_type.mode_bits()).inspect_err(|_| self.go_bad())?;
        self.state.lock().birth = all.birth;
        if !all.is_whole() {
            return Ok(false);
        }
        self.take_attributes(&all.attr, all.valid, asked_at);
        Ok(true)
    }

    /// Whether `cred` may use the file in the ways `access` says. The server
    /// decides that with every request, unless it left it to the kernel; the
    /// kernel looks at who may ask at all, and that only a program is run.
    fn may_use(&self, cred: &Cred, access: Access) -> Result<()> {
        self.check()?;
        if !self.connection.allows(cred) {
            return Err(Errno::EACCES);
        }
        let checks_modes = self.connection.checks_modes();
        let runs = access.contains(Access::EXEC) && self.file_type == FileType::Regular;
        let mut is_new = false;
        if (checks_modes || runs) && !self.has_fresh(RIGHTS) {
            self.ask_attributes()?;
            is_new = true;
        }
        let allowed = || match checks_modes {
            true => self.metadata().permits(cred, access),
            false if self.metadata().perm & 0o111 == 0 => Err(Errno::EACCES),
            false => Ok(()),
        };
        if !checks_modes && access.contains(Access::ASKED) {
            let rights = access.rights().bits();
            return self
                .connection
                .ask(Request::access(self.id, rights))
                .map(drop);
        }
        if !checks_modes && !runs {
            return Ok(());
        }
        match allowed() {
            // The root starts without any rights, and others may have more
            // than they had.
            Err(Errno::EACCES) if !is_new => {
                self.ask_attributes()?;
                allowed()
            }
            allowed => allowed,
        }
    }

    /// Changes attributes, through the open file `handle` if there is one.
    pub fn change(&self, attr: &SetAttr, handle: Option<u64>) -> Result<()> {
        self.check()?;
        if !self.connection.allows_caller() {
            return Err(Errno::EACCES);
        }
        let change = self.change_of(attr, handle)?;
        if change.valid == 0 {
            return Ok(());
        }
        let connection = &self.connection;
        let mode = self.file_type.mode_bits();
        let asked_at = connection.last_change();
        let request = Request::setattr(connection.session()?, self.id, &change);
        let answer = connection.ask(request).inspect_err(|&err| {
            if err == Errno::EINTR {
                // Nobody knows whether it happened.
                self.invalidate(STATX_BASIC_STATS);
            }
        })?;
        let (attr, valid) = answer::attributes(&answer, mode).inspect_err(|_| self.go_bad())?;
        {
            let mut state = self.state.lock();
            let until = match state.version > asked_at {
                true => 0,
                false => until(valid),
            };
            state.take(&attr, until, connection.changed());
        }
        if self.is_dir() && change.valid & fattr::MODE != 0 {
            self.names.expire_own();
        }
        Ok(())
    }

    fn change_of(&self, attr: &SetAttr, handle: Option<u64>) -> Result<SetattrIn> {
        let connection = &self.connection;
        let mut change = SetattrIn::default();
        let gives_away = attr.uid.is_some() || attr.gid.is_some();
        // A change of owner or size takes privileges from a file, for which
        // the caller goes by bits that may be old.
        let sheds = gives_away && !self.is_dir() || attr.perm.is_some() && attr.size.is_some();
        let perm = match attr.perm {
            _ if sheds && connection.sheds_privileges() => None,
            _ if sheds => self.without_privileges()?,
            perm => perm,
        };
        if let Some(perm) = perm {
            change.valid |= fattr::MODE;
            change.mode = self.file_type.mode_bits() | perm;
        }
        if let Some(uid) = attr.uid {
            change.valid |= fattr::UID;
            change.uid = connection.owner.local_uid(uid).ok_or(Errno::EOVERFLOW)?;
        }
        if let Some(gid) = attr.gid {
            change.valid |= fattr::GID;
            change.gid = connection.owner.local_gid(gid).ok_or(Errno::EOVERFLOW)?;
        }
        if let Some(size) = attr.size {
            change.valid |= fattr::SIZE | fattr::LOCKOWNER;
            change.size = size;
            change.lock_owner = connection.lock_owner(own_table());
        } else {
            // A new size sets the time of the change by itself.
            let (sec, nsec) = change_time(attr.mtime, &mut change.valid, MTIME);
            (change.mtime, change.mtime_nsec) = (sec, nsec);
        }
        let (sec, nsec) = change_time(attr.atime, &mut change.valid, ATIME);
        (change.atime, change.atime_nsec) = (sec, nsec);
        if connection.has(flags::HANDLE_KILLPRIV_V2) && !self.is_dir() {
            let trusted = || process::cred().capable(Capability::Fsetid);
            if gives_away || attr.size.is_some() && !trusted() {
                change.valid |= fattr::KILL_SUIDGID;
            }
        }
        if let Some(handle) = handle.filter(|_| change.valid != 0) {
            change.valid |= fattr::FH;
            change.fh = handle;
        }
        Ok(change)
    }

    /// The permission bits that the file, as the server has it, keeps without
    /// its privileges, if it has any.
    fn without_privileges(&self) -> Result<Option<u32>> {
        self.ask_attributes()?;
        let perm = self.metadata().perm;
        let mut bits = S_ISUID;
        if perm & 0o010 != 0 {
            bits |= S_ISGID;
        }
        Ok((perm & bits != 0).then_some(perm & !bits))
    }

    /// Has the children of a directory go away, and theirs, without a call
    /// for each level: a server makes them as deep as it likes.
    fn bury(mut children: Children) {
        let mut gone: Option<Arc<Node>> = None;
        loop {
            while let Some((_, child)) = children.pop_first() {
                let Some(node) = child.node else { continue };
                if node.is_dir() && Arc::strong_count(&node) == 1 {
                    // Whoever finds it meanwhile finds a directory whose
                    // names are forgotten, which does no harm.
                    let next = gone.take();
                    *node.next_gone.lock() = next;
                    gone = Some(node);
                }
            }
            let Some(node) = gone.take() else { return };
            gone = node.next_gone.lock().take();
            children = node.names.take_all();
        }
    }

    /// Forgets the names in the directory.
    pub fn forget_names(&self) {
        Node::bury(self.names.take_all());
    }
}

/// The flags of a time in [`SetattrIn`]: that it counts, and that it is that
/// of the server's clock.
const ATIME: (u32, u32) = (fattr::ATIME, fattr::ATIME_NOW);
const MTIME: (u32, u32) = (fattr::MTIME, fattr::MTIME_NOW);

fn change_time(time: Option<TimeSet>, valid: &mut u32, (set, now): (u32, u32)) -> (u64, u32) {
    match time {
        None => (0, 0),
        Some(TimeSet::Now) => {
            *valid |= set | now;
            let time = time::timestamp();
            (time.as_secs(), time.subsec_nanos())
        }
        Some(TimeSet::At(time)) => {
            *valid |= set;
            (time.tv_sec as u64, time.tv_nsec as u32)
        }
    }
}

/// What stands for the caller as an owner of locks: its table of files.
fn own_table() -> u64 {
    let task = sched::current();
    let files = task.user().and_then(|thread| thread.live_files());
    files.map_or(0, |files| Arc::as_ptr(&files).addr() as u64)
}

impl State {
    fn take(&mut self, attr: &Attributes, until: u64, version: u64) {
        self.attr = *attr;
        self.until = until;
        self.stale = 0;
        self.version = version;
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        Node::bury(self.names.take_all());
        if self.id == ROOT {
            return;
        }
        self.connection.remove_node(self.id);
        let (nlookup, ticket) = {
            let mut state = self.state.lock();
            (state.lookups, state.ticket.take())
        };
        if let Some(ticket) = ticket.filter(|_| nlookup != 0) {
            let nodeid = self.id;
            self.connection.forget(ticket, Forget { nodeid, nlookup });
        }
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        let state = self.state.lock();
        let attr = &state.attr;
        let owner = &self.connection.owner;
        Metadata {
            ino: attr.ino,
            file_type: self.file_type,
            perm: attr.mode & 0o7777,
            nlink: attr.nlink,
            uid: owner.global_uid(attr.uid).unwrap_or(u32::MAX),
            gid: owner.global_gid(attr.gid).unwrap_or(u32::MAX),
            may_have_acl: false,
            is_decided_elsewhere: true,
            rdev: Dev::new(attr.major, attr.minor),
            size: attr.size,
            blocks: attr.blocks,
            atime: timespec(attr.atime),
            mtime: timespec(attr.mtime),
            ctime: timespec(attr.ctime),
        }
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        self.check()?;
        if !self.connection.allows_caller() {
            return match mask {
                0 => Ok(Shown::Device),
                _ => Err(Errno::EACCES),
            };
        }
        let mask = mask & (STATX_BASIC_STATS | STATX_BTIME);
        let asks = match how {
            _ if mask == 0 => false,
            Refresh::Always => true,
            Refresh::Never => false,
            Refresh::AsNeeded => !self.has_fresh(mask),
        };
        let wants_birth = mask & STATX_BTIME != 0 && !self.connection.lacks(Opcode::Statx);
        if asks && !(wants_birth && self.ask_birth(mask)?) && mask & STATX_BASIC_STATS != 0 {
            self.ask_attributes()?;
        }
        Ok(Shown::All)
    }

    fn statx_fields(&self, mask: u32, stat: &mut abi::Statx) {
        let birth = self.state.lock().birth;
        if let Some(birth) = birth.filter(|_| mask & STATX_BTIME != 0) {
            stat.stx_mask |= STATX_BTIME;
            stat.stx_btime.tv_sec = birth.sec;
            stat.stx_btime.tv_nsec = birth.nsec;
        }
    }

    fn block_size(&self) -> u32 {
        match self.state.lock().attr.block_size {
            0 => self.connection.rules.block_size,
            size => size,
        }
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.change(attr, None)
    }

    fn decides(&self, cred: &Cred, access: Access) -> Option<Result<()>> {
        Some(self.may_use(cred, access))
    }

    fn heeds_sticky(&self) -> bool {
        self.connection.checks_modes()
    }

    fn heeds_owner(&self) -> bool {
        self.connection.checks_modes()
    }

    fn heeds_umask(&self) -> bool {
        !self.connection.has(flags::DONT_MASK)
    }

    fn is_removed(&self) -> bool {
        self.names.is_removed()
    }

    fn privileged(&self) -> bool {
        self.metadata().perm & (S_ISUID | S_ISGID) != 0 && !self.connection.sheds_privileges()
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn above(&self) -> Result<Arc<dyn Inode>> {
        match self.id {
            ROOT => Ok(self.arc()?),
            _ => Ok(self.names.above().ok_or(Errno::ESTALE)?),
        }
    }

    fn open_view(&self, flags: OpenFlags) -> Result<Option<Arc<dyn Inode>>> {
        Ok(Some(View::open(self.arc()?, flags)?))
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        Ok(self.find(name)?)
    }

    fn will_name(&self, name: &[u8]) {
        self.names.expire(name);
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        Ok(self.make(name, &node)?)
    }

    fn create_open(&self, name: &[u8], node: NewNode<'_>, flags: OpenFlags) -> Result<Created> {
        self.make_open(name, &node, flags)
    }

    fn unnamed(&self, node: NewNode<'_>, _linkable: bool) -> Result<Arc<dyn Inode>> {
        Ok(self.make_unnamed(&node, OpenFlags::O_RDWR)?.inode)
    }

    fn unnamed_open(
        &self,
        node: NewNode<'_>,
        _linkable: bool,
        flags: OpenFlags,
    ) -> Result<Created> {
        self.make_unnamed(&node, flags)
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> Result<()> {
        self.add_link(name, Node::of(&**inode).ok_or(Errno::EXDEV)?)
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        self.remove(name, false)
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.remove(name, true)
    }

    fn rename(
        &self,
        old_name: &[u8],
        new_dir: &Arc<dyn Inode>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        let new_dir = Node::of(&**new_dir).ok_or(Errno::EXDEV)?;
        self.move_name(old_name, new_dir, new_name, mode)
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        if !self.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let flags = OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY;
        View::open(self.arc()?, flags)?.list_all(cookie, emit)
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        self.check()?;
        let answer = self.connection.ask(Request::readlink(self.id))?;
        self.was_read();
        Ok(answer::target(&answer).to_vec())
    }
}
