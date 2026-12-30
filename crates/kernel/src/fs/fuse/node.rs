//! The files and directories of a server that the kernel remembers: what it
//! knows of each, for how long, and who may do what with them.

mod record;

use alloc::{
    collections::BTreeSet,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ops::Range,
    sync::atomic::{AtomicBool, Ordering},
};

use ::fuse::{
    answer::{self, Attributes, Entry, Time, STATX_BASIC_STATS, STATX_BTIME},
    proto::{fattr, flags, FallocateIn, Forget, Opcode, SetattrIn, Wire, ROOT},
    queue::Ticket,
    request::Request,
};
use abi::{Errno, FallocFlags, OpenFlags, Timespec};
use cred::{Capability, Cred};
use vfs::{
    ahead::Nearby, Access, Acl, AclKind, Arrival, Cached, Created, Dev, DirEntry, FileType,
    FileUsage, Inode, Metadata, NewNode, Page, Refresh, RenameMode, SetAttr, Shown, Tag, TimeSet,
    Told, Watcher, WriteAt, WriteErrors, S_ISGID, S_ISUID,
};

use super::{
    connection::{Body, Connection},
    names::{Children, Names},
    open::View,
};
use crate::{
    block::pages::Lookup,
    fs::served::{Data, Fill, Served, Sink, Span, Unsaved, PAGE},
    process, sched,
    sync::SpinLock,
    time,
};

type Result<T> = core::result::Result<T, Errno>;

pub const STATX_MODE: u32 = 0x2;
const STATX_UID: u32 = 0x8;
const STATX_GID: u32 = 0x10;
const STATX_ATIME: u32 = 0x20;
const STATX_MTIME: u32 = 0x40;
const STATX_CTIME: u32 = 0x80;
pub const STATX_SIZE: u32 = 0x200;
pub const STATX_BLOCKS: u32 = 0x400;
/// What the permission checks go by.
const RIGHTS: u32 = STATX_MODE | STATX_UID | STATX_GID;
/// What a change of the contents changes beside the size.
const CONTENTS: u32 = STATX_MTIME | STATX_CTIME | STATX_BLOCKS;
/// What the kernel knows better than a server that gets writes later.
const OWN: u32 = STATX_SIZE | STATX_MTIME | STATX_CTIME;

pub struct Node {
    this: Weak<Node>,
    pub connection: Arc<Connection>,
    /// The number that a record has it by.
    place: u64,
    /// What the server calls it, and which of those that had the number.
    pub id: u64,
    generation: u64,
    pub file_type: FileType,
    state: SpinLock<State>,
    /// The server says something else of it than when it was found: it
    /// serves nothing any more.
    is_bad: AtomicBool,
    /// Is in the list that [`add_bad`](super::record::add_bad) makes.
    is_in_list: AtomicBool,
    /// Of a directory.
    pub names: Names,
    /// Of a regular file.
    pub data: Option<Arc<Data>>,
    /// Who has locks of the file at the server, for one that keeps those: the
    /// tables of descriptors, as [`own_table`] has them.
    pub lockers: SpinLock<BTreeSet<u64>>,
    usage: FileUsage,
    tag: Tag,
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
    /// How many requests on their way may change the size, so that no other
    /// answer says what it is.
    unsettled: usize,
    /// The server does not know the times of the last changes yet.
    owes_times: bool,
    /// The access control list, for a server that knows them, once it was
    /// asked.
    rights: Option<Option<Arc<Acl>>>,
    /// Whether the file has capabilities, once the server was asked.
    has_caps: Option<bool>,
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
        Node::with(connection, connection.next_place(), entry)
    }

    /// The node of `entry` that a record has by the number `place`.
    pub(super) fn with(connection: &Arc<Connection>, place: u64, entry: &Entry) -> Arc<Node> {
        // The answers were checked for a type that exists.
        let file_type = FileType::from_mode(entry.attr.mode).unwrap_or(FileType::Regular);
        Arc::new_cyclic(|this| Node {
            this: this.clone(),
            connection: connection.clone(),
            place,
            id: entry.node,
            generation: entry.generation,
            file_type,
            state: SpinLock::new(State {
                attr: entry.attr,
                birth: None,
                until: 0,
                stale: 0,
                version: 0,
                unsettled: 0,
                owes_times: false,
                rights: None,
                has_caps: None,
                lookups: 0,
                ticket: (entry.node != ROOT).then(Ticket::default),
            }),
            is_bad: AtomicBool::new(false),
            is_in_list: AtomicBool::new(false),
            names: Names::new(),
            data: (file_type == FileType::Regular).then(Data::new),
            lockers: SpinLock::new(BTreeSet::new()),
            usage: FileUsage::default(),
            tag: Tag::default(),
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
        let own = self.own_fields();
        let until = until(valid);
        let old = {
            let mut state = self.state.lock();
            if state.unsettled > 0 || asked_at != 0 && state.version > asked_at {
                return;
            }
            state.take(attr, until, self.connection.changed(), own)
        };
        if own == 0 {
            self.follow(&old, attr);
        }
    }

    /// Drops the pages that do not go with `new` any more, which the server
    /// says of the file after `old`.
    fn follow(&self, old: &Attributes, new: &Attributes) {
        let Some((data, node)) = self.data.as_ref().zip(self.this.upgrade()) else {
            return;
        };
        if data.pages.is_empty() {
            return;
        }
        let is_other = if old.size != new.size {
            if new.size < old.size {
                node.cut(new.size);
            }
            !self.connection.has(flags::EXPLICIT_INVAL_DATA)
        } else {
            self.connection.has(flags::AUTO_INVAL_DATA) && old.mtime != new.mtime
        };
        if is_other {
            node.drop_pages(0..u64::MAX);
        }
    }

    /// Whether the kernel knows the size and the times of the file better than
    /// the server, which gets writes later.
    pub fn keeps_own(&self) -> bool {
        self.data.is_some() && self.connection.has(flags::WRITEBACK_CACHE)
    }

    fn own_fields(&self) -> u32 {
        match self.keeps_own() {
            true => OWN,
            false => 0,
        }
    }

    /// Whether nothing of the file changed after change number `asked_at`.
    pub fn is_as_of(&self, asked_at: u64) -> bool {
        self.state.lock().version <= asked_at
    }

    pub fn knows_caps(&self) -> Option<bool> {
        self.state.lock().has_caps
    }

    pub fn set_has_caps(&self, has_caps: Option<bool>) {
        self.state.lock().has_caps = has_caps;
    }

    pub fn known_rights(&self) -> Option<Option<Arc<Acl>>> {
        self.state.lock().rights.clone()
    }

    pub fn set_rights(&self, acl: Option<Arc<Acl>>) {
        self.state.lock().rights = Some(acl);
    }

    pub fn forget_rights(&self) {
        self.state.lock().rights = None;
    }

    /// The server says that what is known of the file is old.
    pub fn expire(&self) {
        let mut state = self.state.lock();
        state.version = self.connection.changed();
        state.stale |= STATX_BASIC_STATS;
        state.rights = None;
        state.has_caps = None;
    }

    pub fn has_set_id(&self) -> bool {
        self.metadata().perm & (S_ISUID | S_ISGID) != 0
    }

    /// Keeps answers about attributes from saying what the size is, for a
    /// change that may move the end of the file to `end`.
    pub fn unsettle(&self, end: u64) -> Option<Unsettled<'_>> {
        let mut state = self.state.lock();
        (end > state.attr.size).then(|| {
            state.unsettled += 1;
            Unsettled(self)
        })
    }

    /// The server took `written` bytes that end at `end`.
    pub fn was_written(&self, end: u64, written: usize) {
        {
            let mut state = self.state.lock();
            state.version = self.connection.changed();
            if written > 0 && end > state.attr.size {
                state.attr.size = end;
            }
            state.stale |= CONTENTS | STATX_SIZE;
        }
        if written > 0 {
            self.touched();
        }
    }

    /// A read that was asked for after change number `asked_at` found the end
    /// of the file at `end`.
    pub fn ends_at(&self, end: u64, asked_at: u64) {
        // Otherwise it is a hole before pages that the server does not have.
        if self.keeps_own() {
            return;
        }
        let mut state = self.state.lock();
        if state.unsettled == 0 && state.version <= asked_at && end < state.attr.size {
            state.attr.size = end;
            state.version = self.connection.changed();
        }
    }

    /// The contents changed, but not the size.
    pub fn modified(&self) {
        self.invalidate(CONTENTS);
    }

    /// The time, in the steps that the server's go in.
    fn now(&self) -> Time {
        let step = self
            .connection
            .session_now()
            .map_or(1, |session| session.time_step);
        let now = time::timestamp();
        let nsec = now.subsec_nanos();
        Time {
            sec: now.as_secs() as i64,
            nsec: nsec - nsec % step,
        }
    }

    /// The request that tells the server the times that it does not know, if
    /// there are any. They count as told.
    fn times_request(&self, handle: Option<u64>) -> Option<Request> {
        let session = self.connection.session_now()?;
        let change = {
            let mut state = self.state.lock();
            if !core::mem::take(&mut state.owes_times) {
                return None;
            }
            let (mtime, ctime) = (state.attr.mtime, state.attr.ctime);
            SetattrIn {
                mtime: mtime.sec as u64,
                mtime_nsec: mtime.nsec,
                ctime: ctime.sec as u64,
                ctime_nsec: ctime.nsec,
                ..SetattrIn::default()
            }
        };
        let mut change = SetattrIn {
            valid: fattr::MTIME,
            ..change
        };
        if session.minor >= 23 {
            change.valid |= fattr::CTIME;
        }
        if let Some(handle) = handle {
            change.valid |= fattr::FH;
            change.fh = handle;
        }
        Some(Request::setattr(session, self.id, &change))
    }

    /// Tells the server the times that it does not know, and waits for it.
    pub fn flush_times(&self, handle: Option<u64>) -> Result<()> {
        if !self.state.lock().owes_times {
            return Ok(());
        }
        // Before they count as told.
        self.connection.prepare()?;
        match self.times_request(handle) {
            Some(request) => self.connection.ask_owing(request).map(drop),
            None => Ok(()),
        }
    }

    /// Tells the server the times that it does not know.
    pub fn send_times(&self) {
        if let Some(request) = self.times_request(None) {
            // Without a server there is nobody to tell.
            let _ = self.connection.send(request, Body::default(), true, None);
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
        if self.keeps_own() {
            let now = self.now();
            let mut state = self.state.lock();
            state.attr.ctime = now;
            state.owes_times = true;
        }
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
        self.was_cut(0);
    }

    /// The server did `request`, whose caller was killed before. If that moved
    /// the end of the file, or took bytes out of it, it did so here too before
    /// anybody writes there and before a page goes to the server that has them.
    pub fn was_changed_late(self: &Arc<Self>, request: &Request, answer: &[u8]) {
        if request.opcode == Opcode::Fallocate {
            if let Some(how) = FallocateIn::read(&request.args) {
                let range = how.offset..how.offset + how.length;
                self.was_allocated(FallocFlags(how.mode), range);
            }
            return;
        }
        let is_sized =
            || SetattrIn::read(&request.args).is_some_and(|change| change.valid & fattr::SIZE != 0);
        let size = match request.opcode {
            Opcode::Open => Some(0),
            Opcode::Setattr if is_sized() => {
                let answer = answer::attributes(answer, self.file_type.mode_bits());
                answer.ok().map(|(attr, _)| attr.size)
            }
            _ => None,
        };
        if let Some(size) = size {
            self.was_cut(size);
            self.cut(size);
            self.drop_pages(0..u64::MAX);
        }
    }

    fn was_cut(&self, size: u64) {
        {
            let mut state = self.state.lock();
            state.version = self.connection.changed();
            state.attr.size = size;
            state.stale |= CONTENTS | STATX_SIZE;
        }
        self.touched();
    }

    fn has_fresh(&self, mask: u32) -> bool {
        let mask = mask & !self.own_fields();
        let state = self.state.lock();
        state.stale & mask == 0 && holds(state.until)
    }

    /// Has the fields of `mask` up to date, for one who has the file open as
    /// `handle`.
    pub fn update(&self, mask: u32, handle: Option<u64>) -> Result<()> {
        match self.has_fresh(mask) {
            true => self.check(),
            false => self.ask_attributes(handle),
        }
    }

    /// Asks the server for the attributes, through the open file `handle` if
    /// there is one.
    fn ask_attributes(&self, handle: Option<u64>) -> Result<()> {
        let connection = &self.connection;
        let asked_at = connection.last_change();
        let request = Request::getattr(connection.session()?, self.id, handle);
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
            self.ask_attributes(None)?;
            is_new = true;
        }
        let allowed = || match checks_modes {
            true => self.permits(cred, access),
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
                self.ask_attributes(None)?;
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
        let Some(data) = &self.data else {
            let change = self.change_of(attr, handle)?;
            return self.send_change(&change, None);
        };
        let node = self.arc()?;
        let keeps_own = self.keeps_own();
        if keeps_own
            && *attr
                != (SetAttr {
                    size: attr.size,
                    ..SetAttr::default()
                })
        {
            // The writes before the change come before it for the server too.
            node.write_back()?;
        }
        let _turn = match keeps_own || attr.size.is_some() {
            true => Some(data.turns.change()?),
            false => None,
        };
        let change = self.change_of(attr, handle)?;
        let Some(size) = attr.size else {
            return self.send_change(&change, None);
        };
        // Nothing else may move the end of the file or write past it.
        let _hold = node.hold();
        data.wait_for_spans(0..u64::MAX)?;
        let _unsettled = self.unsettle(u64::MAX);
        let old = self.size();
        let gone = size.min(old)..u64::MAX;
        self.send_change(&change, node.begin(gone.clone()))
            .inspect_err(|_| node.drop_pages(gone.start / PAGE..u64::MAX))?;
        let new = self.size();
        if new != old {
            node.cut(new);
            node.drop_pages(0..u64::MAX);
        }
        Ok(())
    }

    /// Has the server make `change`, which holds up others as `span` says, and
    /// takes what it says of the file then.
    fn send_change(&self, change: &SetattrIn, span: Option<Span<Node>>) -> Result<()> {
        if change.valid == 0 {
            return Ok(());
        }
        let connection = &self.connection;
        let mode = self.file_type.mode_bits();
        let asked_at = connection.last_change();
        let request = Request::setattr(connection.session()?, self.id, change);
        let answer = connection.ask_with(request, Body::default(), span);
        let answer = answer.inspect_err(|&err| {
            if err == Errno::EINTR {
                // Nobody knows whether it happened.
                self.invalidate(STATX_BASIC_STATS);
            }
        })?;
        let (attr, valid) = answer::attributes(&answer, mode).inspect_err(|_| self.go_bad())?;
        let mut own = self.own_fields();
        if change.valid & fattr::SIZE != 0 {
            own &= !STATX_SIZE;
        }
        let old = {
            let mut state = self.state.lock();
            let until = match state.version > asked_at {
                true => 0,
                false => until(valid),
            };
            if own != 0 {
                state.set_times(change);
            }
            state.take(&attr, until, connection.changed(), own)
        };
        if own == 0 && change.valid & fattr::SIZE == 0 {
            self.follow(&old, &attr);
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
        }
        if self.keeps_own() {
            self.change_own_times(attr, &mut change);
        } else if attr.size.is_none() {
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

    /// The times that come with a change, for a file whose times the kernel
    /// keeps.
    fn change_own_times(&self, attr: &SetAttr, change: &mut SetattrIn) {
        let now = self.now();
        let is_resized = attr.size.is_some_and(|size| size != self.size());
        let mtime = match attr.mtime {
            Some(TimeSet::At(time)) => Some((time.tv_sec as u64, time.tv_nsec as u32)),
            Some(TimeSet::Now) => Some((now.sec as u64, now.nsec)),
            None => is_resized.then_some((now.sec as u64, now.nsec)),
        };
        if let Some(mtime) = mtime {
            change.valid |= fattr::MTIME;
            (change.mtime, change.mtime_nsec) = mtime;
        }
        let is_same = attr.size.is_some() && !is_resized;
        if !is_same || change.valid & !(fattr::SIZE | fattr::LOCKOWNER) != 0 {
            change.valid |= fattr::CTIME;
            (change.ctime, change.ctime_nsec) = (now.sec as u64, now.nsec);
        }
    }

    /// The permission bits that the file, as the server has it, keeps without
    /// its privileges, if it has any.
    fn without_privileges(&self) -> Result<Option<u32>> {
        self.ask_attributes(None)?;
        let perm = self.metadata().perm;
        let mut bits = S_ISUID;
        if perm & 0o010 != 0 {
            bits |= S_ISGID;
        }
        Ok((perm & bits != 0).then_some(perm & !bits))
    }

    /// Has the children of a directory go away, and theirs, without a call
    /// for each level: a server makes them as deep as it likes.
    pub fn bury(mut children: Children) {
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

    /// An opening of the file for one call.
    fn view(&self, flags: OpenFlags) -> Result<Arc<View>> {
        View::open(self.arc()?, flags)
    }

    /// Forgets the names in the directory.
    pub fn forget_names(&self) {
        Node::bury(self.names.take_all());
    }
}

impl Served for Node {
    type Open = View;

    fn contents(&self) -> Option<&Arc<Data>> {
        self.data.as_ref()
    }

    fn data(&self) -> Result<&Arc<Data>> {
        self.check()?;
        match &self.data {
            Some(data) => Ok(data),
            None if self.is_dir() => Err(Errno::EISDIR),
            None => Err(Errno::EINVAL),
        }
    }

    fn size(&self) -> u64 {
        self.state.lock().attr.size
    }

    fn grows_to(&self, end: u64) {
        let mut state = self.state.lock();
        if end > state.attr.size {
            state.attr.size = end;
            state.version = self.connection.changed();
        }
    }

    fn touched(&self) {
        if self.keeps_own() {
            let now = self.now();
            let mut state = self.state.lock();
            (state.attr.mtime, state.attr.ctime) = (now, now);
            state.owes_times = true;
        }
    }

    fn unsaved(&self) -> &Unsaved<Node> {
        &self.connection.unsaved
    }

    fn lost_by_mount(&self) -> &WriteErrors {
        &self.connection.lost
    }

    fn write_limit(&self) -> Option<usize> {
        let session = self.connection.session_now()?;
        Some(session.write_limit())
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
pub fn own_table() -> u64 {
    let task = sched::current();
    let files = task.user().and_then(|thread| thread.live_files());
    files.map_or(0, |files| Arc::as_ptr(&files).addr() as u64)
}

impl State {
    /// Takes `attr`, but for the fields of `own`, and returns what was there.
    fn take(&mut self, attr: &Attributes, until: u64, version: u64, own: u32) -> Attributes {
        let old = core::mem::replace(&mut self.attr, *attr);
        if own & STATX_SIZE != 0 {
            self.attr.size = old.size;
        }
        if own & STATX_MTIME != 0 {
            self.attr.mtime = old.mtime;
        }
        if own & STATX_CTIME != 0 {
            self.attr.ctime = old.ctime;
        }
        if old.ctime != attr.ctime {
            self.has_caps = None;
        }
        self.rights = None;
        self.until = until;
        self.stale = 0;
        self.version = version;
        old
    }

    /// Takes the times that the server got with `change`.
    fn set_times(&mut self, change: &SetattrIn) {
        if change.valid & fattr::MTIME != 0 {
            self.attr.mtime = Time {
                sec: change.mtime as i64,
                nsec: change.mtime_nsec,
            };
            self.owes_times = false;
        }
        if change.valid & fattr::CTIME != 0 {
            self.attr.ctime = Time {
                sec: change.ctime as i64,
                nsec: change.ctime_nsec,
            };
        }
    }
}

/// Keeps answers about attributes from saying what the size of a file is.
pub struct Unsettled<'a>(&'a Node);

impl Drop for Unsettled<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unsettled -= 1;
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        Node::bury(self.names.take_all());
        if let Some(data) = &self.data {
            data.forget();
        }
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
            self.ask_attributes(None)?;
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

    fn kept_number(&self) -> u64 {
        self.place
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
        if self.file_type != FileType::Regular {
            return false;
        }
        // Who runs the file finds out, and no write asks if the server takes
        // the privileges away.
        self.has_set_id() || self.connection.sheds_privileges() || self.has_caps()
    }

    fn sheds_itself(&self) -> bool {
        self.connection.sheds_privileges()
    }

    fn hands_down_acls(&self) -> bool {
        false
    }

    fn acl(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        self.list(kind)
    }

    fn set_acl(&self, kind: AclKind, acl: Option<Arc<Acl>>, keeps_group_id: bool) -> Result<()> {
        self.set_list(kind, acl, keeps_group_id)
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.value(name)
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        self.value_names()
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.set_value(name, value, flags)
    }

    /// What a name means is for the server to say.
    fn takes_any_xattr(&self) -> bool {
        true
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        self.remove_value(name)
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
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

    // Who has no opening of the file gets one for each call that the server
    // hears of.

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.view(OpenFlags::O_RDONLY)?.read_at(offset, buf)
    }

    fn read_to(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.view(OpenFlags::O_RDONLY)?.read_to(offset, len, sink)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.view(OpenFlags::O_WRONLY)?.write_at(at, buf)
    }

    fn write_from(&self, at: WriteAt, len: usize, fill: Fill<'_>) -> Result<(usize, u64)> {
        self.view(OpenFlags::O_WRONLY)?.write_from(at, len, fill)
    }

    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        self.view(OpenFlags::O_WRONLY)?.fallocate(mode, offset, len)
    }

    fn fsync_told(&self, datasync: bool, told: &Told) -> Result<()> {
        let flags = match self.is_dir() {
            true => OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY,
            false => OpenFlags::O_RDONLY,
        };
        self.view(flags)?.fsync_told(datasync, told)
    }

    fn lost(&self) -> Option<&WriteErrors> {
        self.data.as_ref().map(|data| &data.lost)
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        let data = self.data()?;
        data.pages.stand_by(index);
        if matches!(data.pages.get(index), Lookup::Ready(_)) {
            return Ok(());
        }
        self.view(OpenFlags::O_RDONLY)?.load_page(index, nearby)
    }

    fn page_mkwrite(&self, index: u64) -> Result<()> {
        self.view(OpenFlags::O_RDWR)?.page_mkwrite(index)
    }

    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        self.data()
            .map_or(Arrival::Unknown, |data| data.arrival(offset, watcher))
    }

    fn with_page(
        &self,
        index: u64,
        _create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        let data = self.data.as_ref().ok_or(Errno::ENODEV)?;
        data.with_page(self.size(), index, visit)
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        let data = self.data.as_ref().ok_or(Errno::ENODEV)?;
        data.with_pages(self.size(), range, visit);
        Ok(())
    }

    fn will_map(&self, _shared: bool) -> Result<()> {
        self.check()?;
        self.data.as_ref().ok_or(Errno::ENODEV)?.will_map();
        Ok(())
    }

    fn will_run(&self) {
        if let Some(data) = &self.data {
            data.runs.store(true, Ordering::Relaxed);
        }
    }

    fn map_writable(&self) -> Result<()> {
        self.data()?.map_writable();
        Ok(())
    }

    fn unmap_writable(&self) {
        if let Some(data) = &self.data {
            data.unmap_writable();
            self.write_back_soon();
        }
    }

    fn tracks_writes(&self) -> bool {
        true
    }

    fn page_writable(&self, index: u64) -> bool {
        let data = self.data.as_ref();
        data.is_some_and(|data| data.is_dirty(index))
    }

    fn page_stored(&self, index: u64) -> bool {
        let takes = self.page_writable(index);
        if takes {
            self.touched();
        }
        takes
    }

    fn wont_need(&self, range: Range<u64>) {
        if let Some(data) = &self.data {
            data.drop_unused(range);
        }
    }

    fn cached(&self, range: Range<u64>) -> Result<Cached> {
        let data = self.data.as_ref();
        Ok(data.map_or_else(Cached::default, |data| data.cached(range)))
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
