//! The files as a client sees them that sends a request.

use alloc::{sync::Arc, vec::Vec};
use core::cell::RefCell;

use abi::{Errno, Timespec};
use buffer::{Buffer, Bytes};
use cred::Cred;
use nfs::{
    attr::{Attribute, Attributes, Bitmap, Changes, Filesystem, Fsid, Kind, Owner, Time},
    handle::Handle,
    locks::Span,
    ops::{access, share, New, Operation, Range, Stable, Verifier},
    rpc::{Caller, AUTH_NONE, AUTH_SYS},
    xdr::View,
};
use nfsd::{
    answer::{Details, Entry},
    error::status,
    export::flag,
    handle::{self, File as Name, Fsid as ExportName},
    serve::{Home, Host, Written},
    state::{Held, Random, State},
    Outcome, Status,
};
use vfs::{Access, FileType, LockKind, Metadata, OpenFile, Path, LAST_BYTE, NAME_MAX};

use super::{
    caches::{Asker, Exported},
    connection::Connection,
    identity,
    patience::Patience,
    server::{now, random, Server},
    traffic::Load,
};
use crate::{fs::vfs, locks::clients, sched};

/// Bytes of a file that are read at a time.
const PIECE: usize = 64 << 10;
/// Entries of a directory that are listed at a time, and the bytes of their
/// names.
const BATCH: usize = 64;
const NAMES: usize = 4096;
/// Cookies up to this mean the start of a directory, or nothing.
const FIRST: u64 = 2;
/// Ports that only programs with rights may use end before this.
const ANY_PORT: u16 = 1024;

/// Which attributes there are to be had.
const READABLE: Bitmap = Bitmap::of(&[
    Attribute::SUPPORTED,
    Attribute::TYPE,
    Attribute::FH_EXPIRE_TYPE,
    Attribute::CHANGE,
    Attribute::SIZE,
    Attribute::LINK_SUPPORT,
    Attribute::SYMLINK_SUPPORT,
    Attribute::NAMED_ATTR,
    Attribute::FSID,
    Attribute::UNIQUE_HANDLES,
    Attribute::LEASE_TIME,
    Attribute::RDATTR_ERROR,
    Attribute::ACL_SUPPORT,
    Attribute::CASE_INSENSITIVE,
    Attribute::CASE_PRESERVING,
    Attribute::FILEHANDLE,
    Attribute::FILEID,
    Attribute::FILES_AVAIL,
    Attribute::FILES_FREE,
    Attribute::FILES_TOTAL,
    Attribute::MAX_FILE_SIZE,
    Attribute::MAX_LINK,
    Attribute::MAX_NAME,
    Attribute::MAX_READ,
    Attribute::MAX_WRITE,
    Attribute::MODE,
    Attribute::NUM_LINKS,
    Attribute::OWNER,
    Attribute::OWNER_GROUP,
    Attribute::RAWDEV,
    Attribute::SPACE_AVAIL,
    Attribute::SPACE_FREE,
    Attribute::SPACE_TOTAL,
    Attribute::SPACE_USED,
    Attribute::TIME_ACCESS,
    Attribute::TIME_DELTA,
    Attribute::TIME_METADATA,
    Attribute::TIME_MODIFY,
    Attribute::MOUNTED_ON_FILEID,
    Attribute::SUPPATTR_EXCLCREAT,
]);
/// And with those that can only be set.
const SUPPORTED: Bitmap = READABLE
    .with(Attribute::TIME_ACCESS_SET)
    .with(Attribute::TIME_MODIFY_SET)
    .with(Attribute::MODE_UMASK);
/// Those that a file can be made with for its maker alone. Its times are what
/// the server knows that maker by.
const EXCLUSIVE: Bitmap = Bitmap::of(&[
    Attribute::SIZE,
    Attribute::MODE,
    Attribute::OWNER,
    Attribute::OWNER_GROUP,
    Attribute::MODE_UMASK,
]);

/// A file with the export that a client reached it by.
#[derive(Clone)]
pub struct File {
    pub path: Path,
    pub export: Arc<Exported>,
}

/// Whose rights hold in an export with these flags and this nobody.
struct Identity {
    flags: u32,
    anonymous: (u32, u32),
    cred: Arc<Cred>,
}

/// The files for one request.
pub struct Files<'a> {
    pub server: &'a Server,
    connection: &'a Connection,
    caller: Option<Caller>,
    patience: Patience,
    asker: Outcome<Option<Asker>>,
    /// The last one that was needed. Most requests stay in one export.
    identity: RefCell<Option<Identity>>,
    /// What has been read for it.
    load: RefCell<Load>,
}

impl Files<'_> {
    pub fn new<'a>(
        server: &'a Server,
        connection: &'a Connection,
        caller: Option<Caller>,
        patience: Patience,
    ) -> Files<'a> {
        let domain = server.nfsd.caches.domain(&connection.address, &patience);
        let place = connection.address.place();
        Files {
            server,
            connection,
            caller,
            patience: patience.clone(),
            asker: domain.map(|domain| {
                domain.map(|domain| Asker {
                    place,
                    domain,
                    patience,
                })
            }),
            identity: RefCell::new(None),
            load: RefCell::new(Load::new(&server.traffic)),
        }
    }

    /// Whether nothing is exported to who asks, and never was.
    pub fn is_unknown(&self) -> bool {
        matches!(self.asker, Ok(None))
    }

    fn asker(&self) -> Outcome<&Asker> {
        match &self.asker {
            Ok(Some(asker)) => Ok(asker),
            Ok(None) => Err(Status::ACCESS),
            Err(status) => Err(*status),
        }
    }

    fn flavor(&self) -> u32 {
        match self.caller {
            Some(_) => AUTH_SYS,
            None => AUTH_NONE,
        }
    }

    /// The flags of an export for the caller. Those for everybody if it does
    /// not take the caller's kind of credential, who gets to hear that then.
    pub fn flags(&self, export: &Exported) -> u32 {
        let flags = export.export.flags_for(self.flavor());
        flags.unwrap_or(export.export.flags)
    }

    /// The way of everybody to a file.
    pub fn file(&self, path: Path, export: Arc<Exported>) -> Outcome<File> {
        let takes_port = self.flags(&export) & flag::ANY_PORT != 0;
        match takes_port || self.connection.port < ANY_PORT {
            true => Ok(File { path, export }),
            false => Err(Status::PERM),
        }
    }

    fn export(&self, path: &Path) -> Outcome<Option<Arc<Exported>>> {
        self.server.nfsd.caches.export(self.asker()?, path)
    }

    pub fn cred(&self, export: &Exported) -> Outcome<Arc<Cred>> {
        let flags = self.flags(export) & (flag::SQUASHES_ALL | flag::SQUASHES_ROOT);
        let anonymous = export.export.anonymous;
        let last = &mut *self.identity.borrow_mut();
        if let Some(last) = last {
            if (last.flags, last.anonymous) == (flags, anonymous) {
                return Ok(last.cred.clone());
            }
        }
        let caller = self.caller.as_ref();
        let known = match caller.filter(|_| flags & flag::SQUASHES_ALL == 0) {
            Some(caller) => {
                let caches = &self.server.nfsd.caches;
                caches.groups(caller.uid, self.asker()?)?
            }
            None => None,
        };
        let cred = identity::of(caller, known.as_ref(), flags, anonymous)?;
        // A filesystem may keep something for some users.
        sched::current().act_for(Some(cred.clone()));
        *last = Some(Identity {
            flags,
            anonymous,
            cred: cred.clone(),
        });
        Ok(cred)
    }

    fn check(&self, file: &File, access: Access) -> Outcome<()> {
        let cred = self.cred(&file.export)?;
        file.path.access(&cred, access).map_err(status)
    }

    /// Goes to `to`, an entry of `directory`, and on to what is mounted on it.
    ///
    /// Clients stay below a mount that is not exported: they see what it hides.
    /// On the way to other exports they see nothing but those.
    fn enter(&self, directory: &File, to: Path) -> Outcome<File> {
        let is_way = directory.export.has(flag::ROOT);
        let top = top_of(&to);
        if top.is_none() && !is_way {
            return self.file(to, directory.export.clone());
        }
        let shown = top.as_ref().unwrap_or(&to);
        match self.export(shown)? {
            Some(export) => self.file(top.unwrap_or(to), export),
            None if is_way => Err(Status::NOENT),
            None => self.file(to, directory.export.clone()),
        }
    }

    /// The export that `path` is in, if that has none of its own: the one of a
    /// directory above it in the same mount.
    fn export_around(&self, path: &Path) -> Outcome<Option<Arc<Exported>>> {
        let mut at = path.clone();
        loop {
            if let Some(export) = self.export(&at)? {
                // The way to other exports leads nowhere but to them.
                let is_here = !export.has(flag::ROOT) || at.same(path);
                return Ok(is_here.then_some(export));
            }
            if at.is_mount_root() {
                return Ok(None);
            }
            at = vfs().parent_of(&at).map_err(status)?;
        }
    }

    /// Sees to what a client gets to know of `entry` in a directory.
    fn details_of(&self, directory: &File, name: &[u8], wanted: Bitmap) -> Outcome<Details> {
        let to = directory.path.entry(name).map_err(status)?;
        let file = self.enter(directory, to)?;
        match self.takes(&file, self.flavor()) {
            true => self.details(&file, wanted),
            false => Err(Status::WRONGSEC),
        }
    }

    fn filesystem(&self, file: &File, wanted: Bitmap) -> Outcome<Filesystem> {
        let limits = &self.server.limits;
        let mut out = Filesystem {
            has: READABLE,
            supported: SUPPORTED,
            exclusive: EXCLUSIVE,
            has_links: true,
            has_symlinks: true,
            lease: u32::try_from(limits.lease / 1_000_000_000).unwrap_or(u32::MAX),
            most_file_size: i64::MAX as u64,
            most_links: 255,
            most_name: NAME_MAX as u32,
            most_read: limits.data.into(),
            most_write: limits.data.into(),
            time_step: Time {
                seconds: 0,
                nanoseconds: 1,
            },
            ..Filesystem::default()
        };
        if !wanted.and(Filesystem::ROOM).is_empty() {
            let path = &file.path;
            let stats = path.filesystem().stats_at(&**path.inode());
            let stats = stats.map_err(status)?.unwrap_or_default();
            let bytes = |blocks: u64| blocks.saturating_mul(stats.block_size);
            out.files_total = stats.files;
            out.files_free = stats.free_files;
            out.files_available = stats.free_files;
            out.space_total = bytes(stats.blocks);
            out.space_free = bytes(stats.free_blocks);
            out.space_available = bytes(stats.available_blocks);
        }
        Ok(out)
    }

    /// The file that a handle leads to.
    fn find_file(&self, handle: &Handle) -> Outcome<File> {
        let (name, file) = handle::parse(handle)?;
        let caches = &self.server.nfsd.caches;
        let export = caches.export_named(self.asker()?, &name)?;
        let export = export.ok_or(Status::STALE)?;
        let path = match file {
            Name::Root => export.path.clone(),
            // Nothing but the exports themselves is on the way to them.
            Name::Node { .. } if export.has(flag::ROOT) => return Err(Status::STALE),
            Name::Node { kind, name } => {
                let handle = vfs::Handle {
                    kind: kind.into(),
                    bytes: name.to_vec(),
                };
                vfs().by_handle(&export.path, &handle).map_err(status)?
            }
        };
        self.file(path, export)
    }
}

/// What is seen where something is mounted on `path`.
fn top_of(path: &Path) -> Option<Path> {
    let mut top = path.above()?;
    while let Some(above) = top.above() {
        top = above;
    }
    Some(top)
}

fn kind_of(file_type: FileType) -> Kind {
    match file_type {
        FileType::Regular => Kind::Regular,
        FileType::Directory => Kind::Directory,
        FileType::BlockDevice => Kind::BlockDevice,
        FileType::CharDevice => Kind::CharacterDevice,
        FileType::Symlink => Kind::Link,
        FileType::Socket => Kind::Socket,
        FileType::Fifo => Kind::Fifo,
    }
}

fn time_of(time: Timespec) -> Time {
    Time {
        seconds: time.tv_sec,
        nanoseconds: u32::try_from(time.tv_nsec).unwrap_or(0),
    }
}

/// Goes up with each change of the file, as its times are that exact.
fn change_of(meta: &Metadata) -> u64 {
    let Timespec { tv_sec, tv_nsec } = meta.ctime;
    let nanoseconds = tv_sec.wrapping_mul(1_000_000_000).wrapping_add(tv_nsec);
    nanoseconds as u64
}

/// What tells the filesystem of an export from others.
pub fn fsid_of(file: &File) -> Fsid {
    let export = &file.export.export;
    let half = |part: &[u8]| part.iter().fold(0, |all, &byte| all << 8 | u64::from(byte));
    if let Some(uuid) = export.uuid {
        let (major, minor) = uuid.split_at(8);
        return Fsid {
            major: half(major),
            minor: half(minor),
        };
    }
    if export.has(flag::NUMBERED) {
        return Fsid {
            major: export.number.into(),
            minor: 0,
        };
    }
    let dev = file.path.dev();
    Fsid {
        major: dev.major.into(),
        minor: dev.minor.into(),
    }
}

/// The number of the directory that is hidden by what the file is the root of,
/// or its own.
fn mounted_on(path: &Path, own: u64) -> u64 {
    let mut at = match path.is_mount_root() {
        true => path.beneath(),
        false => return own,
    };
    while let Some(path) = &at {
        if !path.is_mount_root() {
            return path.metadata().ino;
        }
        at = path.beneath();
    }
    own
}

/// Names of a directory that are looked at when its lock is free.
struct Batch {
    names: Vec<u8>,
    /// Where each ends, with the cookie behind it.
    ends: Vec<(usize, u64)>,
}

impl Batch {
    fn new() -> Outcome<Batch> {
        let mut batch = Batch {
            names: Vec::new(),
            ends: Vec::new(),
        };
        let has_names = batch.names.try_reserve_exact(NAMES).is_ok();
        let has_ends = batch.ends.try_reserve_exact(BATCH).is_ok();
        match has_names && has_ends {
            true => Ok(batch),
            false => Err(Status::DELAY),
        }
    }

    /// Takes the entries from `cookie` on. Returns whether those are all.
    fn fill(&mut self, directory: &Path, cookie: u64) -> Outcome<bool> {
        self.names.clear();
        self.ends.clear();
        let mut is_all = true;
        let list = directory.inode().readdir(cookie, &mut |entry| {
            let has_room = self.ends.len() < BATCH
                && self.names.len().saturating_add(entry.name.len()) <= NAMES;
            if has_room {
                self.names.extend_from_slice(entry.name);
                self.ends.push((self.names.len(), entry.next));
            }
            is_all = has_room;
            has_room
        });
        list.map_err(status)?;
        Ok(is_all)
    }

    fn iter(&self) -> impl Iterator<Item = (&[u8], u64)> {
        let mut start = 0;
        self.ends.iter().map(move |&(end, next)| {
            let name = self.names.get(start..end).unwrap_or_default();
            start = end;
            (name, next)
        })
    }
}

impl Drop for Files<'_> {
    /// What the thread does next is for somebody else.
    fn drop(&mut self) {
        sched::current().act_for(None);
    }
}

impl Home for Files<'_> {
    type Open = Arc<OpenFile>;

    fn with_state<T>(&self, work: impl FnOnce(&mut State<Arc<OpenFile>>) -> T) -> T {
        self.server.with_state(work)
    }

    fn unlock_all(&self, file: &Arc<OpenFile>, owner: u64) {
        self.server.unlock_all(file, owner);
    }

    fn update_list(&self) {
        self.server.wait_for_list(&self.patience);
    }
}

impl Host for Files<'_> {
    type File = File;

    fn asked(&self, operation: Operation) {
        self.server.nfsd.counts.asked(operation);
    }

    fn now(&self) -> u64 {
        now()
    }

    fn random(&self) -> Random {
        random()
    }

    fn name(&self) -> &[u8] {
        &self.server.name
    }

    fn root(&self) -> Outcome<File> {
        let caches = &self.server.nfsd.caches;
        let export = caches.export_named(self.asker()?, &ExportName::of_number(0))?;
        let export = export.ok_or(Status::NOENT)?;
        self.file(export.path.clone(), export)
    }

    fn find(&self, handle: &Handle) -> Outcome<File> {
        let found = self.find_file(handle);
        if matches!(found, Err(Status::STALE)) {
            self.server.nfsd.counts.stale.add(1);
        }
        found
    }

    fn handle(&self, file: &File) -> Outcome<Handle> {
        let File { path, export } = file;
        if Arc::ptr_eq(path.inode(), export.path.inode()) {
            return handle::compose(&export.name, Name::Root).ok_or(Status::SERVERFAULT);
        }
        let own = path.inode().handle().ok_or(Status::STALE)?;
        let kind = u8::try_from(own.kind).map_err(|_| Status::SERVERFAULT)?;
        let name = Name::Node {
            kind,
            name: &own.bytes,
        };
        handle::compose(&export.name, name).ok_or(Status::SERVERFAULT)
    }

    fn kind(&self, file: &File) -> Kind {
        kind_of(file.path.file_type())
    }

    fn look_up(&self, directory: &File, name: &[u8]) -> Outcome<File> {
        self.check(directory, Access::EXEC)?;
        let to = directory.path.entry(name).map_err(status)?;
        self.enter(directory, to)
    }

    fn parent(&self, directory: &File) -> Outcome<File> {
        self.check(directory, Access::EXEC)?;
        let File { path, export } = directory;
        let is_top = Arc::ptr_eq(path.inode(), export.path.inode());
        let is_root = is_top && export.has(flag::NUMBERED) && export.export.number == 0;
        let up = vfs().parent_of(path).map_err(status)?;
        if !is_top {
            return self.file(up, export.clone());
        }
        // Nobody need be asked what is above the root of all exports.
        if is_root || up.same(path) {
            return Err(Status::NOENT);
        }
        let around = self.export_around(&up)?;
        self.file(up, around.ok_or(Status::NOENT)?)
    }

    fn supported(&self) -> Bitmap {
        READABLE
    }

    fn details(&self, file: &File, wanted: Bitmap) -> Outcome<Details> {
        let path = &file.path;
        let meta = path.shown(path.inode().metadata_to_show());
        let handle = match wanted.has(Attribute::FILEHANDLE) {
            true => self.handle(file)?,
            false => Handle::NONE,
        };
        let mounted_on = match wanted.has(Attribute::MOUNTED_ON_FILEID) {
            true => mounted_on(path, meta.ino),
            false => meta.ino,
        };
        Ok(Details {
            file: Attributes {
                has: READABLE,
                kind: kind_of(meta.file_type),
                change: change_of(&meta),
                size: meta.size,
                fsid: fsid_of(file),
                error: 0,
                handle,
                fileid: meta.ino,
                mode: meta.perm,
                links: meta.nlink,
                owner: Owner::Number(meta.uid),
                group: Owner::Number(meta.gid),
                device: (meta.rdev.major, meta.rdev.minor),
                space_used: meta.blocks.saturating_mul(512),
                accessed: time_of(meta.atime),
                changed: time_of(meta.ctime),
                modified: time_of(meta.mtime),
                mounted_on,
                ..Attributes::NONE
            },
            filesystem: self.filesystem(file, wanted)?,
        })
    }

    fn access(&self, file: &File) -> Outcome<u32> {
        let is_directory = file.path.is_dir();
        let runs = match is_directory {
            true => access::LOOKUP,
            false => access::EXECUTE,
        };
        let writes = access::MODIFY | access::EXTEND | access::DELETE;
        // Names are changed by who may also look for them.
        let changes = match is_directory {
            true => Access::WRITE | Access::EXEC,
            false => Access::WRITE,
        };
        let is_fixed = self.check_change(file).is_err();
        let mut granted = 0;
        for (wanted, grants) in [
            (Access::READ, access::READ),
            (Access::EXEC, runs),
            (changes, writes),
        ] {
            if is_fixed && grants == writes {
                continue;
            }
            match self.check(file, wanted) {
                Ok(()) => granted |= grants,
                Err(Status::ACCESS | Status::PERM | Status::ROFS) => {}
                Err(status) => return Err(status),
            }
        }
        Ok(granted)
    }

    fn read_link(&self, file: &File) -> Outcome<Vec<u8>> {
        file.path.readlink().map_err(status)
    }

    /// Who can run a file may read it: a client cannot run it otherwise.
    fn open(&self, file: &File, access: u32, is_open: bool) -> Outcome<Arc<OpenFile>> {
        let cred = self.cred(&file.export)?;
        let path = &file.path;
        let is_owner = is_open && path.metadata().uid == cred.fsuid;
        let check = |wanted| match path.access(&cred, wanted) {
            Err(Errno::EACCES) if is_owner => Ok(()),
            other => other,
        };
        if access & share::WRITE != 0 {
            self.check_change(file)?;
            // Nothing keeps a client from writing elsewhere than at the end.
            if path.has_flag(vfs::flags::APPEND) {
                return Err(Status::PERM);
            }
            check(Access::WRITE).map_err(status)?;
        }
        if access & share::READ != 0 {
            let may_read = match check(Access::READ) {
                Err(Errno::EACCES) => check(Access::EXEC),
                other => other,
            };
            may_read.map_err(status)?;
        }
        self.open_any(file, access)
    }

    fn read(&self, file: &Arc<OpenFile>, offset: u64, count: u32) -> Outcome<(Vec<Bytes>, bool)> {
        // What nobody takes stays in memory.
        if self.server.traffic.is_full() {
            return Err(Status::DELAY);
        }
        let count = count as usize;
        let mut load = self.load.borrow_mut();
        let bytes = load.bytes() + count;
        load.set(bytes);
        let mut pieces = Vec::new();
        let places = pieces.try_reserve_exact(count.div_ceil(PIECE));
        places.map_err(|_| Status::DELAY)?;
        let mut done = 0;
        while done < count {
            let len = (count - done).min(PIECE);
            let at = offset.saturating_add(done as u64);
            let piece = read_piece(file, at, len)?;
            let is_short = piece.len() < len;
            done += piece.len();
            pieces.push(piece);
            if is_short {
                break;
            }
        }
        file.accessed(done);
        self.server.nfsd.counts.read.add(done);
        let size = file.path().map_or(0, |path| path.inode().metadata().size);
        Ok((pieces, offset.saturating_add(done as u64) >= size))
    }

    fn list(
        &self,
        directory: &File,
        cookie: u64,
        wanted: Bitmap,
        add: &mut dyn FnMut(&Entry<'_>) -> bool,
    ) -> Outcome<bool> {
        if self.server.traffic.is_full() {
            return Err(Status::DELAY);
        }
        self.check(directory, Access::READ)?;
        let mut batch = Batch::new()?;
        let mut cookie = cookie.saturating_sub(FIRST);
        loop {
            let is_all = batch.fill(&directory.path, cookie)?;
            for (name, next) in batch.iter() {
                let entry = Entry {
                    cookie: next.saturating_add(FIRST),
                    name,
                    details: self.details_of(directory, name, wanted),
                };
                if !add(&entry) {
                    return Ok(false);
                }
                cookie = next;
            }
            if is_all {
                directory.path.accessed();
                return Ok(true);
            }
        }
    }

    fn make(
        &self,
        directory: &File,
        name: &[u8],
        changes: &Changes,
        access: u32,
    ) -> Outcome<(File, Arc<OpenFile>, Bitmap)> {
        self.make_file(directory, name, changes, access)
    }

    fn write(
        &self,
        file: &File,
        open: &Arc<OpenFile>,
        offset: u64,
        data: View<'_>,
        stable: Stable,
    ) -> Outcome<Written> {
        self.write_data(file, open, offset, data, stable)
    }

    fn commit(&self, file: &File, _: u64, _: u32) -> Outcome<Verifier> {
        self.commit_data(file)
    }

    fn create(
        &self,
        directory: &File,
        name: &[u8],
        new: New<'_>,
        changes: &Changes,
    ) -> Outcome<(File, Bitmap)> {
        self.make_other(directory, name, new, changes)
    }

    fn link(&self, file: &File, directory: &File, name: &[u8]) -> Outcome<()> {
        self.link_file(file, directory, name)
    }

    fn remove(&self, directory: &File, name: &[u8]) -> Outcome<()> {
        self.remove_name(directory, name)
    }

    fn rename(&self, from: (&File, &[u8]), to: (&File, &[u8])) -> Outcome<()> {
        self.move_name(from, to)
    }

    fn set(&self, file: &File, open: Option<&Arc<OpenFile>>, changes: &Changes) -> Outcome<()> {
        self.set_attributes(file, open, changes)
    }

    fn lock(&self, file: &Arc<OpenFile>, owner: u64, span: &Span) -> Outcome<Result<u32, Held>> {
        let owner = self.server.remote(owner);
        let taken = clients::lock(file, owner, kind_of_lock(span), bytes_of(span.range));
        match taken.map_err(status)? {
            Ok(runs) => Ok(Ok(u32::try_from(runs).unwrap_or(u32::MAX))),
            Err(found) => Ok(Err(self.server.held(&found))),
        }
    }

    fn unlock(&self, file: &Arc<OpenFile>, owner: u64, range: Range) -> Outcome<u32> {
        let runs = clients::unlock(file, self.server.remote(owner), bytes_of(range));
        Ok(u32::try_from(runs).unwrap_or(u32::MAX))
    }

    fn find_lock(&self, file: &File, owner: Option<u64>, span: &Span) -> Outcome<Option<Held>> {
        let owner = owner.map(|owner| self.server.remote(owner));
        let inode = file.path.inode();
        let found = clients::conflict(inode, owner, kind_of_lock(span), bytes_of(span.range));
        Ok(found.map(|found| self.server.held(&found)))
    }

    fn remember(&self, name: &[u8]) -> Outcome<()> {
        self.server.list.remember(name, &self.patience)
    }

    fn takes(&self, file: &File, flavor: u32) -> bool {
        file.export.export.flags_for(flavor).is_some()
    }
}

fn kind_of_lock(span: &Span) -> LockKind {
    match span.is_write {
        true => LockKind::Exclusive,
        false => LockKind::Shared,
    }
}

/// The bytes from the first to the last. What is behind the end of the longest
/// file is not told apart.
fn bytes_of(range: Range) -> vfs::Span {
    let last = match range.len {
        Range::TO_END => LAST_BYTE,
        len => range.start.saturating_add(len.saturating_sub(1)),
    };
    vfs::Span {
        first: range.start,
        last: last.min(LAST_BYTE),
    }
}

/// Reads up to `len` bytes, less only at the end of the file.
fn read_piece(file: &OpenFile, offset: u64, len: usize) -> Outcome<Bytes> {
    let offset = i64::try_from(offset).map_err(|_| Status::INVAL)?;
    let mut piece = Buffer::try_new(len).ok_or(Status::DELAY)?;
    let mut done = 0;
    while done < len {
        let read = file.pread_runs(len - done, offset + done as i64, &mut |parts| {
            let mut taken = 0;
            for part in parts {
                let room = part.len().min(piece.room());
                piece.extend(&part[..room]);
                taken += room;
            }
            Ok(taken)
        });
        match read.map_err(status)? {
            0 => break,
            count => done += count,
        }
    }
    Ok(piece.freeze())
}
