//! The files of a server that the kernel knows: what it knows of each, and for
//! how long that is taken for right.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    mem,
    ops::Range,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::{Errno, OpenFlags, Statx, Timespec};
use cred::Cred;
use nfs::{
    answer::{Answer, Answers},
    attr::{Attribute, Attributes, Bitmap, Kind, Owner, Time},
    handle::Handle,
    ops::{access, Listing, Operation, Verifier},
    status::{Failure, Status},
};
use vfs::{
    ahead::Nearby, flags::STATX_BTIME, Access, Arrival, By, Cached, Dev, DirEntry, FileType,
    FileUsage, Inode, Metadata, Page, Refresh, SetAttr, Shown, Tag, Watcher, WriteErrors,
};

use super::{
    mount::{bytes_of, read_found, Export},
    open::View,
};
use crate::{
    block::pages::Lookup,
    fs::served::{Data, Served, Sink, Unsaved},
    process,
    sync::SpinLock,
    time,
};

type Result<T> = core::result::Result<T, Errno>;

const SECOND: u64 = 1_000_000_000;
/// Whom a server means that names an owner by something else than a number.
const NOBODY: u32 = 65534;
/// What a listing asks for of each entry.
const LISTED: Bitmap = Bitmap::of(&[
    Attribute::RDATTR_ERROR,
    Attribute::TYPE,
    Attribute::FILEID,
    Attribute::MOUNTED_ON_FILEID,
]);
/// The rights that a server is asked about.
const ASKED: u32 = access::READ
    | access::LOOKUP
    | access::MODIFY
    | access::EXTEND
    | access::DELETE
    | access::EXECUTE;
/// How long one reply with the names of a directory may be.
const LIST_SIZE: u32 = 1 << 17;
/// How many such replies a directory keeps for those who go on with its names.
const LISTS: usize = 4;

/// What a name leads to.
struct Child {
    /// `None` if there is no such file.
    node: Option<Arc<Node>>,
    /// The number of the change that the directory was at.
    change: u64,
}

/// What a user may do with a file, as the server said.
struct Rights {
    uid: u32,
    gid: u32,
    groups: Arc<[u32]>,
    granted: u32,
    /// They go with the attributes of this change.
    changed: Time,
    until: u64,
}

/// Names of a directory that came in one reply. Programs take them in smaller
/// pieces.
struct Names {
    /// The cookie that they follow.
    from: u64,
    /// The directory was at this change or a later one.
    change: u64,
    verifier: Verifier,
    entries: Vec<Named>,
    /// There are no more.
    is_last: bool,
}

struct Named {
    /// The cookie of what follows.
    next: u64,
    ino: u64,
    kind: Option<Kind>,
    name: Vec<u8>,
}

impl Names {
    /// Where the names begin that follow `cookie`, if they are among these.
    fn after(&self, cookie: u64) -> Option<usize> {
        if cookie == self.from {
            return Some(0);
        }
        let last = self.entries.iter().position(|entry| entry.next == cookie)?;
        // What follows the last one is in another reply, if there is more.
        let start = last + 1;
        (start < self.entries.len() || self.is_last).then_some(start)
    }
}

type Children = BTreeMap<Box<[u8]>, Child>;

struct State {
    attributes: Attributes,
    /// When they were asked for, as [`Export::next_ask`] counts.
    asked: u64,
    /// How long they hold, on the clock of [`time::now`].
    until: u64,
    /// How long they are to hold when the server says the same once more.
    age: u64,
    /// Of whom asked last.
    rights: Option<Rights>,
    /// What came with the names of the directory that were read last. The
    /// server wants it back with a cookie, and may refuse the cookie if the
    /// directory is another one by then.
    listing: Verifier,
}

pub struct Node {
    this: Weak<Node>,
    /// Its place in [`Export`].
    number: u64,
    pub export: Arc<Export>,
    pub handle: Handle,
    file_type: FileType,
    /// Of the filesystem of the server that it is in.
    dev: Dev,
    state: SpinLock<State>,
    children: SpinLock<Children>,
    /// The one that was read last comes first.
    lists: SpinLock<[Option<Arc<Names>>; LISTS]>,
    /// Of a regular file.
    data: Option<Arc<Data>>,
    usage: FileUsage,
    tag: Tag,
    /// The server does not know it any more. No name leads to it then.
    is_gone: AtomicBool,
    /// The next one of those that go away together with a directory.
    next_gone: SpinLock<Option<Arc<Node>>>,
}

fn now() -> u64 {
    time::now().as_nanos()
}

fn timespec(time: Time) -> Timespec {
    Timespec {
        tv_sec: time.seconds,
        tv_nsec: i64::from(time.nanoseconds),
    }
}

fn number(owner: Owner) -> u32 {
    match owner {
        Owner::Number(number) => number,
        Owner::Named => NOBODY,
    }
}

fn file_type(kind: Kind) -> FileType {
    match kind {
        Kind::Regular | Kind::NamedAttribute => FileType::Regular,
        Kind::Directory | Kind::AttributeDirectory => FileType::Directory,
        Kind::BlockDevice => FileType::BlockDevice,
        Kind::CharacterDevice => FileType::CharDevice,
        Kind::Link => FileType::Symlink,
        Kind::Socket => FileType::Socket,
        Kind::Fifo => FileType::Fifo,
    }
}

/// What the server grants for the file that it found before. `None` if it does
/// not say, which whoever has to know asks for alone.
fn read_granted(answers: &mut Answers<'_>) -> Answer<Option<u32>> {
    match answers.access() {
        Ok(access) => Ok(Some(access.granted)),
        Err(Failure::Status(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

impl Node {
    /// `EIO` if the server did not even say what it is.
    pub fn new(
        export: &Arc<Export>,
        number: u64,
        handle: &Handle,
        attributes: &Attributes,
        asked: u64,
    ) -> Result<Arc<Node>> {
        if !attributes.has.has(Attribute::TYPE) {
            return Err(Errno::EIO);
        }
        let file_type = file_type(attributes.kind);
        let node = Arc::new_cyclic(|this| Node {
            this: this.clone(),
            number,
            export: export.clone(),
            handle: *handle,
            file_type,
            dev: export.dev_of(attributes.fsid),
            state: SpinLock::new(State {
                attributes: *attributes,
                asked: 0,
                until: 0,
                age: 0,
                rights: None,
                listing: Verifier::default(),
            }),
            children: SpinLock::new(BTreeMap::new()),
            lists: SpinLock::new([const { None }; LISTS]),
            data: (file_type == FileType::Regular).then(Data::new),
            usage: FileUsage::default(),
            tag: Tag::default(),
            is_gone: AtomicBool::new(false),
            next_gone: SpinLock::new(None),
        });
        node.take(attributes, asked);
        Ok(node)
    }

    fn is_dir(&self) -> bool {
        self.file_type == FileType::Directory
    }

    pub fn arc(&self) -> Result<Arc<Node>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    /// Takes what the server said of the file when it was asked at `asked`. It
    /// holds the longer the longer the file has not changed.
    pub fn take(&self, new: &Attributes, asked: u64) {
        let options = &self.export.options;
        let ages = match self.is_dir() {
            true => options.directory_ages,
            false => options.file_ages,
        };
        let (least, most) = match options.caches_attributes {
            true => (u64::from(ages.least), u64::from(ages.most)),
            false => (0, 0),
        };
        let old = {
            let mut state = self.state.lock();
            if asked < state.asked {
                // Another answer overtook this one. If they do not agree nobody
                // knows which of them is the newer one.
                if state.attributes.change != new.change {
                    state.until = 0;
                }
                return;
            }
            state.asked = asked;
            // A server may have been without the filesystem for a while.
            self.is_gone.store(false, Ordering::Release);
            let is_same = state.age != 0 && state.attributes.change == new.change;
            let age = match is_same {
                true => state.age.saturating_mul(2),
                false => least * SECOND,
            };
            state.age = age.min(most * SECOND);
            state.until = now().saturating_add(state.age);
            mem::replace(&mut state.attributes, *new)
        };
        if old.change != new.change {
            self.follow(&old, new);
        }
    }

    /// Drops the pages of `old`, now that the file is `new`.
    fn follow(&self, old: &Attributes, new: &Attributes) {
        let Some((data, node)) = self.data.as_ref().zip(self.this.upgrade()) else {
            return;
        };
        if data.pages.is_empty() {
            return;
        }
        if new.size < old.size {
            node.cut(new.size);
        }
        node.drop_pages(0..u64::MAX);
    }

    /// The file ended at `end` for a read that was asked for at `change`.
    pub fn ends_at(&self, end: u64, change: u64) {
        let mut state = self.state.lock();
        if state.attributes.change == change && end < state.attributes.size {
            state.attributes.size = end;
            // Something else about it changed as well.
            state.until = 0;
        }
    }

    fn is_fresh(&self) -> bool {
        let state = self.state.lock();
        state.age != 0 && now() < state.until && !self.export.doubts(state.asked)
    }

    /// Notes if the server does not know the file any more. The names that led
    /// to it are looked up anew then.
    pub fn heard<T>(&self, answer: Result<T>) -> Result<T> {
        let is_gone = matches!(answer, Err(Errno::ESTALE));
        if is_gone && !self.is_gone.swap(true, Ordering::AcqRel) {
            self.export.doubt();
        }
        answer
    }

    pub fn change(&self) -> u64 {
        self.state.lock().attributes.change
    }

    /// Asks for the attributes.
    pub fn update(&self) -> Result<()> {
        let asked = self.export.next_ask();
        let new = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.attributes(Attributes::ALL);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.attributes()
            },
        );
        self.take(&self.heard(new)?, asked);
        Ok(())
    }

    pub fn freshen(&self) -> Result<()> {
        match self.is_fresh() {
            true => Ok(()),
            false => self.update(),
        }
    }

    /// What is remembered of `name`, if the directory has not changed since.
    fn remembered(&self, name: &[u8]) -> Option<Option<Arc<Node>>> {
        let change = self.change();
        let children = self.children.lock();
        let child = children.get(name).filter(|child| child.change == change)?;
        let is_gone = |node: &Arc<Node>| node.is_gone.load(Ordering::Acquire);
        let node = child.node.clone();
        (!node.as_ref().is_some_and(is_gone)).then_some(node)
    }

    fn find(&self, name: &[u8]) -> Result<Arc<Node>> {
        if !self.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        self.freshen()?;
        if let Some(found) = self.remembered(name) {
            return found.ok_or(Errno::ENOENT);
        }
        // The change comes first: what is found is at least as new.
        let change = Bitmap::of(&[Attribute::CHANGE]);
        let asked = self.export.next_ask();
        let cred = process::cred();
        let answer = self.export.ask(
            &cred,
            |compound| {
                compound.put(&self.handle);
                compound.attributes(change);
                compound.look_up(name);
                compound.handle();
                compound.attributes(Attributes::ALL);
                compound.access(ASKED);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                let change = answers.attributes()?.change;
                let found = match answers.done(Operation::LOOKUP) {
                    Err(Failure::Status(Status::NOENT)) => None,
                    outcome => {
                        outcome?;
                        Some((read_found(answers)?, read_granted(answers)?))
                    }
                };
                Ok((change, found))
            },
        );
        let (change, found) = self.heard(answer)?;
        let node = match found {
            None => None,
            Some((found, granted)) => {
                let node = self.export.node(&found, asked)?;
                if let Some(granted) = granted {
                    node.keep_rights(&cred, granted, &found.1);
                }
                Some(node)
            }
        };
        let child = Child {
            node: node.clone(),
            change,
        };
        let old = self.children.lock().insert(name.into(), child);
        drop(old);
        node.ok_or(Errno::ENOENT)
    }

    /// What is remembered of the rights of `cred`, if the file has not changed
    /// since.
    fn granted(&self, cred: &Cred) -> Option<u32> {
        if !self.is_fresh() {
            return None;
        }
        let state = self.state.lock();
        let known = state.rights.as_ref().filter(|rights| {
            (rights.uid, rights.gid) == (cred.fsuid, cred.fsgid)
                && rights.groups == cred.groups
                && rights.changed == state.attributes.changed
                && now() < rights.until
        });
        known.map(|rights| rights.granted)
    }

    /// What `cred` may do with the file, in the bits of [`access`].
    fn rights(&self, cred: &Cred) -> Result<u32> {
        if let Some(granted) = self.granted(cred) {
            return Ok(granted);
        }
        let asked = self.export.next_ask();
        let answer = self.export.ask(
            cred,
            |compound| {
                compound.put(&self.handle);
                compound.attributes(Attributes::ALL);
                compound.access(ASKED);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                Ok((answers.attributes()?, answers.access()?.granted))
            },
        );
        let (attributes, granted) = self.heard(answer)?;
        self.take(&attributes, asked);
        self.keep_rights(cred, granted, &attributes);
        Ok(granted)
    }

    /// Notes what the server grants `cred`, which it said behind `attributes`.
    /// If somebody changes the file in between the rights are the newer ones,
    /// and the next attributes show that.
    fn keep_rights(&self, cred: &Cred, granted: u32, attributes: &Attributes) {
        let mut state = self.state.lock();
        let rights = Rights {
            uid: cred.fsuid,
            gid: cred.fsgid,
            groups: cred.groups.clone(),
            granted,
            changed: attributes.changed,
            until: state.until,
        };
        let old = state.rights.replace(rights);
        drop(state);
        drop(old);
    }

    fn may_use(&self, cred: &Cred, wanted: Access) -> Result<()> {
        if wanted.rights() == Access::NONE {
            return Ok(());
        }
        let granted = self.rights(cred)?;
        let changes = match self.is_dir() {
            true => access::MODIFY | access::EXTEND,
            false => access::MODIFY,
        };
        let runs = match self.is_dir() {
            true => access::LOOKUP,
            false => access::EXECUTE,
        };
        let needs = [
            (Access::READ, access::READ),
            (Access::WRITE, changes),
            (Access::EXEC, runs),
        ];
        let is_missing =
            |&(right, bits): &(Access, u32)| wanted.contains(right) && granted & bits != bits;
        match needs.iter().any(is_missing) {
            true => Err(Errno::EACCES),
            false => Ok(()),
        }
    }

    /// Hands the entries of the directory from `cookie` on to `emit`, as long as
    /// that takes them.
    fn list(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut at = cookie;
        // A listing that begins shows what is there, and one that goes on may
        // show what was there when it began.
        let mut may_keep = cookie != 0 || self.is_fresh();
        loop {
            let kept = may_keep.then(|| self.kept(at)).flatten();
            let (names, start) = match kept {
                Some(kept) => kept,
                None => (self.names(at)?, 0),
            };
            for entry in &names.entries[start..] {
                let entry = DirEntry {
                    ino: entry.ino,
                    file_type: entry.kind.map(file_type),
                    name: &entry.name,
                    next: entry.next,
                };
                if !emit(entry) {
                    return Ok(());
                }
                at = entry.next;
            }
            if names.is_last || names.entries.is_empty() {
                return Ok(());
            }
            may_keep = true;
        }
    }
}

impl Node {
    /// The names that follow `cookie` if they came with others and the directory
    /// is still the same, and where they begin.
    fn kept(&self, cookie: u64) -> Option<(Arc<Names>, usize)> {
        let change = self.change();
        let lists = self.lists.lock();
        let mut same = lists
            .iter()
            .flatten()
            .filter(|names| names.change == change);
        same.find_map(|names| Some((names.clone(), names.after(cookie)?)))
    }

    /// Has the server list the names that follow `cookie`.
    fn names(&self, cookie: u64) -> Result<Arc<Names>> {
        // It comes first: the names are at least as new.
        let (change, known) = {
            let state = self.state.lock();
            (state.attributes.change, state.listing)
        };
        let listing = Listing {
            cookie,
            verifier: match cookie {
                0 => Verifier::default(),
                _ => known,
            },
            names: LIST_SIZE / 4,
            most: LIST_SIZE.min(self.export.agreed.read_size),
            attributes: LISTED,
        };
        let answer = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.list(&listing);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                let mut read = answers.clone().list()?;
                let mut entries = Vec::new();
                while let Some(entry) = read.read()? {
                    let has = entry.attributes.has;
                    entries.push(Named {
                        next: entry.cookie,
                        ino: match has.has(Attribute::MOUNTED_ON_FILEID) {
                            true => entry.attributes.mounted_on,
                            false => entry.attributes.fileid,
                        },
                        kind: has.has(Attribute::TYPE).then_some(entry.attributes.kind),
                        name: bytes_of(entry.name),
                    });
                }
                Ok(Names {
                    from: cookie,
                    change,
                    verifier: read.verifier,
                    entries,
                    is_last: read.is_end(),
                })
            },
        );
        let names = Arc::new(self.heard(answer)?);
        self.state.lock().listing = names.verifier;
        let mut lists = self.lists.lock();
        lists.rotate_right(1);
        let old = lists[0].replace(names.clone());
        drop(lists);
        drop(old);
        Ok(names)
    }

    /// Has the children of a directory go away, and theirs, without a call for
    /// each level: a server has them as deep as it likes.
    fn bury(mut children: Children) {
        let mut gone: Option<Arc<Node>> = None;
        loop {
            while let Some((_, child)) = children.pop_first() {
                let Some(node) = child.node else { continue };
                if node.is_dir() && Arc::strong_count(&node) == 1 {
                    // Whoever finds it meanwhile finds a directory whose names
                    // are forgotten, which does no harm.
                    let next = gone.take();
                    *node.next_gone.lock() = next;
                    gone = Some(node);
                }
            }
            let Some(node) = gone.take() else { return };
            gone = node.next_gone.lock().take();
            children = node.take_children();
        }
    }

    fn take_children(&self) -> Children {
        mem::take(&mut *self.children.lock())
    }

    /// Forgets the names in the directory.
    pub fn forget_names(&self) {
        let lists = mem::replace(&mut *self.lists.lock(), [const { None }; LISTS]);
        drop(lists);
        Node::bury(self.take_children());
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.forget_names();
        if let Some(data) = &self.data {
            data.forget();
        }
        self.export.forget(self.number, &self.handle);
    }
}

impl Served for Node {
    type Open = View;

    fn contents(&self) -> Option<&Arc<Data>> {
        self.data.as_ref()
    }

    fn data(&self) -> Result<&Arc<Data>> {
        match &self.data {
            Some(data) => Ok(data),
            None if self.is_dir() => Err(Errno::EISDIR),
            None => Err(Errno::EINVAL),
        }
    }

    fn size(&self) -> u64 {
        self.state.lock().attributes.size
    }

    fn grows_to(&self, end: u64) {
        let mut state = self.state.lock();
        state.attributes.size = state.attributes.size.max(end);
    }

    fn touched(&self) {}

    fn unsaved(&self) -> &Unsaved<Node> {
        &self.export.unsaved
    }

    fn lost_by_mount(&self) -> &WriteErrors {
        &self.export.lost
    }

    fn write_limit(&self) -> Option<usize> {
        Some(self.export.agreed.write_size as usize)
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        let attributes = self.state.lock().attributes;
        let (major, minor) = attributes.device;
        Metadata {
            ino: attributes.fileid,
            file_type: self.file_type,
            perm: attributes.mode,
            nlink: attributes.links,
            uid: number(attributes.owner),
            gid: number(attributes.group),
            may_have_acl: false,
            is_decided_elsewhere: true,
            rdev: Dev::new(major, minor),
            size: attributes.size,
            blocks: attributes.space_used.div_ceil(512),
            atime: timespec(attributes.accessed),
            mtime: timespec(attributes.modified),
            ctime: timespec(attributes.changed),
        }
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        match how {
            _ if mask == 0 => {}
            Refresh::Never => {}
            Refresh::Always => self.update()?,
            Refresh::AsNeeded => self.freshen()?,
        }
        Ok(Shown::All)
    }

    fn statx_fields(&self, mask: u32, stat: &mut Statx) {
        let attributes = self.state.lock().attributes;
        if mask & STATX_BTIME != 0 && attributes.has.has(Attribute::TIME_CREATE) {
            stat.stx_mask |= STATX_BTIME;
            stat.stx_btime.tv_sec = attributes.created.seconds;
            stat.stx_btime.tv_nsec = attributes.created.nanoseconds;
        }
    }

    fn dev(&self) -> Option<Dev> {
        Some(self.dev)
    }

    fn block_size(&self) -> u32 {
        self.export.agreed.write_size
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }

    fn decides(&self, cred: &Cred, access: Access) -> Option<Result<()>> {
        Some(self.may_use(cred, access))
    }

    fn hands_down_acls(&self) -> bool {
        false
    }

    fn heeds_sticky(&self) -> bool {
        false
    }

    fn heeds_owner(&self) -> bool {
        false
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn open_view(&self, flags: OpenFlags) -> Result<Option<Arc<dyn Inode>>> {
        self.open_view_by(flags, &|| None)
    }

    fn open_view_by(&self, flags: OpenFlags, by: By<'_>) -> Result<Option<Arc<dyn Inode>>> {
        match self.file_type {
            FileType::Regular => Ok(Some(View::open(self.arc()?, flags, by)?)),
            FileType::Directory if self.export.options.close_to_open => {
                self.update()?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    // Who has no opening of the file gets one for each call.

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.view()?.read_at(offset, buf)
    }

    fn read_to(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.view()?.read_to(offset, len, sink)
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        let data = self.data()?;
        data.pages.stand_by(index);
        if matches!(data.pages.get(index), Lookup::Ready(_)) {
            return Ok(());
        }
        self.view()?.load_page(index, nearby)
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
        self.data.as_ref().ok_or(Errno::ENODEV)?.will_map();
        Ok(())
    }

    fn will_run(&self) {
        if let Some(data) = &self.data {
            data.runs.store(true, Ordering::Relaxed);
        }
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

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        match self.is_dir() {
            true => self.list(cookie, emit),
            false => Err(Errno::ENOTDIR),
        }
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        self.heard(self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.read_link();
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.read_link().map(bytes_of)
            },
        ))
    }
}

impl Node {
    fn view(&self) -> Result<Arc<View>> {
        View::open(self.arc()?, OpenFlags::empty(), &|| None)
    }

    /// Whether `name` is remembered in the directory as one of `node`.
    pub fn remembers(&self, name: &[u8], node: &Node) -> bool {
        let children = self.children.lock();
        let child = children.get(name).and_then(|child| child.node.as_ref());
        child.is_some_and(|child| ptr::eq(&**child, node))
    }

    /// Has `name` looked up anew.
    pub fn forget_name(&self, name: &[u8]) {
        let gone = self.children.lock().remove(name);
        drop(gone);
    }

    /// The node behind `inode`, if it is one.
    pub fn of(inode: &dyn Inode) -> Option<&Node> {
        let any: &dyn Any = inode;
        any.downcast_ref::<Node>()
    }
}
