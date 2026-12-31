//! The files of a server that the kernel knows: what it knows of each, and for
//! how long that is taken for right.

mod record;

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    mem,
    ops::Range,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use abi::{Errno, OpenFlags, Statx, Timespec};
use cred::Cred;
use nfs::{
    answer::{Answer, Answers, Change},
    attr::{Attribute, Attributes, Bitmap, Kind, Owner, Time},
    handle::Handle,
    ops::{access, Listing, Operation, Verifier},
    status::Failure,
};
use vfs::{
    ahead::Nearby, flags::STATX_BTIME, Access, Arrival, By, Cached, Created, Dev, DirEntry,
    FileType, FileUsage, Inode, Metadata, NewNode, NodeKind, Page, Refresh, RenameMode, SetAttr,
    Shown, Tag, Told, Watcher, WriteAt, WriteErrors,
};

use super::{
    lock::AtServer,
    mount::{bytes_of, Export},
    names::{Children, Hidden, Names},
    open::View,
    write::{Changing, Commits},
};
use crate::{
    block::pages::Lookup,
    fs::served::{Data, Fill, Served, Sink, Unsaved},
    log, process,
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
pub const ASKED: u32 = access::READ
    | access::LOOKUP
    | access::MODIFY
    | access::EXTEND
    | access::DELETE
    | access::EXECUTE;
/// How long one reply with the names of a directory may be.
const LIST_SIZE: u32 = 1 << 17;
/// How many such replies a directory keeps for those who go on with its names.
const PARTS: usize = 4;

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
struct Part {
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

impl Part {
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

struct State {
    attributes: Attributes,
    /// Where the file ends for writes that the server does not have yet.
    grown: Option<u64>,
    /// Some of these it never gets, so that nobody knows the size and the times
    /// until it says them.
    has_lost: bool,
    /// When they were asked for, as [`Export::next_ask`] counts. Those that
    /// came with a change of the kernel's own count as asked for when they
    /// arrived.
    asked: u64,
    /// The kernel changed the file since somebody locked it last. Others may
    /// have as well just before, which the server does not tell.
    is_mixed: bool,
    /// How often others changed the file, as far as is known.
    others: u64,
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

/// What was known of the changes of a file at some time.
#[derive(Clone, Copy)]
pub struct Seen {
    /// The number of the last one at the server.
    change: u64,
    others: u64,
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
    /// Of a directory.
    pub names: Names,
    /// The one that was read last comes first.
    parts: SpinLock<[Option<Arc<Part>>; PARTS]>,
    /// Of a regular file.
    data: Option<Arc<Data>>,
    pub changing: Changing,
    pub commits: Commits,
    pub locks: AtServer,
    /// How many openings there are.
    openings: AtomicUsize,
    /// How many of the writes that failed the kernel's log knows of.
    logged: AtomicUsize,
    /// The name that it has at the server while it is only open.
    pub hidden: SpinLock<Option<Hidden>>,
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
pub fn read_granted(answers: &mut Answers<'_>) -> Answer<Option<u32>> {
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
        let dev = export.dev_of(attributes.fsid);
        let node = Node::with(export, number, handle, attributes, dev);
        node.take(attributes, asked);
        Ok(node)
    }

    /// One of which nobody has asked anything yet.
    fn with(
        export: &Arc<Export>,
        number: u64,
        handle: &Handle,
        attributes: &Attributes,
        dev: Dev,
    ) -> Arc<Node> {
        let file_type = file_type(attributes.kind);
        Arc::new_cyclic(|this| Node {
            this: this.clone(),
            number,
            export: export.clone(),
            handle: *handle,
            file_type,
            dev,
            state: SpinLock::new(State {
                attributes: *attributes,
                grown: None,
                has_lost: false,
                asked: 0,
                is_mixed: false,
                others: 0,
                until: 0,
                age: 0,
                rights: None,
                listing: Verifier::default(),
            }),
            names: Names::new(),
            parts: SpinLock::new([const { None }; PARTS]),
            data: (file_type == FileType::Regular).then(Data::new),
            changing: Changing::default(),
            commits: Commits::new(),
            locks: AtServer::new(),
            openings: AtomicUsize::new(0),
            logged: AtomicUsize::new(0),
            hidden: SpinLock::new(None),
            usage: FileUsage::default(),
            tag: Tag::default(),
            is_gone: AtomicBool::new(false),
            next_gone: SpinLock::new(None),
        })
    }

    /// The number of the file at the server.
    pub fn number(&self) -> u64 {
        self.state.lock().attributes.fileid
    }

    pub fn is_open(&self) -> bool {
        self.openings.load(Ordering::Acquire) > 0
    }

    pub fn was_opened(&self) {
        self.openings.fetch_add(1, Ordering::AcqRel);
    }

    pub fn was_closed(&self) {
        if self.openings.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.log_loss();
            self.end_hidden();
        }
    }

    /// Notes in the kernel's log if changes were lost and nobody who had the
    /// file open was told.
    pub fn log_loss(&self) {
        let Some(data) = &self.data else { return };
        let losses = data.losses();
        let Some(error) = data.lost.unheard(&Told::default()) else {
            return;
        };
        if data.lost.is_untold() && self.logged.swap(losses, Ordering::AcqRel) != losses {
            let server = self.export.server.place.address.ip();
            let number = self.number();
            log!(
                Error,
                "nfs: {server}: changes of the file with inode number {number} are lost, \
                 and no program was told: {error:?}"
            );
        }
    }

    /// A program heard of what was lost so far, so the log says nothing of it.
    pub fn loss_was_told(&self) {
        if let Some(data) = &self.data {
            self.logged.store(data.losses(), Ordering::Release);
        }
    }

    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Directory
    }

    pub fn arc(&self) -> Result<Arc<Node>> {
        self.this.upgrade().ok_or(Errno::EIO)
    }

    /// Takes what the server said of the file when it was asked at `asked`. It
    /// holds the longer the longer the file has not changed.
    pub fn take(&self, new: &Attributes, asked: u64) {
        self.accept(new, Some(asked));
    }

    /// Takes what the server said of the file with a change of the kernel's own.
    pub fn take_own(&self, new: &Attributes) {
        self.accept(new, None);
    }

    /// The same for `change` of a directory. If nobody else came in between, the
    /// server grants what it did before.
    pub fn take_after(&self, change: &Change, new: &Attributes) {
        {
            let mut state = self.state.lock();
            let State {
                attributes, rights, ..
            } = &mut *state;
            let is_alone = change.is_atomic
                && (change.before, change.after) == (attributes.change, new.change);
            let rights = rights.as_mut().filter(|_| is_alone);
            if let Some(rights) = rights.filter(|rights| rights.changed == attributes.changed) {
                rights.changed = new.changed;
            }
        }
        self.take_own(new);
    }

    fn accept(&self, new: &Attributes, asked: Option<u64>) {
        let options = &self.export.options;
        let ages = match self.is_dir() {
            true => options.directory_ages,
            false => options.file_ages,
        };
        let (least, most) = match options.caches_attributes {
            true => (u64::from(ages.least), u64::from(ages.most)),
            false => (0, 0),
        };
        // While changes of the kernel's own are on their way the new number is
        // theirs.
        let is_own = asked.is_none() || self.changing.is_sent() || self.commits.is_any();
        let is_changing = is_own || self.changing.is_any();
        let is_unsaved = self.data.as_ref().is_some_and(|data| !data.is_clean());
        let (old, new) = {
            let mut state = self.state.lock();
            // One that was asked for before a change of the kernel's own may be
            // from before that.
            let asked = asked.unwrap_or_else(|| self.export.next_ask());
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
            if !is_changing && !is_unsaved {
                (state.grown, state.has_lost) = (None, false);
            }
            state.is_mixed |= is_own && state.attributes.change != new.change;
            state.others += u64::from(!is_own && state.attributes.change != new.change);
            let mut new = *new;
            new.size = new.size.max(state.grown.unwrap_or(0));
            (mem::replace(&mut state.attributes, new), new)
        };
        if self.is_dir() {
            self.names.saw(new.change);
        }
        if old.change != new.change && !is_own {
            self.follow(&old, &new);
        }
    }

    /// Somebody locked some of the file, and the server says that it is so since
    /// a question of the time `asked`: `None` if it could not say. Whoever had the
    /// lock before may have changed it.
    pub fn was_locked(&self, new: Option<Attributes>, asked: u64) {
        match new {
            Some(new) => self.take(&new, asked),
            None => self.expire(),
        }
        let is_mixed = mem::take(&mut self.state.lock().is_mixed);
        if let Some(node) = self.this.upgrade().filter(|_| is_mixed || new.is_none()) {
            node.drop_pages(0..u64::MAX);
        }
    }

    /// The server changed attributes for the kernel, the size to `size` if that
    /// is one of them, and has these since: `None` if it could not say.
    pub fn was_set(&self, size: Option<u64>, attributes: Option<Attributes>) {
        if let Some(size) = size {
            let mut state = self.state.lock();
            (state.attributes.size, state.grown) = (size, None);
        }
        match attributes {
            Some(attributes) => self.take_own(&attributes),
            None => self.expire(),
        }
    }

    /// Has the attributes asked for before they are used again.
    pub fn expire(&self) {
        self.state.lock().until = 0;
    }

    /// One of its names came or went, and the server has these attributes for
    /// the file since: `None` if it is gone, or if nobody asked for them.
    pub fn counts_links(&self, left: Option<Attributes>) {
        match left {
            Some(attributes) => self.take_own(&attributes),
            None => {
                let mut state = self.state.lock();
                let links = state.attributes.links.saturating_sub(1);
                state.attributes.links = if self.is_dir() { 0 } else { links };
                state.until = 0;
            }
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

    /// The file ended at `end` for a read that was asked for at `seen`.
    pub fn ends_at(&self, end: u64, seen: Seen) {
        let mut state = self.state.lock();
        // What was written since goes on behind that.
        let is_whole = state.grown.is_none();
        if is_whole && state.attributes.change == seen.change && end < state.attributes.size {
            state.attributes.size = end;
            // Something else about it changed as well.
            state.until = 0;
        }
    }

    fn is_fresh(&self) -> bool {
        let state = self.state.lock();
        let holds = state.age != 0 && now() < state.until && !state.has_lost;
        holds && !self.export.doubts(state.asked)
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

    /// Whether the server did not know it any more when it was asked last.
    pub fn is_gone(&self) -> bool {
        self.is_gone.load(Ordering::Acquire)
    }

    pub fn seen(&self) -> Seen {
        let state = self.state.lock();
        Seen {
            change: state.attributes.change,
            others: state.others,
        }
    }

    /// The same for contents that the server read after it was at `change`.
    /// `None` if the file is known to be at another one by now.
    pub fn seen_at(&self, change: u64) -> Option<Seen> {
        Some(self.seen()).filter(|seen| seen.change == change)
    }

    /// Whether others changed the file since `seen`.
    pub fn is_other_since(&self, seen: Seen) -> bool {
        self.state.lock().others != seen.others
    }

    /// Asks for the attributes.
    pub fn update(&self) -> Result<()> {
        let asked = self.export.next_ask();
        // Written in place, as each function on the way back would have a copy
        // on the stack.
        let mut new = Attributes::NONE;
        let answer = self.export.ask(
            &process::cred(),
            |compound| {
                compound.put(&self.handle);
                compound.attributes(Attributes::ALL);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                new = answers.attributes()?;
                Ok(())
            },
        );
        // One without a name is still what somebody has open.
        if matches!(answer, Err(Errno::ESTALE)) && self.is_removed() {
            return Ok(());
        }
        self.heard(answer)?;
        self.take(&new, asked);
        Ok(())
    }

    pub fn freshen(&self) -> Result<()> {
        match self.is_fresh() {
            true => Ok(()),
            false => self.update(),
        }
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
    pub fn keep_rights(&self, cred: &Cred, granted: u32, attributes: &Attributes) {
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
            let (part, start) = match kept {
                Some(kept) => kept,
                None => (self.part(at)?, 0),
            };
            for entry in &part.entries[start..] {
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
            if part.is_last || part.entries.is_empty() {
                return Ok(());
            }
            may_keep = true;
        }
    }
}

impl Node {
    /// The names that follow `cookie` if they came with others and the directory
    /// is still the same, and where they begin.
    fn kept(&self, cookie: u64) -> Option<(Arc<Part>, usize)> {
        let change = self.seen().change;
        let parts = self.parts.lock();
        let mut same = parts.iter().flatten().filter(|part| part.change == change);
        same.find_map(|part| Some((part.clone(), part.after(cookie)?)))
    }

    /// Has the server list the names that follow `cookie`.
    fn part(&self, cookie: u64) -> Result<Arc<Part>> {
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
                Ok(Part {
                    from: cookie,
                    change,
                    verifier: read.verifier,
                    entries,
                    is_last: read.is_end(),
                })
            },
        );
        let part = Arc::new(self.heard(answer)?);
        self.state.lock().listing = part.verifier;
        let mut parts = self.parts.lock();
        parts.rotate_right(1);
        let old = parts[0].replace(part.clone());
        drop(parts);
        drop(old);
        Ok(part)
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
            children = node.names.take_all();
        }
    }

    /// Forgets the names in the directory.
    pub fn forget_names(&self) {
        let parts = mem::replace(&mut *self.parts.lock(), [const { None }; PARTS]);
        drop(parts);
        Node::bury(self.names.take_all());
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
        let end = state.attributes.size.max(end);
        state.attributes.size = end;
        state.grown = Some(end);
    }

    fn touched(&self) {
        // The server sets its own times when it gets the bytes. Until then this
        // is as good.
        let now = time::timestamp();
        let now = Time {
            seconds: now.as_secs() as i64,
            nanoseconds: now.subsec_nanos(),
        };
        let mut state = self.state.lock();
        (state.attributes.modified, state.attributes.changed) = (now, now);
    }

    fn unsaved(&self) -> &Unsaved<Node> {
        &self.export.unsaved
    }

    fn lost_by_mount(&self) -> &WriteErrors {
        &self.export.lost
    }

    /// Nobody goes on with what the server does not have.
    fn lost_pages(self: &Arc<Self>, pages: Range<u64>) {
        self.drop_pages(pages);
        self.state.lock().has_lost = true;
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
            // Size and times are those that the server has once it has all.
            _ if self.data.as_ref().is_some_and(|data| !data.is_clean()) => {
                self.arc()?.write_back()?;
                self.update()?;
            }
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

    /// The number at the server is only the file's in its own filesystem there,
    /// of which a mount may show several.
    fn kept_number(&self) -> u64 {
        self.number
    }

    fn dev(&self) -> Option<Dev> {
        Some(self.dev)
    }

    fn block_size(&self) -> u32 {
        self.export.agreed.write_size
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.arc()?.set(attr, None)
    }

    fn heeds_umask(&self) -> bool {
        !self.takes_umask()
    }

    fn sheds_itself(&self) -> bool {
        true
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
        self.view(OpenFlags::O_RDONLY)?.read_at(offset, buf)
    }

    fn read_to(&self, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        self.view(OpenFlags::O_RDONLY)?.read_to(offset, len, sink)
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        let data = self.data()?;
        data.pages.stand_by(index);
        if matches!(data.pages.get(index), Lookup::Ready(_)) {
            return Ok(());
        }
        self.view(OpenFlags::O_RDONLY)?.load_page(index, nearby)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.view(OpenFlags::O_WRONLY)?.write_at(at, buf)
    }

    fn write_from(&self, at: WriteAt, len: usize, fill: Fill<'_>) -> Result<(usize, u64)> {
        self.view(OpenFlags::O_WRONLY)?.write_from(at, len, fill)
    }

    fn fsync_told(&self, _datasync: bool, told: &Told) -> Result<()> {
        // What a directory has is safe when the server says that it is done.
        let Some(data) = &self.data else {
            return Ok(());
        };
        self.arc()?.write_back()?;
        data.lost.tell(told)
    }

    fn lost(&self) -> Option<&WriteErrors> {
        self.data.as_ref().map(|data| &data.lost)
    }

    fn page_mkwrite(&self, index: u64) -> Result<()> {
        self.view(OpenFlags::O_RDWR)?.page_mkwrite(index)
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

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        match node.kind {
            NodeKind::Regular => {
                let made = self.make_open(name, &node, OpenFlags::O_WRONLY | OpenFlags::O_EXCL)?;
                Ok(made.inode)
            }
            _ => Ok(self.make(name, &node)?),
        }
    }

    fn create_open(&self, name: &[u8], node: NewNode<'_>, flags: OpenFlags) -> Result<Created> {
        self.make_open(name, &node, flags)
    }

    fn will_name(&self, name: &[u8]) {
        self.names.doubt(name);
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> Result<()> {
        let node = Node::of(&**inode).ok_or(Errno::EXDEV)?;
        self.add_link(name, &node.arc()?)
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        self.remove(name).map(drop)
    }

    fn take_name(&self, name: &[u8]) -> Result<bool> {
        self.remove(name)
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.remove(name).map(drop)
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
    fn view(&self, flags: OpenFlags) -> Result<Arc<View>> {
        View::open(self.arc()?, flags, &|| None)
    }

    /// The node behind `inode`, if it is one.
    pub fn of(inode: &dyn Inode) -> Option<&Node> {
        let any: &dyn Any = inode;
        any.downcast_ref::<Node>()
    }
}
