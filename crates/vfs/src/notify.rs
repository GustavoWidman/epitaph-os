//! What `inotify` and `fanotify` watch and hear.
//!
//! A [`Mark`] is one watch of `inotify`: an inode, which it keeps alive, and
//! the instance that hears what happens to it. The operations of the VFS tell
//! of what they did once it is done, all of them through [`tell`]: an event
//! of a file reaches the watches on it and, with its name, those on its
//! directory. The marks of `fanotify`, which may be on a whole mount or
//! filesystem too, are in [`group`].
//!
//! Nearly every operation happens where nobody watches, so telling starts
//! with one load of [`WANTED`], the events any watch wants. Only an event
//! among them looks at who it concerns: [`ON_INODES`] has those that a watch
//! on an inode wants, and [`group::WIDE`] those of marks on mounts and
//! filesystems. The [`Tag`] of an inode has the events that the watches on it
//! want. [`REGISTRY`]'s lock is taken for those alone, so that the watches of
//! one user cost others nothing. An object whose inode is made anew at each
//! lookup has no tag, and the lock is taken when a watch is on another like
//! it.
//!
//! Whoever goes through many watches lets go of that lock after every few.
//!
//! Lock order: the registry's lock comes before that of an instance or a
//! group. Neither is held while an inode is let go of or a reader woken.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Bound, Deref};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use abi::{InotifyEvent, Pod, WatchMask};
use lock::Mutex;

pub(crate) use self::group::{evicted, unmounted_at, Slots, OPEN_EXEC, RENAME};
pub use self::group::{set_actor, Actor, Event as GroupEvent, Extent, Group, GROUP_LIMITS};
use self::group::{GroupMark, Object, Report, ANYWHERE};
pub use self::record::{FileOf, Watched};
use crate::dentry::Dentry;
use crate::{pause, Dev, Errno, FileSystem, FileType, Handle, Inode, Path, Result, Tag};

mod group;
mod record;

/// The limits under `/proc/sys/fs/inotify`.
pub struct Limits {
    /// How many events an instance made from here on holds for its reader
    /// before it drops more.
    pub queued_events: AtomicU32,
    /// How many instances each user may have.
    pub user_instances: AtomicU32,
    /// How many watches each user may have.
    pub user_watches: AtomicU32,
}

pub static LIMITS: Limits = Limits {
    queued_events: AtomicU32::new(16384),
    user_instances: AtomicU32::new(128),
    user_watches: AtomicU32::new(8192),
};

/// How much memory the unread events of all instances and groups of a user
/// may take. Linux charges it to the memory control group instead. A queue
/// with the usual number of the longest events of `inotify` takes a
/// thirteenth of it.
const USER_MEMORY: usize = 64 << 20;
/// What an instance or a group may hold of that whatever the others of its
/// user do, so that one whose reader sleeps silences no other.
const OWN_MEMORY: usize = 256 << 10;

/// The memory that the unread events of one instance or group take, which is
/// part of what those of its user may.
struct Share {
    held: usize,
    of_user: Arc<AtomicUsize>,
}

impl Share {
    fn new(of_user: Arc<AtomicUsize>) -> Share {
        Share { held: 0, of_user }
    }

    fn has_room(&self, size: usize) -> bool {
        self.held + size <= OWN_MEMORY || self.of_user.load(Ordering::Relaxed) + size <= USER_MEMORY
    }

    fn take(&mut self, size: usize) {
        self.held += size;
        self.of_user.fetch_add(size, Ordering::Relaxed);
    }

    fn give(&mut self, size: usize) {
        self.held -= size;
        self.of_user.fetch_sub(size, Ordering::Relaxed);
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.give(self.held);
    }
}

/// What names an object of a filesystem for as long as a watch holds its
/// inode: see [`Inode::identity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity(pub u64, pub u64);

impl Identity {
    /// The identity of an inode the filesystem hands out for its object
    /// each time: where it is.
    pub fn of_address<T: ?Sized>(inode: *const T) -> Identity {
        Identity(inode.cast::<()>() as u64, 0)
    }

    /// The counter of [`NEAR`] for it, if its inode has no tag.
    fn slot(self) -> &'static AtomicU32 {
        let mixed = (self.0 ^ self.1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        &NEAR[(mixed >> 56) as usize]
    }
}

/// What the watch keeps of the mask it was made with: the events it wants,
/// and how.
const KEPT: WatchMask =
    WatchMask(WatchMask::IN_ALL_EVENTS.0 | WatchMask::IN_EXCL_UNLINK.0 | WatchMask::IN_ONESHOT.0);

/// The events any watch or mark wants. Each wants `IN_IGNORED`, so it is
/// there whenever there is one at all.
static WANTED: AtomicU32 = AtomicU32::new(0);

/// Those of them that a watch or a mark on an inode wants.
static ON_INODES: AtomicU32 = AtomicU32::new(0);

/// How many watches and marks are on the inodes of each slot that have no
/// tag.
static NEAR: [AtomicU32; 256] = [const { AtomicU32::new(0) }; 256];

/// What the two halves of a rename share.
static COOKIE: AtomicU32 = AtomicU32::new(0);

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    marks: BTreeMap::new(),
    groups: BTreeMap::new(),
    on_inodes: Counts::NONE,
    wide: [Counts::NONE; 64],
    anywhere: Counts::NONE,
    users: BTreeMap::new(),
});

struct Registry {
    marks: BTreeMap<Identity, Vec<Mark>>,
    groups: BTreeMap<Object, Vec<GroupMark>>,
    /// Behind [`ON_INODES`], [`group::WIDE`] and [`ANYWHERE`].
    on_inodes: Counts,
    wide: [Counts; 64],
    anywhere: Counts,
    users: BTreeMap<u32, User>,
}

/// How many marks want the event of each bit of a word that says which any
/// of them wants.
#[derive(Clone, Copy)]
struct Counts([u32; 32]);

impl Counts {
    const NONE: Counts = Counts([0; 32]);

    /// Counts a mark that wants `mask` in or out, and brings `word` up to
    /// date.
    fn count(&mut self, mask: u32, add: bool, word: &AtomicU32) {
        for (bit, count) in self.0.iter_mut().enumerate() {
            if mask & 1 << bit == 0 {
                continue;
            }
            if add {
                *count += 1;
            } else {
                *count -= 1;
            }
            match *count {
                0 => word.fetch_and(!(1 << bit), Ordering::Relaxed),
                _ => word.fetch_or(1 << bit, Ordering::Relaxed),
            };
        }
    }
}

#[derive(Default)]
struct User {
    instances: u32,
    watches: u32,
    groups: u32,
    marks: u32,
    /// The memory of the unread events.
    memory: Arc<AtomicUsize>,
}

/// How many inodes watches hold in memory. One with two watches counts twice.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// See [`HELD`].
pub fn held_inodes() -> usize {
    HELD.load(Ordering::Relaxed)
}

/// An inode that stays in memory for a watch.
struct Held(Arc<dyn Inode>);

impl Held {
    fn new(inode: Arc<dyn Inode>) -> Held {
        HELD.fetch_add(1, Ordering::Relaxed);
        Held(inode)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Deref for Held {
    type Target = Arc<dyn Inode>;

    fn deref(&self) -> &Arc<dyn Inode> {
        &self.0
    }
}

/// One watch.
struct Mark {
    queue: Arc<Queue>,
    wd: i32,
    /// [`KEPT`] bits.
    mask: WatchMask,
    inode: Held,
    /// The filesystem the inode was reached in.
    filesystem: Weak<dyn FileSystem>,
    dev: Dev,
}

/// What the instance and its watches share.
struct Queue {
    state: Mutex<State>,
    /// The user whose limits count the instance and its watches.
    user: u32,
    /// Tells the kernel that there is something to read.
    ready: Box<dyn Fn() + Send + Sync>,
}

struct State {
    events: VecDeque<Event>,
    /// What every event takes in a reader's buffer.
    bytes: usize,
    share: Share,
    limit: usize,
    /// Whether the event that says some were left out is there.
    overflowed: bool,
    /// The last watch descriptor given out. None is ever given out again.
    last: i32,
    watches: BTreeMap<i32, Identity>,
}

struct Event {
    wd: i32,
    mask: WatchMask,
    cookie: u32,
    name: Vec<u8>,
}

impl Event {
    fn len(&self) -> usize {
        size_of::<InotifyEvent>() + InotifyEvent::padded_len(self.name.len())
    }

    /// The memory it takes.
    fn memory(&self) -> usize {
        size_of::<Event>() + self.name.len()
    }
}

impl State {
    /// What an instance has at first, whose user has the memory `of_user`.
    fn new(of_user: Arc<AtomicUsize>) -> State {
        State {
            events: VecDeque::new(),
            bytes: 0,
            share: Share::new(of_user),
            overflowed: false,
            limit: LIMITS.queued_events.load(Ordering::Relaxed) as usize,
            last: 0,
            watches: BTreeMap::new(),
        }
    }

    /// Reports whether `event` or an overflow record joined the queue. The
    /// first one too many is left out for one that says so, and those
    /// after it are left out alone.
    fn push(&mut self, event: Event) -> bool {
        let event = if self.has_room(&event) {
            let same = |last: &Event| {
                last.wd == event.wd && last.mask == event.mask && last.name == event.name
            };
            if self.events.back().is_some_and(same) {
                return false;
            }
            event
        } else if self.overflowed {
            return false;
        } else {
            Event {
                wd: -1,
                mask: WatchMask::IN_Q_OVERFLOW,
                cookie: 0,
                name: Vec::new(),
            }
        };
        self.add(event);
        true
    }

    fn add(&mut self, event: Event) {
        self.overflowed |= event.mask == WatchMask::IN_Q_OVERFLOW;
        self.bytes += event.len();
        self.share.take(event.memory());
        self.events.push_back(event);
    }

    fn pop(&mut self) {
        if let Some(event) = self.events.pop_front() {
            self.bytes -= event.len();
            self.share.give(event.memory());
        }
    }

    fn has_room(&self, event: &Event) -> bool {
        self.events.len() < self.limit && self.share.has_room(event.memory())
    }
}

/// What is left to do once the registry's lock is open: wake the readers
/// and let go of the marks, whose inodes may go away with them.
#[derive(Default)]
struct After {
    /// Some of them more than once.
    heard: Vec<Arc<Queue>>,
    gone: Vec<Mark>,
    marks: Vec<GroupMark>,
    inodes: Vec<Arc<dyn Inode>>,
}

/// How many watches are gone through with the registry locked.
const BATCH: usize = 64;

fn with<R>(change: impl FnOnce(&mut Registry, &mut After) -> R) -> R {
    let mut after = After::default();
    let result = change(&mut REGISTRY.lock(), &mut after);
    after.heard.sort_unstable_by_key(Arc::as_ptr);
    after.heard.dedup_by(|one, other| Arc::ptr_eq(one, other));
    for queue in &after.heard {
        (queue.ready)();
    }
    result
}

/// One event on its way to the watches on an inode.
struct Telling<'a> {
    /// One event, and `IN_ISDIR` if it is of a directory.
    mask: WatchMask,
    cookie: u32,
    /// The entry it happened to, for the watches on its directory.
    name: &'a [u8],
    /// Whether it happened through a name that the directory no longer
    /// has.
    unlinked: bool,
}

impl Registry {
    /// Counts `mask` of a watch or a mark on an inode into or out of what the
    /// fast checks go by.
    fn count(&mut self, mask: WatchMask, add: bool) {
        self.on_inodes.count(mask.0, add, &ON_INODES);
        self.sum_up();
    }

    /// Brings [`WANTED`] up to date.
    fn sum_up(&self) {
        let all = ON_INODES.load(Ordering::Relaxed) | ANYWHERE.load(Ordering::Relaxed);
        WANTED.store(all, Ordering::Relaxed);
    }

    fn user(&mut self, user: u32) -> &mut User {
        self.users.entry(user).or_default()
    }

    /// Forgets a user who has nothing left.
    fn tidy(&mut self, user: u32) {
        let left = self.user(user);
        let counts = [left.instances, left.watches, left.groups, left.marks];
        if counts == [0; 4] {
            self.users.remove(&user);
        }
    }

    fn insert(&mut self, identity: Identity, mark: Mark) {
        self.count(mark.mask | WatchMask::IN_IGNORED, true);
        if mark.inode.tag().is_none() {
            identity.slot().fetch_add(1, Ordering::Relaxed);
        }
        self.user(mark.queue.user).watches += 1;
        mark.queue.state.lock().watches.insert(mark.wd, identity);
        let inode = Arc::clone(&mark.inode);
        self.marks.entry(identity).or_default().push(mark);
        self.note(identity, &*inode);
    }

    /// Notes in `inode` what all the watches and marks on it want.
    fn note(&self, identity: Identity, inode: &dyn Inode) {
        let Some(tag) = inode.tag() else {
            return;
        };
        let watches = self.marks.get(&identity).into_iter().flatten();
        let watches = watches.map(|mark| mark.mask.0 | WatchMask::IN_IGNORED.0);
        let marks = self.groups.get(&Object::Inode(identity));
        let marks = marks.into_iter().flatten().map(GroupMark::wanted);
        let wanted = watches.chain(marks).fold(0, |all, wanted| all | wanted);
        tag.wanted.store(wanted, Ordering::Relaxed);
    }

    /// Takes the mark at `index` of those on `identity` away.
    fn remove(&mut self, identity: Identity, index: usize, after: &mut After) {
        let marks = self.marks.get_mut(&identity).expect("marks to take from");
        let mark = marks.remove(index);
        self.removed(identity, alloc::vec![mark], after);
    }

    /// `gone` were taken from the marks on `identity`.
    fn removed(&mut self, identity: Identity, mut gone: Vec<Mark>, after: &mut After) {
        let Some(first) = gone.first() else {
            return;
        };
        if self.marks.get(&identity).is_some_and(Vec::is_empty) {
            self.marks.remove(&identity);
        }
        self.note(identity, &**first.inode);
        for mark in &gone {
            if mark.inode.tag().is_none() {
                identity.slot().fetch_sub(1, Ordering::Relaxed);
            }
            self.count(mark.mask | WatchMask::IN_IGNORED, false);
            self.user(mark.queue.user).watches -= 1;
            self.tidy(mark.queue.user);
            mark.queue.state.lock().watches.remove(&mark.wd);
        }
        after.gone.append(&mut gone);
    }

    fn tell(&mut self, identity: Identity, telling: &Telling<'_>, after: &mut After) {
        let Some(marks) = self.marks.get_mut(&identity) else {
            return;
        };
        let event = telling.mask & WatchMask::IN_ALL_EVENTS;
        let is_over = |mark: &mut Mark| {
            let past = telling.unlinked && mark.mask.contains(WatchMask::IN_EXCL_UNLINK);
            if past || !mark.mask.intersects(event) {
                return false;
            }
            mark.tell(telling.mask, telling.cookie, telling.name, after);
            let is_over = mark.mask.contains(WatchMask::IN_ONESHOT);
            if is_over {
                mark.tell_end(after);
            }
            is_over
        };
        let gone = marks.extract_if(.., is_over).collect();
        self.removed(identity, gone, after);
    }

    /// Takes the marks on `identity` that are `among` those to go away,
    /// after telling each of `last` if it wants that.
    fn end(
        &mut self,
        identity: Identity,
        last: WatchMask,
        among: impl Fn(&Mark) -> bool,
        after: &mut After,
    ) {
        let Some(marks) = self.marks.get_mut(&identity) else {
            return;
        };
        let gone: Vec<Mark> = marks.extract_if(.., |mark| among(mark)).collect();
        for mark in &gone {
            // Nobody asks for the end of a filesystem and everybody hears
            // of it.
            let wanted = mark.mask | WatchMask::IN_UNMOUNT;
            if wanted.intersects(last & !WatchMask::IN_ISDIR) {
                mark.tell(last, 0, &[], after);
            }
            mark.tell_end(after);
        }
        self.removed(identity, gone, after);
    }
}

impl Mark {
    /// Tells the instance that the watch is no more.
    fn tell_end(&self, after: &mut After) {
        self.tell(WatchMask::IN_IGNORED, 0, &[], after);
    }

    fn tell(&self, mask: WatchMask, cookie: u32, name: &[u8], after: &mut After) {
        let queued = self.queue.state.lock().push(Event {
            wd: self.wd,
            mask,
            cookie,
            name: name.to_vec(),
        });
        if queued {
            after.heard.push(self.queue.clone());
        }
    }
}

/// Whether any watch wants one of `events`: all that an event costs where
/// nobody watches.
#[inline]
pub(crate) fn wanted(events: WatchMask) -> bool {
    WANTED.load(Ordering::Relaxed) & events.0 != 0
}

/// Whether anything that may be on the file opened at `path` wants one of
/// `events`: a watch on some inode, or a mark on its mount or filesystem.
#[inline]
pub(crate) fn reaches(events: WatchMask, path: &Path) -> bool {
    let near = ON_INODES.load(Ordering::Relaxed);
    (near | path.slots().wanted()) & events.0 != 0
}

/// Whether a watch or a mark on `inode` may want one of `events`.
pub(crate) fn hears(inode: &dyn Inode, events: WatchMask) -> bool {
    match inode.tag() {
        Some(tag) => tag.wanted.load(Ordering::Relaxed) & events.0 != 0,
        None => inode.identity().slot().load(Ordering::Relaxed) != 0,
    }
}

/// `IN_ISDIR` for a directory.
fn kind(file_type: FileType) -> WatchMask {
    match file_type {
        FileType::Directory => WatchMask::IN_ISDIR,
        _ => WatchMask::empty(),
    }
}

/// Something that happened to a file, and who may hear of it.
pub struct Happened<'a> {
    /// The file, if the watches on it are to hear.
    file: Option<&'a dyn Inode>,
    /// The entry it happened to, if the watches on its directory are to hear.
    entry: Option<Entry<'a>>,
    of_directory: bool,
    /// What the two halves of a rename share, and 0 for all else.
    cookie: u32,
    /// The file as somebody opened it, if that is how it happened: marks on
    /// the mount hear of nothing else.
    opened: Option<&'a Path>,
    /// The file of an entry that came or went.
    target: Target<'a>,
    /// Where a rename took it.
    renamed_to: Option<(&'a dyn Inode, &'a [u8])>,
}

enum Entry<'a> {
    Named(&'a dyn Inode, Cow<'a, [u8]>),
    /// The one that the file was reached by.
    Of(&'a Dentry),
}

enum Target<'a> {
    Unknown,
    Here(&'a dyn Inode),
    Gone(Option<Handle>),
}

/// The handle of a file whose name is about to go, for who hears of it
/// afterwards. `None` if nobody will ask.
pub(crate) fn handle_of_leaving(file: &dyn Inode) -> Option<Handle> {
    (group::is_any() && wanted(WatchMask::IN_DELETE)).then(|| Handle::of(file))
}

impl<'a> Happened<'a> {
    const NOTHING: Happened<'static> = Happened {
        file: None,
        entry: None,
        of_directory: false,
        cookie: 0,
        opened: None,
        target: Target::Unknown,
        renamed_to: None,
    };

    /// It happened to `file`, whatever name that was reached by.
    pub fn to(file: &'a dyn Inode) -> Happened<'a> {
        Happened {
            file: Some(file),
            ..Happened::NOTHING
        }
    }

    /// It happened to entry `name` of the directory `dir`, such as that it
    /// came or went.
    pub fn in_directory(dir: &'a dyn Inode, name: impl Into<Cow<'a, [u8]>>) -> Happened<'a> {
        Happened {
            entry: Some(Entry::Named(dir, name.into())),
            ..Happened::NOTHING
        }
    }

    /// It happened to the file of `dentry`, which was reached through it.
    pub(crate) fn through(dentry: &'a Dentry) -> Happened<'a> {
        Happened {
            file: Some(&**dentry.inode()),
            entry: Some(Entry::Of(dentry)),
            of_directory: dentry.file_type() == FileType::Directory,
            ..Happened::NOTHING
        }
    }

    /// The watches on `file`, which the entry is of, are to hear too.
    pub fn and_to(self, file: Option<&'a dyn Inode>) -> Happened<'a> {
        Happened { file, ..self }
    }

    /// Says whether the file is a directory: it is none unless this does.
    pub fn of_directory(self, of_directory: bool) -> Happened<'a> {
        Happened {
            of_directory,
            ..self
        }
    }

    /// The entry is or was of `file`, the watches on which do not hear.
    pub fn of(self, file: &'a dyn Inode) -> Happened<'a> {
        let target = Target::Here(file);
        Happened { target, ..self }
    }

    /// [`Happened::of`] for a file that may be gone, by what
    /// [`handle_of_leaving`] gave for it.
    pub(crate) fn of_gone(self, handle: Option<Handle>) -> Happened<'a> {
        let target = Target::Gone(handle);
        Happened { target, ..self }
    }

    pub(crate) fn with_cookie(self, cookie: u32) -> Happened<'a> {
        Happened { cookie, ..self }
    }

    /// Whoever opened the file at `path` did it.
    pub(crate) fn by_use_of(self, path: &'a Path) -> Happened<'a> {
        let opened = Some(path);
        Happened { opened, ..self }
    }

    pub(crate) fn renamed_to(self, dir: &'a dyn Inode, name: &'a [u8]) -> Happened<'a> {
        let renamed_to = Some((dir, name));
        Happened { renamed_to, ..self }
    }

    /// An inode in the filesystem that it happened in.
    fn somewhere(&self) -> Option<&dyn Inode> {
        self.file.or(match &self.entry {
            Some(Entry::Named(dir, _)) => Some(*dir),
            Some(Entry::Of(dentry)) => Some(&**dentry.inode()),
            None => None,
        })
    }

    fn target_handle(&mut self) -> Option<Handle> {
        match core::mem::replace(&mut self.target, Target::Unknown) {
            Target::Unknown => self.file.map(Handle::of),
            Target::Here(file) => Some(Handle::of(file)),
            Target::Gone(handle) => handle,
        }
    }
}

/// Tells the watches of `event`, which `happened` says more of: those on the
/// directory first. Where nobody watches, it is not asked.
#[inline]
pub fn tell<'a>(event: WatchMask, happened: impl FnOnce() -> Happened<'a>) {
    if wanted(event) {
        pass_on(event, happened());
    }
}

/// The directory of an entry that something happened to.
pub(crate) struct Place {
    pub(crate) directory: Identity,
    pub(crate) name: Vec<u8>,
    /// For the groups, if there are any.
    pub(crate) handle: Option<Handle>,
    /// Whether the directory no longer has the name.
    pub(crate) unlinked: bool,
}

/// [`tell`] once somebody watches something.
#[inline(never)]
fn pass_on(event: WatchMask, mut happened: Happened<'_>) {
    let has_groups = group::is_any();
    let far = has_groups && group::heard_far(event, happened.opened, happened.somewhere());
    let file = happened.file.filter(|file| hears(*file, event));
    let to_hears = |(dir, _): (&dyn Inode, _)| hears(dir, event);
    // A group may want the name whichever of its marks hears.
    let any = has_groups && (far || file.is_some() || happened.renamed_to.is_some_and(to_hears));
    let place = match &happened.entry {
        Some(Entry::Named(dir, name)) if any || hears(*dir, event) => Some(Place {
            directory: dir.identity(),
            name: name.to_vec(),
            handle: has_groups.then(|| Handle::of(*dir)),
            unlinked: false,
        }),
        Some(Entry::Of(dentry)) => dentry.place_if_heard(event, any, has_groups),
        _ => None,
    };
    if place.is_none() && file.is_none() && !far {
        return;
    }
    let report = has_groups.then(|| Report {
        file: file.map(|file| file.identity()),
        file_handle: happened.target_handle(),
        renamed_to: happened.renamed_to.map(|(dir, name)| Place {
            directory: dir.identity(),
            name: name.to_vec(),
            handle: Some(Handle::of(dir)),
            unlinked: false,
        }),
        ..Report::new(event, &happened, place.as_ref())
    });
    let is_of_itself = event.intersects(WatchMask::IN_MOVE_SELF | WatchMask::IN_DELETE_SELF);
    let is_directory = match happened.of_directory && !is_of_itself {
        true => WatchMask::IN_ISDIR,
        false => WatchMask::empty(),
    };
    let mask = event & WatchMask::IN_ALL_EVENTS | is_directory;
    let verdicts = with(|registry, after| {
        if let Some(place) = &place {
            let telling = Telling {
                mask,
                cookie: happened.cookie,
                name: &place.name,
                unlinked: place.unlinked,
            };
            registry.tell(place.directory, &telling, after);
        }
        if let Some(file) = file {
            let telling = Telling {
                mask,
                cookie: 0,
                name: &[],
                unlinked: false,
            };
            registry.tell(file.identity(), &telling, after);
        }
        let report = report.as_ref();
        report.map_or(Vec::new(), |report| registry.judge(report, after))
    });
    if let Some(report) = &report {
        report.tell(&verdicts);
    }
}

/// The cookie of a rename.
pub(crate) fn cookie() -> u32 {
    COOKIE.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// `inode`, which no name is left of, may be out of use: ends the watches
/// on it if it is. Called whenever a dentry goes.
#[inline]
pub(crate) fn released(inode: &dyn Inode) {
    if wanted(WatchMask::IN_IGNORED) {
        end_unnamed(inode);
    }
}

#[cold]
fn end_unnamed(inode: &dyn Inode) {
    let deleted = WatchMask::IN_DELETE_SELF;
    let is_over = || inode.metadata().nlink == 0 || inode.is_removed();
    let far = group::is_any() && group::heard_far(deleted, None, Some(inode));
    if (far || hears(inode, WatchMask::IN_IGNORED)) && is_over() {
        // A file that was opened by two of its names has two dentries.
        let is_first = |tag: &Tag| !tag.is_over.swap(true, Ordering::Relaxed);
        let report = match inode.tag().is_none_or(is_first) {
            true => Report::of_deleted(inode),
            false => None,
        };
        end_deleted(inode.identity(), report.as_ref(), |_| true);
    }
}

/// A filesystem took the last name of `inode` away by itself, with no
/// lookup of it: ends the watches on it unless something still has it
/// open, whose end will.
pub fn forgotten(inode: Arc<dyn Inode>) {
    if !wanted(WatchMask::IN_IGNORED) || !hears(&*inode, WatchMask::IN_IGNORED) {
        return;
    }
    let identity = inode.identity();
    let report = Report::of_deleted(&*inode);
    end_deleted(identity, report.as_ref(), |registry| {
        let watches = registry.marks.get(&identity).map_or(0, Vec::len);
        let marks = registry.groups.get(&Object::Inode(identity));
        let marks = marks.into_iter().flatten();
        let marks = marks.filter(|mark| mark.keeps_inode()).count();
        // The caller's reference, and one for each watch and mark.
        Arc::strong_count(&inode) == 1 + watches + marks
    });
}

/// Ends all that is on `identity`, which is deleted, as `report` tells the
/// groups, if it `is_over` as the registry has it.
fn end_deleted(
    identity: Identity,
    report: Option<&Report<'_>>,
    is_over: impl FnOnce(&Registry) -> bool,
) {
    let verdicts = with(|registry, after| {
        if !is_over(registry) {
            return Vec::new();
        }
        registry.end(identity, WatchMask::IN_DELETE_SELF, |_| true, after);
        let verdicts = report.map_or(Vec::new(), |report| registry.judge(report, after));
        registry.end_marks(Object::Inode(identity), |_| true, after);
        verdicts
    });
    if let Some(report) = report {
        report.tell(&verdicts);
    }
}

/// `filesystem` is mounted nowhere any more: ends the watches on what is in
/// it.
pub(crate) fn unmounted(filesystem: &Arc<dyn FileSystem>) {
    if !wanted(WatchMask::IN_IGNORED) {
        return;
    }
    group::unmounted(filesystem);
    let address = address(filesystem);
    let inside = |mark: &Mark| mark.filesystem.as_ptr().cast::<()>() as usize == address;
    let mut last = Bound::Unbounded;
    loop {
        let is_over = with(|registry, after| {
            let rest = registry.marks.range((last, Bound::Unbounded));
            let mut is_over = true;
            let mut ending = Vec::new();
            for (&identity, marks) in rest.take(BATCH) {
                is_over = false;
                last = Bound::Excluded(identity);
                if marks.iter().any(inside) {
                    ending.push((identity, marks[0].inode.metadata().file_type));
                }
            }
            for (identity, file_type) in ending {
                let last = WatchMask::IN_UNMOUNT | kind(file_type);
                registry.end(identity, last, inside, after);
            }
            is_over
        });
        if is_over {
            return;
        }
        pause();
    }
}

fn address(filesystem: &Arc<dyn FileSystem>) -> usize {
    Arc::as_ptr(filesystem).cast::<()>() as usize
}

/// An inotify instance: the watches a program set and the events they
/// heard that it has yet to read.
pub struct Instance {
    queue: Arc<Queue>,
}

impl Instance {
    /// An instance of `user`, which calls `ready` whenever it has something
    /// new to read. `EMFILE` if the user has too many.
    pub fn new(user: u32, ready: impl Fn() + Send + Sync + 'static) -> Result<Instance> {
        let of_user = with(|registry, _| {
            let limit = LIMITS.user_instances.load(Ordering::Relaxed);
            let count = registry.user(user);
            if count.instances >= limit {
                registry.tidy(user);
                return Err(Errno::EMFILE);
            }
            count.instances += 1;
            Ok(count.memory.clone())
        })?;
        Ok(Instance {
            queue: Arc::new(Queue {
                state: Mutex::new(State::new(of_user)),
                user,
                ready: Box::new(ready),
            }),
        })
    }

    /// Watches the file at `path` for the events in `mask`, or changes what
    /// the watch already on it wants. Returns its descriptor. Fails with
    /// `ENOSPC` if the user has too many, and with `EEXIST` if
    /// `IN_MASK_CREATE` asks for a new one and there is one.
    pub fn watch(&self, path: &Path, mask: WatchMask) -> Result<i32> {
        let identity = path.inode().identity();
        let wanted = mask & KEPT;
        with(|registry, _| {
            let marks = registry.marks.entry(identity).or_default();
            let mine = |mark: &&mut Mark| Arc::ptr_eq(&mark.queue, &self.queue);
            if let Some(mark) = marks.iter_mut().find(mine) {
                if mask.contains(WatchMask::IN_MASK_CREATE) {
                    return Err(Errno::EEXIST);
                }
                let old = mark.mask;
                mark.mask = match mask.contains(WatchMask::IN_MASK_ADD) {
                    true => old | wanted,
                    false => wanted,
                };
                let (new, wd) = (mark.mask, mark.wd);
                registry.note(identity, &**path.inode());
                registry.count(new, true);
                registry.count(old, false);
                return Ok(wd);
            }
            if marks.is_empty() {
                registry.marks.remove(&identity);
            }
            let limit = LIMITS.user_watches.load(Ordering::Relaxed);
            if registry.user(self.queue.user).watches >= limit {
                return Err(Errno::ENOSPC);
            }
            let wd = {
                let mut state = self.queue.state.lock();
                state.last = state.last.checked_add(1).ok_or(Errno::ENOSPC)?;
                state.last
            };
            let filesystem = path.filesystem();
            let mark = Mark {
                queue: self.queue.clone(),
                wd,
                mask: wanted,
                inode: Held::new(path.inode().clone()),
                filesystem: Arc::downgrade(filesystem),
                dev: filesystem.dev(),
            };
            registry.insert(identity, mark);
            Ok(wd)
        })
    }

    /// Ends the watch `wd`; `EINVAL` if there is none.
    pub fn unwatch(&self, wd: i32) -> Result<()> {
        with(|registry, after| {
            let identity = self.queue.state.lock().watches.get(&wd).copied();
            let identity = identity.ok_or(Errno::EINVAL)?;
            let index = registry.index(identity, &self.queue);
            registry.marks[&identity][index].tell_end(after);
            registry.remove(identity, index, after);
            Ok(())
        })
    }

    /// Moves events into `buf` until it is full or there are no more, and
    /// returns their size; `None` when there are none, and `EINVAL` if
    /// `buf` is too small for the next.
    pub fn read(&self, buf: &mut [u8]) -> Option<Result<usize>> {
        let mut state = self.queue.state.lock();
        let mut filled = 0;
        while let Some(event) = state.events.front() {
            let len = event.len();
            let Some(record) = buf.get_mut(filled..filled + len) else {
                break;
            };
            let (head, name) = record.split_at_mut(size_of::<InotifyEvent>());
            let values = InotifyEvent {
                wd: event.wd,
                mask: event.mask.0,
                cookie: event.cookie,
                len: name.len() as u32,
            };
            head.copy_from_slice(values.as_bytes());
            name.fill(0);
            name[..event.name.len()].copy_from_slice(&event.name);
            filled += len;
            if event.mask == WatchMask::IN_Q_OVERFLOW {
                state.overflowed = false;
            }
            state.pop();
        }
        match filled {
            0 if state.events.is_empty() => None,
            0 => Some(Err(Errno::EINVAL)),
            filled => Some(Ok(filled)),
        }
    }

    /// The size of every event there is to read.
    pub fn pending(&self) -> usize {
        self.queue.state.lock().bytes
    }

    /// Writes what `/proc/<pid>/fdinfo` shows: a line for each watch, the
    /// newest first.
    pub fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let mut last = Bound::Unbounded;
        loop {
            let some: Vec<(i32, WatchMask, Dev, Arc<dyn Inode>)> = with(|registry, _| {
                let state = self.queue.state.lock();
                let rest = state.watches.range((Bound::Unbounded, last)).rev();
                rest.take(BATCH)
                    .map(|(&wd, &identity)| {
                        let index = registry.index(identity, &self.queue);
                        let mark = &registry.marks[&identity][index];
                        (wd, mark.mask, mark.dev, Arc::clone(&mark.inode))
                    })
                    .collect()
            });
            let Some(&(oldest, ..)) = some.last() else {
                return Ok(());
            };
            last = Bound::Excluded(oldest);
            for (wd, mask, dev, inode) in some {
                let ino = inode.metadata().ino;
                let dev = u64::from(dev.major) << 20 | u64::from(dev.minor);
                writeln!(
                    out,
                    "inotify wd:{wd:x} ino:{ino:x} sdev:{dev:x} mask:{:x} ignored_mask:0 ",
                    mask.0
                )?;
            }
            pause();
        }
    }
}

impl Registry {
    /// Which of the marks on `identity` is the one of `queue`, which has
    /// one there.
    fn index(&self, identity: Identity, queue: &Arc<Queue>) -> usize {
        self.marks[&identity]
            .iter()
            .position(|mark| Arc::ptr_eq(&mark.queue, queue))
            .expect("a watch has its mark")
    }

    /// That mark, with one search for whoever looks at thousands.
    fn mark(&self, identity: Identity, queue: &Arc<Queue>) -> &Mark {
        self.marks[&identity]
            .iter()
            .find(|mark| Arc::ptr_eq(&mark.queue, queue))
            .expect("a watch has its mark")
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        loop {
            let is_over = with(|registry, after| {
                for _ in 0..BATCH {
                    let first = self.queue.state.lock().watches.values().next().copied();
                    let Some(identity) = first else {
                        registry.user(self.queue.user).instances -= 1;
                        registry.tidy(self.queue.user);
                        return true;
                    };
                    let index = registry.index(identity, &self.queue);
                    registry.remove(identity, index, after);
                }
                false
            });
            if is_over {
                return;
            }
            pause();
        }
    }
}
