//! Groups of marks, which `fanotify` makes: what they want, and the events
//! they have yet to read.
//!
//! Where an inotify instance hears of a file and of its directory apart, a
//! group hears once of what happens. All its marks on the file, on the
//! directory, on the mount the file was reached in and on its filesystem say
//! together whether it wants that, and what they ignore is left out.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::Bound;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::{
    FanFlags, FanInfo, FanMarkFlags, FanMask, FanotifyEventMetadata, FanotifyInfoFid,
    FanotifyInfoHeader, FileHandle, Pod, WatchMask,
};
use lock::Mutex;
use spin::Once;

use super::{address, with, After, Happened, Held, Identity, Place, Registry, Share, BATCH};
use crate::{pause, Dev, Errno, FileSystem, FileType, Handle, Inode, Path, Result};

/// The limits under `/proc/sys/fs/fanotify`.
pub struct GroupLimits {
    /// How many events a group made from here on holds for its reader before
    /// it drops more.
    pub queued_events: AtomicU32,
    /// How many groups each user may have.
    pub user_groups: AtomicU32,
    /// How many marks each user may have.
    pub user_marks: AtomicU32,
}

pub static GROUP_LIMITS: GroupLimits = GroupLimits {
    queued_events: AtomicU32::new(16384),
    user_groups: AtomicU32::new(128),
    user_marks: AtomicU32::new(8192),
};

/// `FAN_OPEN_EXEC`, which inotify has no name for: a program was opened to
/// run.
pub(crate) const OPEN_EXEC: WatchMask = WatchMask(FanMask::FAN_OPEN_EXEC.0 as u32);
/// `FAN_RENAME`: an event with both names.
pub(crate) const RENAME: WatchMask = WatchMask(FanMask::FAN_RENAME.0 as u32);

const ON_DIRECTORY: u32 = FanMask::FAN_ONDIR.0 as u32;
const ON_CHILD: u32 = FanMask::FAN_EVENT_ON_CHILD.0 as u32;
const MODIFY: u32 = WatchMask::IN_MODIFY.0;

/// What happens to the entries of a directory. A mark on it wants that as
/// events of the directory, and no mark on the file does.
const OF_ENTRIES: u32 = WatchMask::IN_CREATE.0
    | WatchMask::IN_DELETE.0
    | WatchMask::IN_MOVED_FROM.0
    | WatchMask::IN_MOVED_TO.0
    | RENAME.0;

/// Every event a group may want.
const EVENTS: u32 = WatchMask::IN_ALL_EVENTS.0 | OPEN_EXEC.0 | RENAME.0;

const BY_HANDLE: FanFlags = FanFlags(
    FanFlags::FAN_REPORT_FID.0
        | FanFlags::FAN_REPORT_DIR_FID.0
        | FanFlags::FAN_REPORT_NAME.0
        | FanFlags::FAN_REPORT_TARGET_FID.0,
);

/// How many groups there are. Without any, an event gathers nothing for them.
static GROUPS: AtomicU32 = AtomicU32::new(0);

/// The events that marks on a mount or a filesystem want, with every such
/// mark in one of a few words, by what it is on.
pub(super) static WIDE: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];
/// Those of all of them.
pub(super) static ANYWHERE: AtomicU32 = AtomicU32::new(0);

/// How many inodes left memory with an evictable mark on them.
static EVICTED: AtomicU64 = AtomicU64::new(0);

/// An inode that marks were on, which cannot have held it, leaves memory.
#[cold]
pub(crate) fn evicted() {
    // Whoever sees the count finds the inode gone.
    EVICTED.fetch_add(1, Ordering::Release);
}

/// Who did something: a process, or a thread for a group that asks for
/// threads. An unread event keeps nothing of theirs but what names them.
#[derive(Clone)]
pub struct Actor {
    /// A number that no other of either has or had.
    pub serial: u64,
    /// The id in the initial namespace.
    pub id: i32,
    /// What names it in others, for the kernel to know, and the memory that
    /// takes. `None` for one that has no other name.
    pub names: Option<(Arc<dyn Any + Send + Sync>, usize)>,
}

static ACTOR: Once<fn(of_thread: bool) -> Option<Actor>> = Once::new();

/// Sets what says who the caller is; `None` for the kernel itself.
pub fn set_actor(actor: fn(of_thread: bool) -> Option<Actor>) {
    ACTOR.call_once(|| actor);
}

/// What a mark is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Object {
    Inode(Identity),
    /// A mount, by its number.
    Mount(u64),
    Filesystem(Dev),
}

impl Object {
    /// Its word in [`WIDE`], for a mount or a filesystem.
    fn slot(self) -> Option<usize> {
        let number = match self {
            Object::Inode(_) => return None,
            Object::Mount(id) => id << 1,
            Object::Filesystem(dev) => dev.encode() << 1 | 1,
        };
        Some((number.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize)
    }

    /// What marks on it want, for a mount or a filesystem.
    fn wanted(self) -> u32 {
        let word = self.slot().map(|slot| &WIDE[slot]);
        word.map_or(0, |word| word.load(Ordering::Relaxed))
    }
}

/// The words in [`WIDE`] of a mount and of its filesystem.
#[derive(Clone, Copy)]
pub(crate) struct Slots([u8; 2]);

impl Slots {
    pub(crate) fn of(mount: u64, filesystem: Dev) -> Slots {
        let objects = [Object::Mount(mount), Object::Filesystem(filesystem)];
        Slots(objects.map(|object| object.slot().unwrap_or(0) as u8))
    }

    /// What the marks on both want, and maybe some on others.
    #[inline]
    pub(super) fn wanted(self) -> u32 {
        let words = self.0.map(|slot| &WIDE[usize::from(slot) % WIDE.len()]);
        words[0].load(Ordering::Relaxed) | words[1].load(Ordering::Relaxed)
    }
}

/// What a mark keeps of what it is on.
enum Hold {
    Inode(Held),
    /// The inode may leave memory, and the mark goes with it.
    Evictable(Weak<dyn Inode>),
    Nothing,
}

/// A mark of a group, on an inode, a mount or a filesystem.
pub(super) struct GroupMark {
    group: Arc<Shared>,
    /// The events it wants, with `FAN_ONDIR` and `FAN_EVENT_ON_CHILD`.
    mask: u32,
    ignored: u32,
    /// Whether `ignored` stays once the file is written.
    survives: bool,
    /// Whether `ignored` says itself which directories and children it is
    /// for: `FAN_MARK_IGNORE`.
    is_exact: bool,
    hold: Hold,
    /// Whether it was asked for as one that lets the inode go. One that cannot
    /// holds it all the same.
    is_evictable: bool,
    fsid: [i32; 2],
    /// Whether that may be the number of another filesystem too.
    is_weak: bool,
    /// The address and the number of the filesystem.
    filesystem: usize,
    dev: Dev,
    /// Whether it counts for the user's limit.
    is_limited: bool,
    /// What it is counted to want.
    counted: u32,
}

/// How an event comes to a mark.
#[derive(Clone, Copy, PartialEq)]
enum By {
    /// It happened to what the mark is on, or to an entry of it.
    Itself,
    /// It happened to a file in the directory that the mark is on.
    Child,
    /// An entry was renamed into the directory.
    Renamed,
    Mount,
    Filesystem,
}

fn applies(mask: u32, is_dir: bool, by: By) -> bool {
    (!is_dir || mask & ON_DIRECTORY != 0) && (by != By::Child || mask & ON_CHILD != 0)
}

impl GroupMark {
    /// The events that must not pass it by.
    pub(super) fn wanted(&self) -> u32 {
        let clears = match self.ignored & EVENTS != 0 && !self.survives {
            true => MODIFY,
            false => 0,
        };
        self.mask | self.ignored | clears | WatchMask::IN_IGNORED.0
    }

    /// What it was counted to want and what it is to count for after a change.
    fn recount(&mut self) -> (u32, u32) {
        let new = self.wanted();
        (core::mem::replace(&mut self.counted, new), new)
    }

    fn ignore_mask(&self) -> u32 {
        match self.is_exact {
            true => self.ignored,
            // The older flag has events of directories ignored always, and
            // those of children if the mark wants any.
            false => self.ignored & !ON_CHILD | ON_DIRECTORY | self.mask & ON_CHILD,
        }
    }

    fn ignores(&self, is_dir: bool, by: By) -> u32 {
        let mask = self.ignore_mask();
        match self.ignored & EVENTS != 0 && applies(mask, is_dir, by) {
            true => mask & EVENTS,
            false => 0,
        }
    }

    pub(super) fn keeps_inode(&self) -> bool {
        matches!(self.hold, Hold::Inode(_))
    }

    fn inode(&self) -> Option<Arc<dyn Inode>> {
        match &self.hold {
            Hold::Inode(inode) => Some(Arc::clone(inode)),
            Hold::Evictable(inode) => inode.upgrade(),
            Hold::Nothing => None,
        }
    }

    fn is_dead(&self) -> bool {
        matches!(&self.hold, Hold::Evictable(inode) if inode.strong_count() == 0)
    }

    /// Where it is among the marks on the same object.
    fn order(&self) -> usize {
        order(&self.group)
    }
}

/// The marks on an object are in the order of this, so that those of one
/// group on several objects are found in one pass.
fn order(group: &Arc<Shared>) -> usize {
    Arc::as_ptr(group) as usize
}

/// What a group and its marks share.
pub(super) struct Shared {
    state: Mutex<State>,
    /// The user whose limits count the group and its marks.
    user: u32,
    flags: FanFlags,
    /// Tells the kernel that there is something to read.
    ready: Box<dyn Fn() + Send + Sync>,
}

impl Shared {
    fn has(&self, flags: FanFlags) -> bool {
        self.flags.intersects(flags)
    }

    /// Takes `event` in and wakes the reader if that is news to it.
    fn hear(&self, event: Event) {
        let is_new = self.state.lock().push(event, self.flags);
        if is_new {
            (self.ready)();
        }
    }
}

struct State {
    events: VecDeque<Event>,
    /// The number of the first of them. Each is numbered in turn.
    first: u64,
    /// The newest event of each hash, which one like it is merged with.
    recent: BTreeMap<u64, u64>,
    /// What the events take in a reader's buffer.
    bytes: usize,
    share: Share,
    limit: usize,
    /// Whether the event that says some were left out is there.
    overflowed: bool,
    marks: BTreeSet<Object>,
    evictable: Evictable,
}

/// When a group next looks for marks whose inodes left memory. It does so
/// once it has made as many that may as it had marks after the last time, so
/// that at most about half of its marks are of no use, and each mark that is
/// made pays for a look at a few.
#[derive(Default)]
struct Evictable {
    made: usize,
    /// How many marks there were after the last time.
    left: usize,
    /// What [`EVICTED`] was then.
    evicted: u64,
}

impl Evictable {
    fn is_due(&self) -> bool {
        self.made >= self.left.max(BATCH)
    }
}

/// An event as its reader gets it.
pub struct Event {
    mask: u32,
    /// Who did it.
    pub actor: Option<Actor>,
    what: What,
}

enum What {
    Overflow,
    /// The group gets a descriptor of the file.
    File(Path),
    Handles {
        fsid: [i32; 2],
        directory: Option<Named>,
        /// Where a rename took the file.
        renamed_to: Option<Named>,
        file: Option<Handle>,
    },
}

/// A directory and the name of an entry in it, if the group wants names.
#[derive(Clone, PartialEq, Hash)]
struct Named {
    directory: Handle,
    name: Option<Vec<u8>>,
}

impl Event {
    /// The file that a descriptor in the event is to be of.
    pub fn file(&self) -> Option<&Path> {
        match &self.what {
            What::File(path) => Some(path),
            _ => None,
        }
    }

    fn memory(&self) -> usize {
        let place = |place: &Option<Named>| {
            place.as_ref().map_or(0, |place| {
                place.directory.bytes.len() + place.name.as_ref().map_or(0, Vec::len)
            })
        };
        let names = self.actor.as_ref().and_then(|actor| actor.names.as_ref());
        let held = match &self.what {
            What::Handles {
                directory,
                renamed_to,
                file,
                ..
            } => {
                let file = file.as_ref().map_or(0, |file| file.bytes.len());
                place(directory) + place(renamed_to) + file
            }
            _ => 0,
        };
        // Its place among those that others may join takes about two entries.
        let index = 2 * size_of::<(u64, u64)>();
        size_of::<Event>() + index + names.map_or(0, |(_, size)| *size) + held
    }

    fn serial(&self) -> u64 {
        self.actor.as_ref().map_or(0, |actor| actor.serial)
    }

    /// One number for all events that may be merged, `None` for one that never
    /// is.
    fn hash(&self) -> Option<u64> {
        let mut hasher = Fnv(0xcbf2_9ce4_8422_2325);
        (self.serial(), self.mask & (ON_DIRECTORY | RENAME.0)).hash(&mut hasher);
        match &self.what {
            What::Overflow => return None,
            What::File(path) => {
                (path.mount_id(), Arc::as_ptr(&path.dentry) as usize).hash(&mut hasher);
            }
            What::Handles {
                fsid,
                directory,
                renamed_to,
                file,
            } => (fsid, directory, renamed_to, file).hash(&mut hasher),
        }
        Some(hasher.finish())
    }

    /// Whether both are one event but for what happened.
    fn is_like(&self, other: &Event) -> bool {
        let kind = ON_DIRECTORY | RENAME.0;
        self.serial() == other.serial()
            && self.mask & kind == other.mask & kind
            && match (&self.what, &other.what) {
                (What::File(one), What::File(other)) => {
                    one.mount_id() == other.mount_id() && Arc::ptr_eq(&one.dentry, &other.dentry)
                }
                (
                    What::Handles {
                        fsid,
                        directory,
                        renamed_to,
                        file,
                    },
                    What::Handles {
                        fsid: other_fsid,
                        directory: other_directory,
                        renamed_to: other_renamed_to,
                        file: other_file,
                    },
                ) => {
                    fsid == other_fsid
                        && directory == other_directory
                        && renamed_to == other_renamed_to
                        && file == other_file
                }
                _ => false,
            }
    }

    /// Hands `record` the type, the handle and the name of each record of a
    /// file or directory, in their order, for a group with `flags`.
    fn records<'a>(
        &'a self,
        flags: FanFlags,
        mut record: impl FnMut(FanInfo, &'a [i32; 2], &'a Handle, Option<&'a [u8]>),
    ) {
        let What::Handles {
            fsid,
            directory,
            renamed_to,
            file,
        } = &self.what
        else {
            return;
        };
        let mut is_second = false;
        if let Some(place) = directory {
            let kind = match &place.name {
                _ if self.mask & RENAME.0 != 0 => FanInfo::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME,
                Some(_) => FanInfo::FAN_EVENT_INFO_TYPE_DFID_NAME,
                None => FanInfo::FAN_EVENT_INFO_TYPE_DFID,
            };
            record(kind, fsid, &place.directory, place.name.as_deref());
            is_second = true;
        }
        if let Some(place) = renamed_to {
            let kind = FanInfo::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME;
            record(kind, fsid, &place.directory, place.name.as_deref());
            is_second = true;
        }
        let Some(file) = file else {
            return;
        };
        // One record alone is a directory's if what happened is of one.
        let is_directory = self.mask & ON_DIRECTORY != 0;
        let (kind, name) = if flags & BY_HANDLE == FanFlags::FAN_REPORT_FID || is_second {
            (FanInfo::FAN_EVENT_INFO_TYPE_FID, None)
        } else if flags.contains(FanFlags::FAN_REPORT_NAME) && is_directory {
            (FanInfo::FAN_EVENT_INFO_TYPE_DFID_NAME, Some(&b"."[..]))
        } else if self.mask & OF_ENTRIES != 0 || is_directory {
            (FanInfo::FAN_EVENT_INFO_TYPE_DFID, None)
        } else {
            (FanInfo::FAN_EVENT_INFO_TYPE_FID, None)
        };
        record(kind, fsid, file, name);
    }

    /// What it takes in the buffer of a group with `flags`, whose own record
    /// of the process is not counted.
    fn len(&self, flags: FanFlags) -> usize {
        let mut len = size_of::<FanotifyEventMetadata>();
        self.records(flags, |_, _, handle, name| {
            len += record_len(handle, name);
        });
        len
    }

    /// Writes it to `buf`, which has room for it and for `extra` bytes that the
    /// caller adds behind it, with the descriptor and the process it is to
    /// show.
    fn write(&self, flags: FanFlags, fd: i32, pid: i32, extra: usize, buf: &mut [u8]) {
        let head = FanotifyEventMetadata {
            event_len: (self.len(flags) + extra) as u32,
            vers: FanotifyEventMetadata::VERSION,
            reserved: 0,
            metadata_len: size_of::<FanotifyEventMetadata>() as u16,
            mask: u64::from(self.mask),
            fd,
            pid,
        };
        let mut at = size_of::<FanotifyEventMetadata>();
        buf[..at].copy_from_slice(head.as_bytes());
        self.records(flags, |kind, fsid, handle, name| {
            let len = record_len(handle, name);
            let info = FanotifyInfoFid {
                hdr: FanotifyInfoHeader {
                    info_type: kind.0,
                    pad: 0,
                    len: len as u16,
                },
                fsid: *fsid,
            };
            let file = FileHandle {
                handle_bytes: handle.bytes.len() as u32,
                handle_type: handle.kind,
            };
            let record = &mut buf[at..at + len];
            record.fill(0);
            let parts = [
                info.as_bytes(),
                file.as_bytes(),
                &handle.bytes,
                name.unwrap_or_default(),
            ];
            let mut place = 0;
            for part in parts {
                record[place..place + part.len()].copy_from_slice(part);
                place += part.len();
            }
            at += len;
        });
    }
}

/// The length of a record of `handle`, padded, with the name and its NUL.
fn record_len(handle: &Handle, name: Option<&[u8]>) -> usize {
    let name = name.map_or(0, |name| name.len() + 1);
    let len = size_of::<FanotifyInfoFid>() + size_of::<FileHandle>() + handle.bytes.len() + name;
    len.next_multiple_of(4)
}

struct Fnv(u64);

impl Hasher for Fnv {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl State {
    /// Reports whether there is something new to read. An event like one that
    /// is unread joins that one.
    fn push(&mut self, event: Event, flags: FanFlags) -> bool {
        let hash = event.hash();
        let number = hash.and_then(|hash| self.recent.get(&hash).copied());
        let unread = number.and_then(|number| number.checked_sub(self.first));
        let unread = unread.and_then(|at| self.events.get_mut(at as usize));
        if let Some(unread) = unread.filter(|unread| unread.is_like(&event)) {
            unread.mask |= event.mask;
            return false;
        }
        let has_room = self.events.len() < self.limit && self.share.has_room(event.memory());
        let (event, hash) = if has_room {
            (event, hash)
        } else if core::mem::replace(&mut self.overflowed, true) {
            return false;
        } else {
            let overflow = Event {
                mask: FanMask::FAN_Q_OVERFLOW.0 as u32,
                actor: None,
                what: What::Overflow,
            };
            (overflow, None)
        };
        if let Some(hash) = hash {
            self.recent
                .insert(hash, self.first + self.events.len() as u64);
        }
        self.bytes += event.len(flags);
        self.share.take(event.memory());
        self.events.push_back(event);
        true
    }

    fn pop(&mut self, flags: FanFlags) -> Option<Event> {
        let event = self.events.pop_front()?;
        let number = self.first;
        self.first += 1;
        if let Some(hash) = event.hash() {
            if self.recent.get(&hash) == Some(&number) {
                self.recent.remove(&hash);
            }
        }
        if matches!(event.what, What::Overflow) {
            self.overflowed = false;
        }
        self.bytes -= event.len(flags);
        self.share.give(event.memory());
        Some(event)
    }
}

/// What the groups are told of an event.
pub(super) struct Report<'a> {
    /// One event, or an open that is of a program too.
    pub(super) event: WatchMask,
    pub(super) is_dir: bool,
    /// The file, if marks on it are to hear.
    pub(super) file: Option<Identity>,
    pub(super) file_handle: Option<Handle>,
    /// The directory and the entry it happened to, and where a rename took it.
    pub(super) directory: Option<&'a Place>,
    pub(super) renamed_to: Option<Place>,
    /// The file as it was opened.
    pub(super) path: Option<&'a Path>,
    pub(super) dev: Option<Dev>,
    pub(super) process: Option<Actor>,
}

/// A group that is to hear of an event, as its marks say.
pub(super) struct Verdict {
    group: Arc<Shared>,
    /// What it hears.
    mask: u32,
    fsid: [i32; 2],
    /// Whether a mark on the first directory or the filesystem wants it, and
    /// one on the directory of a new name or the filesystem.
    shows_old: bool,
    shows_new: bool,
}

/// Whether an event gathers what a [`Report`] needs.
pub(super) fn is_any() -> bool {
    GROUPS.load(Ordering::Relaxed) != 0
}

/// Whether a mark on a mount or a filesystem may want `event`, which happened
/// to `inode`, or in it, as it was `opened`.
pub(super) fn heard_far(
    event: WatchMask,
    opened: Option<&Path>,
    inode: Option<&dyn Inode>,
) -> bool {
    if ANYWHERE.load(Ordering::Relaxed) & event.0 == 0 {
        return false;
    }
    let wanted = match opened {
        Some(path) => path.slots().wanted(),
        None => inode
            .and_then(Inode::filesystem)
            .map_or(0, |dev| Object::Filesystem(dev).wanted()),
    };
    wanted & event.0 != 0
}

fn caller(of_thread: bool) -> Option<Actor> {
    ACTOR.get().and_then(|actor| actor(of_thread))
}

impl<'a> Report<'a> {
    /// Without the handles.
    pub(super) fn new(
        event: WatchMask,
        happened: &Happened<'a>,
        directory: Option<&'a Place>,
    ) -> Report<'a> {
        Report {
            event,
            is_dir: happened.of_directory,
            file: None,
            file_handle: None,
            directory,
            renamed_to: None,
            path: happened.opened,
            dev: match happened.opened {
                Some(path) => Some(path.filesystem().dev()),
                None => happened.somewhere().and_then(Inode::filesystem),
            },
            process: caller(false),
        }
    }

    /// `inode` is deleted. `None` if there are no groups.
    pub(super) fn of_deleted(inode: &'a dyn Inode) -> Option<Report<'a>> {
        is_any().then(|| Report {
            file: Some(inode.identity()),
            file_handle: Some(Handle::of(inode)),
            is_dir: inode.metadata().is_dir(),
            ..Report::new(WatchMask::IN_DELETE_SELF, &Happened::to(inode), None)
        })
    }

    fn is_of_entry(&self) -> bool {
        self.event.0 & OF_ENTRIES != 0
    }

    /// The marks that may want it.
    fn objects(&self) -> [Option<(Object, By)>; 5] {
        let inode = |identity: Identity, by| Some((Object::Inode(identity), by));
        let by = match self.is_of_entry() {
            true => By::Itself,
            false => By::Child,
        };
        let mount = self
            .path
            .map(|path| (Object::Mount(path.mount_id()), By::Mount));
        [
            self.file.and_then(|file| inode(file, By::Itself)),
            self.directory.and_then(|place| inode(place.directory, by)),
            self.renamed_to
                .as_ref()
                .and_then(|place| inode(place.directory, By::Renamed)),
            mount,
            self.dev
                .map(|dev| (Object::Filesystem(dev), By::Filesystem)),
        ]
    }

    /// Hands the event to the groups of `verdicts`. No lock is held, as there
    /// may be many.
    pub(super) fn tell(&self, verdicts: &[Verdict]) {
        let mut thread = None;
        for verdict in verdicts {
            let actor = match verdict.group.has(FanFlags::FAN_REPORT_TID) {
                true => thread.get_or_insert_with(|| caller(true)),
                false => &self.process,
            };
            if let Some(what) = self.shown_to(verdict) {
                verdict.group.hear(Event {
                    mask: verdict.mask,
                    actor: actor.clone(),
                    what,
                });
            }
        }
    }

    /// What the group of `verdict` gets to see of it. `None` if it has no way
    /// to show it.
    fn shown_to(&self, verdict: &Verdict) -> Option<What> {
        let group = &verdict.group;
        let flags = group.flags & BY_HANDLE;
        if flags != FanFlags::empty() {
            return self.handles_for(verdict, flags);
        }
        let is_shown =
            |path: &&Path| matches!(path.file_type(), FileType::Regular | FileType::Directory);
        Some(What::File(self.path.filter(is_shown)?.clone()))
    }

    fn handles_for(&self, verdict: &Verdict, flags: FanFlags) -> Option<What> {
        let has = |flag| flags.contains(flag);
        let of_entry = self.is_of_entry();
        let shows_target = has(FanFlags::FAN_REPORT_TARGET_FID);
        if !has(FanFlags::FAN_REPORT_FID) && self.directory.is_none() && !self.is_dir {
            return None;
        }
        let named = |place: &Place| {
            Some(Named {
                directory: place.handle.clone()?,
                name: Some(place.name.clone()),
            })
        };
        let directory = self.directory.and_then(named);
        // What it is of for a group that gets one handle.
        let one = match of_entry && !shows_target {
            true => directory.as_ref().map(|named| named.directory.clone()),
            false => self.file_handle.clone(),
        };
        let handles = |directory, renamed_to, file| What::Handles {
            fsid: verdict.fsid,
            directory,
            renamed_to,
            file,
        };
        if !has(FanFlags::FAN_REPORT_DIR_FID) {
            return Some(handles(None, None, one));
        }
        // A directory stands for itself, whatever it is in.
        if !of_entry && self.is_dir {
            return Some(handles(None, None, self.file_handle.clone()));
        }
        let Some(mut directory) = directory else {
            return Some(handles(None, None, one));
        };
        let shows_file = match of_entry {
            true => shows_target,
            false => has(FanFlags::FAN_REPORT_FID),
        };
        let file = self.file_handle.clone().filter(|_| shows_file);
        if !has(FanFlags::FAN_REPORT_NAME) {
            directory.name = None;
            return Some(match file {
                Some(file) => handles(Some(directory), None, Some(file)),
                None => handles(None, None, Some(directory.directory)),
            });
        }
        if self.event.contains(RENAME) {
            let old = verdict.shows_old.then_some(directory);
            let new = self.renamed_to.as_ref().filter(|_| verdict.shows_new);
            return Some(handles(old, new.and_then(named), file));
        }
        Some(handles(Some(directory), None, file))
    }
}

impl Registry {
    /// The groups that are to hear what `report` is of. The marks of each are
    /// next to one another once those on all the objects are merged.
    pub(super) fn judge(&mut self, report: &Report<'_>, after: &mut After) -> Vec<Verdict> {
        let event = report.event.0;
        let objects = report.objects();
        if event & MODIFY != 0 {
            for (object, by) in objects.into_iter().flatten() {
                self.stop_ignoring(object, by, after);
            }
        }
        let mut lists = objects.map(|object| {
            let (object, by) = object?;
            Some((&self.groups.get(&object)?[..], by))
        });
        let mut verdicts = Vec::new();
        loop {
            let heads = lists
                .iter()
                .flatten()
                .filter_map(|(marks, _)| marks.first());
            let Some(first) = heads.min_by_key(|mark| mark.order()) else {
                return verdicts;
            };
            let (mut wanted, mut ignored) = (0, 0);
            let (mut shows_old, mut shows_new) = (false, false);
            for (marks, by) in lists.iter_mut().flatten() {
                let by = *by;
                let Some((mark, rest)) = marks.split_first() else {
                    continue;
                };
                if mark.order() != first.order() {
                    continue;
                }
                *marks = rest;
                ignored |= mark.ignores(report.is_dir, by);
                if applies(mark.mask, report.is_dir, by) {
                    wanted |= mark.mask;
                    if mark.mask & event != 0 {
                        shows_old |= matches!(by, By::Itself | By::Filesystem);
                        shows_new |= matches!(by, By::Renamed | By::Filesystem);
                    }
                }
            }
            let mask = event & wanted & !ignored & EVENTS;
            if mask == 0 {
                continue;
            }
            // Only a group that gets handles is told that it is a directory.
            let is_dir = report.is_dir && first.group.has(BY_HANDLE);
            verdicts.push(Verdict {
                group: first.group.clone(),
                mask: if is_dir { mask | ON_DIRECTORY } else { mask },
                fsid: first.fsid,
                shows_old,
                shows_new,
            });
        }
    }

    /// The marks on `object` ignore nothing more, as the file was written, but
    /// for those that say so.
    fn stop_ignoring(&mut self, object: Object, by: By, after: &mut After) {
        let Some(marks) = self.groups.get_mut(&object) else {
            return;
        };
        let hears =
            |mark: &GroupMark| by != By::Child || (mark.mask | mark.ignore_mask()) & ON_CHILD != 0;
        let stops = |mark: &GroupMark| mark.ignored != 0 && !mark.survives && hears(mark);
        if !marks.iter().any(stops) {
            return;
        }
        let mut marks = core::mem::take(marks);
        for mark in marks.iter_mut().filter(|mark| stops(mark)) {
            mark.ignored = 0;
            self.count_change(object, mark.recount());
        }
        let inode = marks.iter().find_map(GroupMark::inode);
        self.groups.insert(object, marks);
        self.note_mark(object, inode, after);
    }

    fn count_change(&mut self, object: Object, (old, new): (u32, u32)) {
        self.count_mark(object, new, true);
        self.count_mark(object, old, false);
    }

    fn count_mark(&mut self, object: Object, mask: u32, add: bool) {
        match object.slot() {
            None => self.count(WatchMask(mask), add),
            Some(slot) => {
                self.wide[slot].count(mask, add, &WIDE[slot]);
                self.anywhere.count(mask, add, &ANYWHERE);
                self.sum_up();
            }
        }
    }

    fn note_mark(&self, object: Object, inode: Option<Arc<dyn Inode>>, after: &mut After) {
        if let (Object::Inode(identity), Some(inode)) = (object, inode) {
            self.note(identity, &*inode);
            // This may be the last reference by now.
            after.inodes.push(inode);
        }
    }

    /// Changes the mark at `index` of those on `object`.
    fn change_mark(
        &mut self,
        object: Object,
        index: usize,
        change: impl FnOnce(&mut GroupMark),
        after: &mut After,
    ) {
        let marks = self.groups.get_mut(&object).expect("a mark is there");
        let mark = &mut marks[index];
        change(mark);
        let (counts, inode) = (mark.recount(), mark.inode());
        self.count_change(object, counts);
        self.note_mark(object, inode, after);
    }

    /// Takes the mark at `index` of those on `object` away.
    fn remove_mark(&mut self, object: Object, index: usize, after: &mut After) {
        let marks = self.groups.get_mut(&object).expect("marks to take from");
        let mark = marks.remove(index);
        self.removed_from(object, alloc::vec![mark], after);
    }

    /// Takes the marks on `object` that are `among` those to go away.
    pub(super) fn end_marks(
        &mut self,
        object: Object,
        among: impl Fn(&GroupMark) -> bool,
        after: &mut After,
    ) {
        if let Some(marks) = self.groups.get_mut(&object) {
            let gone = marks.extract_if(.., |mark| among(mark)).collect();
            self.removed_from(object, gone, after);
        }
    }

    /// `gone` were taken from the marks on `object`.
    fn removed_from(&mut self, object: Object, mut gone: Vec<GroupMark>, after: &mut After) {
        if self.groups.get(&object).is_some_and(Vec::is_empty) {
            self.groups.remove(&object);
        }
        let inode = gone.iter().find_map(GroupMark::inode);
        let is_untagged = inode.as_ref().is_some_and(|inode| inode.tag().is_none());
        for mark in &gone {
            self.count_mark(object, mark.counted, false);
            if let (Object::Inode(identity), true) = (object, is_untagged) {
                identity.slot().fetch_sub(1, Ordering::Relaxed);
            }
            let user = mark.group.user;
            if mark.is_limited {
                self.user(user).marks -= 1;
            }
            self.tidy(user);
            mark.group.state.lock().marks.remove(&object);
        }
        self.note_mark(object, inode, after);
        after.marks.append(&mut gone);
    }

    /// Where the mark of `group` is among those on `object`, or where it goes
    /// if there is none.
    fn mark_of(&self, object: Object, group: &Arc<Shared>) -> core::result::Result<usize, usize> {
        let marks = self.groups.get(&object).map_or(&[][..], |marks| marks);
        marks.binary_search_by_key(&order(group), GroupMark::order)
    }
}

/// Nothing hears of the mount with the number `id` any more, which is gone.
pub(crate) fn unmounted_at(id: u64) {
    if ANYWHERE.load(Ordering::Relaxed) == 0 {
        return;
    }
    with(|registry, after| registry.end_marks(Object::Mount(id), |_| true, after));
}

/// `filesystem` is mounted nowhere any more: ends the marks on it and on what
/// is in it.
pub(super) fn unmounted(filesystem: &Arc<dyn FileSystem>) {
    if !is_any() {
        return;
    }
    let address = address(filesystem);
    let mut last = Bound::Unbounded;
    loop {
        let is_over = with(|registry, after| {
            let rest = registry.groups.range((last, Bound::Unbounded));
            let some: Vec<Object> = rest.take(BATCH).map(|(&object, _)| object).collect();
            for &object in &some {
                registry.end_marks(object, |mark| mark.filesystem == address, after);
                last = Bound::Excluded(object);
            }
            some.is_empty()
        });
        if is_over {
            return;
        }
        pause();
    }
}

/// What [`Group::mark`] is to be on, besides the file itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extent {
    File,
    Mount,
    Filesystem,
}

/// A `fanotify` group: the marks a program set and the events they heard that
/// it has yet to read.
pub struct Group {
    shared: Arc<Shared>,
}

impl Group {
    /// A group of `user` with the flags of `fanotify_init`, which calls `ready`
    /// whenever it has something new to read. `EMFILE` if the user has too
    /// many.
    pub fn new(
        user: u32,
        flags: FanFlags,
        ready: impl Fn() + Send + Sync + 'static,
    ) -> Result<Group> {
        let of_user = with(|registry, _| {
            let limit = GROUP_LIMITS.user_groups.load(Ordering::Relaxed);
            let count = registry.user(user);
            if count.groups >= limit {
                registry.tidy(user);
                return Err(Errno::EMFILE);
            }
            count.groups += 1;
            Ok(count.memory.clone())
        })?;
        GROUPS.fetch_add(1, Ordering::Relaxed);
        // The number of events is without a limit then. The memory is not.
        let limit = match flags.contains(FanFlags::FAN_UNLIMITED_QUEUE) {
            true => usize::MAX,
            false => GROUP_LIMITS.queued_events.load(Ordering::Relaxed) as usize,
        };
        Ok(Group {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    events: VecDeque::new(),
                    first: 0,
                    recent: BTreeMap::new(),
                    bytes: 0,
                    share: Share::new(of_user),
                    limit,
                    overflowed: false,
                    marks: BTreeSet::new(),
                    evictable: Evictable::default(),
                }),
                user,
                flags,
                ready: Box::new(ready),
            }),
        })
    }

    pub fn flags(&self) -> FanFlags {
        self.shared.flags
    }

    fn object(path: &Path, extent: Extent) -> Object {
        match extent {
            Extent::File => Object::Inode(path.inode().identity()),
            Extent::Mount => Object::Mount(path.mount_id()),
            Extent::Filesystem => Object::Filesystem(path.filesystem().dev()),
        }
    }

    /// Adds `mask`, or what to ignore if `flags` says that, to the mark on the
    /// file at `path`, its mount or its filesystem, or makes one. `fsid` is the
    /// number that the group shows for the filesystem, and whether another may
    /// have that too.
    pub fn mark(
        &self,
        path: &Path,
        extent: Extent,
        mask: FanMask,
        flags: FanMarkFlags,
        fsid: Option<([i32; 2], bool)>,
    ) -> Result<()> {
        let set = || self.set_mark(path, extent, mask, flags, fsid);
        let result = match set() {
            Err(Errno::ENOSPC) if self.forget_evicted() => set(),
            result => result,
        };
        if self.shared.state.lock().evictable.is_due() {
            self.forget_evicted();
        }
        result
    }

    fn set_mark(
        &self,
        path: &Path,
        extent: Extent,
        mask: FanMask,
        flags: FanMarkFlags,
        fsid: Option<([i32; 2], bool)>,
    ) -> Result<()> {
        let object = Group::object(path, extent);
        let mask = mask.0 as u32;
        let has = |flag| flags.contains(flag);
        let is_exact = has(FanMarkFlags::FAN_MARK_IGNORE);
        let ignores = is_exact || has(FanMarkFlags::FAN_MARK_IGNORED_MASK);
        let survives = has(FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY);
        with(|registry, after| {
            let evictable = has(FanMarkFlags::FAN_MARK_EVICTABLE);
            let index = match registry.mark_of(object, &self.shared) {
                Ok(index) => index,
                Err(index) => {
                    let mark = self.make_mark(registry, path, extent, evictable, fsid)?;
                    let marks = registry.groups.entry(object).or_default();
                    marks.insert(index, mark);
                    index
                }
            };
            let mark = &registry.groups[&object][index];
            if evictable && !mark.is_evictable
                || has(FanMarkFlags::FAN_MARK_IGNORED_MASK) && mark.is_exact
                || is_exact && !survives && mark.survives
            {
                return Err(Errno::EEXIST);
            }
            let change = |mark: &mut GroupMark| {
                if !evictable && mark.is_evictable {
                    mark.hold = Hold::Inode(Held::new(path.inode().clone()));
                    mark.is_evictable = false;
                }
                if ignores {
                    mark.ignored |= mask;
                    mark.is_exact |= is_exact;
                    mark.survives |= survives;
                } else {
                    mark.mask |= mask;
                }
            };
            registry.change_mark(object, index, change, after);
            Ok(())
        })
    }

    /// A mark that wants nothing yet, counted for the user. `ENOSPC` if that
    /// has too many.
    fn make_mark(
        &self,
        registry: &mut Registry,
        path: &Path,
        extent: Extent,
        evictable: bool,
        fsid: Option<([i32; 2], bool)>,
    ) -> Result<GroupMark> {
        let object = Group::object(path, extent);
        let filesystem = address(path.filesystem());
        let (fsid, is_weak) = fsid.unwrap_or_default();
        let first = self.shared.state.lock().marks.first().copied();
        if let Some(first) = first {
            let index = registry.mark_of(first, &self.shared).expect("its mark");
            let other = &registry.groups[&first][index];
            // The events would not tell two filesystems apart.
            if other.is_weak != is_weak || is_weak && other.filesystem != filesystem {
                return Err(Errno::EXDEV);
            }
        }
        let is_limited = !self.shared.has(FanFlags::FAN_UNLIMITED_MARKS);
        let limit = GROUP_LIMITS.user_marks.load(Ordering::Relaxed);
        if is_limited && registry.user(self.shared.user).marks >= limit {
            return Err(Errno::ENOSPC);
        }
        let inode = path.inode();
        let hold = match extent {
            // Only a tag tells an inode that is gone from the next one.
            Extent::File if evictable && inode.tag().is_some() => {
                Hold::Evictable(Arc::downgrade(inode))
            }
            Extent::File => Hold::Inode(Held::new(inode.clone())),
            _ => Hold::Nothing,
        };
        if let (Object::Inode(identity), None) = (object, inode.tag()) {
            identity.slot().fetch_add(1, Ordering::Relaxed);
        }
        if is_limited {
            registry.user(self.shared.user).marks += 1;
        }
        let mut state = self.shared.state.lock();
        state.marks.insert(object);
        state.evictable.made += usize::from(matches!(hold, Hold::Evictable(_)));
        Ok(GroupMark {
            group: self.shared.clone(),
            mask: 0,
            ignored: 0,
            survives: false,
            is_exact: false,
            hold,
            is_evictable: evictable,
            fsid,
            is_weak,
            filesystem,
            dev: path.filesystem().dev(),
            is_limited,
            counted: 0,
        })
    }

    /// Takes away the marks of the group whose inodes left memory, a few at a
    /// time. Says whether it looked for some, which it does if any inode with
    /// such a mark left since the last time.
    fn forget_evicted(&self) -> bool {
        let evicted = EVICTED.load(Ordering::Acquire);
        {
            let mut state = self.shared.state.lock();
            let left = state.marks.len();
            let last = core::mem::replace(
                &mut state.evictable,
                Evictable {
                    made: 0,
                    left,
                    evicted,
                },
            );
            if last.evicted == evicted {
                return false;
            }
        }
        let mut last = Bound::Unbounded;
        loop {
            let is_over = with(|registry, after| {
                let some: Vec<Object> = {
                    let state = self.shared.state.lock();
                    let rest = state.marks.range((last, Bound::Unbounded));
                    rest.take(BATCH).copied().collect()
                };
                for &object in &some {
                    registry.end_marks(object, GroupMark::is_dead, after);
                    last = Bound::Excluded(object);
                }
                some.is_empty()
            });
            if is_over {
                break;
            }
            pause();
        }
        let mut state = self.shared.state.lock();
        state.evictable.left = state.marks.len();
        true
    }

    /// Takes `mask` out of what the mark there wants, or ignores if `flags` say
    /// that, and the mark away once nothing is left but `kept`. `ENOENT` if
    /// there is none.
    pub fn unmark(
        &self,
        path: &Path,
        extent: Extent,
        mask: FanMask,
        flags: FanMarkFlags,
        kept: FanMask,
    ) -> Result<()> {
        let object = Group::object(path, extent);
        let (mask, kept) = (mask.0 as u32, kept.0 as u32);
        let ignoring = FanMarkFlags::FAN_MARK_IGNORE | FanMarkFlags::FAN_MARK_IGNORED_MASK;
        with(|registry, after| {
            let index = registry.mark_of(object, &self.shared);
            let index = index.map_err(|_| Errno::ENOENT)?;
            let mut is_left = true;
            let change = |mark: &mut GroupMark| {
                match flags.intersects(ignoring) {
                    true => mark.ignored &= !(mask & !kept),
                    false => mark.mask &= !(mask & !kept),
                }
                is_left = (mark.mask | mark.ignored) & !kept != 0;
            };
            registry.change_mark(object, index, change, after);
            if !is_left {
                registry.remove_mark(object, index, after);
            }
            Ok(())
        })
    }

    /// Takes away every mark of the kind that `extent` says.
    pub fn flush(&self, extent: Extent) {
        self.remove_marks(|object| match object {
            Object::Inode(_) => extent == Extent::File,
            Object::Mount(_) => extent == Extent::Mount,
            Object::Filesystem(_) => extent == Extent::Filesystem,
        });
    }

    fn remove_marks(&self, among: impl Fn(&Object) -> bool) {
        loop {
            let is_over = with(|registry, after| {
                let some: Vec<Object> = {
                    let state = self.shared.state.lock();
                    let marks = state.marks.iter().filter(|object| among(object));
                    marks.copied().take(BATCH).collect()
                };
                for &object in &some {
                    let index = registry.mark_of(object, &self.shared).expect("its mark");
                    registry.remove_mark(object, index, after);
                }
                some.is_empty()
            });
            if is_over {
                return;
            }
            pause();
        }
    }

    /// Takes the next event if it fits into `room` bytes, of which `extra` are
    /// for what the caller adds to each. `None` when there is none, and
    /// `EINVAL` if it does not fit.
    pub fn next(&self, room: usize, extra: usize) -> Option<Result<Event>> {
        let flags = self.shared.flags;
        let mut state = self.shared.state.lock();
        if state.events.front()?.len(flags) + extra > room {
            return Some(Err(Errno::EINVAL));
        }
        state.pop(flags).map(Ok)
    }

    /// What `event` takes in the reader's buffer without what the caller adds.
    pub fn len_of(&self, event: &Event) -> usize {
        event.len(self.shared.flags)
    }

    /// Writes `event` to the start of `buf`, with the descriptor and the
    /// process it is to show, and returns its length without the `extra` bytes
    /// that follow.
    pub fn write(&self, event: &Event, fd: i32, pid: i32, extra: usize, buf: &mut [u8]) -> usize {
        event.write(self.shared.flags, fd, pid, extra, buf);
        event.len(self.shared.flags)
    }

    /// The size of every event there is to read, each with `extra` bytes.
    pub fn pending(&self, extra: usize) -> usize {
        let state = self.shared.state.lock();
        state.bytes + state.events.len() * extra
    }

    /// Writes what `/proc/<pid>/fdinfo` shows after the flags: a line for each
    /// mark.
    pub fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        let mut last = Bound::Unbounded;
        loop {
            type Line = (Object, Dev, [u32; 3], Option<Arc<dyn Inode>>);
            let some: Vec<Line> = with(|registry, _| {
                let state = self.shared.state.lock();
                let rest = state.marks.range((last, Bound::Unbounded));
                rest.take(BATCH)
                    .map(|&object| {
                        let index = registry.mark_of(object, &self.shared).expect("its mark");
                        let mark = &registry.groups[&object][index];
                        let shown = [mark.shown_flags(), mark.mask, mark.ignored];
                        (object, mark.dev, shown, mark.inode())
                    })
                    .collect()
            });
            let Some(&(newest, ..)) = some.last() else {
                return Ok(());
            };
            last = Bound::Excluded(newest);
            for (object, dev, [flags, mask, ignored], inode) in some {
                let dev = u64::from(dev.major) << 20 | u64::from(dev.minor);
                match (object, &inode) {
                    (Object::Inode(_), Some(inode)) => {
                        let ino = inode.metadata().ino;
                        write!(out, "fanotify ino:{ino:x} sdev:{dev:x}")?;
                    }
                    (Object::Inode(_), None) => continue,
                    (Object::Mount(id), _) => write!(out, "fanotify mnt_id:{id:x}")?,
                    (Object::Filesystem(_), _) => write!(out, "fanotify sdev:{dev:x}")?,
                }
                write!(
                    out,
                    " mflags:{flags:x} mask:{mask:x} ignored_mask:{ignored:x}"
                )?;
                if let Some(Handle { kind, bytes }) = inode.and_then(|inode| inode.handle()) {
                    let len = bytes.len();
                    write!(
                        out,
                        " fhandle-bytes:{len:x} fhandle-type:{kind:x} f_handle:"
                    )?;
                    for byte in bytes {
                        write!(out, "{byte:02x}")?;
                    }
                }
                writeln!(out)?;
            }
            pause();
        }
    }
}

impl GroupMark {
    /// The flags of `fanotify_mark` that made it what it is.
    fn shown_flags(&self) -> u32 {
        let shown = [
            (self.survives, FanMarkFlags::FAN_MARK_IGNORED_SURV_MODIFY),
            (self.is_evictable, FanMarkFlags::FAN_MARK_EVICTABLE),
            (self.is_exact, FanMarkFlags::FAN_MARK_IGNORE),
        ];
        let shown = shown.into_iter().filter(|(is_set, _)| *is_set);
        shown.fold(0, |all, (_, flag)| all | flag.0)
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.remove_marks(|_| true);
        with(|registry, _| {
            registry.user(self.shared.user).groups -= 1;
            registry.tidy(self.shared.user);
        });
        GROUPS.fetch_sub(1, Ordering::Relaxed);
        // The files of its events may go away with them, which no lock may be
        // held for.
        let events = core::mem::take(&mut self.shared.state.lock().events);
        drop(events);
    }
}
