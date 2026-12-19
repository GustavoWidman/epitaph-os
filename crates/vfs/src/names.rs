//! The table of names: what lookups found last, so that a walk goes along a
//! path that was walked before without asking a filesystem, taking a lock or
//! counting a reference on the way, until the next mount.
//!
//! An entry says what a name below a dentry is: a file, with its dentry, or
//! nothing. The table is a fixed number of buckets, each with a few entries,
//! of which a new one pushes out the next in turn. It holds the dentries, so
//! they and their inodes stay in memory for as long as their entries do.
//!
//! A directory takes part if its inode has a [`Known`], and then tells of
//! each change to its entries with [`Known::changing`], from before the
//! change until after it. That takes out what the table has of the name,
//! below every dentry the directory has in the trees of its mounts, and a
//! lookup that began before the change ended leaves nothing in the table. So
//! what a walk finds in it was so at that time.
//!
//! An entry for a directory also says who may search it, so that a walk need
//! not look at its inode. It goes by that only while nothing has changed the
//! owner, mode or access list of a directory of the same [`GRANTS`] slot
//! since, which those changes tell with [`Known::changing_rights`].
//!
//! A walk reads an entry without its bucket's lock, word by word, and looks
//! at a count before and after that its writers leave odd meanwhile. What it
//! read may belong to a directory that is gone by the time it asks for the
//! next name: dentries and inodes are known by numbers that are never used
//! again, so it finds nothing then, and goes on the slow way.
//!
//! Lock order: a bucket's lock is the innermost, and no dentry is dropped
//! under it.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{fence, AtomicU64, Ordering};

use spin::{Mutex, Once};

use crate::dentry::Dentry;
use crate::mount::Mount;
use crate::path::Path;
use crate::{Access, AclKind, Cred, Errno, FileType, Inode, Result};

/// The entries of a bucket.
const WAYS: usize = 4;
const NAME_WORDS: usize = 10;
/// The longest name an entry has room for. Almost all are shorter, also in
/// a Nix store.
const NAME_MAX: usize = NAME_WORDS * 8;
/// One change under way, in the counts of changes: the changes that are over
/// count above it.
const UNDER_WAY: u64 = 1;
const OVER: u64 = 1 << 16;

/// An odd number whose bits are well spread, to mix others by.
const MIX: u64 = 0x9e37_79b9_7f4a_7c15;

static TABLE: Once<Box<[Bucket]>> = Once::new();
/// Counts changes of who may use a directory, each slot for those whose
/// numbers fall on it.
static GRANTS: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];
static NEXT: AtomicU64 = AtomicU64::new(1);

/// Makes the table, with room for as many names as fit `bytes`. Walks do
/// without one until then.
pub fn init(bytes: usize) {
    TABLE.call_once(|| {
        let count = (bytes / size_of::<Bucket>()).max(1);
        (0..count).map(|_| Bucket::default()).collect()
    });
}

/// Lets go of all that the table has.
pub(crate) fn forget_all() {
    for bucket in TABLE.get().into_iter().flatten() {
        let out = bucket.evict(&mut bucket.held.lock(), |_| true);
        drop(out);
    }
}

/// Lets go of every dentry below `top`.
pub(crate) fn forget_below(top: &Arc<Dentry>) {
    let mut left = vec![top.clone()];
    while let Some(dir) = left.pop() {
        for child in dir.children() {
            forget(&child);
            if child.file_type() == FileType::Directory {
                left.push(child);
            }
        }
    }
}

/// Takes out what the table says of `dentry`, and what a lookup that is
/// under way is about to. The caller holds the dentry, so it is not dropped
/// here.
pub(crate) fn forget(dentry: &Dentry) {
    let Some((parent, name)) = dentry.place() else {
        return;
    };
    let known = Spot::of(&parent).zip(Name::new(&name));
    if let Some((table, (dir, name))) = TABLE.get().zip(known) {
        let bucket = name.bucket(table, dir.inode);
        let mut held = bucket.held.lock();
        bucket.changes.fetch_add(OVER, Ordering::AcqRel);
        bucket.evict(&mut held, |entry| {
            entry.dir == dir.dentry && entry.is_called(&name)
        });
    }
}

/// A number for a directory that no other ever has.
pub(crate) fn number() -> u64 {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A directory, as the table knows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Spot {
    dentry: u64,
    inode: u64,
}

impl Spot {
    /// `None` if the table has nothing of the directory.
    #[inline]
    fn of(dentry: &Dentry) -> Option<Spot> {
        Some(Spot {
            dentry: dentry.number(),
            inode: dentry.inode().known()?.id,
        })
    }
}

/// What the table knows the inode of a directory by. It has one if every
/// change to its entries, owner, mode and access list is told here.
pub struct Known {
    id: u64,
    /// Who may search the directory, as [`Search::word`] says it, when its
    /// slot of [`GRANTS`] said `seen`.
    search: AtomicU64,
    seen: AtomicU64,
}

/// What [`Known::seen`] is until [`Known::search`] says something. No slot
/// ever says as much.
const NOTHING: u64 = u64::MAX;
/// What it is while somebody writes [`Known::search`].
const WRITTEN: u64 = NOTHING - 1;

impl Default for Known {
    fn default() -> Known {
        Known {
            id: number(),
            search: AtomicU64::new(0),
            seen: AtomicU64::new(NOTHING),
        }
    }
}

impl Known {
    /// The entry `name` is about to be made, removed or put in place of
    /// another, and has been once the result is dropped. The caller drops it
    /// after its locks: a dentry may go with it, and with that a file.
    #[must_use]
    pub fn changing(&self, name: &[u8]) -> Changing {
        let Some((table, name)) = TABLE.get().zip(Name::new(name)) else {
            return Changing::default();
        };
        let bucket = name.bucket(table, self.id);
        let mut held = bucket.held.lock();
        bucket.changes.fetch_add(UNDER_WAY, Ordering::AcqRel);
        // The same name in another directory seldom falls on the bucket.
        let evicted = bucket.evict(&mut held, |entry| entry.is_called(&name));
        Changing {
            bucket: Some(bucket),
            _evicted: evicted,
        }
    }

    /// The owner, mode or access list of the directory is about to change,
    /// and has once the result is dropped.
    #[must_use]
    pub fn changing_rights(&self) -> ChangingRights {
        let slot = self.grants();
        slot.fetch_add(UNDER_WAY, Ordering::AcqRel);
        // What changes next is not seen before the count.
        fence(Ordering::SeqCst);
        ChangingRights(slot)
    }

    fn grants(&self) -> &'static AtomicU64 {
        grants(self.id)
    }

    /// Who may search the directory, if that was looked up when its slot of
    /// [`GRANTS`] said `now`.
    #[inline]
    fn seen_at(&self, now: u64) -> Option<Search> {
        let seen = self.seen.load(Ordering::Acquire);
        let search = self.search.load(Ordering::Acquire);
        let same = seen == now && self.seen.load(Ordering::Relaxed) == seen;
        same.then(|| Search::from_word(search))
    }

    /// Who may search the directory, whose inode is `inode`, and what its
    /// slot of [`GRANTS`] said when that was so.
    #[inline]
    fn search(&self, inode: &dyn Inode) -> (Search, u64) {
        let now = self.grants().load(Ordering::Acquire);
        if let Some(search) = self.seen_at(now) {
            return (search, now);
        }
        // Who looked while it changes, and saw how it is now, is not told
        // how it was before.
        if under_way(now) {
            return (Search::default(), now);
        }
        let search = Search::of(inode);
        let seen = &self.seen;
        let (acquire, relaxed) = (Ordering::Acquire, Ordering::Relaxed);
        let before = seen.load(relaxed);
        if before != WRITTEN
            && seen
                .compare_exchange(before, WRITTEN, acquire, relaxed)
                .is_ok()
        {
            fence(Ordering::Release);
            self.search.store(search.word(), relaxed);
            seen.store(now, Ordering::Release);
        }
        (search, now)
    }
}

/// Whether the directory plainly lets `cred` search it. `owners` says that
/// the mount shows other owners than the files have.
#[inline]
pub(crate) fn may_search(inode: &dyn Inode, cred: &Cred, owners: bool) -> bool {
    inode
        .known()
        .is_some_and(|known| known.search(inode).0.lets(cred, owners))
}

/// [`may_search`] as far as it is known without a look at the inode, which
/// may have to wait.
#[inline]
pub(crate) fn is_known_to_let(inode: &dyn Inode, cred: &Cred, owners: bool) -> bool {
    inode.known().is_some_and(|known| {
        let search = known.seen_at(known.grants().load(Ordering::Acquire));
        search.is_some_and(|search| search.lets(cred, owners))
    })
}

fn grants(id: u64) -> &'static AtomicU64 {
    &GRANTS[id as usize % GRANTS.len()]
}

/// A change to an entry that is under way.
#[derive(Default)]
pub struct Changing {
    bucket: Option<&'static Bucket>,
    _evicted: [Option<Arc<Dentry>>; WAYS],
}

impl Drop for Changing {
    fn drop(&mut self) {
        if let Some(bucket) = self.bucket {
            bucket
                .changes
                .fetch_add(OVER - UNDER_WAY, Ordering::Release);
        }
    }
}

/// A change to who may use a directory that is under way.
pub struct ChangingRights(&'static AtomicU64);

impl Drop for ChangingRights {
    fn drop(&mut self) {
        self.0.fetch_add(OVER - UNDER_WAY, Ordering::Release);
    }
}

const fn under_way(changes: u64) -> bool {
    !changes.is_multiple_of(OVER)
}

/// What an entry says its name is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// No file.
    Missing,
    Directory,
    /// A directory or file that something is mounted on.
    Covered,
    Symlink,
    Other,
}

impl Kind {
    const ALL: [Kind; 5] = [
        Kind::Missing,
        Kind::Directory,
        Kind::Covered,
        Kind::Symlink,
        Kind::Other,
    ];

    fn of(dentry: &Dentry) -> Kind {
        match dentry.file_type() {
            _ if dentry.may_be_mountpoint() => Kind::Covered,
            FileType::Directory => Kind::Directory,
            FileType::Symlink => Kind::Symlink,
            _ => Kind::Other,
        }
    }
}

/// Who may search a directory, as far as an entry says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Search {
    everyone: bool,
    /// The owner may, which is `owner`.
    owner_may: bool,
    owner: u32,
}

impl Search {
    fn of(inode: &dyn Inode) -> Search {
        if inode.lends(Access::EXEC).is_err() {
            return Search::default();
        }
        let meta = inode.metadata();
        let listed = || meta.may_have_acl && !matches!(inode.acl(AclKind::Access), Ok(None));
        Search {
            everyone: meta.perm & 0o111 == 0o111 && !listed(),
            owner_may: meta.perm & 0o100 != 0,
            owner: meta.uid,
        }
    }

    /// All of it in one word, without the lower half of it but for the
    /// highest two bits there.
    fn word(self) -> u64 {
        u64::from(self.owner) << 32
            | u64::from(self.everyone) << 31
            | u64::from(self.owner_may) << 30
    }

    fn from_word(word: u64) -> Search {
        Search {
            everyone: word >> 31 & 1 != 0,
            owner_may: word >> 30 & 1 != 0,
            owner: (word >> 32) as u32,
        }
    }

    /// Whether it plainly lets `cred`. With `owners` the mount shows others
    /// than the files have.
    fn lets(self, cred: &Cred, owners: bool) -> bool {
        self.everyone || self.owner_may && !owners && self.owner == cred.fsuid
    }
}

/// What an entry says of its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct About {
    kind: Kind,
    search: Search,
    /// What the slot of [`GRANTS`] said when `search` was so.
    grants: u64,
    /// The directory that it is, if it is one.
    below: Spot,
}

impl About {
    /// Whether the directory plainly lets `cred` search it.
    fn lets_search(&self, cred: &Cred, owners: bool) -> bool {
        self.search.lets(cred, owners) && self.is_current()
    }

    /// Whether what it says of who may search the directory holds.
    fn is_current(&self) -> bool {
        grants(self.below.inode).load(Ordering::Acquire) == self.grants
    }
}

/// One entry, as its words say it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    /// The number of the dentry the name is below.
    dir: u64,
    len: u8,
    about: About,
    name: [u64; NAME_WORDS],
}

impl Entry {
    const WORDS: usize = 5 + NAME_WORDS;

    fn words(&self) -> [u64; Entry::WORDS] {
        let mut words = [0; Entry::WORDS];
        let about = &self.about;
        words[0] = self.dir;
        words[1] = about.search.word() | (about.kind as u64) << 8 | u64::from(self.len);
        words[2] = about.grants;
        words[3] = about.below.dentry;
        words[4] = about.below.inode;
        words[5..].copy_from_slice(&self.name);
        words
    }

    fn from_words(words: &[u64; Entry::WORDS]) -> Entry {
        let [dir, about @ .., _, _, _, _, _, _, _, _, _, _] = *words;
        Entry {
            dir,
            len: about[0] as u8,
            about: Entry::about(about),
            name: words[5..].try_into().expect("the rest is the name"),
        }
    }

    /// What the words after the first say of the name.
    #[inline]
    fn about(words: [u64; 4]) -> About {
        About {
            kind: Kind::ALL[(words[0] >> 8) as usize % 8 % Kind::ALL.len()],
            search: Search::from_word(words[0]),
            grants: words[1],
            below: Spot {
                dentry: words[2],
                inode: words[3],
            },
        }
    }

    /// Whether it is for `name`, in whichever directory.
    fn is_called(&self, name: &Name) -> bool {
        usize::from(self.len) == name.len && self.name == name.words()
    }
}

/// The first eight of `bytes` as a number, the first one lowest, with zeros
/// for those that are missing.
#[inline(always)]
fn word(bytes: &[u8]) -> u64 {
    let half = |bytes: &[u8; 4]| u64::from(u32::from_le_bytes(*bytes));
    if let Some(whole) = bytes.first_chunk() {
        u64::from_le_bytes(*whole)
    } else if let Some((low, high)) = bytes.first_chunk().zip(bytes.last_chunk()) {
        half(low) | half(high) << (8 * (bytes.len() - 4))
    } else {
        let bytes = bytes.iter().rev();
        bytes.fold(0, |word, &byte| word << 8 | u64::from(byte))
    }
}

/// The highest bit of the first byte of `word` that is a slash, and maybe
/// of bytes after it, or 0 without one.
#[inline(always)]
fn slashes(word: u64) -> u64 {
    const ONES: u64 = u64::MAX / 0xff;
    // Slashes become zeros, and the first byte that is zero is the first to
    // borrow from the bit above it.
    let others = word ^ (ONES * u64::from(b'/'));
    others.wrapping_sub(ONES) & !others & (ONES << 7)
}

/// The first `len` bytes of `word`, with zeros for the others.
#[inline(always)]
fn first(word: u64, len: usize) -> u64 {
    match len {
        0..8 => word & ((1 << (8 * len)) - 1),
        _ => word,
    }
}

/// A name, as the table looks for it.
#[derive(Clone, Copy)]
struct Name<'a> {
    /// The path it starts, or the name itself.
    path: &'a [u8],
    len: usize,
    hash: u64,
}

impl<'a> Name<'a> {
    /// `None` if no entry has room for it.
    fn new(name: &[u8]) -> Option<Name<'_>> {
        Some(Name::read(name)).filter(|name| name.len <= NAME_MAX)
    }

    /// The name that `path` starts with, which ends at a slash or with the
    /// path.
    #[inline(always)]
    fn read(path: &'a [u8]) -> Name<'a> {
        let mix = |hash: u64, word: u64| (hash.rotate_left(23) ^ word).wrapping_mul(MIX);
        let (mut hash, mut len) = (0, 0);
        // The processor guesses that a word has no slash, and reads on
        // before it knows.
        while let Some(whole) = path[len..].first_chunk() {
            let bytes = u64::from_le_bytes(*whole);
            let slashes = slashes(bytes);
            if slashes != 0 {
                let more = slashes.trailing_zeros() as usize / 8;
                hash = mix(hash, first(bytes, more));
                len += more;
                return Name { path, len, hash };
            }
            hash = mix(hash, bytes);
            len += 8;
        }
        let bytes = word(&path[len..]);
        let more = slashes(bytes).trailing_zeros() as usize / 8;
        let more = more.min(path.len() - len);
        hash = mix(hash, first(bytes, more));
        len += more;
        Name { path, len, hash }
    }

    /// Its bytes from `8 * at` on, as [`word`] has them.
    #[inline(always)]
    fn word(&self, at: usize) -> u64 {
        match self.len.saturating_sub(8 * at) {
            0 => 0,
            left => first(word(&self.path[8 * at..]), left),
        }
    }

    fn words(&self) -> [u64; NAME_WORDS] {
        core::array::from_fn(|at| self.word(at))
    }

    /// Tells the entry from most others of its bucket: never 0, which is
    /// the tag of no entry.
    #[inline]
    fn tag(&self) -> u16 {
        (self.hash >> 48) as u16 | 1
    }

    /// Where the table has it, if it is in the directory whose inode has the
    /// number `dir`. A walk learns that late, so the hash of the name does
    /// not wait for it.
    #[inline(always)]
    fn bucket<'t>(&self, table: &'t [Bucket], dir: u64) -> &'t Bucket {
        let hash = (self.hash ^ (self.hash >> 32) ^ dir).wrapping_mul(MIX);
        let at = ((hash >> 32) * table.len() as u64) >> 32;
        &table[at as usize]
    }
}

/// An entry that walks read while it may be written.
struct Way {
    /// Odd while the words change.
    count: AtomicU64,
    words: [AtomicU64; Entry::WORDS],
}

impl Default for Way {
    fn default() -> Way {
        Way {
            count: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; Entry::WORDS],
        }
    }
}

impl Way {
    /// Writes `entry`, or that there is none. The caller has the bucket's
    /// lock.
    fn write(&self, entry: Option<&Entry>) {
        let count = self.count.load(Ordering::Relaxed);
        self.count.store(count + 1, Ordering::Relaxed);
        fence(Ordering::Release);
        match entry {
            Some(entry) => {
                for (word, value) in self.words.iter().zip(entry.words()) {
                    word.store(value, Ordering::Relaxed);
                }
            }
            // No dentry has that number.
            None => self.words[0].store(0, Ordering::Relaxed),
        }
        self.count.store(count + 2, Ordering::Release);
    }

    /// What the entry for `name` below the dentry `dir` says, if that is
    /// what is here, and the count it had.
    #[inline(always)]
    fn read(&self, dir: u64, name: &Name) -> Option<(About, u64)> {
        let count = self.count.load(Ordering::Acquire);
        // Each comes before the second look at the count.
        let word = |at: usize| self.words[at].load(Ordering::Acquire);
        if !count.is_multiple_of(2) || word(0) != dir || word(1) as u8 as usize != name.len {
            return None;
        }
        for at in 0..name.len.div_ceil(8) {
            if word(5 + at) != name.word(at) {
                return None;
            }
        }
        let about = [word(1), word(2), word(3), word(4)];
        (self.count.load(Ordering::Relaxed) == count).then(|| (Entry::about(about), count))
    }

    /// The entry here, if there is one. The caller has the bucket's lock.
    fn entry(&self) -> Option<Entry> {
        let words = core::array::from_fn(|at| self.words[at].load(Ordering::Relaxed));
        (words[0] != 0).then(|| Entry::from_words(&words))
    }
}

#[derive(Default)]
#[repr(align(64))]
struct Bucket {
    /// The [`Name::tag`] of each way, 16 bits each.
    tags: AtomicU64,
    /// Counts changes of names that fall on the bucket.
    changes: AtomicU64,
    held: Mutex<Held>,
    ways: [Way; WAYS],
}

#[derive(Default)]
struct Held {
    /// What each way is the entry of, `None` also for a name of no file.
    dentries: [Option<Arc<Dentry>>; WAYS],
    /// The way that a new entry goes to.
    next: u8,
}

impl Bucket {
    fn set_tag(&self, way: usize, tag: u16) {
        let tags = self.tags.load(Ordering::Relaxed);
        let others = tags & !(0xffff << (way * 16));
        let tags = others | u64::from(tag) << (way * 16);
        self.tags.store(tags, Ordering::Release);
    }

    /// Takes out the entries that are `wanted` out, and returns their
    /// dentries, to be dropped without the lock.
    fn evict(
        &self,
        held: &mut Held,
        wanted: impl Fn(&Entry) -> bool,
    ) -> [Option<Arc<Dentry>>; WAYS] {
        core::array::from_fn(|at| {
            let way = &self.ways[at];
            if !way.entry().is_some_and(|entry| wanted(&entry)) {
                return None;
            }
            way.write(None);
            self.set_tag(at, 0);
            held.dentries[at].take()
        })
    }
}

/// The entry that a walk has come to.
struct Place {
    bucket: &'static Bucket,
    way: usize,
    count: u64,
}

impl Place {
    fn current(&self) -> bool {
        self.bucket.ways[self.way].count.load(Ordering::Acquire) == self.count
    }

    /// The dentry of the entry, unless the entry has changed since.
    fn dentry(&self) -> Option<Arc<Dentry>> {
        let held = self.bucket.held.lock();
        if !self.current() {
            return None;
        }
        held.dentries[self.way].clone()
    }
}

/// What the table says of `name` in `dir`. It is in the middle of every
/// walk, and plain loops come out of the compiler in half the instructions.
#[inline(always)]
fn find(table: &'static [Bucket], dir: Spot, name: &Name) -> Option<(About, Place)> {
    let bucket = name.bucket(table, dir.inode);
    let tags = bucket.tags.load(Ordering::Acquire);
    for way in 0..WAYS {
        if (tags >> (way * 16)) as u16 != name.tag() {
            continue;
        }
        if let Some((about, count)) = bucket.ways[way].read(dir.dentry, name) {
            return Some((about, Place { bucket, way, count }));
        }
    }
    None
}

/// The dentry of entry `name` of `dir`, as the table has it or as `look`
/// finds it.
pub(crate) fn lookup(
    dir: &Arc<Dentry>,
    name: &[u8],
    look: impl FnOnce() -> Result<Arc<Dentry>>,
) -> Result<Arc<Dentry>> {
    let known = Spot::of(dir).zip(Name::new(name));
    let Some((table, (dir, name))) = TABLE.get().zip(known) else {
        return look();
    };
    let bucket = name.bucket(table, dir.inode);
    let before = bucket.changes.load(Ordering::Acquire);
    let there = find(table, dir, &name).and_then(|(about, place)| {
        let found = match about.kind {
            Kind::Missing => Err(Errno::ENOENT),
            _ => Ok(place.dentry()?),
        };
        Some((found, about.kind == Kind::Directory && !about.is_current()))
    });
    let (found, is_old) = there.unwrap_or_else(|| (look(), true));
    if is_old && matches!(found, Ok(_) | Err(Errno::ENOENT)) && !under_way(before) {
        note(bucket, before, dir, &name, found.as_ref().ok());
    }
    found
}

/// Puts into the table that the name is `found`, unless something has
/// changed in the bucket since `before`.
fn note(bucket: &Bucket, before: u64, dir: Spot, name: &Name, found: Option<&Arc<Dentry>>) {
    let below = found.and_then(|dentry| Spot::of(dentry));
    let (search, grants) = found
        .and_then(|dentry| Some(dentry.inode().known()?.search(&**dentry.inode())))
        .unwrap_or_default();
    let entry = Entry {
        dir: dir.dentry,
        len: name.len as u8,
        about: About {
            kind: found.map_or(Kind::Missing, |dentry| Kind::of(dentry)),
            search,
            grants,
            below: below.unwrap_or_default(),
        },
        name: name.words(),
    };
    let out = {
        let mut held = bucket.held.lock();
        if bucket.changes.load(Ordering::Acquire) != before {
            return;
        }
        let free = (0..WAYS).find(|&way| bucket.ways[way].entry().is_none());
        let same = (0..WAYS).find(|&way| {
            let there = bucket.ways[way].entry();
            there.is_some_and(|there| there.dir == entry.dir && there.is_called(name))
        });
        let way = same.or(free).unwrap_or_else(|| {
            held.next = (held.next + 1) % WAYS as u8;
            usize::from(held.next)
        });
        bucket.ways[way].write(Some(&entry));
        bucket.set_tag(way, name.tag());
        core::mem::replace(&mut held.dentries[way], found.cloned())
    };
    drop(out);
}

/// What is left of a path.
#[derive(Clone, Copy)]
pub(crate) struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    #[inline]
    pub(crate) fn new(path: &'a [u8]) -> Rest<'a> {
        let slashes = path.iter().take_while(|&&byte| byte == b'/').count();
        Rest(&path[slashes..])
    }

    /// Whether no name is left.
    #[inline]
    pub(crate) fn is_empty(self) -> bool {
        self.0.is_empty()
    }

    /// The bytes left, names and slashes.
    #[inline]
    pub(crate) fn len(self) -> usize {
        self.0.len()
    }

    /// The next name, and what comes after it.
    pub(crate) fn split(self) -> Option<(&'a [u8], Rest<'a>)> {
        let end = self.0.iter().position(|&byte| byte == b'/');
        let (name, after) = self.0.split_at(end.unwrap_or(self.0.len()));
        (!name.is_empty()).then(|| (name, Rest::new(after)))
    }
}

/// What the walk wants at the last component.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Goal {
    Parent,
    Follow,
    NoFollow,
}

/// Where the table of names took a walk.
pub(crate) enum Reached {
    Here,
    Child(Arc<Dentry>),
    /// The walk still has to check the crossing and any mounts on top.
    Mounted(Arc<Mount>),
}

/// Goes from `dir`, which `cred` may search, along `rest` for as long as the
/// table knows the way. Returns where it got and what is left, or `ENOENT`.
///
/// It stops at a mount and before a symlink to follow, `..`, or a directory
/// that `cred` may not plainly search. [`Goal::Parent`] leaves the last name.
/// `owners` says that the mount shows other owners than the files have.
pub(crate) fn run<'a>(
    dir: &Path,
    mut rest: Rest<'a>,
    cred: &Cred,
    owners: bool,
    goal: Goal,
) -> Result<(Reached, Rest<'a>)> {
    let Some((table, mut at)) = TABLE.get().zip(Spot::of(&dir.dentry)) else {
        return Ok((Reached::Here, rest));
    };
    let start = rest;
    let mut place: Option<Place> = None;
    while !rest.is_empty() {
        let name = Name::read(rest.0);
        let (bytes, after) = rest.0.split_at(name.len);
        let (slash, after) = (!after.is_empty(), Rest::new(after));
        if goal == Goal::Parent && after.is_empty() || bytes == b".." || name.len > NAME_MAX {
            break;
        }
        if bytes == b"." {
            rest = after;
            continue;
        }
        let Some((about, there)) = find(table, at, &name) else {
            break;
        };
        match about.kind {
            Kind::Missing => return Err(Errno::ENOENT),
            Kind::Directory if after.is_empty() || about.lets_search(cred, owners) => {
                at = about.below;
            }
            Kind::Covered => {
                // Take the mount from this tree, never from the table.
                // Without one here, look again by name as usual.
                if let Some(mount) = dir
                    .mount
                    .on_directory(about.below.dentry, || there.current())
                {
                    return Ok((Reached::Mounted(mount), after));
                }
                break;
            }
            Kind::Symlink if !slash && goal == Goal::NoFollow => {}
            Kind::Other if !slash => {}
            _ => break,
        }
        place = Some(there);
        rest = after;
    }
    let Some(place) = place else {
        return Ok((Reached::Here, rest));
    };
    Ok(match place.dentry() {
        Some(dentry) => (Reached::Child(dentry), rest),
        None => (Reached::Here, start),
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec::Vec;
    use core::sync::atomic::AtomicBool;

    use abi::Timespec;

    use super::*;
    use crate::{tmpfs::Tmpfs, Dev, FileSystem, Host, SetAttr};

    struct Still;

    impl Host for Still {
        fn now(&self) -> Timespec {
            Timespec::default()
        }
    }

    fn directory(perm: u32) -> Arc<dyn Inode> {
        Tmpfs::new(Dev::new(0, 1), Arc::new(Still), perm).root()
    }

    fn entry(dir: u64, name: &Name, kind: Kind) -> Entry {
        Entry {
            dir,
            len: name.len as u8,
            about: About {
                kind,
                search: Search {
                    everyone: true,
                    owner_may: false,
                    owner: 0xdead_beef,
                },
                grants: 3 * OVER,
                below: Spot {
                    dentry: 99,
                    inode: 98,
                },
            },
            name: name.words(),
        }
    }

    #[test]
    fn an_entry_is_what_its_words_say() {
        let name = Name::new(b"a name of some length").unwrap();
        for kind in Kind::ALL {
            let entry = entry(7, &name, kind);
            assert_eq!(Entry::from_words(&entry.words()), entry);
        }
    }

    #[test]
    fn a_name_is_read_up_to_its_end() {
        let long = [b'x'; NAME_MAX + 1];
        let wanted = |name: &[u8]| {
            let mut bytes = [0; NAME_MAX];
            bytes[..name.len()].copy_from_slice(name);
            let words = bytes.chunks(8).map(|word| word.try_into().unwrap());
            words.map(u64::from_le_bytes).collect::<Vec<_>>()
        };
        for len in 1..=NAME_MAX {
            let alone = Name::new(&long[..len]).unwrap();
            assert_eq!(
                (alone.len, &alone.words()[..]),
                (len, &*wanted(&long[..len]))
            );
            for after in ["/", "/a", "//", "/a name of some length/b"] {
                let path = [&long[..len], after.as_bytes()].concat();
                let read = Name::read(&path);
                assert_eq!((read.len, read.hash), (len, alone.hash));
                assert_eq!(read.words(), alone.words());
            }
        }
        assert!(Name::new(&long).is_none());
        let path = [&long, &b"/a"[..]].concat();
        assert_eq!(Name::read(&path).len, long.len());
    }

    #[test]
    fn names_that_differ_have_other_hashes() {
        let names: [&[u8]; 6] = [
            b"a",
            b"b",
            b"12345678",
            b"123456789",
            b"87654321",
            b"\x7f\xff\x80\x2e\x30",
        ];
        let names = names.map(|name| Name::new(name).unwrap());
        let mut hashes = names.map(|name| name.hash);
        hashes.sort();
        assert!(hashes.windows(2).all(|two| two[0] != two[1]));
    }

    #[test]
    fn a_way_is_read_by_its_name_alone() {
        let (name, other) = (Name::new(b"one").unwrap(), Name::new(b"two").unwrap());
        let way = Way::default();
        assert!(way.read(7, &name).is_none());
        way.write(Some(&entry(7, &name, Kind::Directory)));
        let written = entry(7, &name, Kind::Directory);
        assert_eq!(way.read(7, &name), Some((written.about, 2)));
        assert!(way.read(8, &name).is_none(), "another directory");
        assert!(way.read(7, &other).is_none(), "another name");
        way.write(None);
        assert!(way.read(7, &name).is_none());
        assert!(way.entry().is_none());
    }

    /// Over cache lines of up to 128 bytes, so that others may see a part of
    /// it change before the rest.
    #[repr(align(128))]
    #[derive(Default)]
    struct Apart {
        _before: [u64; 8],
        way: Way,
    }

    /// One thread writes entries for two names in turn, and others never
    /// read what is said of one in an entry for the other.
    #[test]
    fn an_entry_is_read_whole() {
        const ROUNDS: usize = 500_000;
        let names = b"ab".map(|last| [[b'x'; NAME_MAX - 1].as_slice(), &[last]].concat());
        let names = [&names[0], &names[1]].map(|name| Name::new(name).unwrap());
        let entries = [Kind::Directory, Kind::Other].map(|kind| {
            let of = usize::from(kind == Kind::Other);
            entry(7, &names[of], kind)
        });
        let (apart, over) = (Apart::default(), AtomicBool::new(false));
        let way = &apart.way;
        std::thread::scope(|scope| {
            for of in [0, 1] {
                let (name, entry, over) = (&names[of], &entries[of], &over);
                scope.spawn(move || {
                    while !over.load(Ordering::Relaxed) {
                        if let Some((about, _)) = way.read(7, name) {
                            assert_eq!(about, entry.about);
                        }
                    }
                });
            }
            for round in 0..ROUNDS {
                way.write(Some(&entries[round % 2]));
            }
            over.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn a_walk_gets_no_dentry_that_came_later() {
        let table: &'static [Bucket] = Vec::leak(Vec::from([Bucket::default()]));
        let [first, second] = [0o755, 0o700].map(|perm| Dentry::root(directory(perm)));
        let (dir, name) = (Spot::of(&first).unwrap(), Name::new(b"one").unwrap());
        let bucket = &table[0];
        note(bucket, 0, dir, &name, Some(&first));
        let (_, place) = find(table, dir, &name).unwrap();
        assert!(Arc::ptr_eq(&place.dentry().unwrap(), &first));
        note(bucket, 0, dir, &name, Some(&second));
        assert!(place.dentry().is_none());
        note(bucket, 1, dir, &name, Some(&first));
        let (_, place) = find(table, dir, &name).unwrap();
        let dentry = place.dentry().unwrap();
        assert!(Arc::ptr_eq(&dentry, &second), "something had changed");
    }

    #[test]
    fn who_may_search_is_told_only_when_nothing_changes() {
        let inode = directory(0o755);
        let known = inode.known().unwrap();
        let everyone = |known: &Known| known.search(&*inode).0.everyone;
        assert!(everyone(known));
        {
            let _changing = known.changing_rights();
            assert!(!everyone(known));
        }
        assert!(everyone(known));
        let attr = SetAttr {
            perm: Some(0o700),
            ..SetAttr::default()
        };
        inode.setattr(&attr).unwrap();
        assert!(!everyone(known));
        assert!(known.search(&*inode).0.owner_may);
    }

    #[test]
    fn a_path_splits_at_its_slashes() {
        let mut rest = Rest::new(b"//a/bc///d/");
        let mut names = Vec::new();
        while let Some((name, after)) = rest.split() {
            names.push((name, after.is_empty()));
            rest = after;
        }
        let wanted: [(&[u8], bool); 3] = [(b"a", false), (b"bc", false), (b"d", true)];
        assert_eq!(names, wanted);
        assert!(Rest::new(b"///").is_empty());
    }
}
