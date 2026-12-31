//! The files of an overlay.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ops::Range,
    sync::atomic::{fence, AtomicUsize, Ordering},
};

use abi::{FallocFlags, OpenFlags};
use lock::Mutex;
use spin::RwLock;
use vfs::{
    ahead::Nearby, holder_of, same_object, Access, AccessTimes, Acl, AclKind, Arrival, Cached,
    Change, Dev, DirEntry, DirectIo, Errno, FileType, FileUsage, Inode, Known, Listing, Metadata,
    NewNode, Page, Path, Refresh, RenameMode, Result, RunSink, SetAttr, Shown, SleepyMutex, Tag,
    Told, Watcher, WriteAt, S_ISGID,
};

use crate::{
    layer::Real,
    listing::Merged,
    marks::Seen,
    open::View,
    raise::Want,
    search::{search, search_data, verify},
    shared::{self, Numbers, Shared},
};

const STATX_BLOCKS: u32 = 0x400;

/// The file of a lower layer that a file of the upper one was copied from,
/// by the number of its filesystem and its own in there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Came {
    pub fs: usize,
    pub ino: u64,
}

impl Came {
    pub fn from(real: &Real) -> Came {
        Came {
            fs: real.layer.fs,
            ino: real.metadata().ino,
        }
    }
}

/// The files of the layers that a file of the overlay stands for.
#[derive(Clone)]
pub struct Body {
    pub upper: Option<Real>,
    /// Those below, from the top one down: the directories that are merged,
    /// or, where there is data to find, the files that lead to it, with that
    /// of the data as the last one.
    pub lower: Arc<[Real]>,
    /// Whether the upper file has its data, if there is one.
    pub whole: bool,
    /// Where the data is, in the layers with nothing but data, if nobody
    /// looked there yet.
    pub lazy: Option<Vec<u8>>,
    /// Whose number the copy in the upper layer has.
    pub came: Option<Came>,
    /// The name of the upper file in the layers below, if it is another.
    pub redirect: Option<Vec<u8>>,
    /// Nothing below counts for what is in the directory.
    pub opaque: bool,
    /// The upper directory may have entries that came from below.
    pub impure: bool,
    /// Whiteouts in the directory may be regular files.
    pub marked: bool,
    /// How many names the file has in the overlay, if it is in the index.
    pub indexed: Option<u32>,
    /// The directory was removed.
    pub gone: bool,
    /// The name of a file of a lower layer is covered. The file keeps its
    /// links, which `stat` goes on to show. Each name of one with several is a
    /// file of its own here.
    pub covered: bool,
}

impl Body {
    /// Of a file that only the upper layer has.
    pub fn of_upper(upper: Real) -> Body {
        Body {
            upper: Some(upper),
            lower: Arc::new([]),
            whole: true,
            lazy: None,
            came: None,
            redirect: None,
            opaque: false,
            impure: false,
            marked: false,
            indexed: None,
            gone: false,
            covered: false,
        }
    }

    /// The file whose attributes are those of the overlay's.
    pub fn top(&self) -> &Real {
        match &self.upper {
            Some(upper) => upper,
            None => &self.lower[0],
        }
    }

    /// The file that holds the data.
    pub fn data(&self) -> Result<&Real> {
        match &self.upper {
            Some(upper) if self.whole => Ok(upper),
            _ if self.lazy.is_some() => Err(Errno::EIO),
            _ => self.lower.last().ok_or(Errno::EIO),
        }
    }

    fn track(&self, usage: &FileUsage) {
        let lower = self.upper.is_none() || !self.whole;
        usage.set_backing(
            self.data().ok().filter(|_| lower).map(|file| &file.inode),
            self.upper.as_ref().map(|file| &file.inode),
        );
    }

    /// Whether more than one layer has a say in what is in the directory.
    pub fn is_merged(&self) -> bool {
        self.upper.is_some() && !self.lower.is_empty() || self.lower.len() > 1
    }

    /// What the node is found by: the upper file, and the lower one unless
    /// its other names will not be those of the same file any more once one
    /// of them is copied up.
    pub fn keys(&self, shared: &Shared) -> [Option<usize>; 2] {
        let below = self.lower.first().filter(|lower| {
            let meta = lower.metadata();
            let splits = shared.index.is_none() && shared.upper.is_some();
            meta.is_dir() || meta.nlink == 1 || !splits
        });
        [self.upper.as_ref(), below].map(|real| real.map(Real::address))
    }
}

/// Where a file is.
#[derive(Clone)]
pub struct Place {
    pub dir: Arc<Node>,
    pub name: Box<[u8]>,
}

/// What a directory remembers of one of its names.
enum Entry {
    Held(Arc<Node>),
    /// The file, for as long as somebody else holds it: a file that is in
    /// use has one node.
    Loose(Weak<Node>),
    Absent,
}

/// The names a directory remembers.
#[derive(Default)]
struct Names {
    /// Counts the changes of the directory: what was looked up before one is
    /// not remembered after it.
    version: u64,
    entries: BTreeMap<Box<[u8]>, Entry>,
}

/// A file of an overlay.
pub struct Node {
    me: Weak<Node>,
    pub shared: Arc<Shared>,
    pub file_type: FileType,
    /// The number the overlay gives it where that of its layer does not do.
    made: u64,
    /// Held while the file is copied up.
    pub raising: SleepyMutex<()>,
    body: RwLock<Arc<Body>>,
    place: Mutex<Option<Place>>,
    names: Mutex<Names>,
    known: Known,
    tag: Tag,
    pub listing: Mutex<Option<Arc<Merged>>>,
    usage: FileUsage,
    /// See [`Inode::leaving`].
    leaving: AtomicUsize,
}

/// A node whose upper file is losing a name, and knows of the references that
/// the node has to it.
pub struct Leaving<'a> {
    node: &'a Arc<Node>,
    body: Arc<Body>,
    references: usize,
}

impl Leaving<'_> {
    fn count(&self) -> Option<&AtomicUsize> {
        self.body.upper.as_ref()?.inode.leaving()
    }
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        if let Some(count) = self.count() {
            count.fetch_sub(self.references, Ordering::AcqRel);
        }
        // It has another name, or the change failed.
        if self.body.top().metadata().nlink != 0 {
            self.node.shared.find_again(self.node);
        }
    }
}

impl Node {
    pub fn new(shared: &Arc<Shared>, body: Body) -> Arc<Node> {
        let number = shared.next_number.fetch_add(1, Ordering::Relaxed);
        Node::numbered(shared, body, number)
    }

    /// The node that the overlay gave the number `made`.
    pub fn numbered(shared: &Arc<Shared>, body: Body, made: u64) -> Arc<Node> {
        let file_type = body.top().metadata().file_type;
        let usage = FileUsage::default();
        if file_type == FileType::Regular {
            body.track(&usage);
        }
        Arc::new_cyclic(|me| Node {
            me: me.clone(),
            shared: shared.clone(),
            file_type,
            made,
            raising: SleepyMutex::new(()),
            body: RwLock::new(Arc::new(body)),
            place: Mutex::new(None),
            names: Mutex::new(Names::default()),
            known: Known::default(),
            tag: Tag::default(),
            listing: Mutex::new(None),
            usage,
            leaving: AtomicUsize::new(0),
        })
    }

    /// The node itself, which whoever calls one of its methods holds.
    pub fn this(&self) -> Result<Arc<Node>> {
        self.me.upgrade().ok_or(Errno::ESTALE)
    }

    pub fn body(&self) -> Arc<Body> {
        self.body.read().clone()
    }

    /// Changes what the node stands for.
    pub fn update(&self, change: impl FnOnce(&mut Body)) {
        let mut new = Body::clone(&self.body());
        change(&mut new);
        let new = Arc::new(new);
        let mut body = self.body.write();
        if self.file_type == FileType::Regular {
            new.track(&self.usage);
        }
        let old = core::mem::replace(&mut *body, new);
        drop(body);
        drop(old);
    }

    /// Attach the counts and lease hooks before the first link makes
    /// the copy visible to direct opens. On failure keep only the lower.
    pub fn publish(&self, copy: &Real, install: impl FnOnce() -> Result<()>) -> Result<()> {
        let body = self.body();
        self.usage
            .set_backing(Some(&body.data()?.inode), Some(&copy.inode));
        install().inspect_err(|_| body.track(&self.usage))
    }

    /// Whether `other`, found by one of the files of this node, is the same
    /// file, before or after it was copied up.
    pub fn stands_for(&self, other: &Node) -> bool {
        let (mine, other) = (self.body(), other.body());
        let same = |a: Option<&Real>, b: Option<&Real>| match (a, b) {
            (Some(a), Some(b)) => Some(a.is(b)),
            _ => None,
        };
        same(mine.upper.as_ref(), other.upper.as_ref())
            .or_else(|| same(mine.lower.first(), other.lower.first()))
            .unwrap_or(false)
    }

    pub fn place(&self) -> Option<Place> {
        self.place.lock().clone()
    }

    /// Notes where the node is, or that it is nowhere any more.
    fn put(&self, place: Option<Place>) {
        let old = core::mem::replace(&mut *self.place.lock(), place);
        drop(old);
    }

    /// Puts a node that the last kernel had where it was, for as long as
    /// somebody has it.
    pub fn arrived_in(&self, place: Place) {
        let known = Entry::Loose(self.weak());
        let name = place.name.clone();
        let old = place.dir.names.lock().entries.insert(name, known);
        drop(old);
        self.put(Some(place));
    }

    /// Forgets the name the file had as entry `name` of `dir`.
    pub fn unname(&self, dir: &Node, name: &[u8]) {
        let old = {
            let mut place = self.place.lock();
            place.take_if(|place| core::ptr::eq(&*place.dir, dir) && *place.name == *name)
        };
        drop(old);
    }

    /// The file that entry `name` is, or `None` without one; `Err` with the
    /// version of the names when the layers have to be asked.
    fn entry(&self, name: &[u8]) -> core::result::Result<Option<Arc<Node>>, u64> {
        let names = self.names.lock();
        match names.entries.get(name) {
            Some(Entry::Held(node)) => Ok(Some(node.clone())),
            Some(Entry::Absent) => Ok(None),
            Some(Entry::Loose(node)) => node.upgrade().map(Some).ok_or(names.version),
            None => Err(names.version),
        }
    }

    /// Entry `name` of the directory.
    pub fn child(&self, name: &[u8]) -> Result<Option<Arc<Node>>> {
        let this = self.this()?;
        loop {
            let version = match self.entry(name) {
                Ok(known) => return Ok(known),
                Err(version) => version,
            };
            let body = self.body();
            if body.gone {
                return Ok(None);
            }
            let found = search(&self.shared, &body, name)?;
            let found = found.map(|body| self.shared.node(body));
            if self.remember(&this, name, found.clone(), Some(version)) {
                return Ok(found);
            }
        }
    }

    /// Remembers what entry `name` is. With `seen`, only if nothing changed
    /// since the names had that version; without, it is a change.
    fn remember(
        &self,
        this: &Arc<Node>,
        name: &[u8],
        found: Option<Arc<Node>>,
        seen: Option<u64>,
    ) -> bool {
        let keeps = self.shared.remembers.load(Ordering::Relaxed);
        let known = match &found {
            Some(node) if keeps => Some(Entry::Held(node.clone())),
            Some(node) => Some(Entry::Loose(Arc::downgrade(node))),
            None => keeps.then_some(Entry::Absent),
        };
        let place = Place {
            dir: this.clone(),
            name: name.into(),
        };
        let old = {
            let mut names = self.names.lock();
            match seen {
                Some(seen) if seen != names.version => return false,
                Some(_) => {
                    // Somebody else found it first.
                    let other = match names.entries.get(name) {
                        Some(Entry::Held(_) | Entry::Absent) => true,
                        Some(Entry::Loose(node)) => node.strong_count() > 0,
                        None => false,
                    };
                    if other {
                        return false;
                    }
                }
                None => names.version += 1,
            }
            match known {
                Some(known) => names.entries.insert(name.into(), known),
                None => names.entries.remove(name),
            }
        };
        drop(old);
        if let Some(node) = &found {
            node.put(Some(place));
        }
        if keeps {
            shared::keep(this, name);
        }
        true
    }

    /// Entry `name` became `node`, or went away.
    pub fn set_child(&self, name: &[u8], node: Option<&Arc<Node>>) {
        if let Ok(this) = self.this() {
            self.remember(&this, name, node.cloned(), None);
        }
        self.relist(name, node.map(|node| node.file_type));
    }

    /// Notes in the listing that entry `name` is a file of the upper layer,
    /// of this type, or gone.
    pub fn relist(&self, name: &[u8], file_type: Option<FileType>) {
        let listing = self.listing.lock().clone();
        if let Some(listing) = listing {
            listing.set(&self.shared, name, file_type);
        }
    }

    /// Tells the upper file, which is about to lose its name as entry `name`
    /// of `dir`, of the references that this node has to it, for as long as
    /// the result is there. `None` if anybody but the caller has the node, by
    /// the one reference it was called with and those it told of. The caller
    /// holds [`Shared::changes`].
    pub fn leaving_upper<'a>(self: &'a Arc<Self>, dir: &Node, name: &[u8]) -> Option<Leaving<'a>> {
        let body = self.body();
        let count = body.upper.as_ref()?.inode.leaving()?;
        let old = dir.names.lock().entries.remove(name);
        drop(old);
        // Who looks for it from here on makes a node of its own, with a
        // reference to the upper file that nobody tells of.
        let is_alone = self.shared.lose(self, || {
            let holders = Arc::strong_count(self);
            // A caller takes back what it told of before it drops it.
            fence(Ordering::Acquire);
            holders == 1 + self.leaving.load(Ordering::Relaxed)
        });
        if !is_alone {
            return None;
        }
        // Its own, and that of the counts of a file's opens.
        let references = 1 + usize::from(self.file_type == FileType::Regular);
        count.fetch_add(references, Ordering::AcqRel);
        Some(Leaving {
            node: self,
            body: body.clone(),
            references,
        })
    }

    pub fn weak(&self) -> Weak<Node> {
        self.me.clone()
    }

    /// Lets go of entry `name`.
    pub fn forget(&self, name: &[u8]) {
        let old = {
            let mut names = self.names.lock();
            match names.entries.get_mut(name) {
                Some(known @ Entry::Held(_)) => {
                    let Entry::Held(node) = &*known else { return };
                    let loose = Entry::Loose(Arc::downgrade(node));
                    Some(core::mem::replace(known, loose))
                }
                Some(Entry::Absent) => names.entries.remove(name),
                _ => None,
            }
        };
        drop(old);
    }

    /// Lets go of all entries.
    pub fn forget_all(&self) {
        let old: Vec<Entry> = {
            let mut names = self.names.lock();
            names
                .entries
                .retain(|_, known| !matches!(known, Entry::Absent));
            let held = names.entries.values_mut().filter_map(|known| {
                let Entry::Held(node) = &*known else {
                    return None;
                };
                let loose = Entry::Loose(Arc::downgrade(node));
                Some(core::mem::replace(known, loose))
            });
            held.collect()
        };
        drop(old);
        let listing = self.listing.lock().take();
        drop(listing);
    }

    /// The device and the number of the file.
    pub fn number(&self, body: &Body, ino: u64) -> (Dev, u64) {
        let Came { fs, ino } = body.came.unwrap_or(Came {
            fs: body.top().layer.fs,
            ino,
        });
        let is_dir = self.file_type == FileType::Directory;
        self.shared.number(fs, ino, is_dir, self.made)
    }

    /// The metadata of the file, whose attributes are those of `meta`.
    fn metadata_of(&self, body: &Body, mut meta: Metadata) -> Metadata {
        (_, meta.ino) = self.number(body, meta.ino);
        if body.gone {
            meta.nlink = 0;
        } else if meta.is_dir() && body.is_merged() {
            // Nobody counted the directories in it.
            meta.nlink = 1;
        }
        if let Some(links) = body.indexed {
            meta.nlink = links;
        }
        if meta.file_type == FileType::Regular && (body.lower.len() > 1 || body.lazy.is_some()) {
            // The file with the attributes has no room on the disk.
            let data = body.data().map(Real::metadata);
            meta.blocks = data.map_or(meta.size.div_ceil(512), |data| data.blocks);
        } else if !body.whole {
            meta.blocks = body.data().map_or(0, |data| data.metadata().blocks);
        }
        meta
    }

    /// What holds the data of the file.
    fn data(&self) -> Result<Arc<dyn Inode>> {
        let body = self.body.read();
        Ok(body.data()?.inode.clone())
    }

    /// The file of a layer that holds its data in `held`, or did before they
    /// were copied, and the root of that layer.
    pub fn layer_with(&self, held: &Arc<dyn Inode>) -> Option<(Arc<dyn Inode>, Path)> {
        let body = self.body();
        let mut all = body.upper.iter().chain(body.lower.last());
        let real = all.find(|real| same_object(&holder_of(&real.inode), held))?;
        Some((real.inode.clone(), real.layer.root.clone()))
    }

    /// [`Node::data`], and whether that is in the upper layer.
    pub fn data_and_layer(&self) -> Result<(Arc<dyn Inode>, bool)> {
        let body = self.body.read();
        let is_upper = body.upper.is_some() && body.whole;
        Ok((body.data()?.inode.clone(), is_upper))
    }

    /// What holds the data of the file, for a change of it.
    pub fn own_data(&self) -> Result<Arc<dyn Inode>> {
        {
            let body = self.body.read();
            if let Some(upper) = body.upper.as_ref().filter(|_| body.whole) {
                return Ok(upper.inode.clone());
            }
        }
        self.raise(Want::Data)?;
        self.data()
    }

    /// Finds the data of the file in the layers that have nothing else, if
    /// nobody did yet.
    pub fn find_data(&self) -> Result<()> {
        let body = self.body();
        if body.upper.is_some() && body.whole {
            return Ok(());
        }
        if body.lazy.is_some() {
            let _raising = self.raising.lock_killable()?;
            // Somebody else may have found it meanwhile.
            if let Some(path) = &self.body().lazy {
                let found = search_data(&self.shared, path)?;
                self.update(|body| {
                    body.lower = body.lower.iter().cloned().chain([found]).collect();
                    body.lazy = None;
                });
            }
        }
        let body = self.body();
        match body.upper.is_some() || body.lower.len() > 1 {
            true => verify(&self.shared, body.top()),
            false => Ok(()),
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let this: *const Node = self;
        let keys = self.body.get_mut().keys(&self.shared);
        {
            let mut nodes = self.shared.nodes.lock();
            for key in keys.into_iter().flatten() {
                if nodes.get(&key).is_some_and(|node| node.as_ptr() == this) {
                    nodes.remove(&key);
                }
            }
        }
        // The directories above go one after the other, not one within the
        // other: a tree has no greatest depth.
        let mut next = self.place.get_mut().take();
        if let Some(place) = &next {
            place.leave(this);
        }
        while let Some(Place { dir, .. }) = next {
            let Some(mut dir) = Arc::into_inner(dir) else {
                break;
            };
            next = dir.place.get_mut().take();
            if let Some(place) = &next {
                place.leave(dir.me.as_ptr());
            }
            // Without a place its own drop goes no further.
            drop(dir);
        }
    }
}

impl Place {
    /// Has the directory forget `node`, which goes away.
    fn leave(&self, node: *const Node) {
        let mut names = self.dir.names.lock();
        let known = names.entries.get(&self.name);
        if matches!(known, Some(Entry::Loose(known)) if known.as_ptr() == node) {
            names.entries.remove(&self.name);
        }
    }
}

impl Inode for Node {
    fn leaving(&self) -> Option<&AtomicUsize> {
        Some(&self.leaving)
    }

    fn tag(&self) -> Option<&Tag> {
        Some(&self.tag)
    }

    /// Files of two layers may have one inode number.
    fn kept_number(&self) -> u64 {
        self.made
    }

    fn is_removed(&self) -> bool {
        self.body().covered || self.metadata().nlink == 0
    }

    fn known(&self) -> Option<&Known> {
        (self.file_type == FileType::Directory).then_some(&self.known)
    }

    fn metadata(&self) -> Metadata {
        let body = self.body();
        self.metadata_of(&body, body.top().metadata())
    }

    fn metadata_to_show(&self) -> Metadata {
        let body = self.body();
        self.metadata_of(&body, body.top().metadata_to_show())
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        // No other layer changes behind the back of who asks for it.
        if self.shared.in_name_of.is_none() {
            return Ok(Shown::All);
        }
        let body = self.body();
        self.shared.as_mounter(|| {
            let shown = body.top().inode.refresh(mask, how)?;
            // Where the data is elsewhere, so are the blocks it takes.
            if let Some(data) = body.data().ok().filter(|data| !data.is(body.top())) {
                data.inode.refresh(mask & STATX_BLOCKS, how)?;
            }
            Ok(shown)
        })
    }

    fn dev(&self) -> Option<Dev> {
        if self.shared.numbers == Numbers::Same {
            return Some(self.shared.dev);
        }
        let body = self.body();
        let ino = match body.came {
            Some(came) => came.ino,
            None => body.top().metadata().ino,
        };
        Some(self.number(&body, ino).0)
    }

    fn open_view(&self, flags: OpenFlags) -> Result<Option<Arc<dyn Inode>>> {
        View::open(self.this()?, flags)
    }

    fn backing(&self) -> Option<Arc<dyn Inode>> {
        match self.file_type {
            FileType::Regular => self.data().ok(),
            _ => None,
        }
    }

    fn backing_before(&self) -> Option<Arc<dyn Inode>> {
        let body = self.body();
        let is_copied = self.file_type == FileType::Regular && body.upper.is_some() && body.whole;
        let below = body.lower.last().filter(|_| is_copied)?;
        Some(below.inode.clone())
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.shared.as_mounter(|| {
            let rights = self.known().filter(|_| attr.changes_rights());
            let _rights = rights.map(Known::changing_rights);
            let upper = self.raise(match attr.size {
                None => Want::Attributes,
                Some(0) => Want::Nothing,
                Some(_) => Want::Data,
            })?;
            upper.set(attr)
        })
    }

    fn lends(&self, access: Access) -> Result<()> {
        self.shared.as_mounter(|| {
            let Some(mounter) = self.shared.reader() else {
                return Ok(());
            };
            let body = self.body();
            let real = body.top();
            let kept = matches!(
                self.file_type,
                FileType::Regular | FileType::Directory | FileType::Symlink
            );
            // It is the copy that is written.
            let wanted = match access.contains(Access::WRITE) && body.upper.is_none() && kept {
                true if access.contains(Access::EXEC) => Access::READ | Access::EXEC,
                true => Access::READ,
                false => access,
            };
            real.permits(mounter, wanted)
        })
    }

    fn ready_change(&self, change: Change) -> Result<()> {
        self.shared.as_mounter(|| {
            if change == Change::Names && !self.can_move() {
                return Err(Errno::EXDEV);
            }
            let want = match change {
                Change::Names => Want::Attributes,
                Change::Data => Want::Data,
                Change::Emptied => Want::Nothing,
            };
            self.raise(want).map(drop)
        })
    }

    fn check_open(&self, access: Access) -> Result<()> {
        self.shared.as_mounter(|| {
            if self.file_type == FileType::Regular {
                self.find_data()?;
            }
            self.body().top().inode.check_open(access)
        })
    }

    fn privileged(&self) -> bool {
        self.shared
            .as_mounter(|| self.body().top().inode.privileged())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.shared.as_mounter(|| self.data()?.read_at(offset, buf))
    }

    fn read_to(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        self.shared
            .as_mounter(|| self.data()?.read_to(offset, len, sink))
    }

    fn awaits_access(&self, times: AccessTimes) -> bool {
        let body = self.body.read();
        body.upper
            .as_ref()
            .is_some_and(|upper| upper.inode.awaits_access(times))
    }

    /// The mount of the overlay decides, not that of the layer. Reads change
    /// nothing in a lower layer.
    fn accessed(&self, times: AccessTimes) {
        let upper = self.body.read().upper.as_ref().map(|it| it.inode.clone());
        if let Some(upper) = upper {
            upper.accessed(times);
        }
    }

    fn read_runs(&self, offset: u64, len: usize, sink: &mut RunSink<'_>) -> Result<usize> {
        self.shared
            .as_mounter(|| self.data()?.read_runs(offset, len, sink))
    }

    fn next_data(&self, from: u64) -> Result<Option<Range<u64>>> {
        self.shared.as_mounter(|| self.data()?.next_data(from))
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.shared
            .as_mounter(|| self.own_data()?.write_at(at, buf))
    }

    fn direct_alignment(&self) -> Option<u64> {
        self.data().ok()?.direct_alignment()
    }

    fn read_direct(
        &self,
        offset: u64,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize>,
    ) -> Result<usize> {
        self.shared
            .as_mounter(|| self.data()?.read_direct(offset, len, sink))
    }

    fn write_direct(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        self.shared
            .as_mounter(|| self.own_data()?.write_direct(at, buf))
    }

    fn copies_direct(&self) -> bool {
        self.data().is_ok_and(|data| data.copies_direct())
    }

    fn write_direct_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        self.shared
            .as_mounter(|| self.own_data()?.write_direct_from(at, len, fill))
    }

    fn start_direct_read(&self, offset: u64, len: usize) -> Result<Box<dyn DirectIo>> {
        self.shared
            .as_mounter(|| self.data()?.start_direct_read(offset, len))
    }

    fn start_direct_write(
        &self,
        offset: u64,
        len: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Option<Box<dyn DirectIo>>> {
        self.shared
            .as_mounter(|| self.own_data()?.start_direct_write(offset, len, fill))
    }

    fn arrival(&self, offset: u64, watcher: &Arc<dyn Watcher>) -> Arrival {
        match self.data() {
            Ok(data) => data.arrival(offset, watcher),
            Err(_) => Arrival::Unknown,
        }
    }

    fn usage(&self) -> Option<&FileUsage> {
        Some(&self.usage)
    }

    fn write_from(
        &self,
        at: WriteAt,
        len: usize,
        fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
    ) -> Result<(usize, u64)> {
        self.shared
            .as_mounter(|| self.own_data()?.write_from(at, len, fill))
    }

    fn with_page(
        &self,
        index: u64,
        create: bool,
        visit: &mut dyn FnMut(Option<&Page>),
    ) -> Result<()> {
        self.data()?.with_page(index, create, visit)
    }

    fn load_page(&self, index: u64, nearby: Nearby) -> Result<()> {
        self.shared
            .as_mounter(|| self.data()?.load_page(index, nearby))
    }

    fn with_pages(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, &Page)) -> Result<()> {
        self.data()?.with_pages(range, visit)
    }

    fn map_writable(&self) -> Result<()> {
        self.shared.as_mounter(|| self.own_data()?.map_writable())
    }

    fn unmap_writable(&self) {
        if let Ok(data) = self.data() {
            data.unmap_writable();
        }
    }

    fn writer_closed(&self) {
        if let Ok(data) = self.data() {
            data.writer_closed();
        }
    }

    fn told(&self) -> Told {
        let body = self.body.read();
        let upper = body.upper.as_ref();
        upper.map(|upper| upper.inode.told()).unwrap_or_default()
    }

    /// As the file above, which is the one that changes, or by the overlay's
    /// own options.
    fn synchrony(&self) -> u32 {
        match &self.body.read().upper {
            Some(upper) if self.shared.syncs() => {
                upper.inode.synchrony() | self.shared.synchrony.get()
            }
            _ => 0,
        }
    }

    fn fsync_told(&self, datasync: bool, told: &Told) -> Result<()> {
        self.shared.as_mounter(|| {
            match &self.body().upper {
                Some(upper) if self.shared.syncs() => upper.inode.fsync_told(datasync, told),
                // What is below does not change.
                _ => Ok(()),
            }
        })
    }

    fn start_writing(&self, pages: Range<u64>) {
        self.shared.as_mounter(|| {
            if let Some(upper) = &self.body().upper {
                upper.inode.start_writing(pages);
            }
        })
    }

    fn finish_writing(&self, pages: Range<u64>, told: &Told) -> Result<()> {
        self.shared.as_mounter(|| match &self.body().upper {
            Some(upper) => upper.inode.finish_writing(pages, told),
            None => Ok(()),
        })
    }

    fn fallocate(&self, mode: FallocFlags, offset: u64, len: u64) -> Result<()> {
        self.shared
            .as_mounter(|| self.own_data()?.fallocate(mode, offset, len))
    }

    fn will_need(&self, range: Range<u64>) {
        self.shared.as_mounter(|| {
            if let Ok(data) = self.data() {
                data.will_need(range);
            }
        })
    }

    fn wont_need(&self, range: Range<u64>) {
        if let Ok(data) = self.data() {
            data.wont_need(range);
        }
    }

    fn cached(&self, range: Range<u64>) -> Result<Cached> {
        self.data()?.cached(range)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        if self.file_type != FileType::Directory {
            return Err(Errno::ENOTDIR);
        }
        let found = self.shared.as_mounter(|| self.child(name))?;
        Ok(found.ok_or(Errno::ENOENT)?)
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        let _changing = self.known.changing(name);
        Ok(self.shared.as_mounter(|| self.create_child(name, node))?)
    }

    fn unnamed(&self, node: NewNode<'_>, linkable: bool) -> Result<Arc<dyn Inode>> {
        let made = self
            .shared
            .as_mounter(|| self.unnamed_child(node, linkable));
        Ok(made?)
    }

    fn link(&self, name: &[u8], inode: &Arc<dyn Inode>) -> Result<()> {
        self.shared.as_mounter(|| {
            let _changing = self.known.changing(name);
            self.link_child(name, &self.same_overlay(inode)?)
        })
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        self.shared.as_mounter(|| {
            let _changing = self.known.changing(name);
            self.remove_child(name, false)
        })
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.shared.as_mounter(|| {
            let _changing = self.known.changing(name);
            self.remove_child(name, true)
        })
    }

    fn rename(
        &self,
        old_name: &[u8],
        new_dir: &Arc<dyn Inode>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        self.shared.as_mounter(|| {
            let new_dir = self.same_overlay(new_dir)?;
            let _changing = [
                self.known.changing(old_name),
                new_dir.known.changing(new_name),
            ];
            self.move_child(old_name, &new_dir, new_name, mode)
        })
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.readdir_from(&mut Listing::default(), cookie, emit)
    }

    fn readdir_from(
        &self,
        listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        self.shared.as_mounter(|| self.list(listing, cookie, emit))
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        self.shared
            .as_mounter(|| self.body().top().inode.readlink())
    }

    fn acl(&self, kind: AclKind) -> Result<Option<Arc<Acl>>> {
        self.shared.as_mounter(|| self.body().top().acl(kind))
    }

    fn set_acl(&self, kind: AclKind, acl: Option<Arc<Acl>>, keeps_group_id: bool) -> Result<()> {
        self.shared.as_mounter(|| {
            let _rights = self.known().map(Known::changing_rights);
            // Not every filesystem does it where a list goes away.
            let perm = self.metadata().perm;
            if kind == AclKind::Access && !keeps_group_id && perm & S_ISGID != 0 {
                self.setattr(&SetAttr {
                    perm: Some(perm & !S_ISGID),
                    ..SetAttr::default()
                })?;
            }
            // Nothing is copied to remove what is not there.
            let body = self.body();
            if acl.is_none() && body.upper.is_none() && body.top().acl(kind)?.is_none() {
                return Err(Errno::ENODATA);
            }
            let upper = self.raise(Want::Attributes)?;
            upper.set_acl(kind, acl, keeps_group_id)
        })
    }

    fn getxattr(&self, name: &[u8]) -> Result<Vec<u8>> {
        self.shared.as_mounter(|| {
            let name = self.shared.prefix.stored(name);
            self.body().top().attribute(&name)
        })
    }

    fn listxattr(&self) -> Result<Vec<u8>> {
        self.shared.as_mounter(|| {
            let stored = self.body().top().inode.listxattr()?;
            let mut names = vfs::room(stored.len())?;
            for name in stored
                .split(|&byte| byte == 0)
                .filter(|name| !name.is_empty())
            {
                if let Seen::As(name) = self.shared.prefix.seen(name) {
                    names.extend_from_slice(&name);
                    names.push(0);
                }
            }
            Ok(names)
        })
    }

    fn setxattr(&self, name: &[u8], value: &[u8], flags: u32) -> Result<()> {
        self.shared.as_mounter(|| {
            let name = self.shared.prefix.stored(name);
            let upper = self.raise(Want::Attributes)?;
            upper.set_attribute(&name, value, flags)
        })
    }

    fn removexattr(&self, name: &[u8]) -> Result<()> {
        self.shared.as_mounter(|| {
            let name = self.shared.prefix.stored(name);
            // Nothing is copied to remove what is not there.
            self.body().top().inode.getxattr(&name)?;
            let upper = self.raise(Want::Attributes)?;
            upper.inode.removexattr(&name)
        })
    }
}

impl Node {
    /// The node `inode` is, if it is one of this overlay's.
    pub fn same_overlay(&self, inode: &Arc<dyn Inode>) -> Result<Arc<Node>> {
        let inode: Arc<dyn Any + Send + Sync> = inode.clone();
        let node = inode.downcast::<Node>().map_err(|_| Errno::EXDEV)?;
        match Arc::ptr_eq(&node.shared, &self.shared) {
            true => Ok(node),
            false => Err(Errno::EXDEV),
        }
    }
}
