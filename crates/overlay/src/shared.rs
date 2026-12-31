//! What all files of an overlay share.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Weak},
    vec::Vec,
};
#[allow(deprecated)]
use core::hash::{Hasher, SipHasher};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use cred::{Cred, UserNs};
use lock::Mutex;
use vfs::{
    Access, Acls, Dev, Errno, FileSystem, FileType, Host, InNameOf, Metadata, NameLock, NewNode,
    NodeKind, RenameMode, Result, SleepyMutex, Synchrony, WHITEOUT_DEV,
};

use crate::{
    layer::{is_whiteout, Layer, Real},
    marks::{Extra, Mark, Origin, Prefix},
    node::{Body, Came, Node},
    options::{Config, Durable},
    rights::Mounter,
};

/// One of the filesystems the layers are on.
#[derive(Default)]
pub struct Source {
    /// `None` for that of the upper layer where there is none.
    pub fs: Option<Arc<dyn FileSystem>>,
    /// Whether a lower layer is on it.
    pub is_lower: bool,
    /// The `st_dev` of its files where their numbers do not tell them from
    /// those of another.
    pub dev: Dev,
    /// The number that handles of its files have, if it tells the filesystem
    /// from the others.
    pub uuid: Option<[u8; 16]>,
}

/// How the inode numbers of the layers become those of the overlay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Numbers {
    /// All layers are on one filesystem: they are the same.
    Same,
    /// So many high bits of a number say which filesystem it is of.
    Tagged(u32),
    /// A file has the number it has in its layer, on a device that stands
    /// for the filesystem of the layer. A directory has a number of the
    /// overlay's, on the overlay's device, so that `find -xdev` enters it.
    Apart,
}

pub struct Shared {
    pub config: Config,
    /// Its own options; the filesystem of the upper layer has others.
    pub synchrony: Synchrony,
    pub dev: Dev,
    pub upper: Option<Arc<Layer>>,
    /// The roots of those below that are merged, from the top one down.
    pub tops: Arc<[Real]>,
    /// Those that only have data a file above points to.
    pub data: Vec<Arc<Layer>>,
    /// The addresses of the roots of all of them, which are no directories in
    /// another.
    pub roots: Vec<usize>,
    pub sources: Vec<Source>,
    pub numbers: Numbers,
    /// Whose rights the files of the layers are used with.
    pub mounter: Mounter,
    /// How to call into the layers in the name of the mounter, if one of them
    /// tells anybody who calls.
    pub in_name_of: Option<InNameOf>,
    pub host: Arc<dyn Host>,
    /// Who owns what the overlay makes for itself.
    pub owner: (u32, u32),
    /// The user namespace it was mounted from, which names the owners of what
    /// is copied up.
    pub ns: UserNs,
    /// Whether the mounter has the attributes that only an administrator
    /// may have.
    pub trusted: bool,
    /// Where files are made before they get their name in the upper layer.
    /// Without it nothing changes.
    pub work: Option<Real>,
    /// The files that several names of a lower layer lead to, by their
    /// [`Origin::index_name`], once copied up.
    pub index: Option<Real>,
    pub prefix: Prefix,
    /// Whether the upper layer takes the overlay's attributes.
    pub marks: bool,
    pub read_only: AtomicBool,
    /// Whether directories keep the names they looked up: until the last
    /// mount goes away.
    pub remembers: AtomicBool,
    pub name_lock: NameLock,
    /// Held while names in the upper layer change.
    pub changes: SleepyMutex<()>,
    /// The nodes there are, by the address of a file they stand for.
    pub nodes: Mutex<BTreeMap<usize, Weak<Node>>>,
    pub next_number: AtomicU64,
    pub next_temporary: AtomicU32,
    /// What the hashes of names start from, which nobody outside knows.
    pub seed: (u64, u64),
}

impl Shared {
    /// Whose rights the layers are read with, as [`Mounter::reader`] says.
    pub fn reader(&self) -> Option<&Cred> {
        self.mounter.reader()
    }

    /// Makes `call`, which goes to the layers, in the name of the mounter.
    #[inline]
    pub fn as_mounter<T>(&self, call: impl FnOnce() -> T) -> T {
        match self.in_name_of {
            None => call(),
            Some(in_name_of) => self.mounter.lend(in_name_of, call),
        }
    }

    /// Whether a layer asks somebody else, who hears whom that is for.
    pub fn asks(&self) -> bool {
        self.in_name_of.is_some()
    }

    pub fn syncs(&self) -> bool {
        self.config.durable != Durable::Volatile
    }

    /// The upper layer's root and the directory to make files in, or `EROFS`
    /// for an overlay that does not change.
    pub fn writable(&self) -> Result<&Real> {
        let upper_changes = self
            .upper
            .as_ref()
            .is_some_and(|upper| !upper.root.read_only());
        match &self.work {
            Some(work) if upper_changes && !self.read_only.load(Ordering::Relaxed) => Ok(work),
            _ => Err(Errno::EROFS),
        }
    }

    /// The value of `mark` on `real`; `None` if it has none, or the mounter
    /// may not read it.
    pub fn mark(&self, real: &Real, mark: Mark) -> Option<Vec<u8>> {
        if self.prefix == Prefix::Trusted && !self.trusted {
            return None;
        }
        if self.prefix == Prefix::User {
            if let Some(mounter) = self.reader() {
                real.permits(mounter, Access::READ).ok()?;
            }
        }
        real.inode.getxattr(&mark.name(self.prefix)).ok()
    }

    /// Puts `mark` on a file of the upper layer. Fails with `otherwise` if
    /// the layer takes none.
    pub fn set_mark(
        &self,
        real: &Real,
        mark: Mark,
        value: &[u8],
        otherwise: Result<()>,
    ) -> Result<()> {
        if !self.marks {
            return otherwise;
        }
        self.mounter.may_mark(real, self.prefix)?;
        self.mark_new(real, mark, value, otherwise)
    }

    /// As [`Shared::set_mark`], for a file that the overlay has just made.
    pub fn mark_new(
        &self,
        real: &Real,
        mark: Mark,
        value: &[u8],
        otherwise: Result<()>,
    ) -> Result<()> {
        if !self.marks {
            return otherwise;
        }
        real.inode.setxattr(&mark.name(self.prefix), value, 0)
    }

    pub fn drop_mark(&self, real: &Real, mark: Mark) -> Result<()> {
        self.mounter.may_mark(real, self.prefix)?;
        match real.inode.removexattr(&mark.name(self.prefix)) {
            Ok(()) | Err(Errno::ENODATA | Errno::EOPNOTSUPP) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Whether `real` stands for the absence of its name.
    pub fn whiteout(&self, real: &Real, meta: &Metadata) -> bool {
        is_whiteout(meta)
            || real.layer.marked.load(Ordering::Relaxed)
                && meta.file_type == FileType::Regular
                && meta.size == 0
                && self.mark(real, Mark::Whiteout).is_some()
    }

    /// The handle of a file of a lower layer, to find it again by.
    pub fn origin_of(&self, real: &Real) -> Option<Origin> {
        Some(Origin {
            uuid: self.sources[real.layer.fs].uuid?,
            file: real.inode.handle()?,
        })
    }

    /// Writes the origin of `real`, a new copy, down. A file that came from
    /// one without a handle has an empty one.
    pub fn set_origin(&self, real: &Real, origin: Option<&Origin>) -> Result<()> {
        let value = origin.map_or(Vec::new(), Origin::encode);
        match self.mark_new(real, Mark::Origin, &value, Ok(())) {
            // Links and devices take no attributes of users.
            Err(Errno::EPERM) => Ok(()),
            set => set,
        }
    }

    /// The file that `origin` names, if a lower layer is on its filesystem
    /// and it is still there.
    pub fn find_origin(&self, origin: &Origin) -> Option<Came> {
        let on = |real: &&Real| self.sources[real.layer.fs].uuid == Some(origin.uuid);
        let fs = self.tops.iter().find(on)?.layer.fs;
        let ino = self.sources[fs].fs.as_ref()?.inode_of(&origin.file)?;
        Some(Came { fs, ino })
    }

    /// The device and the number of a file that has number `ino` on the
    /// filesystem `fs`. `made` is the number the overlay gave it.
    pub fn number(&self, fs: usize, ino: u64, is_dir: bool, made: u64) -> (Dev, u64) {
        match self.numbers {
            Numbers::Same => return (self.dev, ino),
            Numbers::Tagged(bits) => {
                let shift = 64 - bits;
                if ino >> shift == 0 {
                    return (self.dev, ino | (fs as u64) << (shift + 1));
                }
            }
            Numbers::Apart => {}
        }
        match is_dir {
            true => (self.dev, made),
            false => (self.sources[fs].dev, ino),
        }
    }

    /// Whether what is written down says that a file of the index has no
    /// name in the overlay any more.
    pub fn has_no_names(&self, real: &Real) -> bool {
        let mark = self.mark(real, Mark::Nlink);
        let more = mark.and_then(|mark| Extra::decode(&mark));
        more == Some(Extra::OfUpper(-(real.metadata().nlink as i32)))
    }

    /// A number for `name` that nobody can find other names for.
    #[allow(deprecated)]
    pub fn hash(&self, name: &[u8]) -> u64 {
        let mut hasher = SipHasher::new_with_keys(self.seed.0, self.seed.1);
        hasher.write(name);
        hasher.finish()
    }

    /// A name that nothing in the work directory has.
    pub fn temporary(&self) -> Vec<u8> {
        let number = self.next_temporary.fetch_add(1, Ordering::Relaxed);
        alloc::format!("#{number:x}").into_bytes()
    }

    /// Makes a node in the work directory and returns it with its name.
    pub fn make(&self, node: NewNode<'_>) -> Result<(Vec<u8>, Real)> {
        let work = self.writable()?;
        loop {
            let name = self.temporary();
            match self.mounter.create(work, &name, node.clone()) {
                Ok(real) => return Ok((name, real)),
                // Left by an overlay that did not get to clean up.
                Err(Errno::EEXIST) => {}
                Err(err) => return Err(err),
            }
        }
    }

    /// Makes a whiteout as entry `name` of `dir`, in the upper layer.
    /// `replaced` says whether a file is there that it takes the place of,
    /// and whether that is a directory.
    pub fn white_out(&self, dir: &Real, name: &[u8], replaced: Option<bool>) -> Result<()> {
        let whiteout = NewNode {
            kind: NodeKind::CharDevice(WHITEOUT_DEV),
            perm: 0,
            uid: self.owner.0,
            gid: self.owner.1,
            acls: Acls::default(),
        };
        let Some(is_dir) = replaced else {
            return self.mounter.create(dir, name, whiteout).map(drop);
        };
        let (temporary, _) = self.make(whiteout)?;
        let work = self.writable()?;
        let mode = match is_dir {
            true => RenameMode::Exchange,
            false => RenameMode::Replace,
        };
        let moved = self.mounter.rename(work, &temporary, dir, name, mode);
        if moved.is_err() || is_dir {
            self.clean(&temporary);
        }
        moved
    }

    /// Removes entry `name` of the work directory, as far as that goes: what
    /// is left there goes at the next mount.
    pub fn clean(&self, name: &[u8]) {
        if let Some(work) = &self.work {
            let _ = self.mounter.clean(work, name);
        }
    }

    /// How many names `real`, a file of the index, has in the overlay, where
    /// the file it came from has `lower`.
    pub fn links(&self, real: &Real, lower: u32) -> u32 {
        let upper = real.metadata().nlink;
        let mark = self.mark(real, Mark::Nlink);
        let links = match mark.and_then(|mark| Extra::decode(&mark)) {
            Some(Extra::OfLower(count)) => lower.checked_add_signed(count),
            Some(Extra::OfUpper(count)) => upper.checked_add_signed(count),
            None => None,
        };
        links.filter(|&links| links > 0).unwrap_or(upper)
    }

    /// The node that stands for the files of `body`: the one there is, or a
    /// new one.
    pub fn node(self: &Arc<Self>, body: Body) -> Arc<Node> {
        let keys = body.keys(self);
        let node = Node::new(self, body);
        // What is let go goes after the map is.
        let mut others = Vec::new();
        let mut nodes = self.nodes.lock();
        for key in keys.iter().flatten() {
            let known = nodes.get(key).and_then(Weak::upgrade);
            match known {
                Some(known) if known.stands_for(&node) => {
                    drop(nodes);
                    return known;
                }
                known => others.push(known),
            }
        }
        for key in keys.into_iter().flatten() {
            nodes.insert(key, Arc::downgrade(&node));
        }
        drop(nodes);
        node
    }
}

impl Shared {
    /// Has nobody find `node` by its files any more if `is_alone` says that
    /// nobody else has it, which nobody gets to meanwhile.
    pub fn lose(&self, node: &Arc<Node>, is_alone: impl FnOnce() -> bool) -> bool {
        let keys = node.body().keys(self);
        let mut nodes = self.nodes.lock();
        let is_alone = is_alone();
        for key in keys.iter().flatten().filter(|_| is_alone) {
            if nodes
                .get(key)
                .is_some_and(|known| known.as_ptr() == Arc::as_ptr(node))
            {
                nodes.remove(key);
            }
        }
        is_alone
    }

    /// Has `node` found by its files again after [`Shared::lose`], unless
    /// others stand for them since.
    pub fn find_again(&self, node: &Arc<Node>) {
        let keys = node.body().keys(self);
        let mut nodes = self.nodes.lock();
        for key in keys.into_iter().flatten() {
            if nodes
                .get(&key)
                .is_none_or(|known| known.strong_count() == 0)
            {
                nodes.insert(key, Arc::downgrade(node));
            }
        }
    }

    /// Has `node` found by its files, after one was added to them.
    pub fn found_by(&self, node: &Arc<Node>) {
        let keys = node.body().keys(self);
        let mut others = Vec::new();
        let mut nodes = self.nodes.lock();
        for key in keys.into_iter().flatten() {
            others.push(nodes.insert(key, Arc::downgrade(node)));
        }
        drop(nodes);
    }
}

/// The most names that all overlays together remember.
const KEPT: usize = 16384;

/// A name that a directory remembers.
struct Kept {
    dir: Weak<Node>,
    name: Box<[u8]>,
}

/// The names the directories of all overlays remember, the oldest first.
/// Every one a directory remembers is here, so that a directory and what is
/// in it, which hold each other, go when their turn comes.
static RING: Mutex<VecDeque<Kept>> = Mutex::new(VecDeque::new());

/// Notes that `dir` remembers `name`, and has the oldest forgotten.
pub fn keep(dir: &Arc<Node>, name: &[u8]) {
    let kept = Kept {
        dir: Arc::downgrade(dir),
        name: name.into(),
    };
    let oldest = {
        let mut ring = RING.lock();
        ring.push_back(kept);
        match ring.len() > KEPT {
            true => ring.pop_front(),
            false => None,
        }
    };
    if let Some(Kept { dir, name }) = oldest {
        if let Some(dir) = dir.upgrade() {
            dir.forget(&name);
        }
    }
}

/// Has every directory of every overlay forget its names: the files of the
/// layers that nobody else holds may go then.
pub fn forget_names() {
    forget(|_| true);
}

/// Has the directories `wanted` picks forget their names.
pub fn forget(wanted: impl Fn(&Node) -> bool) {
    let mut gone = Vec::new();
    RING.lock().retain(|kept| {
        let dir = kept.dir.upgrade();
        let goes = dir.as_ref().is_none_or(|dir| wanted(dir));
        gone.extend(dir);
        !goes
    });
    for dir in gone {
        if wanted(&dir) {
            dir.forget_all();
        }
        vfs::pause();
    }
}
