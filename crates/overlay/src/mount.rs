//! The filesystem, and how it is put together from its layers.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use cred::{Capability, Cred};
use lock::Mutex;
use vfs::{
    Access, Acls, Dev, Errno, FileSystem, FsStats, Host, InNameOf, Inode, Metadata, MountNs,
    NameLock, NewNode, NodeKind, Path, Result, SleepyMutex, Synchrony,
};

use crate::{
    layer::{is_whiteout, Layer, Real},
    marks::{Mark, Origin, Prefix},
    node::{Body, Node},
    options::{self, Asked, Config, Durable, Redirect, Uuid, Xino},
    rights::Mounter,
    shared::{forget, Numbers, Shared, Source},
};

/// The name of the filesystem type.
pub const NAME: &str = "overlay";

/// `OVERLAYFS_SUPER_MAGIC`.
const MAGIC: i64 = 0x794c_7630;

/// How many overlays may be on top of each other.
pub const MAX_DEPTH: u32 = 2;

/// The kind of handle whose inode number has 32 bits, `FILEID_INO32_GEN`.
const SMALL_NUMBERS: i32 = 1;

/// Where in the work directory files are made, and where the index is.
const WORK: &[u8] = b"work";
const INDEX: &[u8] = b"index";
/// What in the first of them keeps it from being used again.
const INCOMPATIBLE: &[u8] = b"incompat";

/// The upper and work directories of the mounts there are, by address.
static IN_USE: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// Directories that nobody else may use as theirs while this lives.
#[derive(Default)]
pub(crate) struct Claims(Vec<Real>);

impl Claims {
    /// Claims `dir`. `EBUSY` if another mount has it, which only counts with
    /// an index: two would not agree on it.
    pub(crate) fn claim(&mut self, dir: &Real, index: bool) -> Result<()> {
        let mut in_use = IN_USE.lock();
        if in_use.contains(&dir.address()) {
            return match index {
                true => Err(Errno::EBUSY),
                false => Ok(()),
            };
        }
        in_use.push(dir.address());
        drop(in_use);
        self.0.push(dir.clone());
        Ok(())
    }
}

impl Drop for Claims {
    fn drop(&mut self) {
        let mut in_use = IN_USE.lock();
        in_use.retain(|address| !self.0.iter().any(|dir| dir.address() == *address));
    }
}

/// A mounted overlay.
pub struct Overlay {
    pub(crate) shared: Arc<Shared>,
    pub(crate) root: Arc<Node>,
    /// What [`FileSystem::options`] gives. The mounts that the layers were
    /// named through are not kept, so that they can be unmounted.
    pub(crate) options: String,
    /// The number `statfs` reports, if the overlay has one of its own.
    pub(crate) uuid: Option<[u8; 16]>,
    pub(crate) depth: u32,
    /// The directory that was given to it to work in.
    pub(crate) work_base: Option<Real>,
    pub(crate) _claims: Claims,
}

impl Overlay {
    /// The overlay that `asked` asks for, for `cred` to mount in `mounts`.
    /// Devices that stand for filesystems come from `new_dev`.
    pub fn new(
        mut asked: Asked,
        cred: &Arc<Cred>,
        mounts: &MountNs,
        host: Arc<dyn Host>,
        new_dev: &mut dyn FnMut() -> Dev,
    ) -> Result<Arc<Overlay>> {
        asked.settle(cred)?;
        if asked.lower.is_empty() {
            return Err(Errno::EINVAL);
        }
        let mut config = asked.config;
        let mut claims = Claims::default();
        let mut sources = alloc::vec![Source::default()];
        sources[0].dev = new_dev();
        let mounter = Mounter::new(cred);
        let apart = |path: &Path| mounts.layer(path, cred);
        let trusted = cred.capable(Capability::SysAdmin);
        let prefix = Prefix::of(&config);
        let mut marks = false;
        let mut small = true;

        let mut upper = None;
        let mut work = None;
        let mut owner = (0, 0);
        if let Some(asked_upper) = &asked.upper {
            let asked_work = asked.work.as_ref().ok_or(Errno::EINVAL)?;
            let layer = layer_of(apart(&asked_upper.path)?, 0, 0);
            sources[0].of(&asked_upper.path, &config);
            claims.claim(&Real::root(&layer), config.index)?;
            let base = work_base(&layer, &asked_upper.path, &asked_work.path)?;
            claims.claim(&base, config.index)?;
            owner = asked_upper.path.stored(cred.fsuid, cred.fsgid)?;
            work = make_work(&mounter, &base, owner)?.filter(|_| !asked_upper.path.read_only());
            if let Some(work) = &work {
                marks = trusted || prefix == Prefix::User;
                marks = marks && takes_marks(&mounter, work, prefix);
                if !marks {
                    do_without_marks(&mut config);
                }
                if config.durable == Durable::Volatile {
                    leave_volatile(&mounter, &base, owner)?;
                }
                small &= has_small_numbers(&asked_upper.path) == Some(true);
            }
            upper = Some((layer, base));
        } else if asked.lower.len() == 1 {
            return Err(Errno::EINVAL);
        }
        if asked.data_only == asked.lower.len() {
            return Err(Errno::EINVAL);
        }

        let merged = asked.lower.len() - asked.data_only;
        let depth_of = |path: &Path| path.filesystem().depth();
        let named = asked.lower.iter().chain(&asked.upper);
        let depth = 1 + named.map(|layer| depth_of(&layer.path)).max().unwrap_or(0);
        if depth > MAX_DEPTH {
            return Err(Errno::EINVAL);
        }
        let mut tops = Vec::new();
        let mut data = Vec::new();
        for (at, lower) in asked.lower.iter().enumerate() {
            let handles = has_small_numbers(&lower.path);
            if at < merged {
                small &= handles.unwrap_or(false);
                let fs = source_of(
                    &mut sources,
                    &lower.path,
                    upper.is_some(),
                    &mut config,
                    new_dev,
                );
                tops.push(Real::root(&layer_of(apart(&lower.path)?, at + 1, fs)));
            } else {
                data.push(layer_of(apart(&lower.path)?, at + 1, sources.len()));
            }
            if upper.is_some() && handles.is_none() {
                config.index = false;
            }
        }
        let files = sources.len() - usize::from(upper.is_none());
        let numbers = match config.xino {
            _ if files == 1 => Numbers::Same,
            Xino::Off => Numbers::Apart,
            _ if small => Numbers::Tagged(32),
            _ => Numbers::Tagged((sources.len() - 1).ilog2() + 2),
        };
        let mut roots = check_overlaps(&asked)?;
        roots.extend(work.iter().map(Real::address));

        let uuid = match &upper {
            Some((layer, _)) if marks => {
                own_uuid(&mounter, &Real::root(layer), prefix, &mut config, &*host)
            }
            _ => None,
        };
        let (base, upper) = upper.map(|(layer, base)| (base, layer)).unzip();
        let seed = host.uuid();
        let filesystems = sources.iter().filter_map(|source| source.fs.as_ref());
        let in_name_of = filesystems.filter_map(|fs| fs.in_name_of()).next();
        let half = |at: usize| u64::from_le_bytes(seed[at..at + 8].try_into().unwrap_or_default());
        let mut shared = Shared {
            config,
            synchrony: Synchrony::default(),
            dev: new_dev(),
            upper: upper.clone(),
            tops: tops.into(),
            data,
            roots,
            sources,
            numbers,
            mounter,
            in_name_of,
            host,
            owner,
            ns: cred.user_ns.clone(),
            trusted,
            work,
            index: None,
            prefix,
            marks,
            read_only: AtomicBool::new(false),
            remembers: AtomicBool::new(true),
            name_lock: NameLock::new(),
            changes: SleepyMutex::new(()),
            nodes: Mutex::new(BTreeMap::new()),
            next_number: AtomicU64::new(1),
            next_temporary: AtomicU32::new(1),
            seed: (half(0), half(8)),
        };
        if let (Some(base), Some(upper), true) = (&base, &upper, config.index) {
            shared.index = open_index(&mut shared, base, &Real::root(upper))?;
        }
        shared.config.index = shared.index.is_some();

        let shared = Arc::new(shared);
        let root = root_of(&shared);
        let options = options::show(&asked, &shared.config, shared.numbers == Numbers::Same);
        Ok(Arc::new(Overlay {
            shared,
            root,
            options,
            uuid,
            depth,
            work_base: base,
            _claims: claims,
        }))
    }
}

impl FileSystem for Overlay {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.shared.name_lock)
    }

    fn dev(&self) -> Dev {
        self.shared.dev
    }

    fn layer(&self, at: usize) -> Option<&Path> {
        self.layers().nth(at)
    }

    fn is_served_here(&self) -> bool {
        let mut layers = self.layers();
        layers.any(|layer| layer.filesystem().is_served_here())
    }

    fn name(&self) -> &'static str {
        NAME
    }

    fn synchrony(&self) -> Option<&Synchrony> {
        Some(&self.shared.synchrony)
    }

    fn read_only(&self) -> bool {
        self.shared.writable().is_err()
    }

    fn depth(&self) -> u32 {
        self.depth
    }

    /// Those of the filesystem that changes go to.
    fn stats(&self) -> Option<FsStats> {
        let top = match &self.shared.upper {
            Some(upper) => upper,
            None => &self.shared.tops[0].layer,
        };
        let mut stats = top.root.filesystem().stats().unwrap_or(FsStats {
            block_size: vfs::PAGE_SIZE as u64,
            ..FsStats::default()
        });
        stats.magic = MAGIC;
        stats.name_max = vfs::NAME_MAX as u64;
        if let Some(uuid) = self.uuid {
            let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|byte| uuid[at + byte]));
            stats.fsid = [word(0) ^ word(8), word(4) ^ word(12)].map(|word| word as i32);
        }
        Some(stats)
    }

    fn keeps_acls(&self) -> bool {
        true
    }

    fn takes_owners(&self) -> bool {
        true
    }

    fn drop_caches(&self) -> usize {
        forget(|node| Arc::ptr_eq(&node.shared, &self.shared));
        0
    }

    fn sync(&self) -> Result<()> {
        match &self.shared.upper {
            Some(upper) if self.shared.syncs() => upper.root.filesystem().sync(),
            _ => Ok(()),
        }
    }

    /// The files that change are in the filesystem of the upper layer.
    fn start_change(&self) -> Result<usize> {
        match &self.shared.upper {
            Some(upper) => upper.root.filesystem().start_change(),
            None => Ok(0),
        }
    }

    fn end_change(&self, started: usize) {
        if let Some(upper) = &self.shared.upper {
            upper.root.filesystem().end_change(started);
        }
    }

    fn remount(&self, read_only: bool) -> Result<()> {
        if read_only {
            if !self.read_only() {
                self.sync()?;
            }
            self.shared.read_only.store(true, Ordering::Relaxed);
            return Ok(());
        }
        if self.shared.work.is_none() {
            return Err(Errno::EROFS);
        }
        self.shared.read_only.store(false, Ordering::Relaxed);
        Ok(())
    }

    fn options(&self) -> String {
        self.options.clone()
    }

    fn in_name_of(&self) -> Option<InNameOf> {
        self.shared.in_name_of
    }

    fn as_itself(&self, call: &mut dyn FnMut()) {
        self.shared.as_mounter(call);
    }

    fn unmounted(&self) {
        if !self.read_only() {
            let _ = self.sync();
        }
        self.shared.remembers.store(false, Ordering::Relaxed);
        forget(|node| Arc::ptr_eq(&node.shared, &self.shared));
    }
}

impl Source {
    /// Is the filesystem that `path` is on.
    fn of(&mut self, path: &Path, config: &Config) {
        let fs = path.filesystem().clone();
        self.uuid = match config.uuid {
            Uuid::Off => fs.uuid().map(|_| [0; 16]),
            _ => fs.uuid(),
        };
        self.fs = Some(fs);
    }
}

fn layer_of(root: Path, at: usize, fs: usize) -> Arc<Layer> {
    Arc::new(Layer {
        root,
        at,
        fs,
        marked: AtomicBool::new(false),
    })
}

fn same_filesystem(a: &Path, b: &dyn FileSystem) -> bool {
    core::ptr::addr_eq(&**a.filesystem(), b)
}

/// The number of the filesystem a lower layer is on.
fn source_of(
    sources: &mut Vec<Source>,
    path: &Path,
    changes: bool,
    config: &mut Config,
    new_dev: &mut dyn FnMut() -> Dev,
) -> usize {
    let known = sources.iter().position(|source| {
        let fs = source.fs.as_ref();
        fs.is_some_and(|fs| same_filesystem(path, &**fs))
    });
    if let Some(known) = known {
        sources[known].is_lower = true;
        return known;
    }
    let mut source = Source {
        dev: new_dev(),
        is_lower: true,
        ..Source::default()
    };
    source.of(path, config);
    // A handle would not say which of two filesystems it is for.
    let twins = sources
        .iter_mut()
        .filter(|other| changes && other.is_lower && other.uuid == source.uuid);
    let mut unknown = false;
    for twin in twins {
        (twin.uuid, unknown) = (None, true);
    }
    if unknown {
        source.uuid = None;
        config.index = false;
        if config.xino == Xino::Auto {
            config.xino = Xino::Off;
        }
    }
    sources.push(source);
    sources.len() - 1
}

/// Whether inode numbers on the filesystem of a file have 32 bits; `None`
/// if its files have no handles.
fn has_small_numbers(path: &Path) -> Option<bool> {
    let handle = path.filesystem().uuid().and(path.inode().handle())?;
    Some(handle.kind == SMALL_NUMBERS)
}

/// The work directory `work` for the upper layer `upper`, as a file of that
/// layer. `EINVAL` unless both are in one mount, and neither in the other.
fn work_base(layer: &Arc<Layer>, upper: &Path, work: &Path) -> Result<Real> {
    let within = |inner: &Path, outer: &Path| {
        let outer = Arc::as_ptr(outer.inode()).addr();
        let mut above = inner.lineage().into_iter();
        above.any(|inode| Arc::as_ptr(&inode).addr() == outer)
    };
    let one_mount = upper.mount_id() == work.mount_id();
    if !one_mount || within(upper, work) || within(work, upper) {
        return Err(Errno::EINVAL);
    }
    Ok(Real::root(layer).at(work.inode().clone()))
}

fn directory(owner: (u32, u32)) -> NewNode<'static> {
    NewNode {
        kind: NodeKind::Directory,
        perm: 0,
        uid: owner.0,
        gid: owner.1,
        acls: Acls::default(),
    }
}

/// The empty directory to make files in, without what an earlier mount left
/// there. `None` if there can be none, which leaves the overlay read-only.
/// `EINVAL` for one that a mount used that did not care for what is on the
/// disk, and that may have lost some of it.
fn make_work(mounter: &Mounter, base: &Real, owner: (u32, u32)) -> Result<Option<Real>> {
    if let Ok(true) = is_incompatible(mounter, base) {
        return Err(Errno::EINVAL);
    }
    let cleaned = mounter.clean(base, WORK);
    let made = cleaned.and_then(|()| mounter.create(base, WORK, directory(owner)));
    Ok(made.ok())
}

/// Whether an earlier mount left word in the work directory `base` that no
/// other may use it, as [`leave_volatile`] does.
fn is_incompatible(mounter: &Mounter, base: &Real) -> Result<bool> {
    let mut dir = base.clone();
    for name in [WORK, INCOMPATIBLE] {
        match mounter.child(&dir, name)? {
            Some(found) if found.metadata().is_dir() => dir = found,
            _ => return Ok(false),
        }
    }
    mounter.may(&dir, Access::READ)?;
    Ok(!dir.list(None)?.is_empty())
}

/// Whether the upper layer takes the overlay's attributes.
fn takes_marks(mounter: &Mounter, work: &Real, prefix: Prefix) -> bool {
    let name = Mark::Opaque.name(prefix);
    let set = mounter
        .may_mark(work, prefix)
        .and_then(|()| work.inode.setxattr(&name, b"0", 0));
    set.and_then(|()| work.inode.removexattr(&name)).is_ok()
}

/// Turns off what takes attributes in the upper layer.
fn do_without_marks(config: &mut Config) {
    config.redirect = Redirect::NoFollow;
    (config.metacopy, config.index) = (false, false);
    if matches!(config.uuid, Uuid::Auto | Uuid::On) {
        config.uuid = Uuid::Null;
    }
    if config.xino == Xino::Auto {
        config.xino = Xino::Off;
    }
}

/// Leaves a sign in the work directory that keeps the layer from being
/// mounted again.
fn leave_volatile(mounter: &Mounter, base: &Real, owner: (u32, u32)) -> Result<()> {
    let mut dir = base.clone();
    for name in [WORK, INCOMPATIBLE, b"volatile"] {
        dir = match mounter.child(&dir, name)? {
            Some(found) => found,
            None => mounter.create(&dir, name, directory(owner))?,
        };
    }
    let sign = NewNode {
        kind: NodeKind::Regular,
        ..directory(owner)
    };
    mounter.create(&dir, b"dirty", sign).map(drop)
}

/// The addresses of the roots of the layers. `ELOOP` if one of them is in
/// another, where a change of that would change it too.
fn check_overlaps(asked: &Asked) -> Result<Vec<usize>> {
    let address = |path: &Path| Arc::as_ptr(path.inode()).addr();
    let mut roots: Vec<usize> = Vec::new();
    let own = asked.upper.iter().chain(&asked.work);
    for layer in own.chain(&asked.lower) {
        let root = address(&layer.path);
        if roots.contains(&root) {
            return Err(Errno::ELOOP);
        }
        roots.push(root);
    }
    for layer in &asked.lower {
        let above = layer.path.lineage();
        let mut above = above.iter().skip(1);
        if above.any(|inode| roots.contains(&Arc::as_ptr(inode).addr())) {
            return Err(Errno::ELOOP);
        }
    }
    Ok(roots)
}

/// The number of the overlay, which is written down in its upper layer. One
/// that was used without a number goes without.
fn own_uuid(
    mounter: &Mounter,
    upper: &Real,
    prefix: Prefix,
    config: &mut Config,
    host: &dyn Host,
) -> Option<[u8; 16]> {
    if !matches!(config.uuid, Uuid::Auto | Uuid::On) {
        return None;
    }
    let name = Mark::Uuid.name(prefix);
    if let Ok(known) = upper.inode.getxattr(&name) {
        if let Ok(known) = known.try_into() {
            return Some(known);
        }
    }
    let used = upper.inode.getxattr(&Mark::Impure.name(prefix)).is_ok();
    let uuid = host.uuid();
    let kept = || {
        mounter.may_mark(upper, prefix)?;
        upper.inode.setxattr(&name, &uuid, 0)
    };
    if config.uuid == Uuid::Auto && used || kept().is_err() {
        config.uuid = Uuid::Null;
        return None;
    }
    config.uuid = Uuid::On;
    Some(uuid)
}

/// The directory of the index, after a look at whether it belongs to these
/// layers: `ESTALE` if not. Where it cannot be made the overlay is
/// read-only.
fn open_index(shared: &mut Shared, base: &Real, upper: &Real) -> Result<Option<Real>> {
    let mounter = &shared.mounter;
    if shared.work.is_none() {
        return Ok(None);
    }
    let Some(origin) = shared.origin_of(&shared.tops[0]) else {
        return Ok(None);
    };
    matches_mark(shared, upper, Mark::Origin, &origin)?;
    let found = mounter.child(base, INDEX);
    let index = found.and_then(|found| match found {
        Some(index) => Ok(index),
        None => mounter.create(base, INDEX, directory(shared.owner)),
    });
    let Ok(index) = index else {
        shared.work = None;
        return Ok(None);
    };
    let Some(of_upper) = shared.origin_of(upper) else {
        return Ok(None);
    };
    matches_mark(shared, &index, Mark::Upper, &of_upper)?;
    mounter.may(&index, Access::READ | Access::EXEC)?;
    for entry in index.list(None)? {
        let Some(file) = index.child(&entry.name, None)? else {
            continue;
        };
        if is_orphan(shared, &file, &file.metadata()) {
            mounter.clean(&index, &entry.name)?;
        }
    }
    Ok(Some(index))
}

/// Has the mark of `real` say `origin`. `ESTALE` if it says something else.
fn matches_mark(shared: &Shared, real: &Real, mark: Mark, origin: &Origin) -> Result<()> {
    match shared.mark(real, mark) {
        Some(known) => match Origin::decode(&known) {
            // The flag for what is in an upper layer does not count.
            Some(known) if known == *origin => Ok(()),
            _ => Err(Errno::ESTALE),
        },
        None => shared.set_mark(real, mark, &origin.encode(), Ok(())),
    }
}

/// Whether a file of the index is there for no file of the overlay: its last
/// name went away, or that of the file it came from.
fn is_orphan(shared: &Shared, file: &Real, meta: &Metadata) -> bool {
    if is_whiteout(meta) {
        return true;
    }
    let origin = shared.mark(file, Mark::Origin);
    let origin = origin.and_then(|origin| Origin::decode(&origin));
    let came = origin.and_then(|origin| shared.find_origin(&origin));
    came.is_none() || meta.nlink == 1 && shared.has_no_names(file)
}

fn root_of(shared: &Arc<Shared>) -> Arc<Node> {
    let mut marked = false;
    let above_last = shared.tops.len() - 1;
    for top in &shared.tops[..above_last] {
        if shared.mark(top, Mark::Opaque).as_deref() == Some(b"x") {
            top.layer.marked.store(true, Ordering::Relaxed);
            marked = true;
        }
    }
    let upper = shared.upper.as_ref().map(Real::root);
    let impure = upper
        .as_ref()
        .and_then(|upper| shared.mark(upper, Mark::Impure));
    Node::new(
        shared,
        Body {
            upper,
            lower: shared.tops.clone(),
            whole: true,
            lazy: None,
            came: None,
            redirect: None,
            opaque: false,
            impure: impure.is_some(),
            marked,
            indexed: None,
            gone: false,
            covered: false,
        },
    )
}
