//! The mounts of all namespaces, and where in them somebody has a file.
//!
//! Nothing changes a tree or a directory meanwhile.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use cred::{record::Leaving as UserNamespaces, UserNs};
use handover::{
    parts::{self, MountedFilesystem, NamedFile, NextNumbers, Place, INITIAL},
    Bytes, Record, Why,
};
use landlock::Pin;

use super::{gone, no_memory};
use crate::{
    confine,
    dentry::Dentry,
    inode::same_object,
    mount::{self, tree, Mount, MountFlags, Mounted},
    propagation::{self, Group, Stock},
    Errno, FileSystem, Inode, MountNs, Path,
};

/// A filesystem as the record has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    pub number: u32,
    /// The kernel makes its files itself, and the next one makes others under
    /// the same names.
    pub is_made: bool,
    /// Its files have the same numbers under the next kernel.
    pub keeps_numbers: bool,
    /// A server has its files or those of one of its [layers](FileSystem::layer),
    /// on another machine or a program here, and a look at a name would wait for
    /// that.
    /// The next kernel finds every one by a number that the record has.
    pub is_elsewhere: bool,
}

/// Says how the record has a filesystem, or why it cannot. The second argument
/// says whether it is one that the kernel has for itself.
pub type Know<'a> = dyn FnMut(&Arc<dyn FileSystem>, bool) -> Result<Known, Why> + 'a;

/// Why the next kernel does not find a file by its number.
pub const MADE: &str = "a filesystem whose files the kernel makes itself";

/// Files, each with the number of its filesystem.
pub type HeldFiles = Vec<(u32, Arc<dyn Inode>)>;

/// What the record of a filesystem has to know of those who use it.
#[derive(Default)]
pub struct Held {
    /// Files that no name leads to, in filesystems of their own.
    pub nameless: HeldFiles,
    /// All that have a place in filesystems of [servers](Known::is_elsewhere)
    /// without layers, and those that somebody has there without one.
    pub elsewhere: HeldFiles,
    /// The filesystems with [layers](FileSystem::layer), and the number of the
    /// mount that each of these is in.
    pub layered: Vec<(u32, Vec<u32>)>,
    /// The files of those that somebody has, some of them more than once.
    pub in_layers: HeldFiles,
}

/// Why no record has a place for the mount that `path` is in, if none has.
pub fn in_the_way(path: &Path) -> Option<&'static str> {
    why_not(&path.mount)
}

fn why_not(mount: &Mount) -> Option<&'static str> {
    if !mount.covers.lock().is_empty() {
        return Some("a mount that covers one out of the tree");
    }
    // The next kernel has the mounts before the processes.
    let place = mount.mountpoint().map(|at| at.dentry.clone());
    let is_in_one = place.iter().chain([&mount.root]).any(is_of_process);
    is_in_one.then_some("a mount in the directory of a process")
}

/// What a rule of Landlock with this `pin` is on, as it is named in its
/// filesystem, and why no record has a place for that, if none has. `why_not`
/// says it of a filesystem.
pub fn rule_in_the_way(
    pin: &Pin,
    why_not: impl Fn(&Arc<dyn FileSystem>) -> Option<&'static str>,
) -> Option<(Vec<u8>, &'static str)> {
    let Some((mounted, dentry)) = confine::file_of(pin) else {
        return pin.stands().then(|| (b"a file".to_vec(), NOT_MOUNTED));
    };
    let of_process = is_of_process(&dentry).then_some(OF_A_PROCESS);
    let why = of_process.or_else(|| why_not(&mounted.fs))?;
    let mut names = Vec::new();
    let mut at = Some(dentry);
    while let Some(dentry) = at {
        at = dentry.parent();
        if at.is_some() || names.is_empty() {
            names.push(dentry.name());
        }
    }
    let mut whole = Vec::new();
    for name in names.iter().rev() {
        whole.push(b'/');
        whole.extend_from_slice(name);
    }
    Some((whole, why))
}

const OF_A_PROCESS: &str = "the directory of a process";
/// The kernel has the files of some filesystems whether these are mounted or
/// not, and a rule on one counts wherever that is mounted again.
const NOT_MOUNTED: &str = "a filesystem that is not mounted there any more";

/// Whether the file at `dentry` is about a process that is there.
fn is_of_process(dentry: &Arc<Dentry>) -> bool {
    if !dentry.inode().is_of_process() {
        return false;
    }
    let mut at = dentry.clone();
    while let Some(directory) = at.parent() {
        if at.is_unlinked() || !leads(&directory, &at.name(), &at).unwrap_or(true) {
            return false;
        }
        at = directory;
    }
    true
}

/// What is known so far of the mounts and files that go into a record.
pub struct Leaving<'a> {
    know: &'a mut Know<'a>,
    mounted: Vec<(Arc<Mounted>, Known, MountedFilesystem)>,
    /// The number of each of those, by its address, which stays taken as long
    /// as `mounted` has it.
    mounted_at: BTreeMap<*const Mounted, u32>,
    files: Vec<(Arc<Dentry>, NamedFile)>,
    /// The number of each file, by the address of its dentry, which stays
    /// taken as long as this has the dentry.
    numbers: BTreeMap<*const Dentry, u32>,
    mounts: Vec<parts::Mount>,
    /// Whose ids own the files of which of them, by their places in `mounts`.
    owners: Vec<(usize, UserNs)>,
    /// The number of each mount, by its id.
    ids: BTreeMap<u64, u32>,
    /// The filesystems with layers, by their addresses, which stay taken as
    /// long as this has them.
    layered: BTreeMap<*const (), Layered>,
    /// Files of those that somebody has without a place.
    in_layers: HeldFiles,
    /// The same in filesystems of [servers](Known::is_elsewhere) that have no
    /// layers.
    elsewhere: HeldFiles,
    stock: Stock,
}

/// A filesystem that is made of others.
struct Layered {
    known: Known,
    mounts: Vec<u32>,
    _own: Arc<dyn FileSystem>,
}

impl<'a> Leaving<'a> {
    pub fn new(know: &'a mut Know<'a>) -> Self {
        Self {
            know,
            mounted: Vec::new(),
            mounted_at: BTreeMap::new(),
            files: Vec::new(),
            numbers: BTreeMap::new(),
            mounts: Vec::new(),
            owners: Vec::new(),
            ids: BTreeMap::new(),
            layered: BTreeMap::new(),
            in_layers: HeldFiles::new(),
            elsewhere: HeldFiles::new(),
            stock: Stock::default(),
        }
    }

    /// Adds all mounts of `namespace`, which has this `number`. Those of the
    /// first one come before any other, and those of all namespaces before any
    /// place.
    pub fn add_tree(&mut self, namespace: &MountNs, number: u32) -> Result<(), Why> {
        let all = {
            let _tree = tree();
            namespace.bottom().tree().map_err(no_memory)?
        };
        all.iter()
            .try_for_each(|mount| self.add_mount(mount, Some(number)))
    }

    /// Where a program has the file at `path`.
    pub fn place(&mut self, path: &Path) -> Result<Place, Why> {
        let mount: &Arc<Mount> = &path.mount;
        if !mount.internal && !self.ids.contains_key(&mount.id) {
            if mount.ns().is_some() {
                return Err(Why::Value("a mount of a namespace that nobody is in"));
            }
            self.add_mount(mount, None)?;
        }
        Ok(Place {
            mount: self.ids.get(&mount.id).copied().unwrap_or(0),
            file: self.file(&mount.fs, &path.dentry, internal_id(mount))?,
        })
    }

    /// The number of the file that a rule of Landlock with this `pin` is on, or
    /// nothing if nobody can reach that any more.
    pub fn ruled(&mut self, pin: &Pin) -> Result<Option<u32>, Why> {
        let Some((mounted, dentry)) = confine::file_of(pin) else {
            return match pin.stands() {
                true => Err(Why::Value(NOT_MOUNTED)),
                false => Ok(None),
            };
        };
        // The next kernel has the domains before the processes.
        match is_of_process(&dentry) {
            true => Err(Why::Value(OF_A_PROCESS)),
            false => self.file(&mounted, &dentry, None).map(Some),
        }
    }

    /// How the record has `filesystem`, whether or not it is mounted.
    pub fn known(&mut self, filesystem: &Arc<dyn FileSystem>) -> Result<Known, Why> {
        let at = Arc::as_ptr(filesystem).cast();
        if let Some(own) = self.layered.get(&at) {
            return Ok(own.known);
        }
        // Those below have lower numbers.
        let mut mounts = Vec::new();
        while let Some(Path { mount, .. }) = filesystem.layer(mounts.len()) {
            self.add_mount(mount, None)?;
            push(&mut mounts, self.ids[&mount.id])?;
        }
        let known = (self.know)(filesystem, false)?;
        if !mounts.is_empty() {
            self.stock.take().map_err(no_memory)?;
            let own = Layered {
                known,
                mounts,
                _own: filesystem.clone(),
            };
            self.layered.insert(at, own);
        }
        Ok(known)
    }

    /// The number of `filesystem` for who has its file `inode` without a place,
    /// if the next kernel finds that file by its number.
    pub fn number_of(
        &mut self,
        filesystem: &Arc<dyn FileSystem>,
        inode: &Arc<dyn Inode>,
    ) -> Result<u32, Why> {
        let known = self.known(filesystem)?;
        let list = match filesystem.layer(0) {
            Some(_) => &mut self.in_layers,
            None if known.is_elsewhere => &mut self.elsewhere,
            None if known.keeps_numbers => return Ok(known.number),
            None => return Err(Why::Value(MADE)),
        };
        push(list, (known.number, inode.clone()))?;
        Ok(known.number)
    }

    /// Puts everything into `record`, with the user namespaces of mounts and of
    /// filesystems among `users`. The next filesystem without a disk gets the
    /// minor number `device`.
    pub fn finish(
        mut self,
        record: &mut Record,
        users: &mut UserNamespaces,
        device: u32,
    ) -> Result<Held, Why> {
        // Not in `add_file`, which overlays on overlays put deep in the stack:
        // a look may have to wait for a disk.
        for at in 0..self.files.len() {
            self.files[at].1.is_gone = self.is_gone(at)?;
        }
        for (mounted, _, part) in &mut self.mounted {
            part.owner = users.number_of(&mounted.owner).map_err(no_memory)?;
        }
        for (at, owners) in &self.owners {
            self.mounts[*at].owners = users.number_of(owners).map_err(no_memory)?;
        }
        let mut held = Held {
            in_layers: self.in_layers,
            elsewhere: self.elsewhere,
            ..Held::default()
        };
        for (dentry, part) in &self.files {
            let (mounted, known, _) = &self.mounted[part.mounted as usize - 1];
            let list = match mounted.fs.layer(0) {
                Some(_) => &mut held.in_layers,
                None if known.is_elsewhere => &mut held.elsewhere,
                None if part.is_gone && !known.is_made => &mut held.nameless,
                None => continue,
            };
            push(list, (known.number, dentry.inode().clone()))?;
        }
        for (_, own) in self.layered {
            push(&mut held.layered, (own.known.number, own.mounts))?;
        }
        record.mounted_filesystems = room(self.mounted.len())?;
        let mounted = self.mounted.into_iter().map(|(_, _, part)| part);
        record.mounted_filesystems.extend(mounted);
        record.named_files = room(self.files.len())?;
        record
            .named_files
            .extend(self.files.into_iter().map(|(_, part)| part));
        record.mounts = self.mounts;
        record.next_numbers = Some(NextNumbers {
            mount: mount::NEXT_ID.load(Ordering::Relaxed),
            group: propagation::NEXT_GROUP.load(Ordering::Relaxed),
            device,
            namespace_files: None,
        });
        Ok(held)
    }

    fn add_mount(&mut self, mount: &Arc<Mount>, tree: Option<u32>) -> Result<(), Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Mount {
            id,
            // Follows from the id.
            slots: _,
            fs,
            root,
            internal,
            usage,
            kept_flags,
            locked,
            // Follows from those on it.
            has_locked: _,
            expiring,
            owners,
            // `why_not` looks at it.
            covers: _,
            place,
            // These say themselves where they are.
            above: _,
            sharing,
            // How this kernel counts the uses of a mount.
            shares: _,
            listed: _,
        } = &**mount;
        if let Some(why) = why_not(mount) {
            return Err(Why::Value(why));
        }
        let at = place.read().at.clone();
        let place = at.map(|at| self.place(&at)).transpose()?;
        let root = self.file(fs, root, None)?;
        let (peers, master, is_unbindable) = {
            let sharing = sharing.lock();
            let id = |group: &Option<Arc<Group>>| group.as_ref().map_or(0, |group| group.id);
            (id(&sharing.peers), id(&sharing.master), sharing.unbindable)
        };
        let number = number_after(self.mounts.len())?;
        let part = parts::Mount {
            number,
            id: *id,
            mounted: self.mounted(fs, None)?,
            root,
            place,
            tree,
            is_internal: *internal,
            flags: usage.flags().0,
            kept_flags: kept_flags.load(Ordering::Relaxed),
            is_locked: locked.load(Ordering::Relaxed),
            is_expiring: expiring.load(Ordering::Relaxed),
            peers,
            master,
            is_unbindable,
            // `finish` knows it.
            owners: INITIAL,
        };
        if let Some(owners) = owners.get() {
            push(&mut self.owners, (self.mounts.len(), owners.clone()))?;
        }
        self.stock.take().map_err(no_memory)?;
        self.ids.insert(*id, number);
        push(&mut self.mounts, part)
    }

    /// The number of `mounted`, of which `internal` is the mount if the kernel
    /// has it for itself.
    fn mounted(&mut self, mounted: &Arc<Mounted>, internal: Option<u64>) -> Result<u32, Why> {
        if let Some(&number) = self.mounted_at.get(&Arc::as_ptr(mounted)) {
            let (_, _, part) = &self.mounted[number as usize - 1];
            // One of these is of a mount that nobody has put anywhere yet.
            return match part.internal == internal {
                true => Ok(number),
                false => Err(Why::Value("a mount that is being made")),
            };
        }
        // Without `..`, as whoever adds a field has to see to it here.
        let Mounted {
            fs,
            // The first of its files.
            root: _,
            // `finish` asks for its number.
            owner: _,
            source,
            usage,
            strays,
            // Follows from the mounts.
            shows_part: _,
            // Those that have the rules ask for the numbers of their files.
            ruled: _,
        } = &**mounted;
        let known = match internal {
            Some(_) => (self.know)(fs, true)?,
            None => self.known(fs)?,
        };
        let number = number_after(self.mounted.len())?;
        let part = MountedFilesystem {
            number,
            filesystem: known.number,
            owner: INITIAL,
            source: source.as_deref().map(bytes_of).transpose()?,
            is_read_only: usage.flags().contains(MountFlags::RDONLY),
            has_strays: strays.load(Ordering::Relaxed) != 0,
            internal,
        };
        self.stock.take().map_err(no_memory)?;
        push(&mut self.mounted, (mounted.clone(), known, part))?;
        self.mounted_at.insert(Arc::as_ptr(mounted), number);
        Ok(number)
    }

    /// The number of the file at `dentry`, after those of its directories.
    fn file(
        &mut self,
        mounted: &Arc<Mounted>,
        dentry: &Arc<Dentry>,
        internal: Option<u64>,
    ) -> Result<u32, Why> {
        let of = self.mounted(mounted, internal)?;
        let mut line = Vec::new();
        let mut at = Some(dentry.clone());
        let mut number = 0;
        while let Some(dentry) = at {
            if let Some(known) = self.numbers.get(&Arc::as_ptr(&dentry)) {
                number = *known;
                break;
            }
            at = dentry.parent();
            push(&mut line, dentry)?;
        }
        while let Some(dentry) = line.pop() {
            number = self.add_file(of, dentry, number)?;
        }
        Ok(number)
    }

    /// Adds the file at `dentry`, whose directory has the number `directory`.
    fn add_file(&mut self, of: u32, dentry: Arc<Dentry>, directory: u32) -> Result<u32, Why> {
        let (mounted, known, _) = &self.mounted[of as usize - 1];
        // The file of a namespace, which the next kernel finds by its number.
        let is_alone = dentry.name_alone().is_some();
        let keeps_number = is_alone || !known.is_made;
        let may_be_alone = is_alone && known.is_made;
        if directory == 0 && !may_be_alone && !Arc::ptr_eq(&dentry, &mounted.root) {
            return Err(Why::Value("a file in no directory"));
        }
        let number = number_after(self.files.len())?;
        let part = NamedFile {
            number,
            mounted: of,
            directory,
            name: bytes_of(&dentry.name())?,
            inode: keeps_number.then(|| dentry.inode().kept_number()),
            made: (!keeps_number).then(|| gone::made(&dentry)),
            // `finish` knows it.
            is_gone: false,
        };
        self.stock.take().map_err(no_memory)?;
        self.numbers.insert(Arc::as_ptr(&dentry), number);
        push(&mut self.files, (dentry, part))?;
        Ok(number)
    }

    /// Whether the name of the file at this place in `files` leads nowhere any
    /// more, or to another file. It is known of the directory, which comes
    /// before.
    fn is_gone(&self, at: usize) -> Result<bool, Why> {
        let (dentry, part) = &self.files[at];
        let Some(directory) = part.directory.checked_sub(1) else {
            return Ok(false);
        };
        let (directory, above) = &self.files[directory as usize];
        if above.is_gone || dentry.is_unlinked() {
            return Ok(true);
        }
        let (_, known, _) = &self.mounted[part.mounted as usize - 1];
        Ok(!known.is_elsewhere && !leads(directory, &dentry.name(), dentry)?)
    }
}

/// The id of `mount` if it is in no tree and the kernel has it for itself.
fn internal_id(mount: &Mount) -> Option<u64> {
    mount.internal.then_some(mount.id)
}

/// Whether `name` in `directory` is the file at `dentry`. A driver removes the
/// node of its device without a look at who has it open.
pub(super) fn leads(directory: &Dentry, name: &[u8], dentry: &Dentry) -> Result<bool, Why> {
    match directory.inode().lookup(name) {
        Ok(inode) => Ok(same_object(&inode, dentry.inode())),
        Err(Errno::ENOENT) => Ok(false),
        Err(Errno::ENOMEM) => Err(Why::NoMemory),
        Err(_) => Err(Why::Value("a directory that cannot be read")),
    }
}

fn number_after(count: usize) -> Result<u32, Why> {
    u32::try_from(count + 1).map_err(|_| Why::Value("too many of them"))
}

fn room<T>(count: usize) -> Result<Vec<T>, Why> {
    crate::room(count).map_err(no_memory)
}

fn push<T>(list: &mut Vec<T>, item: T) -> Result<(), Why> {
    asked::push(list, item).map_err(no_memory)
}

fn bytes_of(bytes: &[u8]) -> Result<Bytes, Why> {
    let mut copy = room(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(Bytes(copy))
}
