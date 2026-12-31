//! The mounts of the last kernel, and the places that its programs had files
//! at, made again from the record.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{mem::take, sync::atomic::Ordering};

use cred::{record::Arrived as UserNamespaces, UserNs};
use handover::{
    parts::{self, Kind, Made, MountedFilesystem, NamedFile, Place, INITIAL},
    ByKey, Bytes, Record, Why,
};
use landlock::{Object, Pin};

use super::{gone::Gone, no_memory};
use crate::{
    confine,
    dentry::Dentry,
    hold::Hold,
    mount::{self, Mount, MountFlags, Mounted},
    propagation::{self, Group},
    Errno, FileSystem, FileType, Inode, MountNs, NewMount, Path,
};

/// Where a kernel has the files of the filesystems that go on.
pub trait Files {
    /// The filesystem that has this number in the record. `mounts` has those
    /// that are there by then, among them the ones of its layers.
    fn filesystem(&mut self, number: u32, mounts: &Mounts<'_>) -> Result<Arc<dyn FileSystem>, Why>;

    /// The root of the filesystem as the kernel has it for itself, outside
    /// every tree.
    fn internal(&self, filesystem: u32) -> Option<Path>;

    /// A file of the filesystem that no name leads to, or any of one whose
    /// files are [known](Files::knows_numbers).
    fn inode(&self, filesystem: u32, inode: u64) -> Option<Arc<dyn Inode>>;

    /// Whether every file in the record that is of this filesystem is found by
    /// its number, so that no name is looked for: a server, a program or a disk
    /// would take its time to answer, while no program runs.
    fn knows_numbers(&self, filesystem: u32) -> bool;

    /// The file of the namespace whose number is `inode`. Those of mounts are
    /// among `trees`, by their numbers in the record.
    fn namespace(&self, inode: u64, trees: &Trees) -> Option<Arc<dyn Inode>>;
}

/// The namespaces of mounts: the first one, and the others in the order of
/// their numbers, with the trees that are in none.
pub struct Trees {
    first: Arc<MountNs>,
    others: Vec<(u32, Arc<MountNs>)>,
}

impl Trees {
    /// The one with this number in the record.
    pub fn with_number(&self, number: u32) -> Option<&Arc<MountNs>> {
        if number == INITIAL {
            return Some(&self.first);
        }
        let at = self.others.binary_search_by_key(&number, |(own, _)| *own);
        Some(&self.others[at.ok()?].1)
    }
}

/// The roots of mounts, by their numbers in the record.
pub struct Mounts<'a>(&'a [(u32, Arc<Mount>)]);

impl Mounts<'_> {
    pub fn root(&self, number: u32) -> Option<Path> {
        Some(root_of(find(self.0, number)?))
    }
}

fn find(mounts: &[(u32, Arc<Mount>)], number: u32) -> Option<&Arc<Mount>> {
    let at = mounts.binary_search_by_key(&number, |(own, _)| *own);
    Some(&mounts[at.ok()?].1)
}

/// The mounts, and the files that places are made of as somebody asks for
/// them: one of the kernel's own may only be there once its programs are. What
/// nobody took from here is gone with this.
pub struct Arrived {
    names: Names,
    /// The places in `names.mounted` of each filesystem, by its number.
    mounted: ByKey<u32, usize>,
    mounts: Vec<(u32, Arc<Mount>)>,
    let_go: Vec<Vec<u8>>,
}

impl Arrived {
    /// Makes the mounts in `record`, which passed its checks, and takes what is
    /// about them out of it. This comes before the kernel makes any mount
    /// itself, whose id could be that of one of these. Whoever makes its
    /// programs gives them the same `users`.
    pub fn build(
        record: &mut Record,
        files: &mut dyn Files,
        users: &UserNamespaces,
    ) -> Result<Arrived, Why> {
        let next = record.next_numbers.take();
        let next = next.ok_or(Why::Value("no mounts"))?;
        mount::NEXT_ID.fetch_max(next.mount, Ordering::Relaxed);
        propagation::NEXT_GROUP.fetch_max(next.group, Ordering::Relaxed);
        let mut owners = room(record.mounted_filesystems.len())?;
        for part in &record.mounted_filesystems {
            owners.push(users.get(part.owner)?);
        }
        // A mount may show one that is made after its own, so all are there
        // before any mount is.
        let first = MountNs::arrived();
        let mut others = Vec::new();
        for left in &record.namespaces {
            if left.kind == Kind::Mounts {
                let own = first.next_arrived(left.inode, users.get(left.owner)?, left.maker);
                asked::push(&mut others, (left.number, own)).map_err(no_memory)?;
            }
        }
        for left in &record.apart_trees {
            let own = first.apart_again(users.get(left.owner)?);
            asked::push(&mut others, (left.number, own)).map_err(no_memory)?;
        }
        let mut names = Names {
            trees: Trees { first, others },
            owners,
            mounted: with_nothing(take(&mut record.mounted_filesystems))?,
            files: with_nothing(take(&mut record.named_files))?,
        };
        let parts = take(&mut record.mounts);
        let mut mounts = room(parts.len())?;
        // By the number of their namespace.
        let mut trees: BTreeMap<u32, Vec<Arc<Mount>>> = BTreeMap::new();
        let mut groups = BTreeMap::new();
        // Those whose place is gone, and all that are on one of them. The
        // numbers rise.
        let mut out = Vec::new();
        let mut let_go = Vec::new();
        for part in &parts {
            let (mount, place) = make(part, &mut names, &mounts, files)?;
            if part.owners != INITIAL {
                mount.set_owners(&users.get(part.owners)?);
            };
            let is_gone = place
                .as_ref()
                .is_some_and(|at| Gone::at(at.inode()).is_some());
            let is_on_one = |place: &Place| out.binary_search(&place.mount).is_ok();
            mounts.push((part.number, mount.clone()));
            if is_gone || part.place.as_ref().is_some_and(is_on_one) {
                asked::push(&mut out, part.number).map_err(no_memory)?;
                let tree = part.tree.and_then(|tree| trees.get(&tree));
                let place = place
                    .filter(|_| is_gone)
                    .zip(tree.and_then(|tree| tree.first()));
                if let Some((place, bottom)) = place {
                    let name = place.name_from(&root_of(bottom));
                    asked::push(&mut let_go, name).map_err(no_memory)?;
                }
                continue;
            }
            if let Some(place) = place {
                if place.mount.is_under_one(&place.dentry) {
                    return Err(Why::Value("two mounts in one place"));
                }
                mount.put(place);
            }
            relate(&mount, part, &mut groups);
            if let Some(tree) = part.tree {
                asked::push(trees.entry(tree).or_default(), mount).map_err(no_memory)?;
            }
        }
        let namespaces = names
            .trees
            .others
            .iter()
            .map(|(number, own)| (*number, own));
        for (number, own) in [(INITIAL, &names.trees.first)]
            .into_iter()
            .chain(namespaces)
        {
            let tree = trees.get(&number).map_or(&[][..], |tree| tree);
            own.settle_again(tree).map_err(no_memory)?;
        }
        let mounted = names.mounted.iter().enumerate();
        let mounted = ByKey::of(mounted.map(|(place, (part, _))| (part.filesystem, place)))?;
        Ok(Arrived {
            let_go,
            names,
            mounted,
            mounts,
        })
    }

    pub fn namespace(&self) -> &Arc<MountNs> {
        &self.names.trees.first
    }

    /// The one with this number in the record.
    pub fn with_number(&self, number: u32) -> Option<&Arc<MountNs>> {
        self.names.trees.with_number(number)
    }

    /// The filesystem with this number in the record as it is mounted, if it is.
    /// What [`Files`] has may be another handle to it, which goes as it came.
    pub fn filesystem(&self, number: u32) -> Option<&Arc<dyn FileSystem>> {
        let mut own = self.mounted.with(number);
        let mounted = own.find_map(|place| self.names.mounted[place].1.as_ref());
        mounted.map(|mounted| &mounted.fs)
    }

    /// The id of the mount of the `filesystem` with this number that the last
    /// kernel had for itself, if somebody has a file of it.
    pub fn internal_mount(&self, filesystem: u32) -> Option<u64> {
        let mut own = self.mounted.with(filesystem);
        own.find_map(|place| self.names.mounted[place].0.internal)
    }

    /// Where there were mounts on files that are gone. They are in no tree any
    /// more, with those that were on them.
    pub fn let_go(&self) -> &[Vec<u8>] {
        &self.let_go
    }

    /// How a rule of Landlock names the `file` with this number in the record,
    /// what keeps that, and whether it is a directory.
    pub fn ruled(&mut self, file: u32, files: &mut dyn Files) -> Result<(Object, Pin, bool), Why> {
        let mounts = Mounts(&self.mounts);
        let dentry = self.names.dentry(file, &mounts, files)?;
        let of = self.names.files[self.names.place_of(file)?].0.mounted;
        let (mounted, _) = self.names.mounted(of, &mounts, files)?;
        let (object, pin) = confine::rule_on(&mounted, &dentry);
        Ok((object, pin, dentry.file_type() == FileType::Directory))
    }

    /// The location that the last kernel had at `place`.
    pub fn path(&mut self, place: &Place, files: &mut dyn Files) -> Result<Path, Why> {
        locate(place, &mut self.names, &self.mounts, files)
    }
}

/// The numbers of all rise.
struct Names {
    trees: Trees,
    mounted: Vec<(MountedFilesystem, Option<Arc<Mounted>>)>,
    /// The user namespace of each of those.
    owners: Vec<UserNs>,
    files: Vec<(NamedFile, Option<Arc<Dentry>>)>,
}

impl Names {
    fn place_of(&self, file: u32) -> Result<usize, Why> {
        let place = self.files.binary_search_by_key(&file, |(at, _)| at.number);
        place.map_err(|_| Why::Value("no such file"))
    }

    /// The filesystem `number` as it is mounted, and its number in the record.
    fn mounted(
        &mut self,
        number: u32,
        mounts: &Mounts<'_>,
        files: &mut dyn Files,
    ) -> Result<(Arc<Mounted>, u32), Why> {
        let place = self
            .mounted
            .binary_search_by_key(&number, |(at, _)| at.number);
        let place = place.map_err(|_| Why::Value(NO_FILESYSTEM))?;
        let (part, made) = &mut self.mounted[place];
        if let Some(made) = made {
            return Ok((made.clone(), part.filesystem));
        }
        let mounted = match part.internal.is_some() {
            true => {
                let root = files.internal(part.filesystem);
                root.ok_or(Why::Value(NO_FILESYSTEM))?.mount.fs.clone()
            }
            false => {
                let fs = files.filesystem(part.filesystem, mounts)?;
                let with = NewMount {
                    source: part.source.take().map(|Bytes(source)| source),
                    read_only: part.is_read_only,
                    owner: self.owners[place].clone(),
                    ..NewMount::default()
                };
                let (mounted, _) = Mounted::new(fs, with);
                mounted
                    .strays
                    .store(part.has_strays.into(), Ordering::Relaxed);
                mounted
            }
        };
        *made = Some(mounted.clone());
        Ok((mounted, part.filesystem))
    }

    /// The dentry of `file`, after those of the directories that it is in.
    fn dentry(
        &mut self,
        file: u32,
        mounts: &Mounts<'_>,
        files: &mut dyn Files,
    ) -> Result<Arc<Dentry>, Why> {
        let mut line = Vec::new();
        let mut next = file;
        let mut above = None;
        while next != 0 {
            let place = self.place_of(next)?;
            let (part, made) = &self.files[place];
            if let Some(made) = made {
                above = Some(made.clone());
                break;
            }
            next = part.directory;
            asked::push(&mut line, place).map_err(no_memory)?;
        }
        while let Some(place) = line.pop() {
            let made = self.make(place, above, mounts, files)?;
            self.files[place].1 = Some(made.clone());
            above = Some(made);
        }
        above.ok_or(Why::Value("no such file"))
    }

    fn make(
        &mut self,
        place: usize,
        directory: Option<Arc<Dentry>>,
        mounts: &Mounts<'_>,
        files: &mut dyn Files,
    ) -> Result<Arc<Dentry>, Why> {
        let (mounted, filesystem) = self.mounted(self.files[place].0.mounted, mounts, files)?;
        let (part, _) = &self.files[place];
        let name = &part.name.0[..];
        let dentry = match directory {
            None if name.is_empty() => mounted.root.clone(),
            None => {
                let inode = part
                    .inode
                    .and_then(|inode| files.namespace(inode, &self.trees));
                Dentry::alone(name, inode.ok_or(Why::Value("no such namespace"))?)
            }
            Some(directory) => {
                let own = || {
                    let inode = part.inode.and_then(|inode| files.inode(filesystem, inode));
                    inode.ok_or(Why::Value("a file that is not there"))
                };
                match (&part.made, part.is_gone) {
                    (Some(made), is_gone) => made_again(&directory, name, made, is_gone)?,
                    (None, true) => Dentry::unnamed(&directory, name, own()?),
                    (None, false) if files.knows_numbers(filesystem) => {
                        directory.instantiate(name, own()?)
                    }
                    (None, false) => named(&directory, name)?.ok_or(NO_NAME)?,
                }
            }
        };
        let is_it = |inode| dentry.inode().kept_number() == inode;
        match part.inode.is_none_or(is_it) {
            true => Ok(dentry),
            false => Err(Why::Value("a name that leads to another file")),
        }
    }
}

const NO_NAME: Why = Why::Value("a name that leads nowhere");

/// The file `name` in `directory`, if it is there.
fn named(directory: &Arc<Dentry>, name: &[u8]) -> Result<Option<Arc<Dentry>>, Why> {
    match directory.lookup(name) {
        Ok(found) => Ok(Some(found)),
        // The second is what `/proc` says of a process.
        Err(Errno::ENOENT | Errno::ESRCH) => Ok(None),
        Err(Errno::ENOMEM) => Err(Why::NoMemory),
        Err(_) => Err(NO_NAME),
    }
}

/// The same of a file that each kernel makes itself, or what is left of it if
/// this one has none. The last one had none any more if it `is_gone`.
///
/// A file in the directory of a process that is there still leads to what has
/// its name. A descriptor that was closed may be open again later.
fn made_again(
    directory: &Arc<Dentry>,
    name: &[u8],
    made: &Made,
    is_gone: bool,
) -> Result<Arc<Dentry>, Why> {
    let gone = Gone::new(made, directory)?;
    let kind = gone.metadata().file_type;
    let is_in_process = made.is_of_process
        && directory.inode().is_of_process()
        && Gone::at(directory.inode()).is_none();
    // Another thread may have the number of one that ended.
    if !is_gone || is_in_process && kind != FileType::Directory {
        let found = named(directory, name)?.filter(|found| found.file_type() == kind);
        if let Some(found) = found {
            return Ok(found);
        }
        // Its process is there, so something is wrong here.
        if made.is_of_process && !is_gone {
            return Err(NO_NAME);
        }
    }
    Ok(match made.is_removed {
        true => Dentry::unnamed(directory, name, Arc::new(gone)),
        false => Dentry::unlisted(directory, name, Arc::new(gone)),
    })
}

/// Why there is no filesystem with a number of the record.
pub const NO_FILESYSTEM: &str = "no such filesystem";

fn locate(
    place: &Place,
    names: &mut Names,
    mounts: &[(u32, Arc<Mount>)],
    files: &mut dyn Files,
) -> Result<Path, Why> {
    let dentry = names.dentry(place.file, &Mounts(mounts), files)?;
    if place.mount == 0 {
        let of = names.files[names.place_of(place.file)?].0.mounted;
        let (_, filesystem) = names.mounted(of, &Mounts(mounts), files)?;
        let root = files.internal(filesystem);
        let mount = root.ok_or(Why::Value(NO_FILESYSTEM))?.mount;
        return Ok(Path { mount, dentry });
    }
    let mount = find(mounts, place.mount).ok_or(Why::Value("no such mount"))?;
    Ok(Path {
        mount: Hold::from(mount),
        dentry,
    })
}

fn root_of(mount: &Arc<Mount>) -> Path {
    Path {
        mount: Hold::from(mount),
        dentry: mount.root.clone(),
    }
}

/// The mount as the last kernel had it, and its place on one of `mounts`.
fn make(
    part: &parts::Mount,
    names: &mut Names,
    mounts: &[(u32, Arc<Mount>)],
    files: &mut dyn Files,
) -> Result<(Arc<Mount>, Option<Path>), Why> {
    let (mounted, _) = names.mounted(part.mounted, &Mounts(mounts), files)?;
    let root = names.dentry(part.root, &Mounts(mounts), files)?;
    let mount = Mount::numbered(
        part.id,
        mounted,
        root,
        MountFlags(part.flags),
        part.is_internal,
    );
    mount.kept_flags.store(part.kept_flags, Ordering::Relaxed);
    mount.expiring.store(part.is_expiring, Ordering::Relaxed);
    mount.lock(part.is_locked);
    let place = part.place.as_ref();
    let place = place.map(|place| locate(place, names, mounts, files));
    Ok((mount, place.transpose()?))
}

/// Has the mount hear of the same changes as the last kernel had it.
fn relate(mount: &Arc<Mount>, part: &parts::Mount, groups: &mut BTreeMap<u32, Arc<Group>>) {
    let mut group = |id| {
        let group = groups.entry(id).or_insert_with(|| Group::numbered(id));
        group.clone()
    };
    if part.master != 0 {
        propagation::set_master(mount, Some(group(part.master)));
    }
    if part.peers != 0 {
        propagation::set_peers(mount, group(part.peers));
    }
    mount.sharing.lock().unbindable = part.is_unbindable;
}

fn room<T>(count: usize) -> Result<Vec<T>, Why> {
    crate::room(count).map_err(no_memory)
}

/// Each with nothing beside it yet.
fn with_nothing<T, U>(parts: Vec<T>) -> Result<Vec<(T, Option<U>)>, Why> {
    let mut list = room(parts.len())?;
    list.extend(parts.into_iter().map(|part| (part, None)));
    Ok(list)
}
