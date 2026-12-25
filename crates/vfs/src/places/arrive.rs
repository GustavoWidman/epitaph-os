//! The mounts of the last kernel, and the places that its programs had files
//! at, made again from the record.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{mem::take, sync::atomic::Ordering};

use handover::{
    parts::{self, MountedFilesystem, NamedFile, Place},
    Bytes, Record, Why,
};

use super::no_memory;
use crate::{
    dentry::Dentry,
    hold::Hold,
    mount::{self, Mount, MountFlags, Mounted},
    propagation::{self, Group},
    Errno, FileSystem, Inode, MountNs, NewMount, Path,
};

/// Where a kernel has the files of the filesystems that go on.
pub trait Files {
    /// The filesystem that has this number in the record.
    fn filesystem(&self, number: u32) -> Option<Arc<dyn FileSystem>>;

    /// The root of the filesystem as the kernel has it for itself, outside
    /// every tree.
    fn internal(&self, filesystem: u32) -> Option<Path>;

    /// A file of the filesystem that no name leads to.
    fn inode(&self, filesystem: u32, inode: u64) -> Option<Arc<dyn Inode>>;
}

/// The mounts, and the files that places are made of as somebody asks for
/// them: one of the kernel's own may only be there once its programs are. What
/// nobody took from here is gone with this.
pub struct Arrived {
    namespace: Arc<MountNs>,
    names: Names,
    mounts: Vec<(u32, Arc<Mount>)>,
}

impl Arrived {
    /// Makes the mounts in `record`, which passed its checks, and takes what is
    /// about them out of it. This comes before the kernel makes any mount
    /// itself, whose id could be that of one of these.
    pub fn build(record: &mut Record, files: &dyn Files) -> Result<Arrived, Why> {
        let next = record.next_numbers.take();
        let next = next.ok_or(Why::Value("no mounts"))?;
        mount::NEXT_ID.fetch_max(next.mount, Ordering::Relaxed);
        propagation::NEXT_GROUP.fetch_max(next.group, Ordering::Relaxed);
        let mut names = Names {
            mounted: with_nothing(take(&mut record.mounted_filesystems))?,
            files: with_nothing(take(&mut record.named_files))?,
        };
        let parts = take(&mut record.mounts);
        let mut mounts = room(parts.len())?;
        let mut tree = room(parts.len())?;
        let mut groups = BTreeMap::new();
        for part in &parts {
            let mount = make(part, &mut names, &mounts, files)?;
            relate(&mount, part, &mut groups);
            if part.is_in_tree {
                tree.push(mount.clone());
            }
            mounts.push((part.number, mount));
        }
        Ok(Arrived {
            namespace: MountNs::arrived(&tree).map_err(no_memory)?,
            names,
            mounts,
        })
    }

    pub fn namespace(&self) -> &Arc<MountNs> {
        &self.namespace
    }

    /// The filesystem with this number in the record as it is mounted, if it is.
    /// What [`Files`] has may be another handle to it, which goes as it came.
    pub fn filesystem(&self, number: u32) -> Option<&Arc<dyn FileSystem>> {
        let mut mounted = self.names.mounted.iter();
        let mounted = mounted.find_map(|(part, mounted)| {
            let mounted = mounted.as_ref()?;
            (part.filesystem == number).then_some(mounted)
        });
        mounted.map(|mounted| &mounted.fs)
    }

    /// The id of the mount that the last kernel had for itself, if somebody has
    /// a file of it.
    pub fn internal_mount(&self) -> Option<u64> {
        let mut mounted = self.names.mounted.iter();
        mounted.find_map(|(part, _)| part.internal)
    }

    /// The location that the last kernel had at `place`.
    pub fn path(&mut self, place: &Place, files: &dyn Files) -> Result<Path, Why> {
        locate(place, &mut self.names, &self.mounts, files)
    }
}

/// The numbers of all rise.
struct Names {
    mounted: Vec<(MountedFilesystem, Option<Arc<Mounted>>)>,
    files: Vec<(NamedFile, Option<Arc<Dentry>>)>,
}

impl Names {
    fn place_of(&self, file: u32) -> Result<usize, Why> {
        let place = self.files.binary_search_by_key(&file, |(at, _)| at.number);
        place.map_err(|_| Why::Value("no such file"))
    }

    /// The filesystem `number` as it is mounted, and its number in the record.
    fn mounted(&mut self, number: u32, files: &dyn Files) -> Result<(Arc<Mounted>, u32), Why> {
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
                let fs = files.filesystem(part.filesystem);
                let with = NewMount {
                    source: part.source.take().map(|Bytes(source)| source),
                    read_only: part.is_read_only,
                    ..NewMount::default()
                };
                let (mounted, _) = Mounted::new(fs.ok_or(Why::Value(NO_FILESYSTEM))?, with);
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
    fn dentry(&mut self, file: u32, files: &dyn Files) -> Result<Arc<Dentry>, Why> {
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
            propagation::push(&mut line, place).map_err(no_memory)?;
        }
        while let Some(place) = line.pop() {
            let made = self.make(place, above, files)?;
            self.files[place].1 = Some(made.clone());
            above = Some(made);
        }
        above.ok_or(Why::Value("no such file"))
    }

    fn make(
        &mut self,
        place: usize,
        directory: Option<Arc<Dentry>>,
        files: &dyn Files,
    ) -> Result<Arc<Dentry>, Why> {
        let (mounted, filesystem) = self.mounted(self.files[place].0.mounted, files)?;
        let (part, _) = &self.files[place];
        let name = &part.name.0[..];
        let dentry = match directory {
            None => mounted.root.clone(),
            Some(directory) if part.is_gone => {
                let inode = part.inode.and_then(|inode| files.inode(filesystem, inode));
                let inode = inode.ok_or(Why::Value("a file without a name that is not there"))?;
                Dentry::unnamed(&directory, name, inode)
            }
            Some(directory) => directory.lookup(name).map_err(|err| match err {
                Errno::ENOMEM => Why::NoMemory,
                _ => Why::Value("a name that leads nowhere"),
            })?,
        };
        let is_it = |inode| dentry.inode().metadata().ino == inode;
        match part.inode.is_none_or(is_it) {
            true => Ok(dentry),
            false => Err(Why::Value("a name that leads to another file")),
        }
    }
}

const NO_FILESYSTEM: &str = "no such filesystem";

fn locate(
    place: &Place,
    names: &mut Names,
    mounts: &[(u32, Arc<Mount>)],
    files: &dyn Files,
) -> Result<Path, Why> {
    let dentry = names.dentry(place.file, files)?;
    if place.mount == 0 {
        let of = names.files[names.place_of(place.file)?].0.mounted;
        let (_, filesystem) = names.mounted(of, files)?;
        let root = files.internal(filesystem);
        let mount = root.ok_or(Why::Value(NO_FILESYSTEM))?.mount;
        return Ok(Path { mount, dentry });
    }
    let at = mounts.binary_search_by_key(&place.mount, |(number, _)| *number);
    let (_, mount) = &mounts[at.map_err(|_| Why::Value("no such mount"))?];
    Ok(Path {
        mount: Hold::from(mount),
        dentry,
    })
}

/// The mount as the last kernel had it, on one of `mounts`.
fn make(
    part: &parts::Mount,
    names: &mut Names,
    mounts: &[(u32, Arc<Mount>)],
    files: &dyn Files,
) -> Result<Arc<Mount>, Why> {
    let (mounted, _) = names.mounted(part.mounted, files)?;
    let root = names.dentry(part.root, files)?;
    let mount = Mount::numbered(part.id, mounted, root, MountFlags(part.flags), false);
    mount.kept_flags.store(part.kept_flags, Ordering::Relaxed);
    mount.expiring.store(part.is_expiring, Ordering::Relaxed);
    mount.lock(part.is_locked);
    if let Some(place) = &part.place {
        let at = locate(place, names, mounts, files)?;
        if at.mount.is_under_one(&at.dentry) {
            return Err(Why::Value("two mounts in one place"));
        }
        mount.put(at);
    }
    Ok(mount)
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
