//! Whether mounts of NFS are whole: each has what its server knows it by, its
//! files have one handle each, also those that are only watched, and every
//! regular file that is open is open at the server, for as much at least.

use alloc::vec::Vec;

use super::{
    each, exists, find, list_of,
    mounts::{filesystem_of, inode_at},
    nets,
    overlay::{check_layer, data_at},
    rising,
    tmpfs::LONGEST_NAME,
    Checked, NO_CREDENTIALS, NO_FILE,
};
use crate::{
    order::sort_by_key,
    parts::{
        Credentials, File, FileTime, KernelFilesystem, NamedFile, NfsBackSlot, NfsClient, NfsFile,
        NfsFiles, NfsLockOwner, NfsLockedThrough, NfsLocks, NfsMount, NfsOpen, NfsOpening,
        NfsOpens, NfsSession, OverlayFiles, To, Watches, NFS,
    },
    section::Section,
    Error, Record, Why,
};

/// The longest name of a client.
const LONGEST_CLIENT: usize = 1024;
/// `NF4REG`, `NF4DIR` and the last kind. A named attribute, the last one, is
/// opened as a regular file is.
const REGULAR: u32 = 1;
const DIRECTORY: u32 = 2;
const ATTRIBUTE: u32 = 9;
/// What a file is open for at a server.
const READ: u32 = 1;
const WRITE: u32 = 2;
const BOTH: u32 = READ | WRITE;
/// `O_ACCMODE`, `O_WRONLY` and `O_PATH`.
const ACCESS: u32 = 0o3;
const ONLY_WRITE: u32 = 0o1;
const PATH: u32 = 0o10_000_000;
const SECOND: u32 = 1_000_000_000;

const NO_MOUNT: &str = "no such mount";
const NO_OPEN: &str = "no such open";
const NO_OWNER: &str = "no such owner of locks";
const NOT_OPEN: &str = "a file that is not open at the server";

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.nfs_mounts, |own| own.filesystem)?;
    each(&record.kernel_filesystems, |at| {
        match is_nfs(at) && find_mount(record, at.number).is_err() {
            true => Err("a mount of NFS without its state"),
            false => Ok(()),
        }
    })?;
    each(&record.nfs_mounts, |own| check_mount(record, own))?;
    let all = All::of(record)?;
    all.check_files().map_err(|why| why.of(NfsFiles::NAME))?;
    let is_there = |filesystem, inode: Option<u64>| {
        let is_there = |number| all.file(filesystem, number).is_some();
        match find_mount(record, filesystem).is_err() || inode.is_some_and(is_there) {
            true => Ok(()),
            false => Err("no such file of a mount of NFS"),
        }
    };
    each(&record.named_files, |file: &NamedFile| {
        is_there(filesystem_of(record, file.mounted)?, file.inode)
    })?;
    each(&record.watches, |own: &Watches| {
        let mut watches = own.watches.iter();
        watches.try_for_each(|watch| is_there(watch.filesystem, Some(watch.inode)))
    })?;
    each(&record.overlay_files, |own: &OverlayFiles| {
        let overlay = find(&record.overlays, |at| at.filesystem, own.filesystem);
        let layers = &overlay.ok_or(NO_MOUNT)?.layers;
        let mut below = own.files.iter().flat_map(|file| &file.lower);
        below.try_for_each(|file| {
            let layer = layers.get(file.layer as usize).ok_or("no such layer")?;
            is_there(check_layer(record, layer)?, Some(file.inode))
        })
    })?;
    all.check_opens().map_err(|why| why.of(NfsOpens::NAME))?;
    all.check_owners().map_err(|why| why.of(NfsLocks::NAME))?;
    all.check_use().map_err(|why| why.of(NfsOpens::NAME))?;
    each(&record.files, |file| all.check_opened(file))
}

pub fn is_nfs(at: &KernelFilesystem) -> bool {
    NFS.contains(&&at.kind.0[..])
}

fn find_mount(record: &Record, number: u32) -> Result<&NfsMount, &'static str> {
    find(&record.nfs_mounts, |own| own.filesystem, number).ok_or(NO_MOUNT)
}

fn check_mount(record: &Record, own: &NfsMount) -> Checked {
    let at = find(&record.kernel_filesystems, |at| at.number, own.filesystem);
    at.filter(|at| is_nfs(at)).ok_or("no such filesystem")?;
    let of_mounter = |credentials: &Credentials| credentials.number;
    exists(&record.credentials, of_mounter, own.mounter, NO_CREDENTIALS)?;
    nets::exists(record, own.net)?;
    if own.most_name == 0 {
        return Err("a server that takes no names");
    }
    if !own.devices.is_sorted_by(|one, next| one.id < next.id) {
        return Err("filesystems out of order");
    }
    check_client(&own.client)
}

fn check_client(client: &NfsClient) -> Checked {
    if !(1..=LONGEST_CLIENT).contains(&client.name.0.len()) {
        return Err("no name that a client may have");
    }
    if client.lease == 0 {
        return Err("a lease that is always over");
    }
    client.session.iter().try_for_each(check_session)
}

fn check_session(session: &NfsSession) -> Checked {
    let count = session.slots.len();
    if !(1..=NfsSession::SLOTS).contains(&count) || !(1..=count).contains(&(session.limit as usize))
    {
        return Err("no such slots");
    }
    let fits = |slot: &NfsBackSlot| slot.statuses.len() <= NfsBackSlot::STATUSES;
    match session.back.len() <= NfsSession::BACK_SLOTS && session.back.iter().all(fits) {
        true => Ok(()),
        false => Err("more calls back than there may be"),
    }
}

/// What all mounts have, each behind the number of its filesystem.
struct All<'a> {
    record: &'a Record,
    files: Vec<(u32, &'a NfsFile)>,
    opens: Vec<(u32, &'a NfsOpen)>,
    openings: Vec<(u32, &'a NfsOpening)>,
    owners: Vec<(u32, &'a NfsLockOwner)>,
    through: Vec<(u32, &'a NfsLockedThrough)>,
}

/// A file on NFS.
struct At {
    filesystem: u32,
    number: u64,
    /// The open one is of an overlay, and this is in a layer.
    is_of_layer: bool,
}

/// The things of all sections, each with the number of its filesystem.
pub(super) fn joined<'a, S: Section, T>(
    sections: &'a [S],
    of: impl Fn(&'a S) -> (u32, &'a [T]),
) -> Result<Vec<(u32, &'a T)>, Error> {
    let count = sections.iter().map(|section| of(section).1.len()).sum();
    let mut all = list_of(count).map_err(|why| why.of(S::NAME))?;
    for (filesystem, some) in sections.iter().map(of) {
        all.extend(some.iter().map(|one| (filesystem, one)));
    }
    Ok(all)
}

pub(super) fn place_of<T, K: Ord>(
    all: &[(u32, &T)],
    key: impl Fn(&T) -> K,
    filesystem: u32,
    wanted: K,
) -> Option<usize> {
    let wanted = (filesystem, wanted);
    all.binary_search_by_key(&wanted, |(at, one)| (*at, key(one)))
        .ok()
}

/// Whether the things of each filesystem are in the order of `key`, each once.
pub(super) fn in_order<T, K: Ord>(all: &[(u32, &T)], key: impl Fn(&T) -> K) -> bool {
    let key = |(at, one): &(u32, &T)| (*at, key(one));
    all.is_sorted_by(|one, next| key(one) < key(next))
}

/// Whether no two of `keys` are the same, which has them sorted.
pub(super) fn is_once<K: Ord + Copy>(keys: &mut [K]) -> bool {
    sort_by_key(keys, |key| *key);
    keys.is_sorted_by(|one, next| one < next)
}

impl<'a> All<'a> {
    fn of(record: &'a Record) -> Result<Self, Error> {
        let (opens, locks) = (&record.nfs_opens[..], &record.nfs_locks[..]);
        Ok(Self {
            record,
            files: joined(&record.nfs_files, |own| (own.filesystem, &own.files))?,
            opens: joined(opens, |own| (own.filesystem, &own.opens))?,
            openings: joined(opens, |own| (own.filesystem, &own.openings))?,
            owners: joined(locks, |own| (own.filesystem, &own.owners))?,
            through: joined(locks, |own| (own.filesystem, &own.through))?,
        })
    }

    fn file(&self, filesystem: u32, number: u64) -> Option<&'a NfsFile> {
        let at = place_of(&self.files, |file| file.number, filesystem, number)?;
        Some(self.files[at].1)
    }

    fn open(&self, filesystem: u32, number: u32) -> Option<&'a NfsOpen> {
        let at = place_of(&self.opens, |open| open.number, filesystem, number)?;
        Some(self.opens[at].1)
    }

    fn opening(&self, filesystem: u32, file: u32) -> Option<&'a NfsOpening> {
        let at = place_of(&self.openings, |opening| opening.file, filesystem, file)?;
        Some(self.openings[at].1)
    }

    fn check_files(&self) -> Result<(), Why> {
        if !in_order(&self.files, |file| file.number) {
            return Err(Why::Value("files out of order"));
        }
        for (filesystem, file) in &self.files {
            self.check_file(*filesystem, file).map_err(Why::Value)?;
        }
        let has_root = |own: &NfsMount| self.file(own.filesystem, NfsMount::ROOT).is_some();
        if !self.record.nfs_mounts.iter().all(has_root) {
            return Err(Why::Value("a mount without its root"));
        }
        let mut handles = list_of(self.files.len())?;
        let own = self.files.iter();
        handles.extend(own.map(|(filesystem, file)| (*filesystem, &file.handle.0[..])));
        match is_once(&mut handles) {
            true => Ok(()),
            false => Err(Why::Value("two files with one handle")),
        }
    }

    fn check_file(&self, filesystem: u32, file: &NfsFile) -> Checked {
        let own = find_mount(self.record, filesystem)?;
        if !(1..own.next_file).contains(&file.number) {
            return Err("a number that is still free");
        }
        if !(1..=NfsFile::HANDLE).contains(&file.handle.0.len()) {
            return Err("no such handle");
        }
        let attributes = &file.attributes;
        if !(REGULAR..=ATTRIBUTE).contains(&attributes.kind) {
            return Err("no such type");
        }
        let times = [
            &attributes.born,
            &attributes.accessed,
            &attributes.modified,
            &attributes.changed,
        ];
        if times.iter().any(|time: &&FileTime| time.nanos >= SECOND) {
            return Err("no such time");
        }
        let Some(hidden) = &file.hidden else {
            return Ok(());
        };
        let name = &hidden.name.0[..];
        let is_none = matches!(name, b"" | b"." | b"..") || name.len() > LONGEST_NAME;
        if is_none || name.iter().any(|byte| matches!(byte, b'/' | 0)) {
            return Err("no such name");
        }
        let directory = self.file(filesystem, hidden.directory);
        match directory.is_some_and(|own| own.attributes.kind == DIRECTORY) {
            true => Ok(()),
            false => Err("no such directory"),
        }
    }

    fn check_opens(&self) -> Result<(), Why> {
        let in_order = in_order(&self.opens, |open| open.number)
            && in_order(&self.openings, |opening| opening.file);
        if !in_order {
            return Err(Why::Value("numbers out of order"));
        }
        for (filesystem, open) in &self.opens {
            let file = self.file(*filesystem, open.file);
            let file = file.ok_or(Why::Value(NO_FILE))?;
            if !is_opened(file) || !(READ..=BOTH).contains(&open.held) {
                return Err(Why::Value("open for what no file is open for"));
            }
        }
        // By these the server and the kernel find an open.
        let mut users = list_of(self.opens.len())?;
        let own = self.opens.iter();
        users.extend(own.map(|(filesystem, open)| (*filesystem, open.file, open.owner)));
        if !is_once(&mut users) {
            return Err(Why::Value("two opens of one user"));
        }
        for (filesystem, opening) in &self.openings {
            self.check_opening(*filesystem, opening)
                .map_err(Why::Value)?;
        }
        Ok(())
    }

    fn check_opening(&self, filesystem: u32, opening: &NfsOpening) -> Checked {
        let open = self.open(filesystem, opening.open).ok_or(NO_OPEN)?;
        let of_user = |own: &Credentials| own.number;
        let known = &self.record.credentials;
        exists(known, of_user, opening.user, NO_CREDENTIALS)?;
        let is_held = opening.access & !open.held == 0;
        if opening.access == 0 || !is_held {
            return Err("open for more than the server has it open for");
        }
        let file = find(&self.record.files, |at| at.number, opening.file).ok_or(NO_FILE)?;
        let at = self.at(file)?.ok_or(NOT_OPEN)?;
        let wanted = match file.flags & ACCESS {
            // An overlay only reads its layers below.
            _ if at.is_of_layer => READ,
            0 => READ,
            ONLY_WRITE => WRITE,
            _ => BOTH,
        };
        let is_it = (at.filesystem, at.number) == (filesystem, open.file);
        match is_it && opening.access & wanted == wanted {
            true => Ok(()),
            false => Err(NOT_OPEN),
        }
    }

    /// Where on NFS the file is, or what has its data in a layer of an overlay,
    /// if it is there and stands for more than its place.
    fn at(&self, file: &File) -> Result<Option<At>, &'static str> {
        let To::Node(node) = &file.to else {
            return Ok(None);
        };
        if self.record.nfs_mounts.is_empty() || file.flags & PATH != 0 {
            return Ok(None);
        }
        // One that the kernel makes itself has no number.
        let Ok(place) = inode_at(self.record, &node.place) else {
            return Ok(None);
        };
        let (filesystem, number) = data_at(self.record, &node.place, node.is_from_below)?;
        let is_there = find_mount(self.record, filesystem).is_ok();
        Ok(is_there.then_some(At {
            filesystem,
            number,
            is_of_layer: place != (filesystem, number),
        }))
    }

    /// Whether `file` is open at the server if it is of a kind that is.
    fn check_opened(&self, file: &File) -> Checked {
        let Some(At {
            filesystem, number, ..
        }) = self.at(file)?
        else {
            return Ok(());
        };
        let own = self.file(filesystem, number).ok_or(NO_FILE)?;
        match !is_opened(own) || self.opening(filesystem, file.number).is_some() {
            true => Ok(()),
            false => Err(NOT_OPEN),
        }
    }

    fn check_owners(&self) -> Result<(), Why> {
        let in_order = in_order(&self.owners, |owner| owner.name)
            && in_order(&self.through, |own| (own.name, own.file));
        if !in_order {
            return Err(Why::Value("owners out of order"));
        }
        let mut users = list_of(self.owners.len())?;
        for (filesystem, owner) in &self.owners {
            let file = self.check_owner(*filesystem, owner).map_err(Why::Value)?;
            // An open file has its own locks, and a table those on each file.
            let whose = match owner.descriptors {
                0 => (0, owner.file.into()),
                table => (table, file),
            };
            users.push((*filesystem, whose, owner.is_whole));
        }
        if !is_once(&mut users) {
            return Err(Why::Value("two names of one owner"));
        }
        for (filesystem, own) in &self.through {
            self.check_through(*filesystem, own).map_err(Why::Value)?;
        }
        Ok(())
    }

    /// Returns the number of the file that the locks are on.
    fn check_owner(&self, filesystem: u32, owner: &NfsLockOwner) -> Result<u64, &'static str> {
        let own = find_mount(self.record, filesystem)?;
        if owner.name >= own.client.next_owner {
            return Err("a name that is still free");
        }
        let open = self.open(filesystem, owner.open).ok_or(NO_OPEN)?;
        self.is_open_as(filesystem, owner.file, open.file)?;
        if owner.descriptors != 0 {
            let tables = &self.record.descriptors;
            let table = owner.descriptors;
            exists(tables, |at| at.number, table, "no such descriptors")?;
        }
        Ok(open.file)
    }

    fn check_through(&self, filesystem: u32, own: &NfsLockedThrough) -> Checked {
        let owner = place_of(&self.owners, |owner| owner.name, filesystem, own.name);
        let owner = self.owners[owner.ok_or(NO_OWNER)?].1;
        let open = self.open(filesystem, owner.open).ok_or(NO_OPEN)?;
        self.is_open_as(filesystem, own.file, open.file)
    }

    /// Whether the open file `file` is that with the number `wanted`.
    fn is_open_as(&self, filesystem: u32, file: u32, wanted: u64) -> Checked {
        let opening = self.opening(filesystem, file).ok_or(NOT_OPEN)?;
        let open = self.open(filesystem, opening.open).ok_or(NO_OPEN)?;
        let file = find(&self.record.files, |at| at.number, file).ok_or(NO_FILE)?;
        // An overlay keeps locks to itself.
        let is_of_layer = self.at(file)?.is_some_and(|at| at.is_of_layer);
        match open.file == wanted && !is_of_layer {
            true => Ok(()),
            false => Err("locks on another file"),
        }
    }

    /// Whether somebody has each open. The others would stay at the server for
    /// good.
    fn check_use(&self) -> Result<(), Why> {
        let mut used = list_of(self.opens.len())?;
        used.resize(self.opens.len(), false);
        let of_files = self.openings.iter().map(|(at, own)| (*at, own.open));
        let of_locks = self.owners.iter().map(|(at, own)| (*at, own.open));
        for (filesystem, number) in of_files.chain(of_locks) {
            let place = place_of(&self.opens, |open| open.number, filesystem, number);
            used[place.ok_or(Why::Value(NO_OPEN))?] = true;
        }
        match used.iter().all(|used| *used) {
            true => Ok(()),
            false => Err(Why::Value("an open that nobody has")),
        }
    }
}

/// Whether a file of this kind is open at the server if it is open here.
fn is_opened(file: &NfsFile) -> bool {
    matches!(file.attributes.kind, REGULAR | ATTRIBUTE)
}
