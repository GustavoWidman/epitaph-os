//! Whether filesystems of FUSE are whole: each has its connection with devices
//! that somebody reads, its files are there, also those that are only watched,
//! each that is open is open at the server, and that knows each owner of locks by
//! a name of its own.

use alloc::vec::Vec;

use super::{
    disks::has_disk,
    each, exists, find, list_of,
    mounts::{filesystem_of, inode_at},
    namespaces,
    overlay::{check_layer, data_at},
    rising, Checked, NO_FILE,
};
use crate::{
    order::sort_by_key,
    parts::{
        File, FuseConnection, FuseDevice, FuseFile, FuseFiles, FuseLife, FuseLockFile,
        FuseLockOwners, FuseLockTable, FuseOpen, FuseOpens, FuseSession, KernelFilesystem, Kind,
        NamedFile, OverlayFiles, To, Watches, FUSE, FUSE_ON_DISK,
    },
    section::Section,
    Error, Record, Why,
};

/// `S_IFMT` and what it is of the kinds that are open at a server.
const KIND: u32 = 0o170_000;
const REGULAR: u32 = 0o100_000;
const DIRECTORY: u32 = 0o040_000;
const KINDS: [u32; 7] = [
    0o010_000, 0o020_000, DIRECTORY, 0o060_000, REGULAR, 0o120_000, 0o140_000,
];
/// `O_PATH`.
const PATH: u32 = 0o10_000_000;
const SECOND: u32 = 1_000_000_000;

const NO_CONNECTION: &str = "no such connection";
const NOT_OPEN: &str = "a file that is not open at the server";
const TWICE: &str = "a number that is there twice";

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.fuse_connections, |own| own.number)?;
    let all = All::of(record)?;
    all.check_filesystems()?;
    each(&record.fuse_connections, |own| all.check_connection(own))?;
    all.check_files().map_err(|why| why.of(FuseFiles::NAME))?;
    each(&record.named_files, |file: &NamedFile| {
        all.is_there(filesystem_of(record, file.mounted)?, file.inode)
    })?;
    each(&record.watches, |own: &Watches| {
        let mut watches = own.watches.iter();
        watches.try_for_each(|watch| all.is_there(watch.filesystem, Some(watch.inode)))
    })?;
    each(&record.overlay_files, |own| all.check_layers(own))?;
    all.check_opens().map_err(|why| why.of(FuseOpens::NAME))?;
    let owners = all.check_lock_owners();
    owners.map_err(|why| why.of(FuseLockOwners::NAME))?;
    each(&record.fuse_connections, |own| all.check_life(own))?;
    each(&record.files, |file| all.check_opened(file))
}

pub fn is_fuse(at: &KernelFilesystem) -> bool {
    at.kind.0 == FUSE || is_on_disk(at)
}

fn is_on_disk(at: &KernelFilesystem) -> bool {
    at.kind.0 == FUSE_ON_DISK
}

/// What all connections have, each behind the number of that.
struct All<'a> {
    record: &'a Record,
    /// The numbers of the filesystems that have one, in their order.
    served: Vec<(u32, u64)>,
    files: Vec<(u64, &'a FuseFile)>,
    opens: Vec<(u64, &'a FuseOpen)>,
    devices: Vec<(u64, &'a FuseDevice)>,
    lock_tables: Vec<(u64, &'a FuseLockTable)>,
    lock_files: Vec<(u64, &'a FuseLockFile)>,
}

/// A file on FUSE.
struct At {
    connection: u64,
    number: u64,
    /// The open one is of an overlay, and this is in a layer.
    is_of_layer: bool,
}

/// The things of all sections, each with the number of its connection.
fn joined<'a, S: Section, T>(
    sections: &'a [S],
    of: impl Fn(&'a S) -> (u64, &'a [T]),
) -> Result<Vec<(u64, &'a T)>, Error> {
    let count = sections.iter().map(|section| of(section).1.len()).sum();
    let mut all = list_of(count).map_err(|why| why.of(S::NAME))?;
    for (connection, some) in sections.iter().map(of) {
        all.extend(some.iter().map(|one| (connection, one)));
    }
    Ok(all)
}

/// Whether the things of each connection are in the order of `key`, each once.
fn in_order<T, K: Ord>(all: &[(u64, &T)], key: impl Fn(&T) -> K) -> bool {
    let key = |(at, one): &(u64, &T)| (*at, key(one));
    all.is_sorted_by(|one, next| key(one) < key(next))
}

/// Whether no two of `keys` are the same, which has them sorted.
fn is_once<K: Ord + Copy>(keys: &mut [K]) -> bool {
    sort_by_key(keys, |key| *key);
    keys.is_sorted_by(|one, next| one < next)
}

impl<'a> All<'a> {
    fn of(record: &'a Record) -> Result<Self, Error> {
        let all = &record.fuse_connections;
        let mut served = list_of(all.len()).map_err(|why| why.of(FuseConnection::NAME))?;
        let with_one = all.iter().filter(|own| own.filesystem != 0);
        served.extend(with_one.map(|own| (own.filesystem, own.number)));
        sort_by_key(&mut served, |own| *own);
        let (opens, owners) = (&record.fuse_opens, &record.fuse_lock_owners);
        Ok(Self {
            record,
            served,
            files: joined(&record.fuse_files, |own| (own.connection, &own.files))?,
            opens: joined(opens, |own| (own.connection, &own.opens))?,
            devices: joined(opens, |own| (own.connection, &own.devices))?,
            lock_tables: joined(owners, |own| (own.connection, &own.tables))?,
            lock_files: joined(owners, |own| (own.connection, &own.files))?,
        })
    }

    fn connection(&self, number: u64) -> Result<&'a FuseConnection, &'static str> {
        let all = &self.record.fuse_connections;
        find(all, |own| own.number, number).ok_or(NO_CONNECTION)
    }

    /// The number of the connection that `filesystem` has.
    fn connection_of(&self, filesystem: u32) -> Option<u64> {
        let at = self.served.binary_search_by_key(&filesystem, |own| own.0);
        Some(self.served[at.ok()?].1)
    }

    fn file(&self, connection: u64, number: u64) -> Option<&'a FuseFile> {
        let wanted = (connection, number);
        let all = &self.files;
        let at = all.binary_search_by_key(&wanted, |(own, file)| (*own, file.number));
        Some(all[at.ok()?].1)
    }

    fn open(&self, connection: u64, file: u32) -> Option<&'a FuseOpen> {
        let wanted = (connection, file);
        let all = &self.opens;
        let at = all.binary_search_by_key(&wanted, |(own, open)| (*own, open.file));
        Some(all[at.ok()?].1)
    }

    fn check_filesystems(&self) -> Result<(), Error> {
        if !self.served.is_sorted_by(|one, next| one.0 < next.0) {
            return Err(Why::Value("two connections of one filesystem").of(FuseConnection::NAME));
        }
        each(&self.record.kernel_filesystems, |at| {
            match is_fuse(at) && self.connection_of(at.number).is_none() {
                true => Err("a filesystem of FUSE without its connection"),
                false => Ok(()),
            }
        })
    }

    fn check_connection(&self, own: &FuseConnection) -> Checked {
        let filesystems = &self.record.kernel_filesystems;
        let at = find(filesystems, |at| at.number, own.filesystem);
        if own.filesystem != 0 && !at.is_some_and(is_fuse) {
            return Err("no such filesystem");
        }
        if at.is_some_and(|at| is_on_disk(at) && !has_disk(self.record, at.device)) {
            return Err("a filesystem on no such disk");
        }
        let is_right = |kind: &Kind| matches!(kind, Kind::Numbers(_));
        namespaces::exists(self.record, own.users)?;
        namespaces::is_of_kind(self.record, own.pids, is_right)?;
        if own
            .session
            .as_ref()
            .is_some_and(|session| !is_agreed(session))
        {
            return Err("nothing that a server can agree on");
        }
        // The others have the numbers of interrupts.
        if !own.last_request.is_multiple_of(2) {
            return Err("no number of a request");
        }
        Ok(())
    }

    /// Whether a connection that goes on has a server, whose devices are in
    /// their order.
    fn check_life(&self, own: &FuseConnection) -> Checked {
        let first = self.devices.partition_point(|(of, _)| *of < own.number);
        let has_devices = (self.devices.get(first)).is_some_and(|(of, _)| *of == own.number);
        let is_whole = match own.life {
            FuseLife::Serves => own.session.is_some(),
            FuseLife::Refused => own.session.is_none(),
            FuseLife::Over(_) => return Ok(()),
        };
        match (is_whole, own.filesystem, has_devices) {
            (false, ..) => Err("another life than its server agreed on"),
            (_, 0, _) => Err("a connection that serves nothing"),
            (_, _, false) => Err("a connection that nobody serves"),
            _ => Ok(()),
        }
    }

    fn check_files(&self) -> Result<(), Why> {
        if !in_order(&self.files, |file| file.number) {
            return Err(Why::Value("files out of order"));
        }
        let mut ids = list_of(self.files.len())?;
        for (connection, file) in &self.files {
            self.connection(*connection).map_err(Why::Value)?;
            check_file(file).map_err(Why::Value)?;
            if !file.is_stale {
                ids.push((*connection, file.id));
            }
        }
        if !is_once(&mut ids) {
            return Err(Why::Value("two files with one name at the server"));
        }
        let is_root = |file: &FuseFile| file.id == FuseFile::ROOT && !file.is_stale;
        let has_root = |own: &(u32, u64)| self.file(own.1, FuseFile::ROOT).is_some_and(is_root);
        match self.served.iter().all(has_root) {
            true => Ok(()),
            false => Err(Why::Value("a filesystem without its root")),
        }
    }

    /// Whether `inode` is there, if `filesystem` is one of these.
    fn is_there(&self, filesystem: u32, inode: Option<u64>) -> Checked {
        let Some(connection) = self.connection_of(filesystem) else {
            return Ok(());
        };
        match inode.is_some_and(|number| self.file(connection, number).is_some()) {
            true => Ok(()),
            false => Err("no such file of FUSE"),
        }
    }

    /// Whether what the files of an overlay stand for is there, as far as it is
    /// on one of these.
    fn check_layers(&self, own: &OverlayFiles) -> Checked {
        if self.served.is_empty() {
            return Ok(());
        }
        let overlay = find(&self.record.overlays, |at| at.filesystem, own.filesystem);
        let layers = &overlay.ok_or("no such overlay")?.layers;
        let mut below = own.files.iter().flat_map(|file| &file.lower);
        below.try_for_each(|file| {
            let layer = layers.get(file.layer as usize).ok_or("no such layer")?;
            self.is_there(check_layer(self.record, layer)?, Some(file.inode))
        })
    }

    fn check_opens(&self) -> Result<(), Why> {
        let in_order = in_order(&self.opens, |open| open.file)
            && in_order(&self.devices, |device| device.file);
        if !in_order {
            return Err(Why::Value("open files out of order"));
        }
        let mut watches = list_of(self.opens.len())?;
        for (connection, open) in &self.opens {
            self.check_open(*connection, open).map_err(Why::Value)?;
            watches.extend(open.watch.map(|watch| (*connection, watch)));
        }
        let mut numbers = list_of(self.devices.len())?;
        for (connection, device) in &self.devices {
            self.check_device(*connection, device).map_err(Why::Value)?;
            if *connection != 0 {
                numbers.push((*connection, device.number));
            }
        }
        let mut files = list_of(self.devices.len())?;
        files.extend(self.devices.iter().map(|(_, device)| device.file));
        match is_once(&mut watches) && is_once(&mut numbers) && is_once(&mut files) {
            true => Ok(()),
            false => Err(Why::Value(TWICE)),
        }
    }

    fn check_open(&self, connection: u64, open: &FuseOpen) -> Checked {
        let own = self.connection(connection)?;
        let file = self.file(connection, open.of).ok_or(NO_FILE)?;
        if open
            .watch
            .is_some_and(|watch| !(1..=own.last_watch).contains(&watch))
        {
            return Err("a number that is still free");
        }
        let at = find(&self.record.files, |at| at.number, open.file).ok_or(NO_FILE)?;
        let is_it = self.at(at)?.is_some_and(|at| {
            (at.connection, at.number) == (connection, open.of) && at.is_opened(file)
        });
        match is_it {
            true => Ok(()),
            false => Err("another file than the one that is open"),
        }
    }

    fn check_device(&self, connection: u64, device: &FuseDevice) -> Checked {
        namespaces::exists(self.record, device.opener)?;
        let is_node = |at: &File| matches!(at.to, To::Node(_)) && at.flags & PATH == 0;
        let at = find(&self.record.files, |at| at.number, device.file).ok_or(NO_FILE)?;
        if !is_node(at) {
            return Err("a file that is no device");
        }
        match connection {
            0 if device.number == 0 => Ok(()),
            0 => Err("a number without a connection"),
            _ if device.number < self.connection(connection)?.next_device => Ok(()),
            _ => Err("a number that is still free"),
        }
    }

    fn check_lock_owners(&self) -> Result<(), Why> {
        let (tables, files) = (&self.lock_tables, &self.lock_files);
        if !in_order(tables, |own| own.descriptors) || !in_order(files, |own| own.file) {
            return Err(Why::Value("owners out of order"));
        }
        let mut names = list_of(tables.len() + files.len())?;
        for (connection, own) in tables {
            self.connection(*connection).map_err(Why::Value)?;
            let (all, number) = (&self.record.descriptors, own.descriptors);
            let table = exists(all, |at| at.number, number, "no such descriptors");
            table.map_err(Why::Value)?;
            names.push((*connection, own.name));
        }
        for (connection, own) in files {
            self.connection(*connection).map_err(Why::Value)?;
            if self.open(*connection, own.file).is_none() {
                return Err(Why::Value(NOT_OPEN));
            }
            let all = &self.record.files;
            let at = find(all, |at| at.number, own.file).ok_or(NO_FILE);
            let at = at.and_then(|at| self.at(at)).map_err(Why::Value)?;
            if at.is_some_and(|at| at.is_of_layer) {
                return Err(Why::Value("locks on a file of an overlay"));
            }
            names.push((*connection, own.name));
        }
        match is_once(&mut names) {
            true => Ok(()),
            false => Err(Why::Value("two owners with one name")),
        }
    }

    /// Where on FUSE the file is, or what has its data in a layer of an overlay,
    /// if it is there and stands for more than its place.
    fn at(&self, file: &File) -> Result<Option<At>, &'static str> {
        let To::Node(node) = &file.to else {
            return Ok(None);
        };
        if self.served.is_empty() || file.flags & PATH != 0 {
            return Ok(None);
        }
        // One that the kernel makes itself has no number.
        let Ok(place) = inode_at(self.record, &node.place) else {
            return Ok(None);
        };
        let (filesystem, number) = data_at(self.record, &node.place, node.is_from_below)?;
        let connection = self.connection_of(filesystem);
        Ok(connection.map(|connection| At {
            connection,
            number,
            is_of_layer: place != (filesystem, number),
        }))
    }

    /// Whether `file` is open at the server if it is of a kind that is.
    fn check_opened(&self, file: &File) -> Checked {
        let Some(at) = self.at(file)? else {
            return Ok(());
        };
        let own = self.file(at.connection, at.number).ok_or(NO_FILE)?;
        match !at.is_opened(own) || self.open(at.connection, file.number).is_some() {
            true => Ok(()),
            false => Err(NOT_OPEN),
        }
    }
}

/// Whether the kernel can do what the session says. By some of it others are
/// divided.
fn is_agreed(session: &FuseSession) -> bool {
    (1..=SECOND).contains(&session.time_step) && session.max_pages != 0 && session.max_write != 0
}

fn check_file(file: &FuseFile) -> Checked {
    if file.number == 0 {
        return Err("a file without a number");
    }
    let attributes = &file.attributes;
    if !KINDS.contains(&(attributes.mode & KIND)) {
        return Err("no such type");
    }
    if attributes.size > i64::MAX as u64 {
        return Err("no such size");
    }
    let (accessed, modified) = (&attributes.accessed, &attributes.modified);
    let times = [accessed, modified, &attributes.changed];
    match times.iter().all(|time| time.nanos < SECOND) {
        true => Ok(()),
        false => Err("no such time"),
    }
}

impl At {
    /// Whether `file`, which is here, is of a kind that is open at the server if
    /// it is open here. An overlay opens a directory of a layer only to list it.
    fn is_opened(&self, file: &FuseFile) -> bool {
        match file.attributes.mode & KIND {
            REGULAR => true,
            DIRECTORY => !self.is_of_layer,
            _ => false,
        }
    }
}
