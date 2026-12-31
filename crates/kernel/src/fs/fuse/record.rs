//! Filesystems that programs serve, on their way to the next kernel. The
//! [gate](super::gate) has seen to it that no server has anything to do, so the
//! record has no requests: it tells what each server and the kernel know of the
//! other. The next kernel asks for none of that again, and may ask nothing at
//! all before the servers run.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use ::fuse::{options::Options, proto::flags};
use abi::Errno;
use cred::record::{Arrived as ArrivedUsers, Leaving as UserNamespaces};
use handover::{
    parts::{
        FuseConnection, FuseDevice, FuseFile, FuseFiles, FuseLife, FuseLockFile, FuseLockOwners,
        FuseLockTable, FuseOpen, FuseOpens, KernelFilesystem, FUSE_ON_DISK, INITIAL,
    },
    sort_by_key, Record, Why,
};
use vfs::{Dev, FdTable, FileSystem, Inode, NameLock, OpenFile, PAGE_SIZE};

use super::{
    connection::{Connection, Rules},
    connections,
    device::{Device, Link},
    node::Node,
    open::View,
    worker, FuseFs, Shared, CONNECTIONS,
};
use crate::{
    block::{self, BlockFile},
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    namespace::PidNs,
    process::leave::shared::Shared as Numbers,
    sched::reschedule_if_needed,
};

type Result<T> = core::result::Result<T, Errno>;
type Made<T> = core::result::Result<T, Why>;

/// A filesystem with its number in the record.
pub type Numbered = (u32, Arc<FuseFs>);

/// Adds what the kernel knows of every server to `record`, with what `files`
/// have open there and the devices that are among them, and with who of them
/// and of the processes with these `tables` may have locks there. `pids` finds
/// the number of a PID namespace.
pub fn leave_open(
    files: &Numbers<OpenFile>,
    tables: &Numbers<FdTable>,
    users: &mut UserNamespaces,
    pids: impl Fn(&PidNs) -> Result<u32>,
    record: &mut Record,
) -> Result<()> {
    let (mut places, mut owners) = (Vec::new(), Vec::new());
    for (number, connection) in connections(0) {
        let left = leave(number, &connection, users, &pids)?;
        push(&mut record.fuse_connections, left)?;
        lock_tables(number, &connection, tables, &mut owners)?;
        push(&mut places, (Arc::as_ptr(&connection).addr(), number))?;
        reschedule_if_needed();
    }
    sort_by_key(&mut places, |own| *own);
    let place_of = |connection: &Arc<Connection>| {
        let address = Arc::as_ptr(connection).addr();
        let at = places.binary_search_by_key(&address, |own| own.0);
        at.map(|at| places[at].1).map_err(|_| Errno::EAGAIN)
    };
    let sections = &mut record.fuse_lock_owners;
    in_sections(
        &owners,
        FuseLockOwners::MOST,
        sections,
        |connection, own| FuseLockOwners {
            connection,
            tables: own,
            files: Vec::new(),
        },
    )?;
    let (mut opens, mut devices) = (Vec::new(), Vec::new());
    let mut owners = Vec::new();
    for (file, own) in files.all() {
        if let Some(device) = own.ops_as::<Device>() {
            let link = device.link();
            let left = FuseDevice {
                file,
                number: link.map_or(0, |link| link.device),
                opener: users.number_of(&device.opener)?,
                starts_first: device.starts_first(),
            };
            let connection = link.map_or(Ok(0), |link| place_of(&link.connection))?;
            push(&mut devices, (connection, left))?;
        }
        let Some(opening) = own.holder() else {
            continue;
        };
        // One of an overlay has that of the file in a layer, also once the data
        // were copied to another one: it still maps that.
        if let Some(view) = View::of(&*opening) {
            let connection = place_of(&view.node.connection)?;
            push(&mut opens, (connection, view.recorded(file)))?;
        }
        // An overlay keeps the locks on its files to itself.
        if let Some(view) = view_of(own) {
            let connection = place_of(&view.node.connection)?;
            if let Some(owner) = view.lock_owner(file, Arc::as_ptr(own).addr() as u64) {
                push(&mut owners, (connection, owner))?;
            }
        }
    }
    sort_by_key(&mut opens, |(connection, own)| (*connection, own.file));
    sort_by_key(&mut devices, |(connection, own)| (*connection, own.file));
    sort_by_key(&mut owners, |(connection, own)| (*connection, own.file));
    let sections = &mut record.fuse_lock_owners;
    in_sections(
        &owners,
        FuseLockOwners::MOST,
        sections,
        |connection, own| FuseLockOwners {
            connection,
            tables: Vec::new(),
            files: own,
        },
    )?;
    let sections = &mut record.fuse_opens;
    in_sections(&opens, FuseOpens::MOST, sections, |connection, opens| {
        FuseOpens {
            connection,
            opens,
            devices: Vec::new(),
        }
    })?;
    in_sections(
        &devices,
        FuseOpens::MOST,
        sections,
        |connection, devices| FuseOpens {
            connection,
            opens: Vec::new(),
            devices,
        },
    )
}

/// Adds the `tables` to `owners` if the server of `connection` keeps the locks
/// of `fcntl`. Which files it has locks on, and for whom, only the server knows.
fn lock_tables(
    number: u64,
    connection: &Connection,
    tables: &Numbers<FdTable>,
    owners: &mut Vec<(u64, FuseLockTable)>,
) -> Result<()> {
    if !connection.has(flags::POSIX_LOCKS) || connection.with(|queue| queue.is_dead()) {
        return Ok(());
    }
    for (descriptors, table) in tables.all() {
        let name = connection.lock_owner(Arc::as_ptr(table).addr() as u64);
        push(owners, (number, FuseLockTable { descriptors, name }))?;
    }
    Ok(())
}

/// What `file`, which is on FUSE itself, has open at the server.
fn view_of(file: &OpenFile) -> Option<&View> {
    file.view().and_then(|view| View::of(&**view))
}

fn leave(
    number: u64,
    connection: &Connection,
    users: &mut UserNamespaces,
    pids: &impl Fn(&PidNs) -> Result<u32>,
) -> Result<FuseConnection> {
    let is_over = connection.with(|queue| queue.is_dead());
    let pids = match pids(connection.pids()) {
        // It hears of nobody any more.
        Err(Errno::EAGAIN) if is_over => INITIAL,
        Err(Errno::EAGAIN) => {
            let why = "a server of FUSE for a PID namespace that nothing else leads to";
            return Err(refused(&why));
        }
        found => found?,
    };
    connection.recorded(number, users.number_of(&connection.owner)?, pids)
}

/// Adds `all`, which are in the order of the connections before them, to
/// `sections`, each of which takes up to `most` of one connection.
fn in_sections<T: Clone, S>(
    all: &[(u64, T)],
    most: usize,
    sections: &mut Vec<S>,
    make: impl Fn(u64, Vec<T>) -> S,
) -> Result<()> {
    for of_one in all.chunk_by(|one, next| one.0 == next.0) {
        for some in of_one.chunks(most) {
            let mut piece = list_of(some.len())?;
            piece.extend(some.iter().map(|(_, own)| own.clone()));
            push(sections, make(some[0].0, piece))?;
        }
    }
    Ok(())
}

/// Adds the files of `filesystems` to `record`, which has their connections by
/// now. `held` are all files that have a place somewhere, in the order of the
/// numbers of their filesystems.
pub fn leave_all(
    filesystems: &[Numbered],
    held: &[(u32, Arc<dyn Inode>)],
    record: &mut Record,
) -> Result<()> {
    let mut at = Vec::new();
    for (place, connection) in connections(0) {
        push(&mut at, (Arc::as_ptr(&connection).addr(), place))?;
    }
    sort_by_key(&mut at, |own| *own);
    for (number, filesystem) in filesystems {
        let address = Arc::as_ptr(&filesystem.shared.connection).addr();
        let place = at.binary_search_by_key(&address, |own| own.0);
        let place = at[place.map_err(|_| Errno::EAGAIN)?].1;
        let all = &mut record.fuse_connections;
        let left = all.binary_search_by_key(&place, |own| own.number);
        all[left.map_err(|_| Errno::EAGAIN)?].filesystem = *number;
        let start = held.partition_point(|(own, _)| own < number);
        let own = &held[start..held.partition_point(|(own, _)| own <= number)];
        let files = files_of(&filesystem.shared, place, own)?;
        in_sections(
            &files,
            FuseFiles::MOST,
            &mut record.fuse_files,
            |connection, files| FuseFiles { connection, files },
        )?;
        reschedule_if_needed();
    }
    sort_by_key(&mut record.fuse_files, |own| {
        let first = own.files.first().map(|file| file.number);
        (own.connection, first)
    });
    let is_apart =
        |own: &FuseConnection| own.filesystem == 0 && !matches!(own.life, FuseLife::Over(_));
    match record.fuse_connections.iter().any(is_apart) {
        true => Err(refused(&"a filesystem of FUSE that is mounted nowhere")),
        false => Ok(()),
    }
}

/// All files that the server counts lookups of, whoever has them here, and
/// those that it knows no more but that are among the `held`.
fn files_of(
    shared: &Shared,
    place: u64,
    held: &[(u32, Arc<dyn Inode>)],
) -> Result<Vec<(u64, FuseFile)>> {
    let mut nodes: Vec<Arc<Node>> = list_of(held.len() + 1)?;
    nodes.push(shared.root.clone());
    for (_, inode) in held {
        let node = Node::of(&**inode).ok_or(Errno::EAGAIN)?;
        nodes.push(node.arc()?);
    }
    let mut last = 0;
    while let Some((id, node)) = shared.connection.next_node(last) {
        push(&mut nodes, node)?;
        last = id;
    }
    sort_by_key(&mut nodes, |node| node.place());
    nodes.dedup_by_key(|node| node.place());
    add_bad(&mut nodes)?;
    sort_by_key(&mut nodes, |node| node.place());
    let mut files = list_of(nodes.len())?;
    files.extend(nodes.iter().map(|node| (place, node.recorded())));
    Ok(files)
}

/// Adds the files to `nodes`, which has each once, that serve nothing any more
/// and that names lead to from there. Another file has the number of such a
/// one, so nothing else may lead to it. The server says how many there are and
/// where, so each is looked at once. Only one thread at a time may ask, while
/// all programs rest.
pub(super) fn add_bad(nodes: &mut Vec<Arc<Node>>) -> Result<()> {
    nodes.iter().for_each(|node| node.set_in_list(true));
    let added = add_bad_behind(nodes);
    nodes.iter().for_each(|node| node.set_in_list(false));
    added
}

fn add_bad_behind(nodes: &mut Vec<Arc<Node>>) -> Result<()> {
    let (mut at, mut bad) = (0, Vec::new());
    while at < nodes.len() {
        gather(&mut bad, |take| nodes[at].names.each_bad(take))?;
        for node in bad.drain(..) {
            if !node.is_in_list() {
                push(nodes, node.clone())?;
                node.set_in_list(true);
            }
        }
        at += 1;
    }
    Ok(())
}

/// The filesystems of the last kernel, until its programs have what they had of
/// them.
#[derive(Default)]
pub struct Arrived {
    /// In the order of the numbers of their filesystems.
    served: Vec<Served>,
    /// By the numbers of the open files.
    opens: BTreeMap<u32, Arc<View>>,
    devices: BTreeMap<u32, Arc<Device>>,
}

struct Served {
    /// That of the connection.
    number: u64,
    /// 0 if it has none any more.
    filesystem: u32,
    connection: Arc<Connection>,
    shared: Option<Arc<Shared>>,
    /// In the order of their numbers.
    files: Vec<Arc<Node>>,
}

const NO_CONNECTION: Why = Why::Value("a filesystem of FUSE without its connection");

fn opens_of(record: &Record, connection: u64) -> impl Iterator<Item = &FuseOpen> {
    let own = record.fuse_opens.iter();
    let own = own.filter(move |own| own.connection == connection);
    own.flat_map(|own| &own.opens)
}

fn devices_of(record: &Record, connection: u64) -> impl Iterator<Item = &FuseDevice> {
    let own = record.fuse_opens.iter();
    let own = own.filter(move |own| own.connection == connection);
    own.flat_map(|own| &own.devices)
}

impl Arrived {
    /// All connections of `record`, whose filesystems are among `kinds`, with
    /// what is open there and the devices of the servers. `pids` finds a PID
    /// namespace by its number.
    pub fn of(
        record: &Record,
        kinds: &[KernelFilesystem],
        users: &ArrivedUsers,
        pids: impl Fn(u32) -> Made<PidNs>,
    ) -> Made<Self> {
        let mut arrived = Self::default();
        for left in &record.fuse_connections {
            let part = kinds.iter().find(|part| part.number == left.filesystem);
            let served = served(record, left, part, users, &pids)?;
            arrived.open(record, left.number, &served, users)?;
            push(&mut arrived.served, served).map_err(|_| Why::NoMemory)?;
        }
        for left in devices_of(record, 0) {
            let device = Device::arrived(users.get(left.opener)?, left.starts_first, None);
            arrived.devices.insert(left.file, Arc::new(device));
        }
        sort_by_key(&mut arrived.served, |own| own.filesystem);
        Ok(arrived)
    }

    /// Goes on with what `record` has open at the server of `connection`, and
    /// with the devices that it is read through.
    fn open(
        &mut self,
        record: &Record,
        connection: u64,
        served: &Served,
        users: &ArrivedUsers,
    ) -> Made<()> {
        for left in opens_of(record, connection) {
            let node = file(&served.files, left.of)?;
            self.opens.insert(left.file, View::arrived(node, left));
        }
        for left in devices_of(record, connection) {
            // Without `..`, as whoever adds a field has to see to it here.
            let FuseDevice {
                file,
                number,
                opener,
                starts_first,
            } = *left;
            let link = Link {
                connection: served.connection.clone(),
                device: number,
                shared: served.shared.as_ref().map_or(Weak::new(), Arc::downgrade),
            };
            let device = Device::arrived(users.get(opener)?, starts_first, Some(link));
            self.devices.insert(file, Arc::new(device));
        }
        Ok(())
    }

    fn served(&self, filesystem: u32) -> Option<&Served> {
        if filesystem == 0 {
            return None;
        }
        let all = &self.served;
        let at = all.binary_search_by_key(&filesystem, |own| own.filesystem);
        Some(&all[at.ok()?])
    }

    /// Whether the filesystem with this `number` is one of these.
    pub fn has(&self, number: u32) -> bool {
        self.served(number).is_some()
    }

    /// Another mount of the filesystem with this `number`.
    pub fn filesystem(&self, number: u32) -> Option<Arc<dyn FileSystem>> {
        let shared = self.served(number)?.shared.as_ref()?;
        shared.mounts.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(FuseFs {
            shared: shared.clone(),
            is_gone: AtomicBool::new(false),
        }))
    }

    /// The file of `filesystem` with this number.
    pub fn file(&self, filesystem: u32, number: u64) -> Option<Arc<dyn Inode>> {
        let node = file(&self.served(filesystem)?.files, number).ok()?;
        Some(node.clone())
    }

    /// What the open file with this number goes through, if a server has it
    /// open, once.
    pub fn view(&mut self, file: u32) -> Option<Arc<dyn Inode>> {
        self.opens.remove(&file).map(|view| view as _)
    }

    /// The opened `/dev/fuse` with this number, once.
    pub fn device(&mut self, file: u32) -> Option<Arc<Device>> {
        self.devices.remove(&file)
    }

    /// Has the servers know the owners of locks in `record` again, who are among
    /// `files` and `tables`.
    pub fn go_on_with_locks(
        &self,
        record: &Record,
        files: impl Fn(u32) -> Made<Arc<OpenFile>>,
        tables: impl Fn(u32) -> Made<Arc<FdTable>>,
    ) -> Made<()> {
        for served in &self.served {
            let own = record.fuse_lock_owners.iter();
            let own = own.filter(|own| own.connection == served.number);
            let mut names = BTreeMap::new();
            // Without `..`, as whoever adds a field has to see to it here.
            for left in own.clone().flat_map(|own| &own.tables) {
                let FuseLockTable { descriptors, name } = *left;
                let table = tables(descriptors)?;
                names.insert(Arc::as_ptr(&table).addr() as u64, name);
            }
            for left in own.flat_map(|own| &own.files) {
                let FuseLockFile {
                    file,
                    name,
                    is_whole,
                } = *left;
                let file = files(file)?;
                let address = Arc::as_ptr(&file).addr() as u64;
                names.insert(address, name);
                if is_whole {
                    let view = view_of(&file).ok_or(Why::Value("a file that is not open"))?;
                    view.flock_owner.store(address, Ordering::Relaxed);
                }
            }
            if !names.is_empty() {
                served.connection.know_owners(names);
            }
        }
        Ok(())
    }

    /// The servers are there, so that others may wait for them.
    pub fn begin(&self) {
        self.served.iter().for_each(|own| own.connection.begin());
    }
}

/// The connection that the last kernel `left`, with the filesystem `part` if
/// that is there, and with its files.
fn served(
    record: &Record,
    left: &FuseConnection,
    part: Option<&KernelFilesystem>,
    users: &ArrivedUsers,
    pids: &impl Fn(u32) -> Made<PidNs>,
) -> Made<Served> {
    if part.is_none() && left.filesystem != 0 {
        return Err(NO_CONNECTION);
    }
    worker::start().map_err(|_| Why::NoMemory)?;
    let owner = users.get(left.users)?;
    let is_block = part.is_some_and(is_on_disk);
    let rules = match part {
        Some(part) => {
            let no_options = |_| Why::Value("options that are not known");
            let mut options = Options::parse(&part.options.0, is_block).map_err(no_options)?;
            if let Some(subtype) = &left.subtype {
                let subtype = str::from_utf8(&subtype.0);
                let subtype = subtype.map_err(|_| Why::Value("a type that is no text"))?;
                let set = options.set("subtype", Some(subtype), is_block);
                set.map_err(no_options)?;
            }
            super::rules_of(options, &owner, is_block).map_err(no_options)?
        }
        // Nobody asks it for anything any more.
        None => Rules {
            options: Options::default(),
            user: 0,
            group: 0,
            block_size: PAGE_SIZE as u32,
        },
    };
    let devices = devices_of(record, left.number).map(|own| own.number);
    let disk = part.filter(|_| is_block).map(disk_of).transpose()?;
    let connection = Connection::arrived(left, rules, owner, pids(left.pids)?, devices, disk);
    let own = record.fuse_files.iter();
    let own = own.filter(|own| own.connection == left.number);
    let count = own.clone().map(|own| own.files.len()).sum();
    let mut files = list_of(count).map_err(|_| Why::NoMemory)?;
    for left in own.flat_map(|own| &own.files) {
        let node = Node::arrived(&connection, left)?;
        connection.keep(&node);
        files.push(node);
    }
    let shared = part.map(|part| shared(record, part, &connection, &files));
    CONNECTIONS
        .lock()
        .insert(left.number, Arc::downgrade(&connection));
    Ok(Served {
        number: left.number,
        filesystem: left.filesystem,
        shared: shared.transpose()?,
        connection,
        files,
    })
}

fn is_on_disk(part: &KernelFilesystem) -> bool {
    part.kind.0 == FUSE_ON_DISK
}

/// The disk of the filesystem `part`, which nobody else has a claim on.
fn disk_of(part: &KernelFilesystem) -> Made<BlockFile> {
    let disk = block::device(Dev::decode(part.device));
    let disk = disk.ok_or(Why::Value("a filesystem of a disk that is gone"))?;
    let claim = BlockFile::open_for_program(disk, true);
    claim.map_err(|_| Why::Value("a filesystem of a disk that others have"))
}

/// What the mounts of the filesystem `part` share, of which there are none yet.
fn shared(
    record: &Record,
    part: &KernelFilesystem,
    connection: &Arc<Connection>,
    files: &[Arc<Node>],
) -> Made<Arc<Shared>> {
    let mut mounted = record.mounted_filesystems.iter();
    let mounted = mounted.find(|own| own.filesystem == part.number);
    let shared = Shared {
        connection: connection.clone(),
        root: file(files, FuseFile::ROOT)?.clone(),
        dev: Dev::decode(part.device),
        is_block: is_on_disk(part),
        names: NameLock::new(),
        mounts: AtomicUsize::new(0),
        read_only: AtomicBool::new(mounted.is_some_and(|own| own.is_read_only)),
    };
    connection.set_number(Some(shared.number()));
    Ok(Arc::new(shared))
}

fn file(files: &[Arc<Node>], number: u64) -> Made<&Arc<Node>> {
    let at = files.binary_search_by_key(&number, |node| node.place());
    let at = at.map_err(|_| Why::Value("no such file of a filesystem of FUSE"))?;
    Ok(&files[at])
}
