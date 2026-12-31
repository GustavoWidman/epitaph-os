//! The mounts of servers on their way to the next kernel, which is the same
//! client to each server: it knows the files by their handles, has them open
//! and locked under the same names, and asks for none of that again.
//!
//! While the next kernel puts its programs together nobody may ask a server for
//! anything, as there is no network yet. So the record has all that is needed
//! until then: every file with a place somewhere, and every opening.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    any::Any,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use abi::Errno;
use cred::Cred;
use handover::{
    parts::{
        KernelFilesystem, NfsFile, NfsFiles, NfsHidden, NfsLockOwner, NfsLockedThrough, NfsLocks,
        NfsMount, NfsOpen, NfsOpening, NfsOpens, INITIAL,
    },
    sort_by_key, Record, Why,
};
use nfs::{
    locks::{KnownLocks, LockId},
    opens::{KnownOpen, OpenId},
};
use vfs::{Dev, FdTable, FileSystem, Inode, OpenFile, Path};

use super::{
    lock::Held,
    mount::Export,
    node::Node,
    open::View,
    server::{
        record::{state_from, state_of},
        Server,
    },
    worker, NfsFs, SERVERS,
};
use crate::{
    fs::{overlays::Credentials, places::Places},
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    locks,
    namespace::NetNs,
    process::leave::shared::Shared,
    sched::reschedule_if_needed,
};

type Result<T> = core::result::Result<T, Errno>;
type Made<T> = core::result::Result<T, Why>;

/// A mount with the number of its filesystem in the record.
pub type Numbered = (u32, Arc<NfsFs>);

/// An open file that has something open at a server.
struct Opened {
    filesystem: u32,
    file: u32,
    /// Its [`View`].
    opening: Arc<dyn Inode>,
    /// Whether it is a file of an overlay, which keeps locks on it to itself.
    is_of_layer: bool,
}

impl Opened {
    fn view(&self) -> &View {
        View::of(&*self.opening).expect("the opening is one of a server")
    }
}

/// What `file` has open at a server. One of an overlay has that of the file in
/// a layer, also once the data were copied to another one: it still maps that.
fn opening_of(file: &OpenFile) -> Option<Arc<dyn Inode>> {
    file.holder().filter(|held| View::of(&**held).is_some())
}

/// The filesystem of `view`, which is that at `path` or one that a layer of it
/// is on.
fn filesystem_of<'a>(path: &'a Path, view: &View) -> Option<&'a Arc<dyn FileSystem>> {
    let is_its = |filesystem: &&Arc<dyn FileSystem>| {
        let any: &dyn Any = &***filesystem;
        let mount = any.downcast_ref::<NfsFs>();
        mount.is_some_and(|mount| Arc::ptr_eq(&mount.export, view.export()))
    };
    let own = path.filesystem();
    let layers = (0..).map_while(|at| own.layer(at));
    let layers = layers.map(Path::filesystem);
    [own].into_iter().chain(layers).find(is_its)
}

/// Adds what `files` have open at servers to `record`, and whose locks these
/// have. The owners of locks are among `files` and `tables`.
pub fn leave_open(
    files: &Shared<OpenFile>,
    tables: &Shared<FdTable>,
    credentials: &Shared<Cred>,
    places: &mut Places<'_>,
    record: &mut Record,
) -> Result<()> {
    let mut all = Vec::new();
    for (file, own) in files.all() {
        let Some((opening, path)) = opening_of(own).zip(own.path()) else {
            continue;
        };
        let mut opened = Opened {
            filesystem: 0,
            file,
            opening,
            is_of_layer: false,
        };
        let filesystem = filesystem_of(path, opened.view());
        let filesystem = filesystem
            .ok_or_else(|| refused(&"an open file of NFS that is on another filesystem"))?;
        opened.filesystem = places.number_of_made(filesystem)?;
        opened.is_of_layer = !Arc::ptr_eq(filesystem, path.filesystem());
        push(&mut all, opened)?;
    }
    sort_by_key(&mut all, |own| (own.filesystem, own.file));
    for of_mount in all.chunk_by(|one, next| one.filesystem == next.filesystem) {
        leave_opens(of_mount, credentials, record)?;
        leave_locks(of_mount, files, tables, record)?;
        reschedule_if_needed();
    }
    Ok(())
}

/// In whose name the server is asked for `file`, if it has that open.
pub fn user(file: &OpenFile) -> Option<Arc<Cred>> {
    let opening = opening_of(file)?;
    Some(View::of(&*opening)?.cred.clone())
}

fn number_of(open: OpenId) -> u32 {
    open.place() + 1
}

/// Adds what the server of one mount has open to `record`, and `all` who have
/// it open here.
fn leave_opens(all: &[Opened], credentials: &Shared<Cred>, record: &mut Record) -> Result<()> {
    let filesystem = all[0].filesystem;
    let export = all[0].view().export();
    let mut opens = Vec::new();
    let mut from = 0;
    while let Some((id, known)) = export.server.next_open(from) {
        from = id.place() + 1;
        let file = export.number_of(&known.handle);
        let open = NfsOpen {
            number: number_of(id),
            owner: known.owner,
            file: file.ok_or_else(|| refused(&"an open file of NFS that nobody has"))?,
            state: state_of(known.state),
            held: known.held,
        };
        push(&mut opens, open)?;
    }
    in_pieces(&opens, NfsOpens::MOST, &mut record.nfs_opens, |opens| {
        NfsOpens {
            filesystem,
            opens,
            openings: Vec::new(),
        }
    })?;
    let mut openings = list_of(all.len())?;
    for opened in all {
        let view = opened.view();
        openings.push(NfsOpening {
            file: opened.file,
            open: number_of(view.open),
            access: view.access(),
            user: credentials.number_of(&view.cred)?,
            is_unheard: view.is_unheard(),
        });
    }
    in_pieces(
        &openings,
        NfsOpens::MOST,
        &mut record.nfs_opens,
        |openings| NfsOpens {
            filesystem,
            opens: Vec::new(),
            openings,
        },
    )
}

/// Adds the owners of locks to `record` that the server of one mount knows,
/// where `all` are open.
fn leave_locks(
    all: &[Opened],
    files: &Shared<OpenFile>,
    tables: &Shared<FdTable>,
    record: &mut Record,
) -> Result<()> {
    let filesystem = all[0].filesystem;
    let server = &all[0].view().export().server;
    if server.next_locks(0).is_none() {
        return Ok(());
    }
    // One that is open of each file, and which has which count of losses.
    let (mut open, mut counts) = (list_of(all.len())?, list_of(all.len())?);
    for opened in all.iter().filter(|opened| !opened.is_of_layer) {
        let (view, file) = (opened.view(), opened.file);
        open.push((Arc::as_ptr(&view.node).addr(), file));
        counts.push((Arc::as_ptr(&view.losses_of_locks).addr(), file));
    }
    sort_by_key(&mut open, |own| *own);
    sort_by_key(&mut counts, |own| *own);
    let first_at = |list: &[(usize, u32)], address: usize| {
        let at = list.partition_point(|&(own, _)| own < address);
        let found = list.get(at).filter(|(own, _)| *own == address);
        found.map(|(_, file)| *file)
    };
    let nobody = || refused(&"a lock at an NFS server that nobody has");
    let (mut owners, mut through) = (Vec::new(), Vec::new());
    let mut from = 0;
    while let Some((id, known)) = server.next_locks(from) {
        from = id.place() + 1;
        let held = server.locks_with(known.name).ok_or_else(nobody)?;
        let (address, is_whole) = held.whose();
        let node = Arc::as_ptr(held.node()).addr();
        let (file, descriptors) = match tables.number_at(address) {
            Some(table) => (first_at(&open, node), table),
            None => (files.number_at(address), 0),
        };
        let owner = NfsLockOwner {
            name: known.name,
            open: number_of(known.open),
            state: known.state.map(state_of),
            file: file.ok_or_else(nobody)?,
            descriptors,
            is_whole,
        };
        push(&mut owners, owner)?;
        let mut counted: Vec<usize> = Vec::new();
        gather(&mut counted, |take| {
            held.each_through(|losses| take(&Arc::as_ptr(losses).addr()));
        })?;
        // An opening that is closed hears of nothing.
        for file in counted.iter().filter_map(|&own| first_at(&counts, own)) {
            let name = known.name;
            push(&mut through, NfsLockedThrough { name, file })?;
        }
    }
    sort_by_key(&mut owners, |own| own.name);
    sort_by_key(&mut through, |own| (own.name, own.file));
    in_pieces(&owners, NfsLocks::MOST, &mut record.nfs_locks, |owners| {
        NfsLocks {
            filesystem,
            owners,
            through: Vec::new(),
        }
    })?;
    in_pieces(&through, NfsLocks::MOST, &mut record.nfs_locks, |through| {
        NfsLocks {
            filesystem,
            owners: Vec::new(),
            through,
        }
    })
}

/// Adds `all` to `sections`, each of which takes up to `most`.
fn in_pieces<T: Clone, S>(
    all: &[T],
    most: usize,
    sections: &mut Vec<S>,
    make: impl Fn(Vec<T>) -> S,
) -> Result<()> {
    for some in all.chunks(most) {
        let mut piece = list_of(some.len())?;
        piece.extend_from_slice(some);
        push(sections, make(piece))?;
    }
    Ok(())
}

/// Adds the `mounts` to `record`, whose numbers rise, with those of their files
/// that somebody has: `held` are all that have a place somewhere, in the order
/// of the numbers of their filesystems. What is open there is in the record by
/// now.
pub fn leave_all(
    mounts: &[Numbered],
    held: &[(u32, Arc<dyn Inode>)],
    record: &mut Record,
    credentials: &mut Credentials<'_>,
) -> Result<()> {
    for (number, mount) in mounts {
        let start = held.partition_point(|(own, _)| own < number);
        let own = &held[start..held.partition_point(|(own, _)| own <= number)];
        let part = recorded(*number, mount, record, credentials)?;
        push(&mut record.nfs_mounts, part)?;
        leave_files(*number, mount, own, record)?;
        reschedule_if_needed();
    }
    Ok(())
}

fn recorded(
    filesystem: u32,
    mount: &NfsFs,
    record: &mut Record,
    credentials: &mut Credentials<'_>,
) -> Result<NfsMount> {
    let export = &mount.export;
    let server = &export.server;
    let has_open = |own: &NfsOpens| own.filesystem == filesystem;
    if server.next_open(0).is_some() && !record.nfs_opens.iter().any(has_open) {
        return Err(refused(&"an open file of NFS that no program has"));
    }
    let net = server.net();
    let net = match net.is_initial() {
        true => INITIAL,
        false => {
            let mut all = record.namespaces.iter();
            let own = all.find(|left| left.inode == net.origin.inode);
            let own = own.ok_or_else(|| {
                refused(&"an NFS mount through a network namespace that nothing else leads to")
            })?;
            own.number
        }
    };
    let mut part = NfsMount {
        filesystem,
        mounter: credentials(&export.owner, record)?,
        net,
        most_name: 0,
        supported: [0; 3],
        exclusive: [0; 3],
        devices: Vec::new(),
        next_file: 0,
        next_client: SERVERS.load(Ordering::Relaxed),
        next_hidden: super::names::next_hidden(),
        client: server.recorded()?,
    };
    export.leave(&mut part)?;
    Ok(part)
}

fn leave_files(
    filesystem: u32,
    mount: &NfsFs,
    held: &[(u32, Arc<dyn Inode>)],
    record: &mut Record,
) -> Result<()> {
    let mut nodes: Vec<Arc<Node>> = list_of(held.len() + 1)?;
    nodes.push(mount.root.clone());
    for (_, inode) in held {
        let node = Node::of(&**inode).ok_or(Errno::EAGAIN)?;
        nodes.push(node.arc()?);
    }
    // One that is only open has a name there, in a directory that nobody may
    // have here.
    for at in 0..nodes.len() {
        if let Some(dir) = nodes[at].hidden_in() {
            push(&mut nodes, dir)?;
        }
    }
    sort_by_key(&mut nodes, |node| node.place());
    nodes.dedup_by_key(|node| node.place());
    let mut files = list_of(nodes.len())?;
    for node in &nodes {
        files.push(node.recorded()?);
    }
    in_pieces(&files, NfsFiles::MOST, &mut record.nfs_files, |files| {
        NfsFiles { filesystem, files }
    })
}

/// An open file of a mount that has arrived.
struct Opening {
    node: Arc<Node>,
    open: OpenId,
    access: u32,
    user: u32,
    is_unheard: bool,
}

/// The mounts of the last kernel, until its programs have what they had of
/// them.
#[derive(Default)]
pub struct Arrived {
    /// Their numbers rise.
    mounts: Vec<Mount>,
    /// By the numbers of the open files.
    openings: BTreeMap<u32, Opening>,
}

struct Mount {
    number: u32,
    own: Arc<NfsFs>,
    /// In the order of their numbers.
    files: Vec<Arc<Node>>,
    /// What each owner of locks in the record has at the server.
    locks: Vec<(LockId, OpenId)>,
}

/// What `sections` have for one filesystem.
fn of<'a, S, T: 'a>(
    sections: &'a [S],
    filesystem: u32,
    part: impl Fn(&'a S) -> (u32, &'a [T]),
) -> impl Iterator<Item = &'a T> {
    let own = sections.iter().map(part);
    let own = own.filter(move |(number, _)| *number == filesystem);
    own.flat_map(|(_, all)| all)
}

fn files_of(record: &Record, filesystem: u32) -> impl Iterator<Item = &NfsFile> {
    of(&record.nfs_files, filesystem, |own| {
        (own.filesystem, &own.files)
    })
}

fn owners_of(record: &Record, filesystem: u32) -> impl Iterator<Item = &NfsLockOwner> {
    of(&record.nfs_locks, filesystem, |own| {
        (own.filesystem, &own.owners)
    })
}

impl Arrived {
    /// The mount `part` of `record`, with its files and what was open and
    /// locked. `mounter` mounted it, and `net` leads to its server. Nobody may
    /// ask that for anything before [`Arrived::begin`].
    pub fn make(
        &mut self,
        part: &KernelFilesystem,
        record: &Record,
        mounter: Arc<Cred>,
        net: NetNs,
    ) -> Made<Arc<NfsFs>> {
        let no_memory = |_| Why::NoMemory;
        let mut all = record.nfs_mounts.iter();
        let left = all.find(|own| own.filesystem == part.number);
        let left = left.ok_or(Why::Value("a mount of NFS without its state"))?;
        let mut mounted = record.mounted_filesystems.iter();
        let mounted = mounted.find(|own| own.filesystem == part.number);
        let options = super::parse(&part.options.0);
        let options = options.map_err(|_| Why::Value("options that are not known"))?;
        let address = options
            .address
            .ok_or(Why::Value("no address of a server"))?;
        SERVERS.fetch_max(left.next_client, Ordering::Relaxed);
        super::names::go_on_hiding(left.next_hidden);
        worker::start().map_err(no_memory)?;
        let place = super::place_of(&options, address);
        let server = Server::arrived(&left.client, place, net).map_err(no_memory)?;
        let source = mounted.and_then(|own| own.source.as_ref());
        let source = source.map_or(Vec::new(), |source| source.0.clone());
        let dev = Dev::decode(part.device);
        let export = Export::new(server, options, source, dev, mounter).go_on(left);
        super::remember(&export);
        let files = files(&export, record, part.number)?;
        let own = Arc::new(NfsFs {
            root: file(&files, NfsMount::ROOT)?.clone(),
            export,
            name: super::name_of(&part.kind.0),
            is_read_only: AtomicBool::new(mounted.is_some_and(|own| own.is_read_only)),
            is_gone: AtomicBool::new(false),
        });
        let mut mount = Mount {
            number: part.number,
            own: own.clone(),
            files,
            locks: Vec::new(),
        };
        self.open(&mut mount, record)?;
        push(&mut self.mounts, mount).map_err(no_memory)?;
        Ok(own)
    }

    /// Goes on with what `record` has open and locked at the server of `mount`.
    fn open(&mut self, mount: &mut Mount, record: &Record) -> Made<()> {
        let filesystem = mount.number;
        let left = || {
            of(&record.nfs_opens, filesystem, |own| {
                (own.filesystem, &own.opens)
            })
        };
        let server = &mount.own.export.server;
        let count = owners_of(record, filesystem).count();
        let has_room = server.make_room(left().count(), count);
        has_room.map_err(|_| Why::NoMemory)?;
        let mut opens = list_of(left().count()).map_err(|_| Why::NoMemory)?;
        for open in left() {
            // Without `..`, as whoever adds a field has to see to it here.
            let NfsOpen {
                number,
                owner,
                file: of_file,
                state,
                held,
            } = open;
            let node = file(&mount.files, *of_file)?;
            let known = KnownOpen {
                owner: *owner,
                handle: node.handle,
                state: state_from(state),
                held: *held,
            };
            opens.push((*number, server.go_on_with(&known)?, node));
        }
        let find = |number: u32| {
            let at = opens.binary_search_by_key(&number, |(own, ..)| *own);
            at.map(|at| &opens[at])
                .map_err(|_| Why::Value("no such open"))
        };
        for left in of(&record.nfs_opens, filesystem, |own| {
            (own.filesystem, &own.openings)
        }) {
            // Without `..`, as whoever adds a field has to see to it here.
            let NfsOpening {
                file,
                open,
                access,
                user,
                is_unheard,
            } = *left;
            let (_, open, node) = find(open)?;
            let opening = Opening {
                node: Arc::clone(node),
                open: *open,
                access,
                user,
                is_unheard,
            };
            self.openings.insert(file, opening);
        }
        mount.locks = list_of(count).map_err(|_| Why::NoMemory)?;
        for owner in owners_of(record, filesystem) {
            let known = KnownLocks {
                name: owner.name,
                open: find(owner.open)?.1,
                state: owner.state.as_ref().map(state_from),
            };
            let id = server.go_on_with_locks(&known)?;
            mount.locks.push((id, known.open));
        }
        Ok(())
    }

    fn mount(&self, number: u32) -> Option<&Mount> {
        let at = self.mounts.binary_search_by_key(&number, |own| own.number);
        Some(&self.mounts[at.ok()?])
    }

    /// Whether `filesystem` is one of these.
    pub fn has(&self, filesystem: u32) -> bool {
        self.mount(filesystem).is_some()
    }

    /// The file of `filesystem` with this number.
    pub fn file(&self, filesystem: u32, number: u64) -> Option<Arc<dyn Inode>> {
        let node = file(&self.mount(filesystem)?.files, number).ok()?;
        Some(node.clone())
    }

    /// What the open file with this number goes through, if a server has it
    /// open, once. `credentials` finds those of who opened it.
    pub fn view(
        &mut self,
        file: u32,
        credentials: impl FnOnce(u32) -> Made<Arc<Cred>>,
    ) -> Made<Option<Arc<dyn Inode>>> {
        let Some(opening) = self.openings.remove(&file) else {
            return Ok(None);
        };
        let Opening {
            node,
            open,
            access,
            user,
            is_unheard,
        } = opening;
        let cred = credentials(user)?;
        Ok(Some(View::arrived(node, cred, open, access, is_unheard)))
    }

    /// Has the servers know the owners of the locks in `record` again, who are
    /// among `files` and `tables`.
    pub fn go_on_with_locks(
        &self,
        record: &Record,
        files: impl Fn(u32) -> Made<Arc<OpenFile>>,
        tables: impl Fn(u32) -> Made<Arc<FdTable>>,
    ) -> Made<()> {
        for mount in &self.mounts {
            let mut through = of(&record.nfs_locks, mount.number, |own| {
                (own.filesystem, &own.through)
            })
            .peekable();
            for (&(id, open), left) in mount.locks.iter().zip(owners_of(record, mount.number)) {
                // Without `..`, as whoever adds a field has to see to it here.
                let NfsLockOwner {
                    name,
                    open: _,
                    state: _,
                    file,
                    descriptors,
                    is_whole,
                } = left;
                let own = files(*file)?;
                let table = match descriptors {
                    0 => None,
                    number => Some(tables(*number)?),
                };
                let mut losses: Vec<Arc<AtomicUsize>> = Vec::new();
                while let Some(left) = through.next_if(|left| left.name == *name) {
                    let count = view_of(&*files(left.file)?)?.losses_of_locks.clone();
                    push(&mut losses, count).map_err(|_| Why::NoMemory)?;
                }
                let view = view_of(&own)?;
                let known = locks::record::known(&own, table.as_ref())?;
                Held::go_on(&view.node, (id, *name, open), &known, *is_whole, losses);
            }
        }
        Ok(())
    }

    /// Has the threads run that ask the servers. The network is there.
    pub fn begin(&self) -> Result<()> {
        let mut servers = self.mounts.iter().map(|mount| &mount.own.export.server);
        servers.try_for_each(|server| server.begin())
    }
}

/// The files of `export` in `record`, in the order of their numbers.
fn files(export: &Arc<Export>, record: &Record, filesystem: u32) -> Made<Vec<Arc<Node>>> {
    let left = || files_of(record, filesystem);
    let mut files = list_of(left().count()).map_err(|_| Why::NoMemory)?;
    for left in left() {
        let node = Node::arrived(export, left)?;
        export.keep(&node);
        files.push(node);
    }
    for (node, left) in files.iter().zip(left()) {
        if let Some(hidden) = &left.hidden {
            let NfsHidden { directory, .. } = hidden;
            node.go_on_hidden(hidden, file(&files, *directory)?.clone());
        }
    }
    Ok(files)
}

fn file(files: &[Arc<Node>], number: u64) -> Made<&Arc<Node>> {
    let at = files.binary_search_by_key(&number, |node| node.place());
    let at = at.map_err(|_| Why::Value("no such file of a mount of NFS"))?;
    Ok(&files[at])
}

fn view_of(file: &OpenFile) -> Made<&View> {
    let view = file.view().and_then(|view| View::of(&**view));
    view.ok_or(Why::Value("a file that is not open at a server"))
}
