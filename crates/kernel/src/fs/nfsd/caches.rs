//! What `rpc.mountd` knows and the server asks: whose an address is, which
//! groups a user is in, what is exported to whom, and what the name of an
//! export in a handle stands for.

use alloc::{sync::Arc, vec::Vec};

use abi::{AtFlags, Errno, AT_FDCWD};
use nfsd::{
    address::{Address, Place},
    export::{self, flag, Domain, Export, FsidKey, PathKey, Told},
    handle::Fsid,
    line::Line,
    Outcome, Status,
};
use vfs::{FileType, OpenFile, Path, Result};

use super::{
    channel::{self, errno, Channel, Files, Topic},
    patience::Patience,
};
use crate::{
    fs::{vfs, written::Written},
    log,
    syscall::with_caller,
};

/// The filesystems that can be exported: their files have handles that hold.
const EXPORTABLE: [&str; 3] = ["cairn", "ext4", "tmpfs"];

/// Something exported to some clients.
pub struct Exported {
    pub path: Path,
    pub export: Export,
    /// Its name in the handles of its files.
    pub name: Fsid,
}

impl Exported {
    pub fn has(&self, flags: u32) -> bool {
        self.export.has(flags)
    }
}

/// A path and who asks for it. Two files that had the same name one after the
/// other are not the same.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExportKey {
    asked: PathKey,
    mount: u64,
    inode: u64,
}

impl ExportKey {
    fn new(domain: &[u8], path: &Path) -> Outcome<ExportKey> {
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(domain.len())
            .map_err(|_| Status::DELAY)?;
        owned.extend_from_slice(domain);
        Ok(ExportKey {
            asked: PathKey {
                domain: owned,
                path: name_of(path),
            },
            mount: path.mount_id(),
            inode: path.metadata().ino,
        })
    }
}

/// The name of a file for programs that are in no other namespace than it.
fn name_of(path: &Path) -> Vec<u8> {
    let root = path.namespace().map(|namespace| namespace.root());
    path.name_from(&root.unwrap_or_else(|| vfs().root()))
}

/// The file that the calling program calls `name`.
fn find(name: &[u8]) -> Result<Path> {
    with_caller(|caller| vfs().lookup(caller, AT_FDCWD, name, AtFlags::AT_SYMLINK_NOFOLLOW))
}

/// The entries that belong to no client.
fn nowhere() -> Place {
    Address([0; 16]).place()
}

fn read<K, V>(told: Outcome<Told<K, V>>) -> Result<Told<K, V>> {
    told.map_err(errno)
}

pub struct Domains;

impl Topic for Domains {
    const NAME: &'static str = "auth.unix.ip";
    const HEAD: &'static str = "#class IP domain\n";
    type Key = Address;
    type Value = Arc<Domain>;

    fn ask(key: &Address) -> Outcome<Vec<u8>> {
        export::ask_domain(key)
    }

    fn told(line: &[u8]) -> Result<Told<Address, Arc<Domain>>> {
        let told = read(export::told_domain(line))?;
        Ok(Told {
            key: told.key,
            until: told.until,
            value: told.value.map(Arc::new),
        })
    }

    fn place(key: &Address) -> Place {
        key.place()
    }

    fn show(key: &Address, value: Option<&Arc<Domain>>, line: &mut Line) {
        line.plain("nfsd");
        line.plain(key);
        line.word(value.map_or(b"-no-domain-", |domain| domain));
    }
}

pub struct Groups;

impl Topic for Groups {
    const NAME: &'static str = "auth.unix.gid";
    const HEAD: &'static str = "#uid cnt: gids...\n";
    type Key = u32;
    type Value = Arc<[u32]>;

    fn ask(key: &u32) -> Outcome<Vec<u8>> {
        export::ask_groups(*key)
    }

    fn told(line: &[u8]) -> Result<Told<u32, Arc<[u32]>>> {
        let told = read(export::told_groups(line))?;
        let sorted = |mut groups: Vec<u32>| {
            groups.sort_unstable();
            Arc::from(groups)
        };
        Ok(Told {
            key: told.key,
            until: told.until,
            value: told.value.map(sorted),
        })
    }

    fn place(_: &u32) -> Place {
        nowhere()
    }

    fn show(key: &u32, value: Option<&Arc<[u32]>>, line: &mut Line) {
        let groups: &[u32] = value.map_or(&[], |groups| groups);
        line.plain(key);
        line.plain(format_args!("{}:", groups.len()));
        groups.iter().for_each(|group| line.plain(group));
    }
}

pub struct Exports;

impl Topic for Exports {
    const NAME: &'static str = "nfsd.export";
    const HEAD: &'static str = "#path domain(flags)\n";
    type Key = ExportKey;
    type Value = Arc<Exported>;

    fn ask(key: &ExportKey) -> Outcome<Vec<u8>> {
        export::ask_export(&key.asked)
    }

    fn told(line: &[u8]) -> Result<Told<ExportKey, Arc<Exported>>> {
        let told = read(export::told_export(line))?;
        let path = find(&told.key.path)?;
        let key = ExportKey::new(&told.key.domain, &path).map_err(errno)?;
        let value = match told.value {
            None => None,
            Some(export) => {
                if let Some(why) = why_not(&export, &path) {
                    let name = told.key.path.escape_ascii();
                    log!(Warning, "nfsd: {name} is not exported: {why}");
                    return Err(Errno::EINVAL);
                }
                // Whether it can be exported is tried without saying who
                // nobody is, with an answer that does not hold.
                if told.until > crate::time::seconds() {
                    export::check_anonymous(&export).map_err(errno)?;
                }
                let name = name_in_handles(&export, &path);
                Some(Arc::new(Exported { path, export, name }))
            }
        };
        Ok(Told {
            key,
            until: told.until,
            value,
        })
    }

    fn place(_: &ExportKey) -> Place {
        nowhere()
    }

    fn show(key: &ExportKey, value: Option<&Arc<Exported>>, line: &mut Line) {
        line.word(&key.asked.path);
        line.word(&key.asked.domain);
        if let Some(exported) = value {
            line.plain(format_args!("({:#x})", exported.export.flags));
        }
    }
}

/// Why something cannot be exported like this, if it cannot.
fn why_not(export: &Export, path: &Path) -> Option<&'static str> {
    let filesystem = path.filesystem();
    let is_file = matches!(
        path.file_type(),
        FileType::Directory | FileType::Regular | FileType::Symlink
    );
    let has_handles = EXPORTABLE.contains(&filesystem.name()) && filesystem.finds_by_handle(false);
    // Nothing else tells one filesystem in memory from another.
    let has_name =
        filesystem.name() != "tmpfs" || export.has(flag::NUMBERED) || export.uuid.is_some();
    if !is_file {
        Some("it is neither a directory nor a regular file")
    } else if !has_handles {
        Some("its filesystem does not find files by their handles")
    } else if !has_name {
        Some("it is in memory and has no fsid")
    } else if !export.has(flag::NO_SUBTREE_CHECK) {
        Some("subtree_check is not supported")
    } else if export.needs_tls {
        Some("TLS is not supported")
    } else {
        None
    }
}

/// The name as `rpc.mountd` finds the export by it again.
fn name_in_handles(export: &Export, path: &Path) -> Fsid {
    let inode = path.metadata().ino;
    let is_all = Arc::ptr_eq(path.inode(), path.filesystem_root().inode());
    match export.uuid {
        Some(uuid) if is_all => Fsid::of_filesystem(uuid),
        Some(uuid) => Fsid::of_directory(uuid, inode),
        None if export.has(flag::NUMBERED) => Fsid::of_number(export.number),
        None => Fsid::of_device(path.dev().encode() as u32, inode),
    }
}

pub struct Paths;

impl Topic for Paths {
    const NAME: &'static str = "nfsd.fh";
    const HEAD: &'static str = "#domain fsidtype fsid [path]\n";
    type Key = FsidKey;
    type Value = Path;

    fn ask(key: &FsidKey) -> Outcome<Vec<u8>> {
        export::ask_path(key)
    }

    fn told(line: &[u8]) -> Result<Told<FsidKey, Path>> {
        let told = read(export::told_path(line))?;
        Ok(Told {
            key: told.key,
            until: told.until,
            value: told.value.map(|name| find(&name)).transpose()?,
        })
    }

    fn place(_: &FsidKey) -> Place {
        nowhere()
    }

    fn show(key: &FsidKey, value: Option<&Path>, line: &mut Line) {
        line.word(&key.domain);
        line.plain(key.fsid.kind());
        line.hex(key.fsid.name());
        if let Some(path) = value {
            line.word(&name_of(path));
        }
    }
}

pub struct Caches {
    domains: Arc<Channel<Domains>>,
    groups: Arc<Channel<Groups>>,
    exports: Arc<Channel<Exports>>,
    paths: Arc<Channel<Paths>>,
}

/// What `file` is an opening of, if it is one over which the program answers.
pub fn written(file: &OpenFile) -> Option<Arc<dyn Written>> {
    channel::written::<Domains>(file)
        .or_else(|| channel::written::<Groups>(file))
        .or_else(|| channel::written::<Exports>(file))
        .or_else(|| channel::written::<Paths>(file))
}

/// Somebody who asks for exports.
#[derive(Clone)]
pub struct Asker {
    pub place: Place,
    pub domain: Arc<Domain>,
    pub patience: Patience,
}

impl Caches {
    pub fn new() -> Caches {
        Caches {
            domains: Arc::new(Channel::new()),
            groups: Arc::new(Channel::new()),
            exports: Arc::new(Channel::new()),
            paths: Arc::new(Channel::new()),
        }
    }

    pub fn all(&self) -> [Arc<dyn Files>; 4] {
        [
            self.domains.clone(),
            self.groups.clone(),
            self.exports.clone(),
            self.paths.clone(),
        ]
    }

    /// Has all look up who wait for an answer.
    pub fn wake_waiting(&self) {
        self.all().iter().for_each(|one| one.wake_waiting());
    }

    /// Whether the program has yet to answer something.
    pub fn are_asked(&self) -> bool {
        self.all().iter().any(|one| one.is_asked())
    }

    /// Forgets what is exported. Nothing holds a filesystem any more then.
    pub fn forget_exports(&self) {
        self.exports.flush();
        self.paths.flush();
    }

    /// The clients that somebody at `address` belongs to. `None` if to none.
    pub fn domain(&self, address: &Address, patience: &Patience) -> Outcome<Option<Arc<Domain>>> {
        self.domains.look_up(address, address.place(), patience)
    }

    /// The groups of a user, if the program knows them better than the client.
    pub fn groups(&self, uid: u32, asker: &Asker) -> Outcome<Option<Arc<[u32]>>> {
        self.groups.look_up(&uid, asker.place, &asker.patience)
    }

    /// How exactly this file is exported to somebody. `None` if it is not.
    pub fn export(&self, asker: &Asker, path: &Path) -> Outcome<Option<Arc<Exported>>> {
        let key = ExportKey::new(&asker.domain, path)?;
        self.exports.look_up(&key, asker.place, &asker.patience)
    }

    /// The export with this name in handles.
    pub fn export_named(&self, asker: &Asker, name: &Fsid) -> Outcome<Option<Arc<Exported>>> {
        let key = FsidKey {
            domain: Domain::clone(&asker.domain),
            fsid: *name,
        };
        match self.paths.look_up(&key, asker.place, &asker.patience)? {
            Some(path) => self.export(asker, &path),
            None => Ok(None),
        }
    }

    /// Calls `each` with all that is exported.
    pub fn for_each_export(&self, mut each: impl FnMut(&[u8], &[u8], &Export)) {
        self.exports.for_each(|key, exported| {
            each(&key.asked.path, &key.asked.domain, &exported.export);
        });
    }
}
