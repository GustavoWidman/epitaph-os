//! Files that a server has, for the types `nfs4` and `nfs`: version 4.1 and 4.2
//! of the protocol, which `crates/nfs` speaks.
//!
//! Nothing that a server says is trusted, and nothing waits for it that cannot
//! be killed.

mod mount;
mod node;
mod open;
mod server;

use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    iter,
    net::SocketAddr,
    ops::Bound,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::Errno;
use cred::Cred;
use nfs::{
    attr::Filesystem,
    ops::Operation,
    options::{self, Options, Why},
};
use vfs::{Dev, FileSystem, FsStats, InNameOf, Inode, NameLock};

use self::{
    mount::Export,
    node::Node,
    open::View,
    server::{Place, Server},
};
use super::{clock::Clocked, served::Served};
use crate::{cgroup::memory::Choice, log, namespace::Net, process, random, sync::SpinLock};

type Result<T> = core::result::Result<T, Errno>;

/// `NFS_SUPER_MAGIC`.
const MAGIC: i64 = 0x6969;
/// The newest minor version, which a mount has that names none.
const NEWEST: u32 = 2;

/// Counts the connections, as a server knows each by a name of its own.
static SERVERS: AtomicU64 = AtomicU64::new(0);

/// Every export that is mounted, in the order in which they were.
static EXPORTS: SpinLock<BTreeMap<u64, Weak<Export>>> = SpinLock::new(BTreeMap::new());

struct NfsFs {
    export: Arc<Export>,
    root: Arc<Node>,
    name: &'static str,
    source: Vec<u8>,
}

/// Checks the text of options as `mount` takes them.
pub fn check_options(text: &[u8]) -> Result<()> {
    parse(text).map(drop)
}

fn parse(text: &[u8]) -> Result<Options> {
    Options::parse(text).map_err(|refusal| {
        let why = match refusal.why {
            Why::Unknown => "nobody knows it",
            Why::BadValue => "it does not take this value",
            Why::Unsupported => "this kernel does not do it",
            Why::Version => "this kernel does not speak that version",
        };
        log!(Warning, "nfs: option {}: {why}", refusal.option);
        refusal.errno()
    })
}

/// Mounts the directory that `source` names, as `server:/path`.
pub fn mount(
    kind: &[u8],
    source: Option<&[u8]>,
    text: &[u8],
    read_only: bool,
) -> Result<Arc<dyn FileSystem>> {
    let options = parse(text)?;
    let source = source.ok_or(Errno::EINVAL)?;
    let (_, path) = options::split_source(source).ok_or(Errno::EINVAL)?;
    let address = options.address.ok_or(Errno::EINVAL)?;
    if !read_only {
        // `mount` tries once more with `ro` then, and says so.
        return Err(Errno::EROFS);
    }
    let place = Place {
        address: SocketAddr::new(address, options.port),
        minor: options.minor.unwrap_or(NEWEST),
        is_reserved: options.reserved_port,
        silence: options.silence(),
    };
    let server = Server::start(place, Net::current(), new_name())?;
    let owner = process::cred();
    let found = Export::find(server.clone(), options, path, super::next_dev(), owner);
    let (export, root) = found.inspect_err(|_| server.leave())?;
    remember(&export);
    Ok(Arc::new(NfsFs {
        export,
        root,
        name: match kind {
            b"nfs" => "nfs",
            _ => "nfs4",
        },
        source: source.to_vec(),
    }))
}

/// A name for the client that no other machine gives, and none after a boot. Two
/// clients of one name take each other's opens away.
fn new_name() -> Vec<u8> {
    let boot = u128::from_be_bytes(random::boot_id());
    let number = SERVERS.fetch_add(1, Ordering::Relaxed);
    format!("Epitaph {boot:032x} {number}").into_bytes()
}

/// Has [`exports`] find `export`.
fn remember(export: &Arc<Export>) {
    let mut all = EXPORTS.lock();
    all.retain(|_, known| known.strong_count() > 0);
    let last = all.last_key_value().map_or(0, |(&last, _)| last);
    all.insert(last + 1, Arc::downgrade(export));
}

/// Whether any export is there. Keeps none.
pub fn is_in_use() -> bool {
    let all = EXPORTS.lock();
    all.values().any(|known| known.strong_count() > 0)
}

/// The exports that are mounted. Holds no lock from one to the next, and
/// allocates nothing.
fn exports() -> impl Iterator<Item = Arc<Export>> {
    let mut last = 0;
    iter::from_fn(move || {
        let all = EXPORTS.lock();
        let mut later = all.range((Bound::Excluded(last), Bound::Unbounded));
        let (place, export) = later.find_map(|(&place, known)| Some((place, known.upgrade()?)))?;
        last = place;
        Some(export)
    })
}

/// What the exports have for the clock of mapped pages.
pub(super) fn clocked() -> impl Iterator<Item = Arc<dyn Clocked>> {
    exports().map(|export| export as Arc<dyn Clocked>)
}

/// Unmaps up to about `want` pages of `choice` that servers have, and returns
/// how many.
pub fn unmap_of(choice: &Choice, want: usize) -> usize {
    let mut unmapped = 0;
    for export in exports() {
        export.each_node(|node| {
            if node.has_pages_of(choice.account()) {
                unmapped += node.unmap_of(choice, want.saturating_sub(unmapped));
            }
            unmapped < want
        });
        if unmapped >= want {
            break;
        }
    }
    unmapped
}

/// Lets go of every name that the kernel remembers of servers' files, and so
/// of the files that nobody uses. Allocates nothing.
pub fn forget_names() {
    for export in exports() {
        export.each_node(|node| {
            node.forget_names();
            true
        });
    }
}

impl Drop for NfsFs {
    fn drop(&mut self) {
        self.export.server.leave();
        // A server that has a directory below itself has the names keep each
        // other.
        self.export.each_node(|node| {
            node.forget_names();
            true
        });
    }
}

impl FileSystem for NfsFs {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.export.names)
    }

    fn dev(&self) -> Dev {
        self.export.dev
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn source(&self) -> Option<Vec<u8>> {
        Some(self.source.clone())
    }

    fn options(&self) -> String {
        self.export.options.show(&self.export.agreed)
    }

    fn read_only(&self) -> bool {
        true
    }

    fn remount(&self, read_only: bool) -> Result<()> {
        match read_only {
            true => Ok(()),
            false => Err(Errno::EROFS),
        }
    }

    /// Without the server, which may take its time.
    fn stats(&self) -> Option<FsStats> {
        Some(FsStats {
            magic: MAGIC,
            block_size: u64::from(self.export.agreed.write_size),
            ..FsStats::default()
        })
    }

    fn stats_at(&self, file: &dyn Inode) -> Result<Option<FsStats>> {
        let node = Node::of(file).or_else(|| Some(View::of(file)?.node()));
        let node = node.unwrap_or(&self.root);
        let cred: Arc<Cred> = process::cred();
        let room = self.export.ask(
            &cred,
            |compound| {
                compound.put(&node.handle);
                compound.attributes(Filesystem::ROOM);
            },
            |answers| {
                answers.done(Operation::PUTFH)?;
                answers.filesystem()
            },
        )?;
        let size = u64::from(self.export.agreed.write_size);
        Ok(Some(FsStats {
            magic: MAGIC,
            block_size: size,
            transfer_size: Some(size),
            blocks: room.space_total.div_ceil(size),
            free_blocks: room.space_free.div_ceil(size),
            available_blocks: room.space_available.div_ceil(size),
            files: room.files_total,
            free_files: room.files_free,
            name_max: u64::from(self.export.agreed.most_name),
            fsid: [0; 2],
        }))
    }

    /// The server hears whose request it is.
    fn in_name_of(&self) -> Option<InNameOf> {
        Some(process::in_name_of)
    }

    fn give_up(&self) {
        self.export.server.end_waits();
    }
}
