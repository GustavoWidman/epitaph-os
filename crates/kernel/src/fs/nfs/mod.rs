//! Files that a server has, for the types `nfs4` and `nfs`: version 4.1 and 4.2
//! of the protocol, which `crates/nfs` speaks.
//!
//! Nothing that a server says is trusted, and nothing waits for it that cannot
//! be killed.

mod lock;
mod mount;
mod names;
mod node;
mod open;
pub mod record;
mod rest;
mod server;
mod worker;
mod write;

use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    iter,
    net::{IpAddr, SocketAddr},
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::Cred;
use nfs::{
    attr::Filesystem,
    ops::Operation,
    options::{self, LocalLock, Options, Why},
};
use vfs::{Dev, FileSystem, FsStats, InNameOf, Inode, NameLock, WriteErrors};

pub use self::rest::{has, in_the_way, is_in_use, write_ahead, Rest};
use self::{
    mount::Export,
    node::Node,
    open::View,
    server::{Place, Server},
};
use super::{clock::Clocked, served::Served};
use crate::{
    cgroup::memory::{Account, Choice},
    log,
    namespace::Net,
    process::{self, signal},
    random, sched,
    sync::SpinLock,
    time,
};

type Result<T> = core::result::Result<T, Errno>;

/// `NFS_SUPER_MAGIC`.
const MAGIC: i64 = 0x6969;
/// The newest minor version, which a mount has that names none.
const NEWEST: u32 = 2;

/// Counts the connections, as a server knows each by a name of its own.
static SERVERS: AtomicU64 = AtomicU64::new(0);

/// Every export that is mounted, in the order in which they were.
static EXPORTS: SpinLock<BTreeMap<u64, Weak<Export>>> = SpinLock::new(BTreeMap::new());

pub struct NfsFs {
    export: Arc<Export>,
    root: Arc<Node>,
    name: &'static str,
    is_read_only: AtomicBool,
    /// The last mount of it is gone, and what changed has been saved.
    is_gone: AtomicBool,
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
    worker::start()?;
    let place = place_of(&options, address);
    let server = Server::start(place, Net::current(), new_name())?;
    let owner = process::cred();
    let dev = super::next_dev();
    let export = Export::new(server.clone(), options, source.to_vec(), dev, owner);
    let (export, root) = export.find(path).inspect_err(|_| server.leave())?;
    remember(&export);
    if !read_only {
        say_locks(source, export.options.local_lock);
    }
    Ok(Arc::new(NfsFs {
        export,
        root,
        name: name_of(kind),
        is_read_only: AtomicBool::new(read_only),
        is_gone: AtomicBool::new(false),
    }))
}

fn place_of(options: &Options, address: IpAddr) -> Place {
    Place {
        address: SocketAddr::new(address, options.port),
        minor: options.minor.unwrap_or(NEWEST),
        is_reserved: options.reserved_port,
        silence: options.silence(),
    }
}

/// The type `kind` as mounts show it.
fn name_of(kind: &[u8]) -> &'static str {
    match kind {
        b"nfs" => "nfs",
        _ => "nfs4",
    }
}

/// Whoever may write there may count on a lock against another machine.
fn say_locks(source: &[u8], local: LocalLock) {
    let which = match local {
        LocalLock::None => return,
        LocalLock::Whole => "locks of flock",
        LocalLock::Ranges => "locks of fcntl",
        LocalLock::All => "locks of files",
    };
    log!(
        Warning,
        "nfs: {}: {which} stay within this machine",
        source.escape_ascii()
    );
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

/// Starts to write back what changed in every file. Waits for no server.
pub fn write_back() {
    exports().for_each(|export| export.write_back());
}

/// Pages that changed and stay until a server answers that says nothing.
pub fn stuck_pages() -> usize {
    let silent = exports().filter(|export| export.writes.is_stuck());
    silent.map(|export| export.unsaved.owed()).sum()
}

/// Writes back what changed in every file, and waits for the servers as long as
/// their mounts say. Whoever loses something hears of it elsewhere.
pub fn sync_all() {
    exports().for_each(|export| _ = export.sync());
}

/// Starts to write back every file that has pages charged to `account` or
/// below it, or any. Waits for no server.
pub fn write_back_of(account: Option<&Account>) {
    for export in exports() {
        export.unsaved.each(|node| {
            if node.has_pages_of(account) {
                node.start_write_back();
            }
        });
    }
}

/// Lets go of every name that the kernel remembers of servers' files, and so
/// of the files that nobody uses. Allocates nothing.
pub fn forget_names() {
    for export in exports() {
        export.each_node(|node| {
            node.forget_names();
            vfs::pause();
            true
        });
    }
}

impl NfsFs {
    /// The last mount is gone. Who unmounts it waits until the server has what
    /// changed. A process that was killed does not, nor does a thread of the
    /// kernel, which others wait for: the server gets it afterwards, if it is
    /// there.
    fn save(&self) {
        if self.is_gone.swap(true, Ordering::AcqRel) {
            return;
        }
        let export = &self.export;
        let task = sched::current();
        let Some(thread) = task.user() else {
            return export.write_back();
        };
        // Memory that the thread owes is no reason to stop. What the server
        // refused is lost, and not what is left.
        while export.sync().is_err() && !export.unsaved.is_empty() {
            if signal::gives_up(thread) {
                return export.write_back();
            }
            let soon = time::now() + Duration::from_millis(10);
            sched::sleep_until_woken(Some(soon), || signal::gives_up(thread));
        }
    }
}

impl Drop for NfsFs {
    fn drop(&mut self) {
        self.save();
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
        Some(self.export.source.clone())
    }

    fn options(&self) -> String {
        self.export.options.show(&self.export.agreed)
    }

    fn read_only(&self) -> bool {
        self.is_read_only.load(Ordering::Relaxed)
    }

    fn remount(&self, read_only: bool) -> Result<()> {
        let was = self.is_read_only.swap(read_only, Ordering::Relaxed);
        if was && !read_only {
            say_locks(&self.export.source, self.export.options.local_lock);
        }
        Ok(())
    }

    fn sync(&self) -> Result<()> {
        self.export.sync()
    }

    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.export.lost)
    }

    fn unmounted(&self) {
        self.save();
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
        let node = Node::of(file).or_else(|| Some(&*View::of(file)?.node));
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
        // First, or they would go in the place of those that end.
        let now = time::now().as_nanos();
        self.export.writes.give_up(now, Errno::EIO);
        self.export.server.end_waits();
    }
}
