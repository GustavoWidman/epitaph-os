//! Filesystems that a program serves, for the types `fuse` and `fuseblk`.
//!
//! The program is the server: it opens `/dev/fuse`, gives the descriptor to
//! `mount`, reads what the kernel wants of the filesystem and writes
//! answers. `crates/fuse` has the protocol. Nothing that a server says is
//! trusted, and nothing waits for it that cannot be killed.

mod connection;
mod control;
mod data;
mod device;
pub mod gate;
mod ioctl;
mod lock;
mod names;
mod node;
mod notify;
mod open;
mod poll;
mod read;
pub mod record;
mod worker;
mod write;
mod xattr;

use alloc::{
    collections::BTreeMap,
    string::String,
    sync::{Arc, Weak},
};
use core::{
    iter,
    ops::Bound,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use ::fuse::{
    answer::{self, Attributes, Entry},
    options::Options,
    proto::{flags, Opcode, ROOT},
    request::Request,
    MAGIC,
};
use abi::Errno;
use cred::{Cred, UserNs};
use vfs::{
    Dev, FileSystem, FsStats, InNameOf, Inode, NameLock, PollEvents, WriteErrors, PAGE_SIZE,
};

#[cfg(feature = "ktest")]
pub(crate) use self::connection::test;
use self::{
    connection::{Connection, Rules},
    device::Link,
    node::Node,
};
pub use self::{
    control::filesystem as control,
    data::{unmap_of, write_back_of},
    device::{Device, DEV},
};
use super::{clock::Clocked, served::WRITABLE};
use crate::{
    block::{BlockDevice, BlockFile},
    process::{self, signal},
    sched,
    sync::{Mutex, SpinLock},
    time,
};

type Result<T> = core::result::Result<T, Errno>;

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// Held to connect a device, and to mount or let go of a filesystem.
static MOUNTING: Mutex<()> = Mutex::new(());
/// Every connection there is, in the order in which they began.
static CONNECTIONS: SpinLock<BTreeMap<u64, Weak<Connection>>> = SpinLock::new(BTreeMap::new());

/// Whether any connection to a server is there.
pub fn is_in_use() -> bool {
    let connections = CONNECTIONS.lock();
    connections.values().any(|one| one.strong_count() != 0)
}

/// What the mounts of one filesystem share.
pub struct Shared {
    connection: Arc<Connection>,
    root: Arc<Node>,
    dev: Dev,
    is_block: bool,
    names: NameLock,
    mounts: AtomicUsize,
    read_only: AtomicBool,
}

/// One mount of a filesystem.
pub struct FuseFs {
    shared: Arc<Shared>,
    is_gone: AtomicBool,
}

/// Checks the text of options as `mount` takes them.
pub fn check_options(text: &[u8], is_block: bool) -> Result<()> {
    Options::parse(text, is_block).map(drop)
}

/// Mounts the filesystem whose server has the descriptor that the options
/// name. `subtype` is what the type names after a dot, and `disk` what a
/// `fuseblk` is on.
pub fn mount(
    text: &[u8],
    subtype: Option<&[u8]>,
    disk: Option<Arc<BlockDevice>>,
    read_only: bool,
) -> Result<Arc<dyn FileSystem>> {
    let mut options = Options::parse(text, disk.is_some())?;
    if let Some(subtype) = subtype {
        let subtype = str::from_utf8(subtype).map_err(|_| Errno::EINVAL)?;
        options.set("subtype", Some(subtype), disk.is_some())?;
    }
    let cred = process::cred();
    let fd = options.fd.ok_or(Errno::EINVAL)?;
    let file = process::file(fd as i32).map_err(|_| Errno::EINVAL)?;
    let device = file.ops_as::<Device>().ok_or(Errno::EINVAL)?;
    options.root_mode.ok_or(Errno::EINVAL)?;
    let rules = rules_of(options, &cred.user_ns, disk.is_some())?;
    if device.opener != cred.user_ns {
        return Err(Errno::EINVAL);
    }
    worker::start()?;
    let one = MOUNTING.lock();
    if let Some(link) = device.link() {
        return Ok(Arc::new(again(link)?));
    }
    let read_only = read_only || rules.options.read_only == Some(true);
    let shared = connect(rules, &cred, &device, disk, read_only)?;
    let mounted = FuseFs {
        shared,
        is_gone: AtomicBool::new(false),
    };
    // Without an answer the mount goes away again as it is dropped.
    drop(one);
    mounted.shared.connection.start(device.starts_first())?;
    Ok(Arc::new(mounted))
}

/// What `options` say to a filesystem of `owner`: `EINVAL` without whose it is.
fn rules_of(options: Options, owner: &UserNs, is_block: bool) -> Result<Rules> {
    let (user, group) = options.user_id.zip(options.group_id).ok_or(Errno::EINVAL)?;
    Ok(Rules {
        user: owner.global_uid(user).ok_or(Errno::EINVAL)?,
        group: owner.global_gid(group).ok_or(Errno::EINVAL)?,
        block_size: match is_block {
            true => options.block_size,
            false => PAGE_SIZE as u32,
        },
        options,
    })
}

/// Another mount of the filesystem behind `link`: `ENOTCONN` once it has none
/// any more.
fn again(link: &Link) -> Result<FuseFs> {
    let shared = link.shared.upgrade().ok_or(Errno::ENOTCONN)?;
    if shared.mounts.load(Ordering::Relaxed) == 0 {
        return Err(Errno::ENOTCONN);
    }
    shared.mounts.fetch_add(1, Ordering::Relaxed);
    Ok(FuseFs {
        shared,
        is_gone: AtomicBool::new(false),
    })
}

fn connect(
    rules: Rules,
    cred: &Cred,
    device: &Device,
    disk: Option<Arc<BlockDevice>>,
    read_only: bool,
) -> Result<Arc<Shared>> {
    let mode = rules.options.root_mode.ok_or(Errno::EINVAL)?;
    let dev = disk.as_ref().map_or_else(super::next_dev, |disk| disk.dev);
    let is_block = disk.is_some();
    let disk = disk.map(|disk| BlockFile::open_for_program(disk, true));
    let disk = disk.transpose()?;
    let pids = process::current().process().pid_ns().clone();
    let owner = cred.user_ns.clone();
    let (connection, number) = Connection::new(rules, owner, pids, device.head().clone(), disk);
    // Nobody knows more of the root than its type until the server is asked.
    let entry = Entry {
        node: ROOT,
        generation: 0,
        entry_valid: 0,
        attr_valid: 0,
        attr: Attributes {
            ino: ROOT,
            mode,
            nlink: 1,
            ..Attributes::default()
        },
    };
    let root = Node::new(&connection, &entry);
    connection.add_root(&root);
    let shared = Arc::new(Shared {
        connection: connection.clone(),
        root,
        dev,
        is_block,
        names: NameLock::new(),
        mounts: AtomicUsize::new(1),
        read_only: AtomicBool::new(read_only),
    });
    shared.connection.set_number(Some(shared.number()));
    remember(&connection);
    device.connect(Link {
        connection,
        device: number,
        shared: Arc::downgrade(&shared),
    });
    Ok(shared)
}

/// Has [`connections`] find `connection`.
fn remember(connection: &Arc<Connection>) {
    let mut all = CONNECTIONS.lock();
    all.retain(|_, known| known.strong_count() > 0);
    let last = all.last_key_value().map_or(0, |(&last, _)| last);
    all.insert(last + 1, Arc::downgrade(connection));
}

/// The connections that come after `last` in [`CONNECTIONS`], each with its
/// place there. Holds no lock from one to the next, and allocates nothing.
fn connections(mut last: u64) -> impl Iterator<Item = (u64, Arc<Connection>)> {
    iter::from_fn(move || {
        let all = CONNECTIONS.lock();
        let mut later = all.range((Bound::Excluded(last), Bound::Unbounded));
        let next = later.find_map(|(&place, known)| Some((place, known.upgrade()?)))?;
        last = next.0;
        Some(next)
    })
}

/// Calls `visit` with every connection there is, with no lock held. Allocates
/// nothing.
fn each_connection(mut visit: impl FnMut(&Arc<Connection>)) {
    connections(0).for_each(|(_, connection)| visit(&connection));
}

/// What the connections have for the clock of mapped pages.
pub(super) fn clocked() -> impl Iterator<Item = Arc<dyn Clocked>> {
    connections(0).map(|(_, connection)| connection as Arc<dyn Clocked>)
}

/// Lets go of every name that the kernel remembers of servers' files, and so
/// of the files that nobody uses. Allocates nothing.
pub fn forget_names() {
    each_connection(|connection| connection.forget_names());
}

/// Starts to write back what changed in every file. Waits for no server.
pub fn write_back() {
    each_connection(|connection| connection.write_back());
}

impl Shared {
    /// What `/sys/fs/fuse/connections` knows it by.
    fn number(&self) -> u64 {
        u64::from(self.dev.major) << 20 | u64::from(self.dev.minor)
    }

    /// The last mount is gone. Who unmounts it waits until the server has what
    /// changed. A process that was killed does not, nor does a thread of the
    /// kernel, which others wait for: the server gets it afterwards.
    fn shut_down(&self) {
        let connection = &self.connection;
        let task = sched::current();
        let Some(thread) = task.user() else {
            return connection.unmounted(false);
        };
        // Memory that the thread owes is no reason to stop. What the server
        // refused is lost, and not what is left.
        while connection.sync().is_err() && !connection.unsaved.is_empty() {
            if signal::gives_up(thread) {
                break;
            }
            let soon = time::now() + Duration::from_millis(10);
            sched::sleep_until_woken(Some(soon), || signal::gives_up(thread));
        }
        connection.unmounted(!signal::gives_up(thread));
        if self.is_block {
            let _ = connection.wait_for_end();
        }
    }
}

impl FuseFs {
    /// Why the next kernel cannot go on with it, if it cannot.
    pub fn why_not_left(&self) -> Option<&'static str> {
        let is_gone = self.shared.connection.lost_its_disk();
        is_gone.then_some("a filesystem that a program serves on a disk that is gone")
    }

    fn let_go(&self) {
        if self.is_gone.swap(true, Ordering::AcqRel) {
            return;
        }
        let is_last = {
            let _one = MOUNTING.lock();
            self.shared.mounts.fetch_sub(1, Ordering::AcqRel) == 1
        };
        if is_last {
            self.shared.shut_down();
        }
    }
}

impl Drop for FuseFs {
    fn drop(&mut self) {
        self.let_go();
    }
}

impl FileSystem for FuseFs {
    fn root(&self) -> Arc<dyn Inode> {
        self.shared.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.shared.names)
    }

    fn dev(&self) -> Dev {
        self.shared.dev
    }

    fn is_served_here(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        match self.shared.is_block {
            true => "fuseblk",
            false => "fuse",
        }
    }

    fn subtype(&self) -> Option<&str> {
        self.shared.connection.rules.options.subtype.as_deref()
    }

    fn options(&self) -> String {
        let options = &self.shared.connection.rules.options;
        options.show(self.shared.is_block)
    }

    fn read_only(&self) -> bool {
        self.shared.read_only.load(Ordering::Relaxed)
    }

    fn remount(&self, read_only: bool) -> Result<()> {
        self.shared.read_only.store(read_only, Ordering::Relaxed);
        Ok(())
    }

    /// Without the server, which not everyone may ask.
    fn stats(&self) -> Option<FsStats> {
        let block_size = match self.shared.is_block {
            true => u64::from(self.shared.connection.rules.options.block_size),
            false => PAGE_SIZE as u64,
        };
        Some(FsStats {
            magic: MAGIC,
            block_size,
            ..FsStats::default()
        })
    }

    fn stats_at(&self, file: &dyn Inode) -> Result<Option<FsStats>> {
        let connection = &self.shared.connection;
        if !connection.allows_caller() {
            return Ok(Some(FsStats {
                magic: MAGIC,
                ..FsStats::default()
            }));
        }
        let node = Node::of(file).map_or(ROOT, |node| node.id);
        let answer = connection.ask(Request::statfs(connection.session()?, node))?;
        let stats = answer::statfs(&answer)?;
        Ok(Some(FsStats {
            magic: MAGIC,
            block_size: u64::from(stats.bsize),
            transfer_size: Some(u64::from(stats.frsize)),
            blocks: stats.blocks,
            free_blocks: stats.bfree,
            available_blocks: stats.bavail,
            files: stats.files,
            free_files: stats.ffree,
            name_max: u64::from(stats.namelen),
            fsid: [0; 2],
        }))
    }

    /// A server that does not know access control lists carries them all the
    /// same, but not for who could make up the ids in them.
    fn keeps_acls(&self) -> bool {
        let connection = &self.shared.connection;
        connection.has(flags::POSIX_ACL) || connection.owner.is_initial()
    }

    fn sync(&self) -> Result<()> {
        let connection = &self.shared.connection;
        connection.sync()?;
        // Only the server of a disk is told, as on Linux: any other could hold
        // up who syncs for good.
        if !self.shared.is_block || connection.lacks(Opcode::Syncfs) {
            return Ok(());
        }
        connection.ask(Request::syncfs()).map(drop)
    }

    fn lost(&self) -> Option<&WriteErrors> {
        Some(&self.shared.connection.lost)
    }

    /// The server hears whose request it is.
    fn in_name_of(&self) -> Option<InNameOf> {
        Some(process::in_name_of)
    }

    fn give_up(&self) {
        self.shared.connection.abort(false);
    }

    fn unmounted(&self) {
        self.let_go();
    }
}
