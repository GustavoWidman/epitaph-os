//! procfs: a filesystem whose files the kernel writes when they are read. A
//! few take writes, which change what they show.
//!
//! Every node is a [`Node`] value, made afresh by each lookup: the root
//! lists the system files, `self`, and one directory per process;
//! `/proc/self` is a link whose target is the caller's pid. An opening of a
//! file reads one text of it from the start to the end, see [`Text`].

mod conf;
mod cpuinfo;
mod memory;
mod memory_files;
pub mod mounts;
mod next_id;
mod pid;
mod recent;
pub mod settings;
mod system;
mod text;
mod thread;
mod view;
mod watch;
pub mod written;

use self::next_id::NextId;
use self::pid::Scope;
use self::system::NetText;
#[cfg(feature = "ktest")]
pub(crate) use self::thread::state;
use self::view::View;
pub use self::{
    memory::describe,
    system::VERSION,
    text::{Key, Lines, Piece},
    view::check_options,
    watch::{mounts_changed, names_changed, swaps_changed},
};

use alloc::{
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicU64, Ordering};

use ::cgroup::number;
use abi::{Errno, Timespec};
use cred::{Capability, NsKind};
use net::conf::Whose;
use vfs::{
    notify::Identity, places::Gone, Access, Cred, Dev, DirEntry, FileOps, FileSystem, FileType,
    Inode, Metadata, NameLock, NewNode, OpenFile, Path, PollEvents, PollHead, Result, SetAttr,
};

use crate::{
    fs::{
        nfsd::rpc,
        nsfs,
        text::{Place, Text},
    },
    inet::netfilter,
    namespace::{Name, Namespaces, Net, PidNs, UtsNs},
    process::{self, current, Pid, Process},
};

/// One mount of procfs. It shows the processes of a pid namespace, by the
/// numbers they have there; the rest is the same in every mount.
pub struct ProcFs {
    view: Arc<View>,
}

impl ProcFs {
    /// `EINVAL` for an option procfs does not have.
    pub fn new(namespace: PidNs, options: &[u8]) -> Result<Arc<ProcFs>> {
        let view = Arc::new(View::new(namespace, options)?);
        Ok(Arc::new(ProcFs { view }))
    }

    /// One of `namespace`, as it was under another kernel.
    pub fn arrived(namespace: PidNs, options: &[u8], dev: Dev) -> Result<Arc<ProcFs>> {
        let view = Arc::new(View::arrived(namespace, options, dev)?);
        Ok(Arc::new(ProcFs { view }))
    }

    /// The one whose processes it shows.
    pub fn namespace(&self) -> &PidNs {
        &self.view.namespace
    }
}

impl FileSystem for ProcFs {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(ProcInode {
            node: Node::Dir(Dir::Root),
            process: None,
            view: self.view.clone(),
        })
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        self.view.dev
    }

    fn name(&self) -> &'static str {
        "proc"
    }

    /// So much is different for each process that nothing goes on top.
    fn depth(&self) -> u32 {
        overlay::MAX_DEPTH
    }

    fn options(&self) -> String {
        self.view.text()
    }

    fn reconfigure(&self, options: &[u8], cred: &Cred) -> Result<()> {
        self.view.reconfigure(options, cred)
    }
}

/// What a procfs inode is.
#[derive(Clone, Copy)]
enum Node {
    Dir(Dir),
    File(File),
    Link(Link),
}

#[derive(Clone, Copy)]
enum Dir {
    Root,
    /// A directory of fixed system files, such as `/proc/sys/kernel`.
    Table(&'static Table),
    /// `/proc/<pid>`, where a thread that is not the first of its process
    /// has one too, though no listing shows it.
    Pid(Pid),
    /// `/proc/<pid>/task`.
    Tasks(Pid),
    /// `/proc/<pid>/task/<tid>`, of this thread.
    Thread(Pid),
    Fds(Pid),
    FdInfos(Pid),
    Namespaces(Pid),
    /// What the process sees of the network.
    Net(Pid),
    NetStat(Pid),
    /// The lists of the match `recent`.
    Recent(Pid),
    /// What the NFS server asks programs.
    Rpc(Pid),
    /// `/proc/net/netfilter`
    NetFilter(Pid),
    /// `/proc/sys/net/ipv4/conf` and the one of IPv6, and what is in it.
    Confs(conf::Family),
    Conf(conf::Family, Whose),
}

/// What a write to a control file does with the bytes written.
type Control = fn(&[u8]) -> Result<()>;
type Open = fn() -> Arc<dyn FileOps>;

/// What writes a file: into [`Lines`] if there are names in it, which need not
/// be UTF-8, or more than a few lines.
#[derive(Clone, Copy)]
enum Writer {
    Text(fn() -> String),
    Lines(fn(&mut Lines)),
}

/// What writes the piece of a table that is asked for, for whoever opened it.
type WriteTable = fn(&Cred, &mut Piece);
type NetControl = fn(&Net, &[u8]) -> Result<()>;
type WhichName = fn(&UtsNs) -> &Name;

#[derive(Clone, Copy)]
enum File {
    System {
        text: Writer,
        /// What a write does, for a file root may write.
        write: Option<Control>,
        ino: u64,
    },
    /// A table that can be long, of which a read takes a piece at a time.
    Table {
        write: WriteTable,
        ino: u64,
    },
    Private {
        read: fn() -> Result<String>,
        write: Control,
        ino: u64,
    },
    Command {
        which: system::Command,
        ino: u64,
    },
    Trigger {
        write: Control,
        ino: u64,
    },
    Pressure {
        resource: pressure::Resource,
        ino: u64,
    },
    /// A file for root to read, whose openings have operations of their own.
    Own {
        check: fn() -> Result<()>,
        open: Open,
        ino: u64,
    },
    /// How many namespaces of a kind each user of the caller's user
    /// namespace may have.
    Limit {
        kind: NsKind,
        ino: u64,
    },
    /// The number that the next process or System V object gets.
    NextId {
        whose: NextId,
        ino: u64,
    },
    /// A name that the caller's UTS namespace has.
    Name {
        which: WhichName,
        ino: u64,
    },
    /// A setting of the caller's network namespace.
    NetSetting {
        text: fn(&Net) -> String,
        write: NetControl,
        ino: u64,
    },
    Pid(Pid, pid::File),
    /// The file at this place in [`system::NET`].
    Net(Pid, usize),
    ConntrackStat(Pid),
    /// The list with this number.
    Recent(Pid, u64),
    /// `/proc/net/netfilter/nfnetlink_queue`
    PacketQueues(Pid),
    FdInfo(Pid, i32),
    /// The setting at this place among those of its family.
    Conf(conf::Family, Whose, usize),
}

#[derive(Clone, Copy)]
enum Link {
    /// `/proc/self`: the caller's pid directory.
    SelfDir,
    /// `/proc/thread-self`: the calling thread's directory.
    ThreadSelfDir,
    /// `/proc/mounts`: the caller's own table.
    Mounts,
    /// `/proc/net`: the caller's own.
    Net,
    Pid(Pid, pid::Link),
    Fd(Pid, i32),
    /// The namespace of the kind at this place in the process's list.
    Namespace(Pid, usize),
}

/// A directory of fixed entries.
struct Table {
    /// Distinguishes the inode numbers of the table's entries.
    id: u64,
    entries: &'static [(&'static str, Entry)],
}

#[derive(Clone, Copy)]
enum Entry {
    File(fn() -> String),
    /// A table that can be long.
    Long(WriteTable),
    /// A file with names in it or more than a few lines.
    Lines(fn(&mut Lines)),
    /// A file that also takes writes, such as `/proc/sys/vm/drop_caches`.
    Control(fn() -> String, Control),
    /// One with names in it.
    NamesControl(fn(&mut Lines), Control),
    /// A mode 0600 sysctl that can check the reader's capabilities.
    Private(fn() -> Result<String>, Control),
    /// A command line with Linux's proc_dostring write semantics.
    Command(system::Command),
    /// A file that takes nothing but writes.
    Trigger(Control),
    /// Who may open it, and what they get.
    Own(fn() -> Result<()>, Open),
    Pressure(pressure::Resource),
    NextId(NextId),
    Name(WhichName),
    NetSetting(fn(&Net) -> String, NetControl),
    Limit(NsKind),
    Dir(&'static Table),
    Confs(conf::Family),
}

// Two tables with one id would give two files the same inode number.
const _: u64 = system::ROOT.ids(0);

impl Table {
    /// Adds the ids of this table and of those below it to `seen`, a bit for
    /// each, and stops the build at one that is there already.
    const fn ids(&self, seen: u64) -> u64 {
        assert!(seen & (1 << self.id) == 0, "two tables have the same id");
        assert!(
            self.entries.len() < 256,
            "an inode number has 8 bits for the entry"
        );
        let mut seen = seen | 1 << self.id;
        let mut index = 0;
        while index < self.entries.len() {
            if let Entry::Dir(table) = self.entries[index].1 {
                seen = table.ids(seen);
            }
            index += 1;
        }
        seen
    }

    fn visible(&self, index: usize) -> bool {
        !matches!(self.entries[index].1, Entry::Dir(table) if core::ptr::eq(table, &system::PRESSURE))
            || crate::sched::pressure::kept()
    }

    /// The node of entry `index`.
    fn node(&self, index: usize) -> Node {
        match self.entries[index].1 {
            Entry::File(text) => Node::File(File::System {
                text: Writer::Text(text),
                write: None,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Long(write) => Node::File(File::Table {
                write,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Lines(write) => Node::File(File::System {
                text: Writer::Lines(write),
                write: None,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Control(text, write) => Node::File(File::System {
                text: Writer::Text(text),
                write: Some(write),
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::NamesControl(text, write) => Node::File(File::System {
                text: Writer::Lines(text),
                write: Some(write),
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Private(read, write) => Node::File(File::Private {
                read,
                write,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Command(which) => Node::File(File::Command {
                which,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Trigger(write) => Node::File(File::Trigger {
                write,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Pressure(resource) => Node::File(File::Pressure {
                resource,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Own(check, open) => Node::File(File::Own {
                check,
                open,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::NextId(whose) => Node::File(File::NextId {
                whose,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Name(which) => Node::File(File::Name {
                which,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::NetSetting(text, write) => Node::File(File::NetSetting {
                text,
                write,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Limit(kind) => Node::File(File::Limit {
                kind,
                ino: (self.id << 8) | (index as u64 + 1),
            }),
            Entry::Dir(table) => Node::Dir(Dir::Table(table)),
            Entry::Confs(family) => Node::Dir(Dir::Confs(family)),
        }
    }
}

#[derive(Clone)]
pub struct ProcInode {
    node: Node,
    /// The process of a node under `/proc/<pid>`. The node shows nothing
    /// once it is reaped, or the thread that the node is about has ended,
    /// even if another process gets the number.
    process: Option<Weak<Process>>,
    view: Arc<View>,
}

impl ProcInode {
    /// Whether the caller may enter the node, if it is the directory of a
    /// process or of what it has open.
    fn check_entry(&self) -> Result<()> {
        match (self.node, &self.process) {
            (Node::Dir(Dir::Pid(_)), Some(process)) => {
                let process = process.upgrade().ok_or(Errno::ESRCH)?;
                self.view.check(&process)
            }
            (Node::Dir(Dir::FdInfos(pid)), _) => pid::check_fdinfo(pid),
            _ => Ok(()),
        }
    }

    /// The node, or `ESRCH` once the process or the thread it belongs to is
    /// gone.
    fn live(&self) -> Result<Node> {
        let Some(process) = &self.process else {
            return Ok(self.node);
        };
        let process = process.upgrade().filter(|process| !process.reaped());
        let process = process.ok_or(Errno::ESRCH)?;
        let there = self
            .node
            .pid()
            .is_none_or(|pid| pid == process.pid() || process.thread(pid).is_some());
        there.then_some(self.node).ok_or(Errno::ESRCH)
    }
}

/// The process whose `/proc/<pid>` directory is open as `file`; `EBADF`
/// for any other file.
pub fn process_of(file: &OpenFile) -> Result<Arc<Process>> {
    let inode = file.path().ok_or(Errno::EBADF)?.inode().clone();
    if let Some(gone) = Gone::at(&inode).filter(|_| inode.metadata().is_dir()) {
        return Err(gone.error());
    }
    let inode: Arc<dyn core::any::Any + Send + Sync> = inode;
    let inode = inode.downcast::<ProcInode>().map_err(|_| Errno::EBADF)?;
    match (inode.node, &inode.process) {
        (Node::Dir(Dir::Pid(_)), Some(process)) => process.upgrade().ok_or(Errno::ESRCH),
        _ => Err(Errno::EBADF),
    }
}

impl Node {
    fn file_type(self) -> FileType {
        match self {
            Node::Dir(_) => FileType::Directory,
            Node::File(_) => FileType::Regular,
            Node::Link(_) => FileType::Symlink,
        }
    }

    /// The process or thread that the node is about.
    fn pid(self) -> Option<Pid> {
        match self {
            Node::Dir(
                Dir::Pid(pid)
                | Dir::Tasks(pid)
                | Dir::Thread(pid)
                | Dir::Fds(pid)
                | Dir::FdInfos(pid)
                | Dir::Namespaces(pid)
                | Dir::Net(pid)
                | Dir::NetStat(pid)
                | Dir::Recent(pid)
                | Dir::Rpc(pid)
                | Dir::NetFilter(pid),
            )
            | Node::File(
                File::Net(pid, _)
                | File::ConntrackStat(pid)
                | File::Recent(pid, _)
                | File::PacketQueues(pid)
                | File::Pid(pid, _)
                | File::FdInfo(pid, _),
            )
            | Node::Link(Link::Pid(pid, _) | Link::Fd(pid, _) | Link::Namespace(pid, _)) => {
                Some(pid)
            }
            Node::Dir(Dir::Root | Dir::Table(_) | Dir::Confs(_) | Dir::Conf(..))
            | Node::File(_)
            | Node::Link(_) => None,
        }
    }

    /// A number that names the node for as long as what it shows lives.
    fn ino(self) -> u64 {
        let pid_ino = |pid: Pid, kind: u64| (u64::from(pid as u32) << 20) | kind;
        match self {
            Node::Dir(Dir::Root) => 1,
            Node::Link(Link::SelfDir) => 2,
            Node::Link(Link::Mounts) => 3,
            Node::Link(Link::Net) => 4,
            Node::Link(Link::ThreadSelfDir) => 5,
            Node::Dir(Dir::Table(table)) => table.id << 8,
            Node::File(
                File::System { ino, .. }
                | File::Table { ino, .. }
                | File::Command { ino, .. }
                | File::Private { ino, .. }
                | File::Trigger { ino, .. }
                | File::Pressure { ino, .. }
                | File::Own { ino, .. }
                | File::Limit { ino, .. }
                | File::NextId { ino, .. }
                | File::Name { ino, .. }
                | File::NetSetting { ino, .. },
            ) => ino,
            Node::Dir(Dir::Confs(family)) => conf::ino(family, None, 0),
            Node::Dir(Dir::Conf(family, whose)) => conf::ino(family, Some(whose), 0),
            Node::File(File::Conf(family, whose, at)) => conf::ino(family, Some(whose), at + 1),
            Node::Dir(Dir::Pid(pid)) => pid_ino(pid, 1),
            Node::Dir(Dir::Fds(pid)) => pid_ino(pid, 2),
            Node::Dir(Dir::FdInfos(pid)) => pid_ino(pid, 3),
            Node::Dir(Dir::Namespaces(pid)) => pid_ino(pid, 4),
            Node::Dir(Dir::Net(pid)) => pid_ino(pid, 5),
            Node::Dir(Dir::NetStat(pid)) => pid_ino(pid, 8),
            Node::File(File::ConntrackStat(pid)) => pid_ino(pid, 9),
            Node::Dir(Dir::Recent(pid)) => pid_ino(pid, 10),
            Node::Dir(Dir::NetFilter(pid)) => pid_ino(pid, 11),
            Node::File(File::PacketQueues(pid)) => pid_ino(pid, 12),
            Node::Dir(Dir::Rpc(pid)) => pid_ino(pid, 13),
            // Above those of any process.
            Node::File(File::Recent(_, number)) => 1 << 63 | number,
            Node::File(File::Net(pid, index)) => pid_ino(pid, 0xc0 + index as u64),
            Node::Link(Link::Namespace(pid, index)) => pid_ino(pid, 0x80 + index as u64),
            Node::Dir(Dir::Tasks(pid)) => pid_ino(pid, 6),
            Node::Dir(Dir::Thread(tid)) => pid_ino(tid, 7),
            Node::File(File::Pid(pid, file)) => pid_ino(pid, 0x10 + file as u64),
            Node::Link(Link::Pid(pid, link)) => pid_ino(pid, 0x40 + link as u64),
            Node::Link(Link::Fd(pid, fd)) => pid_ino(pid, 0x1000 + fd as u64),
            Node::File(File::FdInfo(pid, fd)) => pid_ino(pid, 0x8_0000 + fd as u64),
        }
    }

    /// Whether it is a file that takes writes.
    fn writable(self) -> bool {
        match self {
            Node::File(File::System { write, .. }) => write.is_some(),
            Node::File(
                File::Trigger { .. }
                | File::Pressure { .. }
                | File::Private { .. }
                | File::Command { .. }
                | File::Limit { .. }
                | File::NextId { .. }
                | File::Name { .. }
                | File::NetSetting { .. }
                | File::Conf(..)
                | File::Recent(..),
            ) => true,
            Node::File(File::Pid(_, file)) => pid::writable(file),
            _ => false,
        }
    }

    fn shows_mounts(self) -> bool {
        use pid::File::{Mountinfo, Mounts, Mountstats};
        matches!(
            self,
            Node::File(File::Pid(_, Mounts | Mountinfo | Mountstats))
        )
    }

    /// How often what the file shows has changed, if it is one whose changes
    /// `poll` tells and what it is about is there.
    fn changes(self) -> Option<u64> {
        self.changes_in(|| current().thread().namespaces())
    }

    /// The same for who has these namespaces.
    fn changes_in(self, namespaces: impl FnOnce() -> Arc<Namespaces>) -> Option<u64> {
        match self {
            Node::File(File::Name { which, .. }) => Some(which(&namespaces().uts).changes()),
            Node::File(File::Pid(pid, _)) if self.shows_mounts() => pid::mount_changes(pid),
            Node::File(File::System { ino, .. }) if system::is_swaps(ino) => {
                Some(crate::mm::swap::changes())
            }
            _ => None,
        }
    }

    /// What an opening from the last kernel has seen of the
    /// [changes](Node::changes) if it `has_news` to tell or not.
    fn seen(self, namespaces: &Arc<Namespaces>, has_news: bool) -> u64 {
        let changes = match self.shows_mounts() {
            // The process comes later, and mounts of all namespaces came without
            // a change.
            true => 0,
            false => self.changes_in(|| namespaces.clone()).unwrap_or(0),
        };
        changes.wrapping_sub(has_news.into())
    }

    /// Whether it is a setting of a network namespace.
    fn is_of_net(self) -> bool {
        matches!(self, Node::File(File::NetSetting { .. } | File::Conf(..)))
    }

    /// Whether it is a setting of the host's, which is all that takes writes
    /// in a table but the profiler's file next to the processes.
    fn is_setting(self) -> bool {
        match self {
            Node::File(File::System { write, ino, .. }) => {
                write.is_some() && ino >> 8 != system::ROOT.id
            }
            Node::File(File::Private { .. } | File::Command { .. } | File::Name { .. }) => true,
            _ => false,
        }
    }

    /// Whether only who may set it gets to read it.
    fn is_secret(self) -> bool {
        match self {
            Node::File(File::Private { .. }) => true,
            Node::File(File::Conf(conf::Family::V6, _, at)) => at == net::conf::V6::ALL.len(),
            _ => false,
        }
    }

    /// Whether the file is a table that can be long, which
    /// [`Node::write`] writes.
    fn is_long(self) -> bool {
        use pid::File::{Mountinfo, Mounts, Mountstats};
        match self {
            Node::File(
                File::Table { .. }
                | File::PacketQueues(_)
                | File::Pid(_, Mounts | Mountinfo | Mountstats),
            ) => true,
            Node::File(File::Net(_, index)) => {
                matches!(system::NET[index].1, NetText::Long(_))
            }
            _ => false,
        }
    }

    /// Writes the piece of such a table that is asked for.
    fn write(self, opener: &Opener, piece: &mut Piece) -> Result<()> {
        match self {
            Node::File(File::Table { write, .. }) => write(&opener.cred, piece),
            Node::File(File::Pid(pid, file)) => pid::write_mounts(pid, file, piece)?,
            Node::File(File::PacketQueues(pid)) => netfilter::proc_queues(&*pid::net(pid)?, piece),
            Node::File(File::Net(pid, index)) => {
                if let NetText::Long(write) = system::NET[index].1 {
                    write(&*pid::net(pid)?, &opener.cred.user_ns, piece);
                }
            }
            _ => return Err(Errno::EIO),
        }
        Ok(())
    }

    /// Has the setting take what `opener` writes.
    fn set(self, opener: &Opener, offset: u64, buf: &[u8]) -> Result<()> {
        match self {
            Node::File(File::System {
                write: Some(write), ..
            })
            | Node::File(File::Private { write, .. } | File::Trigger { write, .. }) => write(buf),
            Node::File(File::Command { which, .. }) => {
                which.write(offset, buf);
                Ok(())
            }
            Node::File(File::NextId { whose, .. }) => whose.set(buf),
            Node::File(File::Name { which, .. }) => which(&UtsNs::current()).set_line(buf),
            Node::File(File::NetSetting { write, .. }) => write(opener.net()?, buf),
            Node::File(File::Conf(family, whose, at)) => {
                conf::write(opener.net()?, family, whose, at, buf)
            }
            Node::File(File::Limit { kind, .. }) => {
                let limit = number::int(number::trimmed(buf)?)?;
                let limit = u32::try_from(limit).map_err(|_| Errno::EINVAL)?;
                opener.cred.user_ns.set_limit(kind, limit);
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// The text of any other file, with processes as `view` numbers them.
    fn text(self, view: &PidNs, opener: &Opener) -> Result<Vec<u8>> {
        match self {
            Node::File(File::NextId { whose, .. }) => Ok(whose.text().into_bytes()),
            Node::File(File::Command { which, .. }) => Ok(which.line()),
            Node::File(File::Private { read, .. }) => Ok(read()?.into_bytes()),
            Node::File(File::System { text, .. }) => match text {
                Writer::Text(text) => Ok(text().into_bytes()),
                Writer::Lines(write) => {
                    let mut lines = Lines::default();
                    write(&mut lines);
                    lines.into_bytes()
                }
            },
            Node::File(File::Limit { kind, .. }) => {
                let limit = process::user_ns().limit(kind);
                Ok(format!("{limit}\n").into_bytes())
            }
            Node::File(File::Name { which, .. }) => Ok(which(&UtsNs::current()).line()),
            Node::File(File::NetSetting { text, .. }) => Ok(text(opener.net()?).into_bytes()),
            Node::File(File::Conf(family, whose, at)) => {
                conf::read(opener.net()?, family, whose, at)
            }
            Node::File(File::ConntrackStat(pid)) => {
                Ok(pid::net(pid)?.netfilter.space.counters().into_bytes())
            }
            Node::File(File::Net(pid, index)) => {
                let net = pid::net(pid)?;
                let mut lines = Lines::default();
                match system::NET[index].1 {
                    NetText::Short(write) => write(&net, &mut lines),
                    NetText::Long(_) => return Err(Errno::EIO),
                }
                lines.into_bytes()
            }
            Node::File(File::Pid(pid, file)) => pid::read(pid, file, view, &opener.cred),
            Node::File(File::FdInfo(pid, fd)) => pid::fdinfo(pid, fd),
            Node::File(File::Trigger { .. } | File::Own { .. }) => Err(Errno::EIO),
            _ => Err(Errno::EISDIR),
        }
    }
}

impl Inode for ProcInode {
    fn is_of_process(&self) -> bool {
        self.process.is_some()
    }

    fn metadata(&self) -> Metadata {
        let node = self.node;
        let (perm, nlink) = match node {
            Node::Dir(Dir::Fds(_)) => (0o500, 2),
            Node::Dir(Dir::Namespaces(_)) => (0o511, 2),
            Node::Dir(_) => (0o555, 2),
            Node::File(File::Pid(_, file)) => (pid::permissions(file), 1),
            Node::File(File::NextId { whose, .. }) => (whose.permissions(), 1),
            Node::File(File::Pressure { .. }) => (0o666, 1),
            Node::File(_) if node.is_secret() => (0o600, 1),
            Node::File(File::Own { .. }) => (0o400, 1),
            Node::File(File::PacketQueues(_)) => (0o440, 1),
            Node::File(File::Net(_, index)) if system::is_of_filter(index) => (0o440, 1),
            Node::File(File::Trigger { .. }) => (0o200, 1),
            _ if node.writable() => (0o644, 1),
            Node::File(_) => (0o444, 1),
            Node::Link(_) => (0o777, 1),
        };
        // The lists of `recent` are the host's root's in every namespace.
        let is_recent = matches!(node, Node::File(File::Recent(..)));
        let process = self.process.as_ref().filter(|_| !is_recent);
        let (uid, gid) = process
            .and_then(Weak::upgrade)
            .map(|process| match node {
                Node::Dir(Dir::Pid(_) | Dir::Tasks(_) | Dir::Thread(_) | Dir::FdInfos(_)) => {
                    let cred = process.cred();
                    (cred.euid, cred.egid)
                }
                _ => process.owners(),
            })
            .unwrap_or_default();
        let now = system::now();
        Metadata {
            ino: node.ino(),
            file_type: node.file_type(),
            perm,
            nlink,
            uid,
            gid,
            may_have_acl: false,
            is_decided_elsewhere: false,
            rdev: Dev::default(),
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
        }
    }

    /// The process, which no other shares its address with while an inode
    /// of it is left, and the number of the node.
    fn identity(&self) -> Identity {
        let process = self.process.as_ref().map_or(0, |it| it.as_ptr() as u64);
        Identity(process, self.node.ino())
    }

    /// A process may list its own descriptors whoever it runs as, and who
    /// has `CAP_SYS_RESOURCE` in a user namespace sets its limits, as who
    /// administers a network sets what holds for that.
    fn grants(&self, _access: Access) -> bool {
        match self.node {
            Node::Dir(Dir::Fds(_)) => {
                let caller = Arc::downgrade(current().process());
                self.process.as_ref().is_some_and(|it| it.ptr_eq(&caller))
            }
            Node::File(File::NextId { whose, .. }) => whose.may_set(),
            Node::File(File::Limit { .. }) => process::cred().capable_here(Capability::SysResource),
            Node::File(File::NetSetting { .. } | File::Conf(..)) => administers(&Net::current()),
            _ => false,
        }
    }

    /// What holds for the whole system is the host's root's to change,
    /// whatever capabilities another user has. Nobody makes a setting, but
    /// who tries, and so asks to search the directory too, is to hear that
    /// there is none of that name.
    fn withholds(&self, access: Access) -> bool {
        match self.node {
            Node::Dir(Dir::Table(_) | Dir::Confs(_) | Dir::Conf(..)) => {
                !access.contains(Access::EXEC)
            }
            Node::File(
                File::System { .. }
                | File::Table { .. }
                | File::Command { .. }
                | File::Private { .. }
                | File::Trigger { .. }
                | File::Name { .. },
            ) => process::cred().euid != 0,
            Node::File(File::NextId {
                whose: NextId::Pid, ..
            }) => false,
            Node::File(
                File::Limit { .. } | File::NextId { .. } | File::NetSetting { .. } | File::Conf(..),
            ) => !self.grants(access),
            _ => false,
        }
    }

    /// What a process keeps from others is not opened for them at all, and
    /// neither is a setting that only who may set it reads.
    fn check_open(&self, access: Access) -> Result<()> {
        self.check_entry()?;
        match self.live()? {
            node if node.is_secret() && self.withholds(access) => Err(Errno::EACCES),
            Node::File(File::Pid(pid, file)) => pid::check_open(pid, file, access),
            Node::File(File::FdInfo(pid, _)) => pid::check_fdinfo(pid),
            _ => Ok(()),
        }
    }

    fn open(&self, cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        match self.node {
            Node::File(File::Pressure { resource, .. }) => {
                return crate::psi::machine()
                    .open(resource, cred, crate::psi::Interface::Proc, Text::new(cred))
                    .map(Some)
            }
            Node::File(File::Own { check, open, .. }) => {
                check()?;
                return Ok(Some(open()));
            }
            Node::File(File::Recent(pid, number)) => {
                self.live()?;
                return recent::open(pid, number).map(Some);
            }
            Node::File(File::Pid(pid, file)) => {
                use pid::File::{Auxv, Environ, Maps, Mem, NumaMaps, PageMap, Smaps, SmapsRollup};
                match file {
                    Mem => {
                        let mm = pid::mm_for(pid, file)?;
                        return Ok(Some(Arc::new(thread::Memory::of(&mm, pid))));
                    }
                    PageMap => {
                        let mm = pid::mm_for(pid, file)?;
                        return Ok(Some(Arc::new(thread::PageMap::of(&mm, pid))));
                    }
                    Auxv | Environ | Maps | NumaMaps | Smaps | SmapsRollup => {
                        let opened = memory_files::Opened::of(self, pid, file, cred)?;
                        return Ok(Some(Arc::new(opened)));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(Some(Arc::new(Opened {
            inode: self.clone(),
            text: Text::new(cred),
            seen: AtomicU64::new(self.node.changes().unwrap_or(0)),
            opener: Opener::of_caller(self.node),
        })))
    }

    /// Truncating a control file leaves its value alone.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        let truncation = SetAttr {
            size: attr.size,
            mtime: attr.mtime,
            ..SetAttr::default()
        };
        match self.node {
            node if node.writable() && *attr == truncation => Ok(()),
            _ => Err(Errno::EPERM),
        }
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let mut process = self.process.clone();
        let node = self.live().map_err(|gone| match self.node {
            // Whether the caller may enter comes first, for which there has
            // to be a process.
            Node::Dir(Dir::Pid(_)) => gone,
            _ => Errno::ENOENT,
        })?;
        self.check_entry()?;
        let node = match node {
            Node::Dir(Dir::Root) => match name {
                b"self" => Node::Link(Link::SelfDir),
                b"thread-self" => Node::Link(Link::ThreadSelfDir),
                b"mounts" if !self.view.only_processes() => Node::Link(Link::Mounts),
                b"net" if !self.view.only_processes() => Node::Link(Link::Net),
                _ => {
                    let named = |number| {
                        let pid = self.view.namespace.id(number)?;
                        Some((pid, process::find_any(pid)?))
                    };
                    match parse_pid(name).and_then(named) {
                        Some((pid, found)) => {
                            if !self.view.shows(&found) {
                                return Err(Errno::ENOENT);
                            }
                            process = Some(Arc::downgrade(&found));
                            Node::Dir(Dir::Pid(pid))
                        }
                        None if self.view.only_processes() => return Err(Errno::ENOENT),
                        None => table_entry(&system::ROOT, name)?,
                    }
                }
            },
            Node::Dir(Dir::Table(table)) => table_entry(table, name)?,
            Node::Dir(Dir::Confs(family)) => Node::Dir(Dir::Conf(family, conf::find(name)?)),
            Node::Dir(Dir::Conf(family, whose)) => {
                Node::File(File::Conf(family, whose, family.setting(name)?))
            }
            Node::Dir(Dir::Pid(pid)) => pid::lookup(pid, Scope::Process, name)?,
            Node::Dir(Dir::Thread(tid)) => pid::lookup(tid, Scope::Thread, name)?,
            Node::Dir(Dir::Tasks(pid)) => {
                let process = process::find_any(pid).ok_or(Errno::ENOENT)?;
                let tid = parse_pid(name)
                    .and_then(|number| self.view.namespace.id(number))
                    .filter(|tid| pid::tids(&process).contains(tid));
                Node::Dir(Dir::Thread(tid.ok_or(Errno::ENOENT)?))
            }
            Node::Dir(Dir::Fds(pid)) => {
                let fd = parse_pid(name).ok_or(Errno::ENOENT)?;
                pid::need_descriptor(pid, fd)?;
                Node::Link(Link::Fd(pid, fd))
            }
            Node::Dir(Dir::FdInfos(pid)) => {
                let fd = parse_pid(name).ok_or(Errno::ENOENT)?;
                pid::need_descriptor(pid, fd)?;
                Node::File(File::FdInfo(pid, fd))
            }
            Node::Dir(Dir::Namespaces(pid)) => pid::namespace_links(pid)
                .into_iter()
                .find(|(entry, _)| entry.as_bytes() == name)
                .map(|(_, node)| node)
                .ok_or(Errno::ENOENT)?,
            Node::Dir(Dir::Net(pid)) if name == b"stat" => Node::Dir(Dir::NetStat(pid)),
            Node::Dir(Dir::Net(pid)) if name == b"xt_recent" => Node::Dir(Dir::Recent(pid)),
            Node::Dir(Dir::Recent(pid)) => {
                let number = pid::net(pid)?.netfilter.recent.number(name);
                Node::File(File::Recent(pid, number.ok_or(Errno::ENOENT)?))
            }
            Node::Dir(Dir::Net(pid)) if name == b"rpc" => Node::Dir(Dir::Rpc(pid)),
            node @ Node::Dir(Dir::Rpc(pid)) => {
                return rpc::directory(&*pid::net(pid)?, node.ino()).lookup(name);
            }
            Node::Dir(Dir::Net(pid)) if name == b"netfilter" => Node::Dir(Dir::NetFilter(pid)),
            Node::Dir(Dir::NetFilter(pid)) if name == b"nfnetlink_queue" => {
                Node::File(File::PacketQueues(pid))
            }
            Node::Dir(Dir::NetFilter(_)) => return Err(Errno::ENOENT),
            Node::Dir(Dir::NetStat(pid)) => {
                if name != b"nf_conntrack" {
                    return Err(Errno::ENOENT);
                }
                Node::File(File::ConntrackStat(pid))
            }
            Node::Dir(Dir::Net(pid)) => system::NET
                .iter()
                .position(|(entry, _)| entry.as_bytes() == name)
                .map(|index| Node::File(File::Net(pid, index)))
                .ok_or(Errno::ENOENT)?,
            _ => return Err(Errno::ENOTDIR),
        };
        Ok(Arc::new(ProcInode {
            node,
            process,
            view: self.view.clone(),
        }))
    }

    /// A name that is not there cannot be made either.
    fn create(&self, _name: &[u8], _new: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        match self.node {
            Node::Dir(_) => Err(Errno::ENOENT),
            _ => Err(Errno::ENOTDIR),
        }
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut entries: Vec<(Vec<u8>, Node)> = Vec::new();
        match self.live().map_err(|_| Errno::ENOENT)? {
            Node::Dir(Dir::Fds(pid)) => {
                return list_fds(pid, cookie, |fd| Node::Link(Link::Fd(pid, fd)), emit);
            }
            Node::Dir(Dir::FdInfos(pid)) => {
                return list_fds(pid, cookie, |fd| Node::File(File::FdInfo(pid, fd)), emit);
            }
            node @ Node::Dir(Dir::Rpc(pid)) => {
                return rpc::directory(&*pid::net(pid)?, node.ino()).readdir(cookie, emit);
            }
            Node::Dir(Dir::Root) => {
                entries.push((b"self".to_vec(), Node::Link(Link::SelfDir)));
                let thread = Node::Link(Link::ThreadSelfDir);
                entries.push((b"thread-self".to_vec(), thread));
                if !self.view.only_processes() {
                    entries.push((b"mounts".to_vec(), Node::Link(Link::Mounts)));
                    entries.push((b"net".to_vec(), Node::Link(Link::Net)));
                    entries.extend(table_entries(&system::ROOT));
                }
                let mut processes = Vec::new();
                process::for_each(|process| processes.push(process.clone()));
                for process in processes {
                    let number = process.identity().shown(&self.view.namespace);
                    if number != 0 && self.view.shows(&process) {
                        let directory = Node::Dir(Dir::Pid(process.pid()));
                        entries.push((format!("{number}").into_bytes(), directory));
                    }
                }
            }
            Node::Dir(Dir::Table(table)) => entries.extend(table_entries(table)),
            Node::Dir(Dir::Confs(family)) => {
                let named = |(name, whose)| (name, Node::Dir(Dir::Conf(family, whose)));
                entries.extend(conf::all().into_iter().map(named));
            }
            Node::Dir(Dir::Conf(family, whose)) => {
                for (at, name) in family.settings().enumerate() {
                    let node = Node::File(File::Conf(family, whose, at));
                    entries.push((name.as_bytes().to_vec(), node));
                }
            }
            Node::Dir(Dir::Pid(pid)) => entries.extend(pid::entries(pid, Scope::Process)),
            Node::Dir(Dir::Thread(tid)) => entries.extend(pid::entries(tid, Scope::Thread)),
            Node::Dir(Dir::Tasks(pid)) => {
                for tid in pid::tids(&*process::find_any(pid).ok_or(Errno::ENOENT)?) {
                    let number = self.view.namespace.shown(tid);
                    let directory = Node::Dir(Dir::Thread(tid));
                    entries.push((format!("{number}").into_bytes(), directory));
                }
            }
            Node::Dir(Dir::Namespaces(pid)) => {
                for (name, node) in pid::namespace_links(pid) {
                    entries.push((name.as_bytes().to_vec(), node));
                }
            }
            Node::Dir(Dir::NetStat(pid)) => {
                entries.push((
                    b"nf_conntrack".to_vec(),
                    Node::File(File::ConntrackStat(pid)),
                ));
            }
            Node::Dir(Dir::Recent(pid)) => {
                for (name, number) in pid::net(pid)?.netfilter.recent.names() {
                    entries.push((name.to_vec(), Node::File(File::Recent(pid, number))));
                }
            }
            Node::Dir(Dir::NetFilter(pid)) => {
                let file = Node::File(File::PacketQueues(pid));
                entries.push((b"nfnetlink_queue".to_vec(), file));
            }
            Node::Dir(Dir::Net(pid)) => {
                entries.push((b"netfilter".to_vec(), Node::Dir(Dir::NetFilter(pid))));
                entries.push((b"stat".to_vec(), Node::Dir(Dir::NetStat(pid))));
                entries.push((b"xt_recent".to_vec(), Node::Dir(Dir::Recent(pid))));
                entries.push((b"rpc".to_vec(), Node::Dir(Dir::Rpc(pid))));
                for (index, (name, _)) in system::NET.iter().enumerate() {
                    let node = Node::File(File::Net(pid, index));
                    entries.push((name.as_bytes().to_vec(), node));
                }
            }
            _ => return Err(Errno::ENOTDIR),
        }
        for (index, (name, node)) in entries.iter().enumerate().skip(cookie as usize) {
            let more = emit(DirEntry {
                ino: node.ino(),
                file_type: Some(node.file_type()),
                name,
                next: index as u64 + 1,
            });
            if !more {
                break;
            }
        }
        Ok(())
    }

    fn mountable(&self) -> bool {
        !matches!(
            self.node,
            Node::Link(Link::Fd(..)) | Node::File(File::FdInfo(..))
        )
    }

    fn target(&self) -> Result<Option<Path>> {
        match self.live()? {
            Node::Link(Link::Pid(pid, link)) => pid::link_target(pid, link).map(Some),
            Node::Link(Link::Fd(pid, fd)) => pid::fd_file(pid, fd).map(Some),
            Node::Link(Link::Namespace(pid, index)) => {
                pid::namespace(pid, index).map(nsfs::file).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        match self.live()? {
            Node::Link(Link::SelfDir) => {
                match current().process().identity().shown(&self.view.namespace) {
                    0 => Err(Errno::ENOENT),
                    number => Ok(format!("{number}").into_bytes()),
                }
            }
            Node::Link(Link::ThreadSelfDir) => {
                let view = &self.view.namespace;
                let thread = view.shown(current().thread().tid());
                match current().process().identity().shown(view) {
                    0 => Err(Errno::ENOENT),
                    process => Ok(format!("{process}/task/{thread}").into_bytes()),
                }
            }
            Node::Link(Link::Mounts) => Ok(b"self/mounts".to_vec()),
            Node::Link(Link::Net) => Ok(b"self/net".to_vec()),
            Node::Link(Link::Pid(pid, link)) => pid::readlink(pid, link),
            Node::Link(Link::Fd(pid, fd)) => pid::fd_target(pid, fd),
            Node::Link(Link::Namespace(pid, index)) => {
                pid::namespace(pid, index).map(|namespace| nsfs::name(&namespace))
            }
            _ => Err(Errno::EINVAL),
        }
    }
}

/// A file that somebody opened.
struct Opened {
    inode: ProcInode,
    text: Text,
    /// How often what it shows had changed when `poll` last told of it.
    seen: AtomicU64,
    opener: Opener,
}

/// Who opened a file, and so was allowed to.
struct Opener {
    cred: Arc<Cred>,
    /// The namespace that a network setting is of, whoever goes on to read
    /// or write it.
    net: Option<Net>,
}

impl Opener {
    /// The caller, who opens `node`.
    fn of_caller(node: Node) -> Self {
        Self {
            cred: process::cred(),
            net: node.is_of_net().then(|| Net::clone(&Net::current())),
        }
    }

    fn net(&self) -> Result<&Net> {
        self.net.as_ref().ok_or(Errno::EINVAL)
    }
}

impl Opened {
    /// Whether the caller may set what the file holds, if it is a setting:
    /// whoever got a descriptor of one has to be allowed to change it too.
    /// `EPERM` if not.
    fn check_setter(&self) -> Result<()> {
        let is_allowed = match self.inode.node {
            Node::File(File::NetSetting { .. } | File::Conf(..)) => administers(self.opener.net()?),
            Node::File(File::Limit { .. }) => {
                process::cred().capable_in(&self.opener.cred.user_ns, Capability::SysResource)
            }
            node if node.is_setting() => !self.inode.withholds(Access::WRITE),
            _ => true,
        };
        is_allowed.then_some(()).ok_or(Errno::EPERM)
    }

    /// The piece of a long file that starts from a place, and that of the next.
    fn piece(&self, from: Place) -> Result<Option<(Vec<u8>, Place)>> {
        let mut piece = Piece::new(from);
        self.inode.live()?.write(&self.opener, &mut piece)?;
        piece.finish()
    }
}

/// Whether the caller may change the settings of `net`, as the host's root
/// may those of every network, whatever capabilities it has left.
fn administers(net: &Net) -> bool {
    net.allows(Capability::NetAdmin) || process::cred().euid == 0
}

impl FileOps for Opened {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    // pam_loginuid reads the old UID, rewinds and truncates the file
    // before it writes the new UID.
    fn allows_truncate(&self) -> bool {
        matches!(
            self.inode.node,
            Node::File(File::Pid(_, pid::File::LoginUid))
        )
    }

    // Linux's proc_loginuid_write checks the position but leaves it alone.
    fn advances_on_write(&self) -> bool {
        !matches!(
            self.inode.node,
            Node::File(File::Pid(_, pid::File::LoginUid))
        )
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.inode.node.is_secret() {
            self.check_setter()?;
        }
        if let Node::File(File::Pid(pid, pid::File::Cmdline)) = self.inode.live()? {
            return Ok(pid::read_arguments(pid, offset, buf));
        }
        if self.inode.node.is_long() {
            return self.text.read_pieces(offset, buf, |from| self.piece(from));
        }
        self.text.read_at(offset, buf, || {
            self.inode
                .live()?
                .text(&self.inode.view.namespace, &self.opener)
        })
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        self.check_setter()?;
        match self.inode.live()? {
            Node::File(File::Pid(pid, file)) => {
                let writing = pid::Writing {
                    opener: &self.opener.cred,
                    offset,
                };
                pid::write(pid, file, buf, writing)?;
            }
            node => {
                settings::write(node, &self.opener, offset, buf)?;
                if matches!(node, Node::File(File::Command { .. })) {
                    self.text.invalidate();
                }
            }
        }
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ready = PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM;
        let changes = self.inode.node.changes();
        if changes.is_some_and(|now| self.seen.swap(now, Ordering::Relaxed) != now) {
            ready | PollEvents::PRI | PollEvents::ERR
        } else {
            ready
        }
    }

    /// Of what is about a process only the tables of mounts can be polled.
    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        let watchers = match self.inode.node {
            node if node.shows_mounts() => &watch::MOUNTS,
            Node::File(File::Pid(..) | File::FdInfo(..)) => return None,
            Node::File(File::Name { .. }) => &watch::NAMES,
            Node::File(File::System { ino, .. }) if system::is_swaps(ino) => &watch::SWAPS,
            _ => &watch::OTHERS,
        };
        Some(watchers.head())
    }
}

fn parse_pid(name: &[u8]) -> Option<Pid> {
    if name.is_empty() || name.len() > 10 || name[0] == b'0' && name.len() > 1 {
        return None;
    }
    core::str::from_utf8(name).ok()?.parse().ok()
}

fn table_entry(table: &Table, name: &[u8]) -> Result<Node> {
    table
        .entries
        .iter()
        .position(|(entry, _)| entry.as_bytes() == name)
        .filter(|&index| table.visible(index))
        .map(|index| table.node(index))
        .ok_or(Errno::ENOENT)
}

/// Tells of the descriptors of the process `pid` that are open, each with the
/// node that `node` gives for it. The cookie of one is the number after it.
fn list_fds(
    pid: Pid,
    cookie: u64,
    node: impl Fn(i32) -> Node,
    emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
) -> Result<()> {
    let files = pid::files(pid)?;
    let mut next = cookie as usize;
    while let Some(fd) = files.next_open(next) {
        let node = node(fd);
        next = fd as usize + 1;
        let more = emit(DirEntry {
            ino: node.ino(),
            file_type: Some(node.file_type()),
            name: format!("{fd}").as_bytes(),
            next: next as u64,
        });
        if !more {
            break;
        }
    }
    Ok(())
}

fn table_entries(table: &'static Table) -> impl Iterator<Item = (Vec<u8>, Node)> {
    (0..table.entries.len())
        .filter(|&i| table.visible(i))
        .map(|index| {
            (
                table.entries[index].0.as_bytes().to_vec(),
                table.node(index),
            )
        })
}

/// A wall-clock time from nanoseconds since the epoch.
fn timespec(nanos: u64) -> Timespec {
    Timespec {
        tv_sec: (nanos / 1_000_000_000) as i64,
        tv_nsec: (nanos % 1_000_000_000) as i64,
    }
}
