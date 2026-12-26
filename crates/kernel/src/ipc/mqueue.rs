//! POSIX message queues: the files of the `mqueue` filesystem, of which a
//! namespace has one that every mount shows. `mq_open` finds a queue there
//! whether or not it is mounted, so a name is looked up, permitted and
//! unlinked as any file's is, and a descriptor is an ordinary one.
//!
//! Lock order: the names, a queue. Nobody is told of a message under
//! either.

use alloc::{
    collections::BTreeMap,
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    ptr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

pub use ::ipc::mq::{Letter, Room};
use abi::{Errno, MqAttr, OpenFlags, Siginfo, WatchMask};
use cred::{Capability, Cred, UserNs, OVERFLOW_ID};
use spin::Once;
use vfs::{
    notify::{self, Happened},
    Dev, DirEntry, FileOps, FileSystem, FileType, Inode, Metadata, NameLock, NewNode, NodeKind,
    OpenFile, PollEvents, PollHead, RenameMode, Result, SetAttr, Tag,
};

use super::Limit;
use crate::{
    fs::{self, attributes::Attributes},
    netdev::netlink::NetlinkSocket,
    poll::Head,
    process::{capable, current, signal, Counted, Process, Restart, QUEUE_BYTES, RLIMIT_MSGQUEUE},
    sync::IrqSpinLock,
    time::wall::Deadline,
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

const ROOT_INO: u64 = 1;
/// The size a queue has as a file.
const FILE_SIZE: u64 = 80;

/// `NOTIFY_COOKIE_LEN`.
pub const COOKIE: usize = 32;
/// The last byte of a cookie that comes back: why it does.
const NOTIFY_WOKENUP: u8 = 1;
const NOTIFY_REMOVED: u8 = 2;

/// The queues of a namespace, which are a filesystem.
pub struct Queues {
    /// Taken once somebody asks.
    dev: Once<Dev>,
    root: Arc<Root>,
    name_lock: NameLock,
    names: IrqSpinLock<BTreeMap<Vec<u8>, Arc<Queue>>>,
    next_ino: AtomicU64,
    /// How many queues there are, those that lost their name included.
    existing: AtomicU64,
    /// The most messages and the longest there may be room for in a queue.
    pub most_messages: Limit,
    pub most_size: Limit,
    /// The room in a queue nobody asks more of.
    pub messages: Limit,
    pub size: Limit,
    /// The most queues.
    pub count: Limit,
}

/// The queues of the first namespace.
pub(super) fn first() -> Arc<Queues> {
    static FIRST: Once<Arc<Queues>> = Once::new();
    FIRST.call_once(|| Queues::new(&UserNs::INITIAL)).clone()
}

/// The same with the number `dev`, unless somebody has asked for its own.
pub fn arrived(dev: Dev) -> Arc<dyn FileSystem> {
    let first = first();
    first.dev.call_once(|| dev);
    first
}

/// Why the next kernel cannot make `filesystem` again, if it cannot.
pub fn why_not_left(filesystem: &dyn FileSystem) -> Option<&'static str> {
    let first = first();
    if !ptr::addr_eq(filesystem, &*first) {
        return Some("the message queues of another namespace");
    }
    if !first.is_empty() {
        return Some("message queues");
    }
    let is_new = first.root.attributes.are_new(0o1777, 0, 0);
    (!is_new).then_some("a directory of message queues with another owner or mode")
}

impl Queues {
    /// Those of a namespace of `owner`, whose root the directory belongs to.
    pub(super) fn new(owner: &UserNs) -> Arc<Queues> {
        let uid = owner.global_uid(0).unwrap_or(OVERFLOW_ID);
        let gid = owner.global_gid(0).unwrap_or(OVERFLOW_ID);
        Arc::new_cyclic(|this| Queues {
            dev: Once::new(),
            root: Arc::new(Root {
                queues: this.clone(),
                attributes: Attributes::new(0o1777, uid, gid),
            }),
            name_lock: NameLock::new(),
            names: IrqSpinLock::new(BTreeMap::new()),
            next_ino: AtomicU64::new(ROOT_INO + 1),
            existing: AtomicU64::new(0),
            most_messages: Limit::new(10),
            most_size: Limit::new(8192),
            messages: Limit::new(10),
            size: Limit::new(8192),
            count: Limit::new(256),
        })
    }

    /// `msg_max`, `msgsize_max`, `msg_default`, `msgsize_default` and
    /// `queues_max`.
    pub(super) fn limits(&self) -> [&Limit; 5] {
        [
            &self.most_messages,
            &self.most_size,
            &self.messages,
            &self.size,
            &self.count,
        ]
    }

    /// One that lost its name counts for as long as it is open.
    pub fn is_empty(&self) -> bool {
        self.existing.load(Ordering::Relaxed) == 0
    }

    /// The room `attr` asks for. Only `CAP_SYS_RESOURCE` gets more than the
    /// limits of the namespace.
    fn room(&self, attr: Option<&MqAttr>) -> Result<Room> {
        let (messages, size) = (self.most_messages.get(), self.most_size.get());
        let limits = Room { messages, size };
        match attr {
            None => Ok(Room {
                messages: self.messages.get().min(messages),
                size: self.size.get().min(size),
            }),
            Some(attr) => {
                let unlimited = capable(Capability::SysResource);
                let most = if unlimited { Room::MOST } else { limits };
                Room::new(attr.mq_maxmsg, attr.mq_msgsize, most)
            }
        }
    }

    /// Makes the queue `name` with the room `attr` asks for, whose
    /// permission bits are `perm`. The caller may write to the directory.
    pub fn create(
        self: &Arc<Self>,
        name: &[u8],
        perm: u32,
        cred: &Cred,
        attr: Option<&MqAttr>,
    ) -> Result<Arc<Queue>> {
        let room = self.room(attr)?;
        let limit = current().process().soft_limit(RLIMIT_MSGQUEUE);
        let counted = QUEUE_BYTES.add(cred.uid, room.cost(), limit);
        let mut names = self.names.lock();
        if names.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let full = self.existing.load(Ordering::Relaxed) >= self.count.get();
        if full && !capable(Capability::SysResource) {
            return Err(Errno::ENOSPC);
        }
        let counted = counted.ok_or(Errno::EMFILE)?;
        self.existing.fetch_add(1, Ordering::Relaxed);
        let queue = Arc::new_cyclic(|this| Queue {
            this: this.clone(),
            queues: Arc::downgrade(self),
            ino: self.next_ino.fetch_add(1, Ordering::Relaxed),
            attributes: Attributes::new(perm, cred.fsuid, cred.fsgid),
            unlinked: AtomicBool::new(false),
            state: IrqSpinLock::new(State {
                queue: ::ipc::mq::Queue::new(room),
                told: None,
            }),
            head: Arc::new(Head::new()),
            _counted: counted,
        });
        names.insert(name.to_vec(), queue.clone());
        drop(names);
        self.root.attributes.modified();
        Ok(queue)
    }

    /// Tells the watches on the directory of a queue `mq_open` made.
    pub fn created(&self, name: &[u8]) {
        notify::tell(WatchMask::IN_CREATE, || {
            Happened::in_directory(&*self.root, name)
        });
    }
}

impl FileSystem for Queues {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }

    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.name_lock)
    }

    fn dev(&self) -> Dev {
        *self.dev.call_once(fs::next_dev)
    }

    fn name(&self) -> &'static str {
        "mqueue"
    }
}

/// The directory.
struct Root {
    queues: Weak<Queues>,
    attributes: Attributes,
}

impl Root {
    fn queues(&self) -> Result<Arc<Queues>> {
        self.queues.upgrade().ok_or(Errno::ENOENT)
    }
}

impl Inode for Root {
    fn tag(&self) -> Option<&Tag> {
        Some(self.attributes.tag())
    }

    fn metadata(&self) -> Metadata {
        self.attributes
            .metadata(ROOT_INO, FileType::Directory, Dev::default())
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let queue = self.queues()?.names.lock().get(name).cloned();
        Ok(queue.ok_or(Errno::ENOENT)?)
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        if node.kind != NodeKind::Regular {
            return Err(Errno::EPERM);
        }
        let cred = crate::process::cred();
        Ok(self.queues()?.create(name, node.perm, &cred, None)?)
    }

    fn link(&self, _name: &[u8], _inode: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        let queue = self.queues()?.names.lock().remove(name);
        let queue = queue.ok_or(Errno::ENOENT)?;
        queue.unlinked.store(true, Ordering::Relaxed);
        self.attributes.modified();
        Ok(())
    }

    fn rmdir(&self, _name: &[u8]) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rename(
        &self,
        _old_name: &[u8],
        _new_dir: &Arc<dyn Inode>,
        _new_name: &[u8],
        _mode: RenameMode,
    ) -> Result<()> {
        Err(Errno::EPERM)
    }

    /// A cookie is the inode number after the last entry's, which goes up
    /// with every queue.
    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        let mut entries: Vec<(u64, Vec<u8>)> = {
            let queues = self.queues()?;
            let names = queues.names.lock();
            let numbered = names.iter().map(|(name, queue)| (queue.ino, name.clone()));
            numbered.filter(|(ino, _)| *ino >= cookie).collect()
        };
        entries.sort_unstable();
        for (ino, name) in entries {
            let entry = DirEntry {
                ino,
                file_type: Some(FileType::Regular),
                name: &name,
                next: ino + 1,
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }
}

/// A queue, which is a file and what its descriptors read.
pub struct Queue {
    this: Weak<Queue>,
    /// Those of its namespace, which hold it by its name. One that is open
    /// may outlive them.
    queues: Weak<Queues>,
    ino: u64,
    attributes: Attributes,
    unlinked: AtomicBool,
    state: IrqSpinLock<State>,
    /// Receivers wait for `IN`, senders for `OUT`.
    head: Arc<Head>,
    _counted: Counted,
}

struct State {
    queue: ::ipc::mq::Queue,
    told: Option<Told>,
}

/// Who `mq_notify` has told of the next message in the empty queue.
pub struct Told {
    process: Weak<Process>,
    /// [`Process::execs`] when it asked. A signal is for the program that
    /// asked, and not for one that the process runs later.
    execs: u64,
    how: How,
}

/// How a process hears of a message.
pub enum How {
    /// It sees in the file that it was told, and nowhere else.
    Nothing,
    /// With this, which names the sender once there is one.
    Signal(Siginfo),
    /// On a netlink socket, where a thread of the C library waits for the
    /// cookie.
    Cookie(Arc<NetlinkSocket>, [u8; COOKIE]),
}

impl Told {
    pub fn new(how: How) -> Told {
        let current = current();
        let process = current.process();
        Told {
            process: Arc::downgrade(process),
            execs: process.execs(),
            how,
        }
    }

    fn is_for(&self, process: &Arc<Process>) -> bool {
        core::ptr::eq(self.process.as_ptr(), Arc::as_ptr(process))
    }

    /// Tells of a message the calling process sent.
    fn tell(self) {
        match self.how {
            How::Nothing => {}
            How::Signal(mut info) => {
                let process = self.process.upgrade();
                let Some(process) = process.filter(|it| it.execs() == self.execs) else {
                    return;
                };
                let (pid, uid) = (current().process().pid(), crate::process::cred().uid);
                info._sifields[0] = signal::pid_uid(pid, uid);
                // It reaches a process that is gone as little as any other.
                let _ = signal::send_process(&process, info);
            }
            How::Cookie(socket, cookie) => post(&socket, cookie, NOTIFY_WOKENUP),
        }
    }

    /// Ends the thread that waits to hear of a message.
    fn end(self) {
        if let How::Cookie(socket, cookie) = self.how {
            post(&socket, cookie, NOTIFY_REMOVED);
        }
    }
}

fn post(socket: &NetlinkSocket, mut cookie: [u8; COOKIE], why: u8) {
    cookie[COOKIE - 1] = why;
    socket.post(cookie.to_vec());
}

impl Queue {
    /// The queue `file` is a descriptor of.
    pub fn of(file: &OpenFile) -> Result<Arc<Queue>> {
        file.ops_as().ok_or(Errno::EBADF)
    }

    /// Adds `letter`, or returns it when there is no room.
    fn put(&self, letter: Letter) -> core::result::Result<(), Letter> {
        let told = {
            let mut state = self.state.lock();
            if state.queue.is_full() {
                return Err(letter);
            }
            match state.queue.send(letter) {
                true => state.told.take(),
                false => None,
            }
        };
        self.head.notify(READABLE);
        if let Some(told) = told {
            told.tell();
        }
        self.attributes.modified();
        Ok(())
    }

    /// `mq_timedsend` on `file`.
    pub fn send(&self, file: &OpenFile, letter: Letter, deadline: Deadline) -> Result<()> {
        let Err(letter) = self.put(letter) else {
            return Ok(());
        };
        if file.nonblocking() {
            return Err(Errno::EAGAIN);
        }
        let mut letter = Some(letter);
        let sent = self.head.wait_until(WRITABLE, deadline, Restart::Sys, || {
            let back = self.put(letter.take()?).err();
            letter = back;
            letter.is_none().then_some(())
        })?;
        sent.ok_or(Errno::ETIMEDOUT)
    }

    /// `mq_timedreceive` on `file`.
    pub fn receive(&self, file: &OpenFile, deadline: Deadline) -> Result<Letter> {
        let letter = loop {
            {
                let mut state = self.state.lock();
                if let Some(letter) = state.queue.receive() {
                    break letter;
                }
                if file.nonblocking() {
                    return Err(Errno::EAGAIN);
                }
                state.queue.start_waiting();
            }
            let waited = self.head.wait_until(READABLE, deadline, Restart::Sys, || {
                (!self.state.lock().queue.is_empty()).then_some(())
            });
            if let Some(letter) = self.state.lock().queue.stop_waiting() {
                break letter;
            }
            // Another receiver may have been faster.
            waited?.ok_or(Errno::ETIMEDOUT)?;
        };
        self.head.notify(WRITABLE);
        self.attributes.modified();
        Ok(letter)
    }

    pub fn room(&self) -> Room {
        self.state.lock().queue.room()
    }

    /// What `mq_getattr` says of `file`.
    pub fn attr(&self, file: &OpenFile) -> MqAttr {
        let state = self.state.lock();
        let room = state.queue.room();
        MqAttr {
            mq_flags: (file.flags() & OpenFlags::O_NONBLOCK).0.into(),
            mq_maxmsg: room.messages as i64,
            mq_msgsize: room.size as i64,
            mq_curmsgs: state.queue.len() as i64,
            __reserved: [0; 4],
        }
    }

    /// Has the calling process told of the next message. `EBUSY` if another
    /// is to be, or it is already.
    pub fn watch(&self, told: Told) -> Result<()> {
        let mut state = self.state.lock();
        if state.told.is_some() {
            return Err(Errno::EBUSY);
        }
        state.told = Some(told);
        Ok(())
    }

    /// Takes that back if it was the calling process that asked.
    pub fn unwatch(&self) {
        let told = {
            let mut state = self.state.lock();
            let process = current();
            let own = |told: &mut Told| told.is_for(process.process());
            state.told.take_if(own)
        };
        if let Some(told) = told {
            told.end();
        }
    }

    /// What the file says.
    fn line(&self) -> Vec<u8> {
        let state = self.state.lock();
        // The numbers of SIGEV_SIGNAL, SIGEV_NONE and SIGEV_THREAD.
        let (notify, signal, pid) = match &state.told {
            None => (0, 0, 0),
            Some(told) => {
                let pid = told.process.upgrade().map_or(0, |process| process.pid());
                match &told.how {
                    How::Signal(info) => (0, info.si_signo, pid),
                    How::Nothing => (1, 0, pid),
                    How::Cookie(..) => (2, 0, pid),
                }
            }
        };
        let bytes = state.queue.bytes();
        format!("QSIZE:{bytes:<10} NOTIFY:{notify:<5} SIGNO:{signal:<5} NOTIFY_PID:{pid:<6}\n")
            .into_bytes()
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        if let Some(queues) = self.queues.upgrade() {
            queues.existing.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Ends the notification of a process that closes a descriptor of the queue.
pub fn descriptor_closed(file: &OpenFile) {
    let ops: Option<&dyn Any> = file.ops().map(|ops| &**ops as &dyn Any);
    if let Some(queue) = ops.and_then(|ops| ops.downcast_ref::<Queue>()) {
        queue.unwatch();
    }
}

impl Inode for Queue {
    fn tag(&self) -> Option<&Tag> {
        Some(self.attributes.tag())
    }

    fn metadata(&self) -> Metadata {
        Metadata {
            nlink: !self.unlinked.load(Ordering::Relaxed) as u32,
            size: FILE_SIZE as _,
            ..self
                .attributes
                .metadata(self.ino, FileType::Regular, Dev::default())
        }
    }

    /// Takes the truncation of an opening to write, which changes nothing.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.attributes.set(&SetAttr {
            size: None,
            ..*attr
        })
    }

    fn open(&self, _cred: &Cred) -> Result<Option<Arc<dyn FileOps>>> {
        let queue = self.this.upgrade().expect("somebody opens it");
        Ok(Some(queue))
    }
}

impl FileOps for Queue {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        FileOps::read_at(self, 0, buf)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn size(&self) -> Option<u64> {
        Some(FILE_SIZE)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let text = self.line();
        let start = text.len().min(offset as usize);
        let rest = &text[start..];
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.state.lock();
        let mut events = PollEvents(0);
        if !state.queue.is_empty() {
            events = events | READABLE;
        }
        if !state.queue.is_full() {
            events = events | WRITABLE;
        }
        events
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }
}
