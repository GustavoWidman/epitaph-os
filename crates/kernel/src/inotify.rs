//! `inotify`: the descriptor through which a program reads what happened to
//! the files it watches. The watches themselves are [`vfs::notify`]'s.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{fmt, sync::atomic::Ordering};

use abi::{Errno, Ioctl, WatchMask};
use handover::{
    parts::{Heard, Watcher, Watches},
    Record, Why,
};
use vfs::{
    notify::{Instance, LIMITS},
    FileOps, OpenFile, Path, PollEvents, PollHead,
};

use crate::{
    fs::places::{self, Places},
    kexec::programs::refused,
    mm,
    poll::Head,
    process::signal::Restart,
    uaccess,
};

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// What one watch is taken to cost with the inode it keeps in memory.
const WATCH_COST: u64 = 1280;

/// Lets each user have as many watches as fit in a hundredth of memory,
/// within the bounds Linux sets.
pub fn init() {
    let watches = mm::stats().total_bytes / 100 / WATCH_COST;
    let watches = watches.clamp(8192, 1 << 20) as u32;
    LIMITS.user_watches.store(watches, Ordering::Relaxed);
}

pub struct Inotify {
    instance: Instance,
    head: Arc<Head>,
}

impl Inotify {
    /// An instance that counts for `user`.
    pub fn new(user: u32) -> Result<Arc<Inotify>, Errno> {
        let head = Arc::new(Head::new());
        let readers = head.clone();
        let instance = Instance::new(user, move || readers.notify(READABLE))?;
        Ok(Arc::new(Inotify { instance, head }))
    }

    pub fn watch(&self, path: &Path, mask: WatchMask) -> Result<i32, Errno> {
        self.instance.watch(path, mask)
    }

    pub fn unwatch(&self, wd: i32) -> Result<(), Errno> {
        self.instance.unwatch(wd)
    }

    /// What of it the next kernel cannot have, if there is any.
    pub fn why_not_left(&self) -> Option<String> {
        let found = self.instance.visit_filesystems(|filesystem| {
            let why = places::why_not_watched(filesystem);
            why.map_or(Ok(()), Err)
        });
        let why = found.err()?;
        Some(format!("watches a file on {why}"))
    }

    /// The instance that is open as `file`. Its watches and events go to
    /// `record`.
    pub fn recorded(
        &self,
        file: u32,
        places: &mut Places<'_>,
        record: &mut Record,
    ) -> Result<Watcher, Errno> {
        let number_of = |filesystem: &_, inode: &_| places.number_of(filesystem, inode);
        let watcher = self.instance.recorded(file, number_of, record);
        watcher.map_err(|why| match why {
            Why::NoMemory => Errno::ENOMEM,
            why => refused(&format_args!("a watch: {why}")),
        })
    }

    /// The instance that the last kernel `left`, still without its watches.
    pub fn go_on(left: &Watcher) -> Arc<Inotify> {
        let head = Arc::new(Head::new());
        let readers = head.clone();
        let instance = Instance::go_on(left, move || readers.notify(READABLE));
        Arc::new(Inotify { instance, head })
    }

    /// Watches what it `left`, which is `among` the files that came along.
    pub fn take_watches(&self, left: &Watches, among: &places::Arrived) -> Result<(), Why> {
        let mut file_of = |filesystem, inode| among.file(filesystem, inode);
        self.instance.take_watches(left, &mut file_of)
    }

    pub fn take_events(&self, left: &Heard) -> Result<(), Why> {
        self.instance.take_events(left)
    }
}

impl FileOps for Inotify {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        match self.instance.read(buf) {
            Some(read) => read,
            None if file.nonblocking() => Err(Errno::EAGAIN),
            None => self
                .head
                .wait(READABLE, None, Restart::Sys, || self.instance.read(buf))?
                .expect("an untimed wait ends with a value"),
        }
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EBADF)
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
            Ioctl::FIONREAD => {
                uaccess::write(arg, &(self.instance.pending() as i32))?;
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        match self.instance.pending() {
            0 => PollEvents(0),
            _ => READABLE,
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:inotify".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        self.instance.fdinfo(out)
    }
}
