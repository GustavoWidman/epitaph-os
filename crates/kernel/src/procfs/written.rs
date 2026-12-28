//! Openings of the files here, on their way to the next kernel.

use alloc::sync::{Arc, Weak};
use core::{any::Any, sync::atomic::Ordering};

use abi::Errno;
use handover::{parts::OfMemory, Bytes, Why};
use vfs::{FileOps, Inode, OpenFile};

use super::{
    memory_files,
    pid::{self, with_thread},
    thread, File, Net, Node, Opened, Opener, ProcInode,
};
use crate::{
    fs::{
        text::Text,
        written::{Arriving, Left, Written},
    },
    log::syslog,
    process::{current, Mm, Pid},
};

/// Of a file about memory that is not that of its process, but which somebody
/// still has.
const OF_ANOTHER: &str = "about memory that its process has left to another";

/// What `file` is an opening of, if it is one of these.
pub fn of(file: &OpenFile) -> Option<Arc<dyn Written>> {
    let opened = file.ops_as::<Opened>().map(|it| it as _);
    opened
        .or_else(|| file.ops_as::<memory_files::Opened>().map(|it| it as _))
        .or_else(|| file.ops_as::<thread::Memory>().map(|it| it as _))
        .or_else(|| file.ops_as::<thread::PageMap>().map(|it| it as _))
        .or_else(|| file.ops_as::<syslog::File>().map(|it| it as _))
}

/// The file at `inode`, if it is one of these.
pub fn inode(inode: &Arc<dyn Inode>) -> Option<&ProcInode> {
    let inode: &(dyn Any + Send + Sync) = &**inode;
    inode.downcast_ref()
}

impl Written for Opened {
    fn why_not_left(&self) -> Option<&'static str> {
        let net = self.opener.net.as_ref();
        let is_gone = net.is_some_and(|net| net.try_hold().is_none());
        is_gone.then_some("of a network namespace that is gone")
    }

    fn is_in_pieces(&self) -> bool {
        self.text.is_in_pieces() && self.inode.live().is_ok()
    }

    fn leave(&self) -> Result<Left, Errno> {
        if self.inode.live().is_err() {
            return Ok(Left::default());
        }
        let node = self.inode.node;
        let reading = match node.is_long() {
            true => self.text.leave_pieces(|from| self.piece(from)),
            false => self.text.leave(),
        };
        Ok(Left {
            reading: reading?,
            net: self.opener.net.as_ref().and_then(Net::try_hold),
            has_news: (node.changes()).is_some_and(|now| self.seen.load(Ordering::Relaxed) != now),
            ..Left::default()
        })
    }
}

impl Written for memory_files::Opened {
    fn why_not_left(&self) -> Option<&'static str> {
        why_no_memory(&self.mm, self.pid)
    }

    fn is_in_pieces(&self) -> bool {
        self.text.is_in_pieces() && self.inode.live().is_ok()
    }

    fn leave(&self) -> Result<Left, Errno> {
        let memory = self.memory();
        let root = current().thread().fs().root();
        let is_gone = self.inode.live().is_err();
        let is_table = matches!(
            self.file,
            pid::File::Maps | pid::File::NumaMaps | pid::File::Smaps
        );
        let reading = match is_table {
            true if is_gone => return Ok(Left::default()),
            true => {
                let piece = |from| self.piece(memory.as_ref(), from, &root);
                self.text.leave_pieces(piece)
            }
            false => self.text.leave(),
        };
        // Nobody adds up the memory of one that is gone.
        let is_sum = matches!(self.file, pid::File::SmapsRollup);
        let of_memory = OfMemory {
            is_there: memory.is_some(),
            shows_frames: false,
            auxv: crate::kexec::memory::bytes_of(&self.auxv)?,
        };
        Ok(Left {
            reading: reading?,
            memory: (!is_gone || !is_sum).then_some(of_memory),
            ..Left::default()
        })
    }
}

impl Written for thread::Memory {
    fn why_not_left(&self) -> Option<&'static str> {
        why_no_memory(&self.mm, self.pid)
    }

    fn leave(&self) -> Result<Left, Errno> {
        Ok(of_memory(&self.mm, false))
    }
}

impl Written for thread::PageMap {
    fn why_not_left(&self) -> Option<&'static str> {
        why_no_memory(&self.mm, self.pid)
    }

    fn leave(&self) -> Result<Left, Errno> {
        Ok(of_memory(&self.mm, self.shows_frames))
    }
}

/// `mm`, unless the last thread has left it.
pub(super) fn in_use(mm: &Weak<Mm>) -> Option<Arc<Mm>> {
    mm.upgrade().filter(|mm| mm.has_threads())
}

/// The memory that process or thread `pid` has.
fn memory_of(pid: Pid) -> Option<Arc<Mm>> {
    let found = with_thread(pid, |_, thread| Ok(thread.live_mm()));
    found.ok().flatten()
}

/// `mm` is the memory that process or thread `pid` had.
fn why_no_memory(mm: &Weak<Mm>, pid: Pid) -> Option<&'static str> {
    let mm = in_use(mm)?;
    let is_its = memory_of(pid).is_some_and(|own| Arc::ptr_eq(&own, &mm));
    (!is_its).then_some(OF_ANOTHER)
}

fn of_memory(mm: &Weak<Mm>, shows_frames: bool) -> Left {
    Left {
        memory: Some(OfMemory {
            is_there: in_use(mm).is_some(),
            shows_frames,
            auxv: Bytes::default(),
        }),
        ..Left::default()
    }
}

impl ProcInode {
    /// An opening of the file as it was under the last kernel. Nobody asks
    /// whether whoever opened it may do so.
    pub fn go_on(&self, arriving: Arriving<'_>) -> Result<Arc<dyn FileOps>, Why> {
        use pid::File::{Auxv, Environ, Maps, Mem, NumaMaps, PageMap, Smaps, SmapsRollup};
        let Arriving {
            left,
            unread,
            opener,
            namespaces,
            groups: _,
            net,
            takes_none: _,
        } = arriving;
        let text = Text::arrived(opener, left, unread);
        let Some(of_memory) = &left.memory else {
            let node = self.node;
            return match node {
                Node::File(File::Pressure { resource, .. }) => {
                    let monitor = crate::psi::machine();
                    let opened = monitor.open(resource, opener, crate::psi::Interface::Proc, text);
                    opened.map_err(|_| Why::Value("pressure that nobody measures"))
                }
                Node::File(File::Own { open, .. }) => Ok(open()),
                Node::File(File::Recent(..)) | Node::Dir(_) | Node::Link(_) => {
                    Err(Why::Value("a file that is not written"))
                }
                Node::File(_) => Ok(Arc::new(Opened {
                    inode: self.clone(),
                    text,
                    seen: node.seen(namespaces, left.has_news).into(),
                    opener: Opener {
                        cred: opener.clone(),
                        net: node.is_of_net().then(|| Net::clone(&net)),
                    },
                })),
            };
        };
        // Without `..`, as whoever adds a field has to see to it here.
        let OfMemory {
            is_there,
            shows_frames,
            auxv,
        } = of_memory;
        let Node::File(File::Pid(pid, file)) = self.node else {
            return Err(Why::Value("a file that is not about memory"));
        };
        let mm = match is_there {
            true => {
                let mm = memory_of(pid).ok_or(Why::Value("a process without memory"))?;
                Arc::downgrade(&mm)
            }
            false => Weak::new(),
        };
        match file {
            Mem => Ok(Arc::new(thread::Memory { mm, pid })),
            PageMap => Ok(Arc::new(thread::PageMap {
                mm,
                pid,
                shows_frames: *shows_frames,
            })),
            Auxv | Environ | Maps | NumaMaps | Smaps | SmapsRollup => {
                Ok(Arc::new(memory_files::Opened {
                    inode: self.clone(),
                    pid,
                    file,
                    mm,
                    auxv: auxv.0.clone(),
                    text,
                }))
            }
            _ => Err(Why::Value("a file that is not about memory")),
        }
    }
}
