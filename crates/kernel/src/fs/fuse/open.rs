//! Files and directories that a server has open, one for each time that a
//! program opened them.

use alloc::{sync::Arc, vec::Vec};

use ::fuse::{
    answer::{self, Opened},
    dirents::{Entries, Record},
    proto::{flags, fopen, Opcode, OpenIn, ReadIn, OPEN_KILL_SUIDGID},
    request::Request,
};
use abi::{Errno, OpenFlags, Personality};
use cred::{Capability, Cred};
use vfs::{
    inotify::Identity, Access, Created, DirEntry, FileType, FileUsage, Inode, Metadata, Refresh,
    SetAttr, Shown, Told, PAGE_SIZE,
};

use super::node::Node;
use crate::process;

type Result<T> = core::result::Result<T, Errno>;

/// How much of a directory one request asks for if all of it is wanted, as
/// much as the C library asks the kernel for.
const LISTING: usize = 32 << 10;

pub struct View {
    node: Arc<Node>,
    /// What the server calls the open file; `None` for one that does not want
    /// to hear of openings.
    handle: Option<u64>,
    /// Those that the server was told.
    flags: u32,
    /// What the server said of it, of [`fopen`].
    said: u32,
    /// The server emptied the file as it opened it.
    is_emptied: bool,
}

/// The flags of an open file as servers know them, which are those of the
/// machine.
pub fn open_flags(flags: OpenFlags) -> u32 {
    let personality = match cfg!(target_arch = "aarch64") {
        true => Personality::LinuxAarch64,
        false => Personality::LinuxX86_64,
    };
    let shown = flags & !OpenFlags::O_CLOEXEC | OpenFlags::O_LARGEFILE;
    shown.encode(personality)
}

impl View {
    /// Has the server open `node`.
    pub fn open(node: Arc<Node>, flags: OpenFlags) -> Result<Arc<View>> {
        node.check()?;
        let connection = &node.connection;
        connection.session()?;
        let mut left_out = OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_NOCTTY;
        let empties = connection.has(flags::ATOMIC_O_TRUNC) && flags.contains(OpenFlags::O_TRUNC);
        if !empties {
            left_out |= OpenFlags::O_TRUNC;
        }
        let sheds = empties
            && connection.has(flags::HANDLE_KILLPRIV_V2)
            && !process::cred().capable(Capability::Fsetid);
        let is_dir = node.is_dir();
        let told = OpenIn {
            flags: open_flags(flags & !left_out),
            open_flags: if sheds { OPEN_KILL_SUIDGID } else { 0 },
        };
        let request = Request::open(node.id, is_dir, told);
        let (handle, said) = match connection.ask_for(request, answer::opened) {
            Ok(opened) => (Some(opened.handle), opened.flags),
            Err(Errno::ENOSYS) => (None, fopen::KEEP_CACHE),
            Err(err) => return Err(err),
        };
        let is_emptied = empties && handle.is_some();
        if is_emptied {
            node.was_emptied();
        }
        Ok(Arc::new(View {
            node,
            handle,
            flags: told.flags,
            said,
            is_emptied,
        }))
    }

    /// Of `node`, which the server made and opened with `flags` in one step.
    pub fn of_made(node: Arc<Node>, opened: Opened, flags: OpenFlags) -> Created {
        let view = Arc::new(View {
            node: node.clone(),
            handle: Some(opened.handle),
            flags: open_flags(flags),
            said: opened.flags,
            is_emptied: true,
        });
        Created {
            inode: node,
            view: Some(view),
        }
    }

    /// The number that requests about the open file have.
    fn handle(&self) -> u64 {
        self.handle.unwrap_or(0)
    }

    /// Asks for the names from `offset` on that `room` bytes hold, and hands
    /// them to `emit` until it returns `false`. Returns where the listing goes
    /// on, or `None` at its end.
    fn list(
        &self,
        offset: u64,
        room: usize,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<Option<u64>> {
        let node = &self.node;
        let connection = &node.connection;
        let session = connection.session()?;
        let plus = connection.has(flags::DO_READDIRPLUS)
            && (!connection.has(flags::READDIRPLUS_AUTO)
                || node.names.takes_advice()
                || offset == 0);
        let read = ReadIn {
            fh: self.handle(),
            offset,
            size: room.min(session.max_pages as usize * PAGE_SIZE) as u32,
            flags: self.flags,
            ..ReadIn::default()
        };
        let answer = {
            let _turn = node.look()?;
            let asked_at = connection.last_change();
            let answer = connection.ask(Request::read_dir(plus, node.id, read))?;
            node.take_listed(&answer, plus, asked_at);
            answer
        };
        node.was_read();
        let mut next = None;
        for record in Entries::new(&answer, plus) {
            let record = match record {
                Err(err) if next.is_none() => return Err(err),
                Err(_) => break,
                Ok(record) => record,
            };
            if !emit(shown(&record)) {
                return Ok(None);
            }
            next = Some(record.next);
        }
        Ok(next)
    }

    /// Lists all from `offset` on, without `.` and `..`, until `emit` returns
    /// `false`.
    pub fn list_all(
        &self,
        mut offset: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        let mut plain = |entry: DirEntry<'_>| matches!(entry.name, b"." | b"..") || emit(entry);
        while let Some(next) = self.list(offset, LISTING, &mut plain)? {
            offset = next;
        }
        Ok(())
    }
}

fn shown<'a>(record: &Record<'a>) -> DirEntry<'a> {
    DirEntry {
        ino: record.ino,
        file_type: FileType::from_mode(u32::from(record.kind) << 12),
        name: record.name,
        next: record.next,
    }
}

impl Drop for View {
    fn drop(&mut self) {
        if let Some(handle) = self.handle {
            let node = &self.node;
            node.connection.release(
                node.id,
                node.is_dir(),
                handle,
                self.flags,
                Some(node.clone()),
            );
        }
    }
}

impl Inode for View {
    fn metadata(&self) -> Metadata {
        self.node.metadata()
    }

    fn refresh(&self, mask: u32, how: Refresh) -> Result<Shown> {
        self.node.refresh(mask, how)
    }

    fn block_size(&self) -> u32 {
        self.node.block_size()
    }

    fn statx_fields(&self, mask: u32, stat: &mut abi::Statx) {
        self.node.statx_fields(mask, stat);
    }

    fn identity(&self) -> Identity {
        self.node.identity()
    }

    fn usage(&self) -> Option<&FileUsage> {
        self.node.usage()
    }

    fn decides(&self, cred: &Cred, access: Access) -> Option<Result<()>> {
        self.node.decides(cred, access)
    }

    fn is_removed(&self) -> bool {
        self.node.is_removed()
    }

    fn privileged(&self) -> bool {
        self.node.privileged()
    }

    fn above(&self) -> Result<Arc<dyn Inode>> {
        self.node.above()
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        // Only a new size is asked for through the open file.
        let handle = self.handle.filter(|_| attr.size.is_some());
        self.node.change(attr, handle)
    }

    fn opened_empty(&self) -> bool {
        self.is_emptied
    }

    fn descriptor_closed(&self, table: u64) -> Result<()> {
        let node = &self.node;
        if node.is_dir() {
            return Ok(());
        }
        node.check()?;
        if self.said & fopen::NOFLUSH != 0 {
            return Ok(());
        }
        let owner = node.connection.lock_owner(table);
        let request = Request::flush(node.id, self.handle(), owner);
        node.connection.ask_at_close(request).map(drop)
    }

    fn fsync_told(&self, datasync: bool, _told: &Told) -> Result<()> {
        let node = &self.node;
        node.check()?;
        let opcode = match node.is_dir() {
            true => Opcode::Fsyncdir,
            false => Opcode::Fsync,
        };
        if node.connection.lacks(opcode) {
            return Ok(());
        }
        let request = Request::fsync(node.id, node.is_dir(), self.handle(), datasync);
        node.connection.ask(request).map(drop)
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.node.check()?;
        self.list_all(cookie, emit)
    }

    fn list_itself(
        &self,
        offset: u64,
        room: usize,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Option<Result<()>> {
        // Once, as the reader takes less than all for what there is. A server
        // works for each name that the reader has no room for.
        let alive = self.node.check();
        let listed = alive.and_then(|()| self.list(offset, room.max(PAGE_SIZE), emit));
        Some(listed.map(drop))
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        self.node.readlink()
    }
}
