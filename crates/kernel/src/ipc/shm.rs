//! Shared memory segments.
//!
//! A segment is a file in the tmpfs that holds the memfds, so mapping one is
//! mapping a file. Each mapping of a segment owns an [`Attachment`], which
//! is counted as it is cloned and dropped: by `fork`, by an `munmap` that
//! cuts a mapping in two or takes it away, by `execve` and by the end of the
//! process. The segment goes with the last one, once it is marked for that.
//!
//! The table's lock comes after the one of an address space, whose mappings
//! come and go while it is held.

use alloc::{format, sync::Arc, vec::Vec};
use core::fmt;

use ::ipc::{Ids, Perm, IPC_PRIVATE, READ, WRITE};
use abi::{Errno, OpenFlags};
use cred::{Capability, Cred, UserNs};
use vfs::{OpenFile, Path};

use super::{now, Limit, Namespace};
use crate::{
    fs,
    mm::{
        promise,
        user::{AddressSpace, Backing, FileObject, Placement, Protection, Sharing, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    process::{current, translation::within_reach, Pid},
    sched,
    sync::IrqSpinLock,
};

/// `SHM_DEST`: the segment goes with its last attachment.
const DOOMED: u32 = 0o1000;
/// `SHM_LOCKED`. Memory is never swapped out, so it is only a mark.
const LOCKED: u32 = 0o2000;
/// `SHMMAX` and `SHMALL`.
const DEFAULT_MAX: u64 = u64::MAX - (1 << 24);

/// The segments of a namespace.
pub struct Segments {
    pub(super) table: IrqSpinLock<Table>,
    /// The most bytes in a segment.
    pub max: Limit,
    /// The most pages in all segments.
    pub all: Limit,
    /// The most segments.
    pub count: Limit,
}

pub(super) struct Table {
    pub(super) ids: Ids<Segment>,
    /// The pages of all segments, in memory or not.
    pub(super) pages: u64,
}

/// A segment, as `shmctl` reports it.
#[derive(Clone)]
pub struct Segment {
    pub(super) file: Path,
    pub size: u64,
    pub attached: u64,
    pub creator: Pid,
    /// Who attached or detached it last.
    pub last: Pid,
    pub attach_time: i64,
    pub detach_time: i64,
    pub change_time: i64,
}

impl Segment {
    pub(super) fn pages(&self) -> u64 {
        self.size.div_ceil(PAGE_SIZE as u64)
    }

    /// The bytes in memory.
    pub fn resident(&self) -> u64 {
        self.file.metadata().blocks * 512
    }
}

/// What all segments come to.
pub struct Usage {
    pub segments: usize,
    pub pages: u64,
    pub resident_pages: u64,
}

/// One mapping of a segment.
pub struct Attachment {
    pub(super) namespace: Arc<Namespace>,
    pub(super) id: i32,
}

impl Attachment {
    pub fn namespace(&self) -> &Arc<Namespace> {
        &self.namespace
    }

    /// One that was there under the last kernel, so nobody attaches anything
    /// just now. `EINVAL` if there is no such segment.
    pub(super) fn arrived(namespace: &Arc<Namespace>, id: i32) -> Result<Attachment, Errno> {
        namespace.shm.table.lock().ids.get_mut(id)?.1.attached += 1;
        Ok(Attachment {
            namespace: namespace.clone(),
            id,
        })
    }

    /// Changes the segment for whoever is running.
    fn change(&self, change: impl FnOnce(&mut Segment)) {
        let mut table = self.namespace.shm.table.lock();
        let (_, segment) = table.ids.get_mut(self.id).expect("an attached segment");
        // The last to let go of an address space may be a kernel thread.
        if let Some(thread) = sched::current().user() {
            segment.last = thread.process().pid();
        }
        change(segment);
    }
}

impl PartialEq for Attachment {
    fn eq(&self, other: &Attachment) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.namespace, &other.namespace)
    }
}

impl Eq for Attachment {}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Attachment({})", self.id)
    }
}

impl Clone for Attachment {
    fn clone(&self) -> Attachment {
        self.change(|segment| {
            segment.attached += 1;
            segment.attach_time = now();
        });
        Attachment {
            namespace: self.namespace.clone(),
            id: self.id,
        }
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.change(|segment| {
            segment.attached -= 1;
            segment.detach_time = now();
        });
        self.namespace.shm.sweep(self.id);
    }
}

/// What `shmat` asks for besides the segment.
pub struct Attach {
    /// Where to map it: anywhere without an address.
    pub placement: Placement,
    pub writable: bool,
    pub executable: bool,
}

impl Segments {
    pub(super) fn next_id(&self) -> Option<u32> {
        self.table.lock().ids.next_id()
    }

    pub(super) fn request_id(&self, id: u32) {
        self.table.lock().ids.request_id(id);
    }

    pub(super) const fn new(owner: UserNs) -> Segments {
        Segments {
            table: IrqSpinLock::new(Table {
                ids: Ids::new(owner),
                pages: 0,
            }),
            max: Limit::new(DEFAULT_MAX),
            all: Limit::new(DEFAULT_MAX),
            count: Limit::new(4096),
        }
    }

    /// `shmget`: the segment `key` names, or a new one of `size` bytes.
    /// Without `reserve`, the memory need not be there.
    pub fn get(&self, key: i32, size: u64, flags: u32, reserve: bool) -> Result<i32, Errno> {
        let cred = current().thread().cred();
        let found = |table: &Table| {
            let ids = &table.ids;
            ids.find(key, flags, &cred, |segment| segment.size >= size)
        };
        if let Some(id) = found(&self.table.lock())? {
            return Ok(id);
        }
        if size == 0 || size > self.max.get() {
            return Err(Errno::EINVAL);
        }
        let pages = size.div_ceil(PAGE_SIZE as u64);
        if reserve && !promise::may_ask_for(pages) {
            return Err(Errno::ENOMEM);
        }
        let file = fs::unnamed(format!("SYSV{key:08x}").as_bytes(), flags & 0o777, &cred)?;
        let length = i64::try_from(size).map_err(|_| Errno::EINVAL)?;
        OpenFile::regular(file.clone(), OpenFlags::O_RDWR)?.truncate(length)?;
        let segment = Segment {
            file,
            size,
            attached: 0,
            creator: current().process().pid(),
            last: 0,
            attach_time: 0,
            detach_time: 0,
            change_time: now(),
        };

        let mut table = self.table.lock();
        // Another may have made one meanwhile.
        if let Some(id) = found(&table)? {
            return Ok(id);
        }
        let sum = table.pages.checked_add(pages).ok_or(Errno::ENOSPC)?;
        if sum > self.all.get() {
            return Err(Errno::ENOSPC);
        }
        let perm = Perm::new(key, &cred, flags);
        let id = table.ids.insert(self.count.count(), perm, segment)?;
        table.pages = sum;
        Ok(id)
    }

    /// Takes segment `id` away if it is to go and nobody has it attached.
    fn sweep(&self, id: i32) {
        let gone = {
            let mut table = self.table.lock();
            let idle = |(perm, segment): (&Perm, &Segment)| {
                perm.mode & DOOMED != 0 && segment.attached == 0
            };
            if !table.ids.get(id).is_ok_and(idle) {
                return;
            }
            let segment = table.ids.remove(id).expect("it is there");
            table.pages -= segment.pages();
            segment
        };
        // Its pages go without the lock.
        drop(gone);
    }

    /// The id of the segment in the place `index`.
    pub fn at(&self, index: i32) -> Result<i32, Errno> {
        self.table.lock().ids.at(index)
    }

    /// What `shmctl` reports of a segment, which the caller has to be able
    /// to read unless `anyone` may ask.
    pub fn status(&self, id: i32, anyone: bool) -> Result<(Perm, Segment), Errno> {
        let want = if anyone { 0 } else { READ };
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (perm, segment) = table.ids.access(id, &cred, want)?;
        Ok((*perm, segment.clone()))
    }

    pub fn set(&self, id: i32, uid: u32, gid: u32, mode: u32) -> Result<(), Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (perm, segment) = table.ids.own(id, &cred)?;
        perm.change(uid, gid, mode);
        segment.change_time = now();
        Ok(())
    }

    /// Has the segment go once nobody has it attached. Its key names it no
    /// longer.
    pub fn remove(&self, id: i32) -> Result<(), Errno> {
        let cred = current().thread().cred();
        {
            let mut table = self.table.lock();
            let (perm, _) = table.ids.own(id, &cred)?;
            perm.mode |= DOOMED;
            perm.key = IPC_PRIVATE;
        }
        self.sweep(id);
        Ok(())
    }

    /// `SHM_LOCK` and `SHM_UNLOCK`.
    pub fn lock(&self, id: i32, locked: bool) -> Result<(), Errno> {
        let cred = current().thread().cred();
        let mut table = self.table.lock();
        let (perm, _) = table.ids.get(id)?;
        let owns = cred.euid == perm.uid || cred.euid == perm.cuid;
        if !owns && !cred.capable_in(table.ids.owner(), Capability::IpcLock) {
            return Err(Errno::EPERM);
        }
        let (perm, _) = table.ids.get_mut(id)?;
        perm.mode = if locked {
            perm.mode | LOCKED
        } else {
            perm.mode & !LOCKED
        };
        Ok(())
    }

    pub fn highest(&self) -> i32 {
        self.table.lock().ids.highest()
    }

    pub fn usage(&self) -> Usage {
        let (segments, pages): (Vec<Segment>, u64) = {
            let table = self.table.lock();
            let each = table.ids.iter().map(|(_, _, it)| it.clone());
            (each.collect(), table.pages)
        };
        // A look at the memory of a segment takes a lock that masks no
        // interrupts, and may wait for one who adds a page to it.
        let resident = segments.iter().map(Segment::resident);
        Usage {
            segments: segments.len(),
            pages,
            resident_pages: resident.sum::<u64>() / PAGE_SIZE as u64,
        }
    }

    /// Those from the place `from` in the table on, but no more than `most`.
    pub fn list(&self, from: u32, most: usize) -> Vec<(i32, Perm, Segment)> {
        let table = self.table.lock();
        let each = table.ids.iter_from(from).take(most);
        each.map(|(id, perm, it)| (id, *perm, it.clone())).collect()
    }
}

/// `shmat`: maps segment `id` of the caller's namespace and returns where.
pub fn attach(id: i32, how: Attach) -> Result<VirtAddr, Errno> {
    let current = current();
    let cred: Arc<Cred> = current.thread().cred();
    let namespace = Namespace::current();
    let mut want = READ;
    if how.writable {
        want |= WRITE;
    }
    if how.executable {
        want |= 0o111;
    }
    let (file, size) = {
        let mut table = namespace.shm.table.lock();
        let (_, segment) = table.ids.access(id, &cred, want)?;
        segment.attached += 1;
        segment.last = current.process().pid();
        segment.attach_time = now();
        (segment.file.clone(), segment.size)
    };
    let attachment = Attachment { namespace, id };

    let (mut protection, mut flags) = (Protection::READ, OpenFlags::O_RDONLY);
    if how.writable {
        protection = protection.union(Protection::WRITE);
        flags = OpenFlags::O_RDWR;
    }
    if how.executable {
        protection = protection.union(Protection::EXEC);
    }
    // Kept past the lock of the address space: if the mapping fails, this may
    // be the last of the segment, with all its pages.
    let object = Arc::new(FileObject::new(OpenFile::regular(file, flags)?, true)?);
    let backing = Backing::Object {
        object: object.clone(),
        first_page: 0,
    };
    if let Placement::Fixed(at) | Placement::FixedNoReplace(at) = how.placement {
        within_reach(at.as_u64(), size)?;
    }
    let size = usize::try_from(size).map_err(|_| Errno::ENOMEM)?;
    let name = VmaName::Segment(attachment);
    let mm = current.thread().mm();
    mm.may_gain(protection, protection)?;
    mm.with(|space| {
        let sharing = Sharing::Shared;
        space.map(how.placement, size, protection, sharing, backing, name)
    })
}

/// `shmdt`: takes away what is left of the mapping that `shmat` made at
/// `start`.
pub fn detach(start: VirtAddr) -> Result<(), Errno> {
    let mm = current().thread().mm();
    mm.with_turns(|space| {
        let pieces = pieces(space, start);
        if pieces.is_empty() {
            return Err(Errno::EINVAL);
        }
        for (start, len) in pieces {
            space.unmap(start, len)?;
        }
        Ok(())
    })
}

/// The mappings that are parts of one attachment at `start`: each is as far
/// from it as its first page is from that of the segment.
fn pieces(space: &AddressSpace, start: VirtAddr) -> Vec<(VirtAddr, usize)> {
    let mut pieces = Vec::new();
    let mut whole: Option<&Attachment> = None;
    for vma in space.vmas().filter(|vma| vma.start >= start) {
        let (VmaName::Segment(attachment), Backing::Object { first_page, .. }) =
            (&vma.name, &vma.backing)
        else {
            continue;
        };
        let distance = vma.start.as_u64() - start.as_u64();
        let in_place = distance == first_page * PAGE_SIZE as u64;
        if in_place && whole.is_none_or(|whole| whole == attachment) {
            whole = Some(attachment);
            let len = vma.end.as_u64() - vma.start.as_u64();
            pieces.push((vma.start, len as usize));
        }
    }
    pieces
}
