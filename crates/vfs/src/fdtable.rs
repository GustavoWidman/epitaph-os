use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicU32, Ordering};

use abi::OpenFlags;
use spin::{Mutex, Once};

use crate::{Errno, OpenFile, Result};

/// The `RLIMIT_NOFILE` soft limit a new table starts with.
pub const DEFAULT_NOFILE: u32 = 1024;

/// The descriptor table ceiling in `/proc/sys/fs/nr_open`.
pub static NR_OPEN: AtomicU32 = AtomicU32::new(1 << 20);

/// A file descriptor table. The kernel holds one in an `Arc` and shares it
/// per `CLONE_FILES`.
///
/// Every method that removes a file drops it after releasing the table
/// lock, so a [`crate::FileOps::release`] may use the table.
pub struct FdTable {
    inner: Mutex<Table>,
    close_hook: Once<CloseHook>,
}

/// Hears of every descriptor a table closes, with the file it was for.
pub type CloseHook = fn(&FdTable, &OpenFile);

struct Table {
    slots: Vec<Option<Slot>>,
    /// Every descriptor below this is open, so the search for the lowest
    /// free one starts here and stays short however many are open.
    free_from: usize,
    /// Descriptors must stay below this: the `RLIMIT_NOFILE` soft limit.
    limit: u32,
}

#[derive(Clone)]
struct Slot {
    file: Arc<OpenFile>,
    cloexec: bool,
}

impl Table {
    fn slot(&self, fd: i32) -> Result<&Slot> {
        usize::try_from(fd)
            .ok()
            .and_then(|fd| self.slots.get(fd)?.as_ref())
            .ok_or(Errno::EBADF)
    }

    /// Lowering nr_open leaves existing slots usable, but limits growth.
    fn check_growth(&self, fd: usize) -> Result<()> {
        if fd >= self.slots.len().next_multiple_of(64).max(64)
            && fd >= NR_OPEN.load(Ordering::Relaxed) as usize & !63
        {
            return Err(Errno::EMFILE);
        }
        Ok(())
    }

    fn lowest_free(&mut self, min: usize) -> Result<usize> {
        let start = min.max(self.free_from);
        let fd = (start..self.slots.len())
            .find(|&fd| self.slots[fd].is_none())
            .unwrap_or(self.slots.len().max(start));
        if min <= self.free_from {
            self.free_from = fd;
        }
        if fd >= self.limit as usize {
            return Err(Errno::EMFILE);
        }
        self.check_growth(fd)?;
        Ok(fd)
    }

    /// Puts `slot` at `fd` and returns what was there.
    fn put(&mut self, fd: usize, slot: Slot) -> Option<Slot> {
        if fd >= self.slots.len() {
            self.slots.resize(fd + 1, None);
        }
        self.slots[fd].replace(slot)
    }

    /// Fills `fd` and returns what it held. `EBADF` past the limit.
    fn put_at(&mut self, fd: i32, slot: Slot) -> Result<Option<Slot>> {
        let fd = u32::try_from(fd).ok().filter(|&fd| fd < self.limit);
        let fd = fd.ok_or(Errno::EBADF)? as usize;
        self.check_growth(fd)?;
        Ok(self.put(fd, slot))
    }

    /// Empties `fd`, which must be in range.
    fn take(&mut self, fd: usize) -> Option<Slot> {
        self.free_from = self.free_from.min(fd);
        self.slots[fd].take()
    }
}

impl FdTable {
    pub fn new(limit: u32) -> FdTable {
        FdTable {
            inner: Mutex::new(Table {
                slots: Vec::new(),
                free_from: 0,
                limit,
            }),
            close_hook: Once::new(),
        }
    }

    /// Calls `hook` from here on for every descriptor the table closes, the
    /// ones it holds at its end included. The first call sets it, for good.
    pub fn on_close(&self, hook: CloseHook) {
        self.close_hook.call_once(|| hook);
    }

    /// Lets go of files taken out of the table, without its lock held.
    fn closed(&self, slots: impl IntoIterator<Item = Slot>) {
        let hook = self.close_hook.get();
        for slot in slots {
            if let Some(hook) = hook {
                hook(self, &slot.file);
            }
        }
    }

    /// An unshared copy for `fork` without `CLONE_FILES`. Both tables
    /// share the open file descriptions.
    pub fn fork(&self) -> FdTable {
        self.copy(usize::MAX).expect("no descriptor ceiling")
    }

    /// A copy whose open descriptors must fit below the current ceiling.
    pub fn try_fork(&self) -> Result<FdTable> {
        self.copy(NR_OPEN.load(Ordering::Relaxed) as usize & !63)
    }

    fn copy(&self, ceiling: usize) -> Result<FdTable> {
        let table = self.inner.lock();
        if table
            .slots
            .get(ceiling..)
            .is_some_and(|tail| tail.iter().any(Option::is_some))
        {
            return Err(Errno::EMFILE);
        }
        Ok(FdTable {
            inner: Mutex::new(Table {
                slots: table.slots.clone(),
                free_from: table.free_from,
                limit: table.limit,
            }),
            close_hook: Once::new(),
        })
    }

    /// Every open descriptor and its file, in descriptor order.
    pub fn open_files(&self) -> Vec<(i32, Arc<OpenFile>)> {
        let table = self.inner.lock();
        table
            .slots
            .iter()
            .enumerate()
            .filter_map(|(fd, slot)| Some((fd as i32, slot.as_ref()?.file.clone())))
            .collect()
    }

    pub fn get(&self, fd: i32) -> Result<Arc<OpenFile>> {
        Ok(self.inner.lock().slot(fd)?.file.clone())
    }

    /// Check for a full table before an open with side effects.
    pub fn check_room(&self) -> Result<()> {
        self.inner.lock().lowest_free(0).map(|_| ())
    }

    /// Installs `file` at the lowest free descriptor.
    pub fn insert(&self, file: Arc<OpenFile>, cloexec: bool) -> Result<i32> {
        let mut table = self.inner.lock();
        let fd = table.lowest_free(0)?;
        table.put(fd, Slot { file, cloexec });
        Ok(fd as i32)
    }

    /// Installs `file` at `fd`, in the place of what is there. `EBADF` for a
    /// descriptor past the limit.
    pub fn insert_at(&self, fd: i32, file: Arc<OpenFile>, cloexec: bool) -> Result<i32> {
        let replaced = self.inner.lock().put_at(fd, Slot { file, cloexec })?;
        self.closed(replaced);
        Ok(fd)
    }

    pub fn close(&self, fd: i32) -> Result<()> {
        let removed = {
            let mut table = self.inner.lock();
            table.slot(fd)?;
            table.take(fd as usize)
        };
        self.closed(removed);
        Ok(())
    }

    /// Closes every open descriptor from `first` to `last`, both included,
    /// or with `cloexec_only` marks them close-on-exec instead.
    pub fn close_range(&self, first: u32, last: u32, cloexec_only: bool) -> Result<()> {
        let removed: Vec<Slot> = {
            let mut table = self.inner.lock();
            let end = table.slots.len().min(last as usize + 1);
            let range = (first as usize).min(end)..end;
            if cloexec_only {
                for slot in table.slots[range].iter_mut().flatten() {
                    slot.cloexec = true;
                }
                Vec::new()
            } else {
                table.free_from = table.free_from.min(range.start);
                table.slots[range]
                    .iter_mut()
                    .filter_map(Option::take)
                    .collect()
            }
        };
        self.closed(removed);
        Ok(())
    }

    pub fn dup(&self, fd: i32) -> Result<i32> {
        self.dup_min(fd, 0, false)
    }

    /// `F_DUPFD` and `F_DUPFD_CLOEXEC`: the lowest free descriptor at or
    /// above `min`.
    pub fn dup_min(&self, fd: i32, min: i32, cloexec: bool) -> Result<i32> {
        let mut table = self.inner.lock();
        let file = table.slot(fd)?.file.clone();
        let min = u32::try_from(min)
            .ok()
            .filter(|&min| min < table.limit)
            .ok_or(Errno::EINVAL)?;
        let new = table.lowest_free(min as usize)?;
        table.put(new, Slot { file, cloexec });
        Ok(new as i32)
    }

    /// `dup2`: returns `new` untouched when it equals a valid `old`.
    pub fn dup2(&self, old: i32, new: i32) -> Result<i32> {
        if old == new {
            self.inner.lock().slot(old)?;
            return Ok(new);
        }
        self.replace(old, new, false)
    }

    /// `dup3`: `EINVAL` when the descriptors are equal or `flags` holds
    /// anything but `O_CLOEXEC`.
    pub fn dup3(&self, old: i32, new: i32, flags: OpenFlags) -> Result<i32> {
        if old == new || flags.0 & !OpenFlags::O_CLOEXEC.0 != 0 {
            return Err(Errno::EINVAL);
        }
        self.replace(old, new, flags.contains(OpenFlags::O_CLOEXEC))
    }

    fn replace(&self, old: i32, new: i32, cloexec: bool) -> Result<i32> {
        let replaced = {
            let mut table = self.inner.lock();
            let file = table.slot(old)?.file.clone();
            table.put_at(new, Slot { file, cloexec })?
        };
        self.closed(replaced);
        Ok(new)
    }

    /// `F_GETFD`.
    pub fn cloexec(&self, fd: i32) -> Result<bool> {
        Ok(self.inner.lock().slot(fd)?.cloexec)
    }

    /// `F_SETFD`.
    pub fn set_cloexec(&self, fd: i32, cloexec: bool) -> Result<()> {
        let mut table = self.inner.lock();
        table.slot(fd)?;
        if let Some(slot) = &mut table.slots[fd as usize] {
            slot.cloexec = cloexec;
        }
        Ok(())
    }

    /// Closes every close-on-exec descriptor, for `execve`.
    pub fn close_on_exec(&self) {
        let closed: Vec<Slot> = {
            let mut table = self.inner.lock();
            table.free_from = 0;
            table
                .slots
                .iter_mut()
                .filter(|slot| slot.as_ref().is_some_and(|slot| slot.cloexec))
                .filter_map(Option::take)
                .collect()
        };
        self.closed(closed);
    }

    pub fn limit(&self) -> u32 {
        self.inner.lock().limit
    }

    /// Sets the `RLIMIT_NOFILE` soft limit. Open descriptors above it stay.
    pub fn set_limit(&self, limit: u32) {
        self.inner.lock().limit = limit;
    }
}

impl Drop for FdTable {
    fn drop(&mut self) {
        let slots = core::mem::take(&mut self.inner.get_mut().slots);
        self.closed(slots.into_iter().flatten());
    }
}
