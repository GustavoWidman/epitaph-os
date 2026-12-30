use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicU32, Ordering};

use abi::OpenFlags;
use lock::{Mutex, MutexGuard};
use spin::Once;

use crate::cpus::Apart;
use crate::{Errno, ForCall, OpenFile, Result};

/// The `RLIMIT_NOFILE` soft limit a new table starts with.
pub const DEFAULT_NOFILE: u32 = 1024;

/// The descriptor table ceiling in `/proc/sys/fs/nr_open`.
pub static NR_OPEN: AtomicU32 = AtomicU32::new(1 << 20);

/// Descriptors that a table has place for from the start.
const FIRST: usize = 16;
/// Descriptors whose places share 128 bytes, which is how much a CPU takes
/// from the others when it writes to one.
const NEAR: usize = 128 / size_of::<Place>();
/// The other places come in runs, each with as many as all before it: these
/// many runs reach past any descriptor.
const RUNS: usize = (i32::BITS - 1 - FIRST.ilog2()) as usize;

/// A file descriptor table. The kernel holds one in an `Arc` and shares it
/// per `CLONE_FILES`.
///
/// Every place has a lock of its own and stays where it is, so a thread that
/// looks up its descriptor writes to nothing that the others use, who do so
/// with theirs on every call. What opens and closes descriptors holds the
/// lock of the table besides.
///
/// Every method that removes a file drops it after releasing the locks, so a
/// [`crate::FileOps::release`] may use the table.
pub struct FdTable {
    first: [Place; FIRST],
    more: Once<Box<Runs>>,
    /// Keep the allocation lock and the data it protects together,
    /// apart from the run pointers and hooks that lookups and closes read.
    inner: Apart<Mutex<Table>>,
    close_hook: Once<CloseHook>,
}

/// Where one descriptor has its file.
#[derive(Default)]
#[repr(align(32))]
struct Place(Mutex<Held>);

#[derive(Clone, Default)]
struct Held {
    file: Option<Arc<OpenFile>>,
    /// `execve` closes the descriptor.
    cloexec: bool,
}

type Runs = [Once<Box<[Place]>>; RUNS];

/// Hears of every descriptor a table closes, with the file it was for.
pub type CloseHook = fn(&FdTable, &OpenFile);

/// Which descriptors are open, and what else the places do not say.
#[derive(Clone)]
struct Table {
    /// Those that are open and those that are [`Reserved`].
    open: Bits,
    /// Every descriptor below this is open, so the search for the lowest
    /// free one starts here and stays short however many are open.
    free_from: usize,
    /// Descriptors must stay below this: the `RLIMIT_NOFILE` soft limit.
    limit: u32,
}

/// A set of descriptors.
#[derive(Clone, Default)]
struct Bits {
    /// Together with the lock and the rest of the table this fits in one
    /// cache line. Only higher descriptors need a separate allocation.
    first: [u64; INLINE],
    more: Vec<u64>,
    /// How far the table grew, in words, even if nr_open has since fallen.
    words: usize,
}

const INLINE: usize = 8;

const WORD: usize = u64::BITS as usize;

impl Bits {
    fn word(&self, at: usize) -> u64 {
        if at < INLINE {
            self.first[at]
        } else {
            self.more[at - INLINE]
        }
    }

    fn has(&self, fd: usize) -> bool {
        fd / WORD < self.words && self.word(fd / WORD) >> (fd % WORD) & 1 != 0
    }

    fn set(&mut self, fd: usize, has: bool) {
        let at = fd / WORD;
        if at >= self.words {
            if !has {
                return;
            }
            if at >= INLINE {
                self.more.resize(at + 1 - INLINE, 0);
            }
            self.words = at + 1;
        }
        let word = if at < INLINE {
            &mut self.first[at]
        } else {
            &mut self.more[at - INLINE]
        };
        let bit = 1 << (fd % WORD);
        if has {
            *word |= bit;
        } else {
            *word &= !bit;
        }
    }

    /// The lowest one from `from` on that is not in the set.
    fn lowest_absent(&self, from: usize) -> usize {
        let mut below = (1 << (from % WORD)) - 1;
        for at in from / WORD..self.words {
            let taken = self.word(at) | below;
            if taken != u64::MAX {
                return at * WORD + taken.trailing_ones() as usize;
            }
            below = 0;
        }
        from.max(self.words * WORD)
    }

    /// The words overlapping the inclusive range.
    fn covering(&self, first: usize, last: usize) -> core::ops::Range<usize> {
        first / WORD..self.words.min(last / WORD + 1)
    }

    /// A snapshot of this word, so a caller can clear bits as it goes.
    fn in_word(&self, at: usize, first: usize, last: usize) -> impl Iterator<Item = usize> {
        let mut left = self.word(at);
        if at == first / WORD {
            left &= u64::MAX << (first % WORD);
        }
        if at == last / WORD {
            left &= u64::MAX >> (WORD - 1 - last % WORD);
        }
        core::iter::from_fn(move || {
            let bit = left.trailing_zeros() as usize;
            left &= left.checked_sub(1)?;
            Some(at * WORD + bit)
        })
    }

    /// Those from `first` to `last`, both included, in order.
    fn within(&self, first: usize, last: usize) -> impl Iterator<Item = usize> + '_ {
        self.covering(first, last)
            .flat_map(move |at| self.in_word(at, first, last))
    }

    fn all(&self) -> impl Iterator<Item = usize> + '_ {
        self.within(0, usize::MAX)
    }
}

/// A descriptor kept for a file that is yet to open, so that what opens it
/// does nothing in vain. Until it is filled nobody finds a file there, and
/// nobody may put one there either. It is free again if this is dropped.
#[must_use]
pub struct Reserved<'a> {
    table: &'a FdTable,
    place: &'a Place,
    fd: usize,
    filled: bool,
}

impl Reserved<'_> {
    pub fn number(&self) -> i32 {
        self.fd as i32
    }

    /// Opens the descriptor for `file`.
    pub fn fill(mut self, file: Arc<OpenFile>, cloexec: bool) -> i32 {
        let file = Some(file);
        *self.place.0.lock() = Held { file, cloexec };
        self.filled = true;
        self.number()
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        if !self.filled {
            self.table.inner.lock().free(self.fd);
        }
    }
}

impl Table {
    fn free(&mut self, fd: usize) {
        self.open.set(fd, false);
        self.free_from = self.free_from.min(fd);
    }

    /// Lowering nr_open leaves existing places usable, but limits growth.
    fn check_growth(&self, fd: usize) -> Result<()> {
        let reach = (self.open.words * WORD).max(WORD);
        if fd >= reach && fd >= NR_OPEN.load(Ordering::Relaxed) as usize & !63 {
            return Err(Errno::EMFILE);
        }
        Ok(())
    }

    fn lowest_free(&mut self, min: usize) -> Result<usize> {
        let fd = self.open.lowest_absent(min.max(self.free_from));
        if min <= self.free_from {
            self.free_from = fd;
        }
        if fd >= self.limit as usize {
            return Err(Errno::EMFILE);
        }
        self.check_growth(fd)?;
        Ok(fd)
    }
}

impl FdTable {
    pub fn new(limit: u32) -> FdTable {
        FdTable::with(Table {
            open: Bits::default(),
            free_from: 0,
            limit,
        })
    }

    fn with(table: Table) -> FdTable {
        FdTable {
            first: Default::default(),
            more: Once::new(),
            inner: Apart(Mutex::new(table)),
            close_hook: Once::new(),
        }
    }

    /// The place of `fd`, if there is one yet.
    #[inline]
    fn place(&self, fd: usize) -> Option<&Place> {
        if fd < FIRST {
            return self.first.get(apart(fd, FIRST));
        }
        let (run, at) = run_of(fd);
        let places = self.more.get()?.get(run)?.get()?;
        places.get(apart(at, places.len()))
    }

    /// The place of `fd`, after those that its run has were made. `ENOMEM` if
    /// there is no memory for them.
    fn place_made(&self, fd: usize) -> Result<&Place> {
        if fd >= FIRST {
            let (run, _) = run_of(fd);
            let runs = self
                .more
                .call_once(|| Box::new([const { Once::new() }; RUNS]));
            runs[run].try_call_once(|| {
                let count = FIRST << run;
                let mut places = crate::room(count)?;
                places.resize_with(count, Place::default);
                Ok(places.into_boxed_slice())
            })?;
        }
        Ok(self.place(fd).expect("a place that was made"))
    }

    /// Opens `fd` for `file` and returns what it was open for. `EBADF` past
    /// the limit, and `EBUSY` for one that is reserved.
    fn put_at(
        &self,
        table: &mut Table,
        fd: i32,
        file: Arc<OpenFile>,
        cloexec: bool,
    ) -> Result<Option<Arc<OpenFile>>> {
        let fd = u32::try_from(fd).ok().filter(|&fd| fd < table.limit);
        let fd = fd.ok_or(Errno::EBADF)? as usize;
        table.check_growth(fd)?;
        let mut held = self.place_made(fd)?.0.lock();
        if held.file.is_none() && table.open.has(fd) {
            return Err(Errno::EBUSY);
        }
        table.open.set(fd, true);
        let file = Some(file);
        Ok(core::mem::replace(&mut *held, Held { file, cloexec }).file)
    }

    /// Frees `fd`, if it is open for a file, and returns that.
    fn take(&self, table: &mut Table, fd: usize) -> Option<Arc<OpenFile>> {
        let file = self.place(fd)?.0.lock().file.take()?;
        table.free(fd);
        Some(file)
    }

    /// Calls `hook` from here on for every descriptor the table closes, the
    /// ones it holds at its end included, after the filesystem has heard of
    /// it. The first call sets it, for good.
    pub fn on_close(&self, hook: CloseHook) {
        self.close_hook.call_once(|| hook);
    }

    /// Lets go of files taken out of the table, without its lock held. They
    /// are closed whatever the error is, which is the first.
    fn closed(&self, files: impl IntoIterator<Item = Arc<OpenFile>>) -> Result<()> {
        let mut result = Ok(());
        for file in files {
            result = result.and(self.descriptor_closed(&file));
        }
        result
    }

    fn descriptor_closed(&self, file: &OpenFile) -> Result<()> {
        let number = core::ptr::from_ref(self).addr() as u64;
        let result = file.descriptor_closed(number);
        if let Some(hook) = self.close_hook.get() {
            hook(self, file);
        }
        result
    }

    /// An unshared copy for `fork` without `CLONE_FILES`. Both tables
    /// share the open file descriptions. `ENOMEM` if there is no memory for
    /// it.
    pub fn fork(&self) -> Result<FdTable> {
        self.copy(usize::MAX)
    }

    /// A copy whose open descriptors must fit below the current ceiling.
    pub fn try_fork(&self) -> Result<FdTable> {
        self.copy(NR_OPEN.load(Ordering::Relaxed) as usize & !63)
    }

    fn copy(&self, ceiling: usize) -> Result<FdTable> {
        let table = self.inner.lock();
        if table.open.within(ceiling, usize::MAX).next().is_some() {
            return Err(Errno::EMFILE);
        }
        let copy = FdTable::with(table.clone());
        let mut open = copy.inner.lock();
        for fd in table.open.all() {
            // A reservation can still be making the run, or waiting
            // for its file. Neither goes into the copy.
            let held = self.place(fd).map(|place| place.0.lock().clone());
            match held.filter(|held| held.file.is_some()) {
                Some(held) => *copy.place_made(fd)?.0.lock() = held,
                None => open.free(fd),
            }
        }
        drop(open);
        Ok(copy)
    }

    /// The first descriptor from `first` on that is open for a file.
    pub fn next_open(&self, first: usize) -> Option<i32> {
        let table = self.inner.lock();
        let is_open = |&fd: &usize| self.has(fd, |held| held.file.is_some());
        let found = table.open.within(first, usize::MAX).find(is_open);
        found.map(|fd| fd as i32)
    }

    /// Runs `what` on the files of the first `count` descriptors from `first`
    /// on that are in use, and returns the next one after those. No file has
    /// another reference for that, so whoever closes one meanwhile lets go of it
    /// himself. `what` opens and closes nothing, and does not sleep.
    pub fn look_at(
        &self,
        first: usize,
        count: usize,
        mut what: impl FnMut(&OpenFile),
    ) -> Option<usize> {
        let table = self.inner.lock();
        let mut open = table.open.within(first, usize::MAX);
        for fd in open.by_ref().take(count) {
            if let Some(place) = self.place(fd) {
                place
                    .0
                    .lock()
                    .file
                    .as_deref()
                    .into_iter()
                    .for_each(&mut what);
            }
        }
        open.next()
    }

    /// How many descriptors there are up to the last that is in use.
    pub fn reach(&self) -> usize {
        self.inner.lock().open.all().last().map_or(0, |fd| fd + 1)
    }

    fn has(&self, fd: usize, what: impl FnOnce(&Held) -> bool) -> bool {
        self.place(fd).is_some_and(|place| what(&place.0.lock()))
    }

    #[inline]
    pub fn get(&self, fd: i32) -> Result<Arc<OpenFile>> {
        self.look(fd, |held| held.file.clone())
    }

    /// The file open as `fd`, for a call of the thread that `self` is the
    /// table of.
    #[inline]
    pub fn for_call(self: &Arc<FdTable>, fd: i32) -> Result<ForCall> {
        let file = self.get(fd)?;
        let alone = Arc::strong_count(self) == 1 && {
            // The table's count comes first. A thread that stops sharing the
            // table takes its references to the files, for a table of its
            // own, and then lets go of this one. Who sees it gone must see
            // those references too.
            fence(Ordering::Acquire);
            // One is in the table, and one is here.
            Arc::strong_count(&file) == 2
        };
        Ok(ForCall::new(file, alone))
    }

    /// What `f` finds at the place of `fd`. `EBADF` if it finds nothing.
    #[inline]
    fn look<R>(&self, fd: i32, f: impl FnOnce(&mut Held) -> Option<R>) -> Result<R> {
        let place = usize::try_from(fd).ok().and_then(|fd| self.place(fd));
        let found = place.and_then(|place| f(&mut place.0.lock()));
        found.ok_or(Errno::EBADF)
    }

    /// Reserves the lowest free descriptor. `EMFILE` if there is none.
    pub fn reserve(&self) -> Result<Reserved<'_>> {
        self.reserve_from(0, self.inner.lock())
    }

    /// Reserves the lowest free descriptor from `min` on.
    fn reserve_from(&self, min: usize, mut table: MutexGuard<'_, Table>) -> Result<Reserved<'_>> {
        let fd = table.lowest_free(min)?;
        table.open.set(fd, true);
        // The bit alone keeps the number ours. Find or make its place
        // without holding up other opens and closes, then keep it for fill.
        drop(table);
        let place = self.place_made(fd);
        let place = place.inspect_err(|_| self.inner.lock().free(fd))?;
        Ok(Reserved {
            table: self,
            place,
            fd,
            filled: false,
        })
    }

    /// Installs `file` at the lowest free descriptor.
    pub fn insert(&self, file: Arc<OpenFile>, cloexec: bool) -> Result<i32> {
        Ok(self.reserve()?.fill(file, cloexec))
    }

    /// Installs `file` at `fd`, in the place of what is there. `EBADF` for a
    /// descriptor past the limit.
    pub fn insert_at(&self, fd: i32, file: Arc<OpenFile>, cloexec: bool) -> Result<i32> {
        let replaced = self.put_at(&mut self.inner.lock(), fd, file, cloexec)?;
        // Who closes a file to put another in its place hears no error.
        let _ = self.closed(replaced);
        Ok(fd)
    }

    pub fn close(&self, fd: i32) -> Result<()> {
        let fd = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        let removed = self.take(&mut self.inner.lock(), fd);
        let file = removed.ok_or(Errno::EBADF)?;
        self.descriptor_closed(&file)
            .inspect_err(|_| file.close_failed())
    }

    /// Closes every open descriptor from `first` to `last`, both included,
    /// or with `cloexec_only` marks them close-on-exec instead.
    pub fn close_range(&self, first: u32, last: u32, cloexec_only: bool) -> Result<()> {
        let (first, last) = (first as usize, last as usize);
        if cloexec_only {
            let table = self.inner.lock();
            for fd in table.open.within(first, last) {
                if let Some(place) = self.place(fd) {
                    place.0.lock().cloexec = true;
                }
            }
        } else {
            self.close_each(first, last, |_| true);
        }
        Ok(())
    }

    /// Closes the open descriptors from `first` to `last` that `closes` takes,
    /// a few at a time: the close hook and the last reference to a file must
    /// both wait until the lock is free.
    fn close_each(&self, mut first: usize, last: usize, closes: impl Fn(&Held) -> bool) {
        let mut is_over = false;
        while !is_over {
            let mut removed = [const { None }; FIRST];
            let mut table = self.inner.lock();
            for slot in &mut removed {
                let mut open = table.open.within(first, last);
                let Some(fd) = open.find(|&fd| self.has(fd, &closes)) else {
                    is_over = true;
                    break;
                };
                drop(open);
                *slot = self.take(&mut table, fd);
                first = fd + 1;
            }
            drop(table);
            let _ = self.closed(removed.into_iter().flatten());
        }
    }

    pub fn dup(&self, fd: i32) -> Result<i32> {
        self.dup_min(fd, 0, false)
    }

    /// `F_DUPFD` and `F_DUPFD_CLOEXEC`: the lowest free descriptor at or
    /// above `min`.
    pub fn dup_min(&self, fd: i32, min: i32, cloexec: bool) -> Result<i32> {
        let file = self.get(fd)?;
        let table = self.inner.lock();
        let min = u32::try_from(min).ok().filter(|&min| min < table.limit);
        let new = self.reserve_from(min.ok_or(Errno::EINVAL)? as usize, table)?;
        Ok(new.fill(file, cloexec))
    }

    /// `dup2`: returns `new` untouched when it equals a valid `old`.
    pub fn dup2(&self, old: i32, new: i32) -> Result<i32> {
        if old == new {
            return self.cloexec(old).map(|_| new);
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
            let file = self.get(old)?;
            self.put_at(&mut table, new, file, cloexec)?
        };
        let _ = self.closed(replaced);
        Ok(new)
    }

    /// `F_GETFD`.
    pub fn cloexec(&self, fd: i32) -> Result<bool> {
        self.look(fd, |held| held.file.is_some().then_some(held.cloexec))
    }

    /// `F_SETFD`.
    pub fn set_cloexec(&self, fd: i32, cloexec: bool) -> Result<()> {
        let set = |held: &mut Held| held.file.is_some().then(|| held.cloexec = cloexec);
        self.look(fd, set)
    }

    /// Closes every close-on-exec descriptor, for `execve`.
    pub fn close_on_exec(&self) {
        self.close_each(0, usize::MAX, |held| held.cloexec);
    }

    pub fn limit(&self) -> u32 {
        self.inner.lock().limit
    }

    /// Sets the `RLIMIT_NOFILE` soft limit. Open descriptors above it stay.
    pub fn set_limit(&self, limit: u32) {
        self.inner.lock().limit = limit;
    }
}

/// The run that `fd` has its place in, and where in it, past the first ones.
#[inline]
fn run_of(fd: usize) -> (usize, usize) {
    let run = (fd / FIRST).ilog2() as usize;
    (run, fd - (FIRST << run))
}

/// Where place `at` of `count` lies, so that descriptors that follow each
/// other, as those of threads that start together do, are not near.
#[inline]
fn apart(at: usize, count: usize) -> usize {
    let nears = count / NEAR;
    at % nears * NEAR + at / nears
}

impl Drop for FdTable {
    fn drop(&mut self) {
        let open = core::mem::take(&mut self.inner.0.get_mut().open);
        let files = open
            .all()
            .filter_map(|fd| self.place(fd)?.0.lock().file.take());
        let _ = self.closed(files);
    }
}
