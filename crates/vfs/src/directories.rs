//! Who may change the names in a directory, and how one change gets to hold
//! more than one directory.
//!
//! A change of names holds the directory it is in from the last look at the
//! name until the dentries follow. A directory that goes is held too, so that
//! it gets no names meanwhile, and so is one that gets another parent.
//!
//! Only who holds the [`NameLock`](crate::NameLock) of the filesystem waits
//! for a directory while it holds another. Everyone else tries, and if the
//! other is busy lets go of the first, waits for the busy one alone and
//! starts again: see [`in_turn`]. So nobody waits in a circle: each in it
//! would hold a directory and wait for another, and only one task may. It is
//! alone in the circle then, and waits for what it holds itself, which
//! [`Held::close`] rules out.
//!
//! The order of the directories does not matter for that. Linux takes them
//! from the top of the tree down, but dentries may be out of date where an
//! overlay changes its upper layer.
//!
//! The functions here change names for those who have inodes and no paths: an
//! overlay in its layers, and the kernel in filesystems of its own. They
//! check no rights, tell no watches and wait for the directories to the end,
//! as what they do may be one step of a change that has begun. Who fills a
//! filesystem that nobody else has yet calls the inodes itself.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::dentry::Entries;
use crate::inode::same_inode;
use crate::path::Path;
use crate::{Errno, FileSystem, Inode, NewNode, RenameMode, Result, SleepyMutex};

/// How often a change finds a directory busy before it takes the name lock
/// and waits for each in its turn.
const TRIES: u32 = 8;

/// Whether a wait for a directory ends once the caller is killed, with
/// `EINTR`: the holder may be in a filesystem that does not answer.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Wait {
    Killable,
    ToTheEnd,
}

impl Wait {
    fn hold(self, lock: &SleepyMutex<()>) -> Result<Entries<'_>> {
        match self {
            Wait::Killable => lock.lock_killable(),
            Wait::ToTheEnd => Ok(lock.lock()),
        }
    }
}

/// Why a change of names stops.
pub(crate) enum Stop {
    Failed(Errno),
    /// Somebody else holds this directory.
    Busy(Arc<dyn Inode>),
}

pub(crate) type Attempt<T> = core::result::Result<T, Stop>;

impl From<Errno> for Stop {
    fn from(err: Errno) -> Stop {
        Stop::Failed(err)
    }
}

/// Makes `change`, again each time it finds a directory busy, once that is
/// free. It is told whether it has to take the name lock, as it was not lucky
/// for long.
pub(crate) fn in_turn<T>(wait: Wait, change: impl Fn(bool) -> Attempt<T>) -> Result<T> {
    let mut tries = 0;
    loop {
        match change(tries == TRIES) {
            Ok(done) => return Ok(done),
            Err(Stop::Failed(err)) => return Err(err),
            Err(Stop::Busy(directory)) => {
                tries += 1;
                if let Some(entries) = directory.entries() {
                    drop(wait.hold(entries)?);
                }
            }
        }
    }
}

/// The directories a change of names is in, one or two, held.
pub(crate) struct Held<'a> {
    locks: [Option<&'a SleepyMutex<()>>; 2],
    _entries: [Option<Entries<'a>>; 2],
    names: Option<Entries<'a>>,
    wait: Wait,
}

impl<'a> Held<'a> {
    /// Takes `from` and `to`, two directories of one mount or the same.
    /// `in_order` has it take the name lock where it could do without.
    pub fn of_paths(from: &'a Path, to: &'a Path, in_order: bool) -> Result<Held<'a>> {
        let across = !Arc::ptr_eq(&from.dentry, &to.dentry);
        let named = in_order || across || from.inode().entries().is_none();
        let locks = [Some(from.dentry.entries()), Some(to.dentry.entries())];
        Held::take(&**from.filesystem(), named, locks, Wait::Killable)
    }

    /// The same for two directories of `fs`.
    fn of_inodes(
        fs: &'a dyn FileSystem,
        from: &'a Arc<dyn Inode>,
        to: &'a Arc<dyn Inode>,
        in_order: bool,
    ) -> Result<Held<'a>> {
        let named = in_order || !same_inode(from, to) || from.entries().is_none();
        Held::take(fs, named, [from.entries(), to.entries()], Wait::ToTheEnd)
    }

    fn take(
        fs: &'a dyn FileSystem,
        named: bool,
        mut locks: [Option<&'a SleepyMutex<()>>; 2],
        wait: Wait,
    ) -> Result<Held<'a>> {
        let names = fs.name_lock().filter(|_| named);
        let names = names.map(|names| wait.hold(&names.0)).transpose()?;
        // Two dentries may be of one directory.
        if let [Some(from), Some(to)] = locks {
            if core::ptr::eq(from, to) {
                locks[1] = None;
            }
        }
        let hold = |lock: Option<&'a SleepyMutex<()>>| lock.map(|lock| wait.hold(lock)).transpose();
        Ok(Held {
            locks,
            _entries: [hold(locks[0])?, hold(locks[1])?],
            names,
            wait,
        })
    }

    /// Keeps names from being made in `directory`, which goes or moves and
    /// is neither of those held: `itself` is the error if it is.
    pub fn close<'b>(
        &self,
        directory: &'b Arc<dyn Inode>,
        itself: Errno,
    ) -> Attempt<Option<Entries<'b>>> {
        // The filesystem sees to it itself, below the name lock.
        let Some(entries) = directory.entries() else {
            return Ok(None);
        };
        let mut held = self.locks.iter().flatten();
        if held.any(|held| core::ptr::eq(*held, entries)) {
            return Err(itself.into());
        }
        if self.names.is_some() {
            return Ok(Some(self.wait.hold(entries)?));
        }
        match entries.try_lock() {
            Some(held) => Ok(Some(held)),
            None => Err(Stop::Busy(directory.clone())),
        }
    }

    /// [`Held::close`] for the directories among those that a rename in
    /// `mode` moves or replaces: `moved`, and `there` if the name it gets is
    /// taken. `across` says whether it gets another parent.
    pub fn close_moved<'b>(
        &self,
        moved: &'b Arc<dyn Inode>,
        there: Option<&'b Arc<dyn Inode>>,
        mode: RenameMode,
        across: bool,
    ) -> Attempt<[Option<Entries<'b>>; 2]> {
        let is_dir = |inode: &&Arc<dyn Inode>| inode.metadata().is_dir();
        let exchange = mode == RenameMode::Exchange;
        let itself = match exchange {
            true => Errno::EINVAL,
            false => Errno::ENOTEMPTY,
        };
        let moved = across.then_some(moved).filter(is_dir);
        let there = there.filter(|_| across || !exchange).filter(is_dir);
        Ok([
            moved.map_or(Ok(None), |dir| self.close(dir, Errno::EINVAL))?,
            there.map_or(Ok(None), |dir| self.close(dir, itself))?,
        ])
    }
}

/// Tells an inode that is losing a name of the reference that a function here
/// has to it, for as long as this is there: see [`Inode::leaving`].
struct Leaving<'a>(Option<&'a AtomicUsize>);

impl<'a> Leaving<'a> {
    fn of(inode: &'a Arc<dyn Inode>) -> Leaving<'a> {
        let count = inode.leaving();
        if let Some(count) = count {
            count.fetch_add(1, Ordering::AcqRel);
        }
        Leaving(count)
    }
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        if let Some(count) = self.0 {
            count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Makes entry `name` of `dir`.
pub fn create(dir: &Arc<dyn Inode>, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
    let _entries = dir.entries().map(SleepyMutex::lock);
    dir.create(name, node)
}

/// Gives `inode` the name `name` in `dir`, a directory of `fs`.
pub fn link(
    fs: &dyn FileSystem,
    inode: &Arc<dyn Inode>,
    dir: &Arc<dyn Inode>,
    name: &[u8],
) -> Result<()> {
    let _held = Held::of_inodes(fs, dir, dir, false)?;
    dir.link(name, inode)
}

/// Removes entry `name` of `dir`, a directory of `fs`, unless it is a
/// directory or `may` refuses what the name is then.
pub fn unlink(
    fs: &dyn FileSystem,
    dir: &Arc<dyn Inode>,
    name: &[u8],
    may: impl Fn(&Arc<dyn Inode>) -> Result<()>,
) -> Result<()> {
    let _held = Held::of_inodes(fs, dir, dir, false)?;
    may(&dir.lookup(name)?)?;
    dir.unlink(name)
}

/// [`unlink`] for an empty directory.
pub fn rmdir(
    fs: &dyn FileSystem,
    dir: &Arc<dyn Inode>,
    name: &[u8],
    may: impl Fn(&Arc<dyn Inode>) -> Result<()>,
) -> Result<()> {
    in_turn(Wait::ToTheEnd, |in_order| {
        let held = Held::of_inodes(fs, dir, dir, in_order)?;
        let gone = dir.lookup(name)?;
        may(&gone)?;
        let _closed = held.close(&gone, Errno::ENOTEMPTY)?;
        let _leaving = Leaving::of(&gone);
        Ok(dir.rmdir(name)?)
    })
}

/// Gives the entry of the first place the name of the second, each a name in
/// a directory of `fs`, unless `may` refuses what the names are then.
pub fn rename(
    fs: &dyn FileSystem,
    (from, name): (&Arc<dyn Inode>, &[u8]),
    (to, new_name): (&Arc<dyn Inode>, &[u8]),
    mode: RenameMode,
    may: impl Fn(&Arc<dyn Inode>, Option<&Arc<dyn Inode>>) -> Result<()>,
) -> Result<()> {
    in_turn(Wait::ToTheEnd, |in_order| {
        let held = Held::of_inodes(fs, from, to, in_order)?;
        let moved = from.lookup(name)?;
        let there = match to.lookup(new_name) {
            Ok(there) => Some(there),
            Err(Errno::ENOENT) => None,
            Err(err) => return Err(err.into()),
        };
        may(&moved, there.as_ref())?;
        let across = !same_inode(from, to);
        let _closed = held.close_moved(&moved, there.as_ref(), mode, across)?;
        let replaced = there.as_ref().filter(|_| mode != RenameMode::Exchange);
        let _leaving = replaced.map(Leaving::of);
        Ok(from.rename(name, to, new_name, mode)?)
    })
}
