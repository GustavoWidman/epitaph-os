//! Every filesystem at rest, before another kernel takes the machine: mounted,
//! and on the disk as if it were unmounted. The next kernel finds there all
//! that was written, and this one can go on if nothing comes of the change.
//!
//! It is what `FIFREEZE` does, for all of them. A loop disk writes to a file
//! of another filesystem, which has to take those changes until the ones on
//! the loop disk are at rest. So the upper ones come first.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{mem, sync::atomic::Ordering, time::Duration};

use abi::Errno;
use handover::parts::{DiskFilesystem, UnnamedFile};

use super::{mounted, report, resume, Shared, DIRTY, ROOT_INO};
use crate::{
    block::loop_device,
    kexec::memory::{bytes_of, list_of, push},
    log,
    mm::PAGE_SIZE,
    sched::{self, WaitQueue},
    sync::SpinLock,
    time,
};

/// How often [`write_ahead`] goes over all files, and what may be left for it
/// to stop earlier.
const PASSES: usize = 3;
const LITTLE: usize = (32 << 20) / PAGE_SIZE;

/// How long the disks may take for [`begin`], for which programs stand still.
/// A disk that does not answer has 30 s and more until its driver gives up, or
/// no end at all.
const LIMIT: Duration = match cfg!(feature = "ktest") {
    true => Duration::from_secs(3),
    false => Duration::from_secs(10),
};

/// Writes out all that programs changed, while they go on, so that little is
/// left for [`begin`], for which they stand still.
pub fn write_ahead() -> Result<(), Errno> {
    let all = upper_first()?;
    may_wait_for_disks(&all)?;
    let start = time::now();
    for _ in 0..PASSES {
        for shared in &all {
            shared.sync().map_err(|err| refused_with(shared, err))?;
        }
        if DIRTY.load(Ordering::Relaxed) <= LITTLE {
            break;
        }
    }
    let ms = time::now().saturating_duration_since(start).as_millis();
    log!(Info, "Epitaph wrote its files ahead in {ms} ms");
    Ok(())
}

/// The filesystems at rest. Dropped, it lets them go on.
#[derive(Default)]
pub struct Rest {
    /// In the order in which they came to rest, without those that a program
    /// froze.
    frozen: Vec<Arc<Shared>>,
    /// All of them, in that order.
    parts: Vec<DiskFilesystem>,
}

impl Rest {
    /// What the next kernel needs to go on with them, for its record.
    pub fn take_parts(&mut self) -> Vec<DiskFilesystem> {
        mem::take(&mut self.parts)
    }
}

impl Drop for Rest {
    fn drop(&mut self) {
        while let Some(shared) = self.frozen.pop() {
            // It fails only for one that is not frozen.
            let _ = shared.thaw();
        }
    }
}

/// Brings every filesystem to rest and looks at the disks whether they are. No
/// program runs. If it fails, or a disk does not answer in time, all go on,
/// and the log says which one did not come to rest and why.
pub fn begin() -> Result<Rest, Errno> {
    let all = upper_first()?;
    may_wait_for_disks(&all)?;
    let start = time::now();
    let trial = Arc::new(Trial {
        state: SpinLock::new(State {
            rest: Some(Rest::default()),
            at: None,
            result: None,
        }),
        over: WaitQueue::new(),
    });
    let of_thread = trial.clone();
    let thread = sched::spawn("files-at-rest", move || {
        let result = of_thread.bring_to_rest(&all);
        of_thread.state.lock().result = Some(result);
        of_thread.over.wake_all();
    });
    thread.map_err(|_| Errno::ENOMEM)?;
    let deadline = Some(start + LIMIT);
    let is_over = || trial.state.lock().result;
    let result = trial.over.wait_until_deadline(deadline, is_over);
    let (rest, at) = {
        let mut state = trial.state.lock();
        (state.rest.take().unwrap_or_default(), state.at.take())
    };
    match (result, at) {
        (Some(result), _) => result?,
        (None, Some(shared)) => {
            let why = format!("does not come to rest in {} s", LIMIT.as_secs());
            return Err(refused(&shared, &why, Errno::EIO));
        }
        (None, None) => return Err(Errno::EIO),
    }
    let ms = time::now().saturating_duration_since(start).as_millis();
    log!(Info, "Epitaph has its files at rest after {ms} ms");
    Ok(rest)
}

/// One attempt of [`begin`], by a thread that may wait for a disk for as long
/// as that takes, while who asked for it does not.
struct Trial {
    state: SpinLock<State>,
    over: WaitQueue,
}

struct State {
    /// Those at rest. `None` once nobody waits for the thread.
    rest: Option<Rest>,
    /// The one on its way there.
    at: Option<Arc<Shared>>,
    result: Option<Result<(), Errno>>,
}

impl Trial {
    fn bring_to_rest(&self, all: &[Arc<Shared>]) -> Result<(), Errno> {
        for shared in all {
            self.state.lock().at = Some(shared.clone());
            shared.may_rest()?;
            let settled = loop_device::settle_above(&shared.device.disk, time::now() + LIMIT);
            settled.map_err(|name| {
                let why = format!("{name}, which is on it, does not come to rest");
                refused(shared, &why, Errno::EBUSY)
            })?;
            let is_frozen = match shared.freeze() {
                Ok(()) => self.is_at_rest(shared).map(|()| false)?,
                // A program did it.
                Err(Errno::EBUSY) => true,
                Err(err) => return Err(refused_with(shared, err)),
            };
            // What was lost on the way there counts as well.
            shared.may_rest()?;
            let checked = shared.fs.read().check_rest().map_err(report);
            let known =
                checked.map_err(|err| refused(shared, "is not at rest on its disk", err))?;
            let mut part = shared.part(known, is_frozen)?;
            // As the next kernel will. It could not go back.
            let read = resume::open(&shared.device, &part);
            read.map_err(|why| refused(shared, &why, Errno::EIO))?;
            if let Some(rest) = &mut self.state.lock().rest {
                part.number = rest.parts.len() as u32 + 1;
                push(&mut rest.parts, part)?;
            }
        }
        Ok(())
    }

    /// Takes note of `shared`, or lets it go on if that is too late.
    fn is_at_rest(&self, shared: &Arc<Shared>) -> Result<(), Errno> {
        if let Some(rest) = &mut self.state.lock().rest {
            rest.frozen.push(shared.clone());
            return Ok(());
        }
        shared.thaw()?;
        Err(Errno::EIO)
    }
}

/// What keeps the filesystems from coming to rest, one line for each.
pub fn in_the_way() -> Vec<String> {
    let all = in_use();
    let lines = all.iter().filter_map(|shared| {
        let why = shared.why_no_rest()?;
        Some(format!("{}: {why}", shared.device.name))
    });
    lines.collect()
}

fn refused(shared: &Shared, why: &str, err: Errno) -> Errno {
    log!(
        Error,
        "Epitaph cannot leave its files: {}: {why}",
        shared.device.name
    );
    err
}

/// Writing `shared` out failed with `err`, which may have a better reason.
fn refused_with(shared: &Shared, err: Errno) -> Errno {
    let why = shared.why_no_rest();
    let why = why.unwrap_or_else(|| format!("cannot be written: {err:?}"));
    refused(shared, &why, err)
}

/// The filesystems that have their disks.
fn in_use() -> Vec<Arc<Shared>> {
    let mut all = mounted();
    all.retain(|shared| !shared.mounts.is_gone());
    all
}

/// Every filesystem, before each that it lies on through a loop disk or a
/// mapped one.
fn upper_first() -> Result<Vec<Arc<Shared>>, Errno> {
    let mut left = in_use();
    let mut sorted = Vec::with_capacity(left.len());
    while !left.is_empty() {
        let mut next = None;
        for (index, shared) in left.iter().enumerate() {
            if !has_one_above(shared, &left)? {
                next = Some(index);
                break;
            }
        }
        // No disk is on itself, so there always is one.
        let index = next.ok_or(Errno::EIO)?;
        sorted.push(left.swap_remove(index));
    }
    Ok(sorted)
}

fn has_one_above(shared: &Shared, among: &[Arc<Shared>]) -> Result<bool, Errno> {
    for upper in among {
        if upper.device.disk.is_on(&shared.device.disk)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuses a filesystem on another one that a program froze: what it writes
/// would wait for a thaw that no program is there to make.
fn may_wait_for_disks(all: &[Arc<Shared>]) -> Result<(), Errno> {
    for lower in all.iter().filter(|shared| shared.freezing.is_frozen()) {
        for upper in all {
            let writes = !upper.freezing.is_frozen() && !upper.read_only.load(Ordering::Relaxed);
            if writes && upper.device.disk.is_on(&lower.device.disk)? {
                let why = format!("is on {}, which is frozen", lower.device.name);
                return Err(refused(upper, &why, Errno::EBUSY));
            }
        }
    }
    Ok(())
}

impl Shared {
    /// What the next kernel needs to go on with this filesystem, whose disk is
    /// known by `known`. A program froze it if it `is_frozen`.
    fn part(&self, known: ext4::Rest, is_frozen: bool) -> Result<DiskFilesystem, Errno> {
        let orphans = self.fs.read().orphans();
        let mut unnamed = list_of(orphans.len())?;
        {
            let nodes = self.nodes.lock();
            for ino in orphans {
                let node = nodes.get(&ino).ok_or(Errno::EIO)?;
                unnamed.push(UnnamedFile {
                    inode: ino,
                    generation: node.raw.lock().generation,
                    is_linkable: node.linkable.load(Ordering::Relaxed),
                });
            }
        }
        unnamed.sort_unstable_by_key(|file| file.inode);
        Ok(DiskFilesystem {
            number: 0,
            disk: bytes_of(self.device.name.as_bytes())?,
            device: self.device.dev.encode(),
            len: self.device.bytes(),
            superblock: known.superblock,
            sequence: known.sequence,
            is_read_only: self.read_only.load(Ordering::Relaxed),
            is_frozen,
            synchrony: self.synchrony.get(),
            source: bytes_of(&self.source)?,
            options: bytes_of(self.all_options().as_bytes())?,
            unnamed,
        })
    }

    fn may_rest(&self) -> Result<(), Errno> {
        let why = self.why_no_rest();
        why.map_or(Ok(()), |why| Err(refused(self, &why, Errno::EBUSY)))
    }

    /// What keeps the filesystem from coming to rest with all that programs
    /// gave it.
    fn why_no_rest(&self) -> Option<String> {
        if self.is_down() {
            return Some("is shut down until its next mount".to_string());
        }
        if self.noload {
            return Some("is mounted with noload".to_string());
        }
        let takes_changes = self.fs.takes_changes() || self.read_only.load(Ordering::Relaxed);
        if !takes_changes {
            return Some("failed, and takes no changes".to_string());
        }
        let lossy = {
            let nodes = self.nodes.lock();
            let mut lossy = nodes.values().filter(|node| node.lost.is_untold());
            lossy.next().map(|node| node.ino)
        };
        let name = self.name_of(lossy?);
        Some(format!("{name} lost data, which no fsync has told of yet"))
    }

    /// A name of the file `ino` from the root of the filesystem, as far as
    /// the names in memory go.
    fn name_of(&self, ino: u32) -> String {
        /// Longer paths have their end only.
        const MOST: usize = 64;
        let directories: Vec<_> = {
            let nodes = self.nodes.lock();
            let directories = nodes.values().filter(|node| node.directory);
            directories.cloned().collect()
        };
        let above = |below: u32| {
            directories.iter().find_map(|node| {
                let names = node.names.lock();
                let mut named = names.iter().filter(|(_, ino)| **ino == Some(below));
                named.next().map(|(name, _)| (node.ino, name.clone()))
            })
        };
        let mut parts = Vec::new();
        let mut at = ino;
        while at != ROOT_INO && parts.len() < MOST {
            let Some((directory, name)) = above(at) else {
                break;
            };
            parts.push(String::from_utf8_lossy(&name).escape_debug().to_string());
            at = directory;
        }
        parts.reverse();
        match parts.is_empty() {
            true => format!("the file with inode {ino}"),
            false => parts.join("/"),
        }
    }
}
