//! Every filesystem at rest, before another kernel takes the machine: mounted,
//! and on the disk as if it were unmounted. The next kernel finds there all
//! that was written, and this one can go on if nothing comes of the change.
//!
//! It is what `FIFREEZE` does, for all of them. A loop disk writes to a file
//! of another filesystem, which has to take those changes until the ones on
//! the loop disk are at rest. So the upper ones come first. Those that do not
//! lie on each other come to rest at the same time, as each takes a few flushes
//! of its disk.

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
    block::{self, known, loop_device},
    kexec::memory::{bytes_of, list_of},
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

/// How long the disks may take for [`begin`], for which programs stand still,
/// and one request of [`write_ahead`]. A disk that does not answer has 30 s and
/// more until its driver gives up, or no end at all.
const LIMIT: Duration = match cfg!(feature = "ktest") {
    true => Duration::from_secs(3),
    false => Duration::from_secs(10),
};

/// Writes out all that programs changed, while they go on, so that little is
/// left for [`begin`], for which they stand still. Takes as long as the disks
/// need for it, but fails if one of them stops to answer.
pub fn write_ahead() -> Result<(), Errno> {
    let all = upper_first()?.concat();
    may_wait_for_disks(&all)?;
    let start = time::now();
    let ahead = Arc::new(Ahead {
        result: SpinLock::new(None),
        over: WaitQueue::new(),
    });
    let of_thread = (ahead.clone(), all.clone());
    let thread = sched::spawn("files-ahead", move || {
        let (ahead, all) = of_thread;
        let result = write_out(&all);
        *ahead.result.lock() = Some(result);
        ahead.over.wake_all();
    });
    thread.map_err(|_| Errno::ENOMEM)?;
    loop {
        let before: Vec<u64> = all.iter().map(done_by).collect();
        let deadline = Some(time::now() + LIMIT);
        let is_over = || *ahead.result.lock();
        if let Some(result) = ahead.over.wait_until_deadline(deadline, is_over) {
            result?;
            break;
        }
        let mut disks = all.iter().zip(before);
        let is_silent = |(shared, before): &(&Arc<Shared>, u64)| {
            shared.device.disk.stats.inflight() != [0, 0] && done_by(shared) == *before
        };
        if let Some((shared, _)) = disks.find(is_silent) {
            let why = format!("its disk does not answer for {} s", LIMIT.as_secs());
            return Err(refused(shared, &why, Errno::EIO));
        }
    }
    let ms = time::now().saturating_duration_since(start).as_millis();
    log!(Info, "Epitaph wrote its files ahead in {ms} ms");
    Ok(())
}

/// What the thread of [`write_ahead`] came to, which goes on alone once nobody
/// waits for it.
struct Ahead {
    result: SpinLock<Option<Result<(), Errno>>>,
    over: WaitQueue,
}

/// How many requests the disk of `shared` is done with.
fn done_by(shared: &Arc<Shared>) -> u64 {
    shared.device.disk.stats.completed()
}

fn write_out(all: &[Arc<Shared>]) -> Result<(), Errno> {
    for _ in 0..PASSES {
        for shared in all {
            shared.sync().map_err(|err| refused_with(shared, err))?;
        }
        if DIRTY.load(Ordering::Relaxed) <= LITTLE {
            break;
        }
    }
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
    let waves = upper_first()?;
    may_wait_for_disks(&waves.concat())?;
    let start = time::now();
    let count = waves.iter().map(Vec::len).sum();
    let trial = Arc::new(Trial {
        state: SpinLock::new(State {
            rest: Some(Rest {
                frozen: list_of(count)?,
                parts: list_of(count)?,
            }),
            left: Vec::new(),
            at: list_of(count)?,
            at_rest: list_of(count)?,
            asked: None,
            error: None,
            result: None,
        }),
        over: WaitQueue::new(),
    });
    let of_thread = trial.clone();
    let thread = sched::spawn("files-at-rest", move || {
        let result = of_thread.bring_to_rest(waves);
        of_thread.state.lock().result = Some(result);
        of_thread.over.wake_all();
    });
    thread.map_err(|_| Errno::ENOMEM)?;
    let deadline = Some(start + LIMIT);
    let is_over = || trial.state.lock().result;
    let result = trial.over.wait_until_deadline(deadline, is_over);
    let (rest, at, asked) = {
        let mut state = trial.state.lock();
        let rest = state.rest.take().unwrap_or_default();
        (rest, state.at.clone(), state.asked.take())
    };
    let Some(result) = result else {
        let why = format!("does not come to rest in {} s", LIMIT.as_secs());
        for shared in &at {
            refused(shared, &why, Errno::EIO);
        }
        if let Some((shared, disk)) = asked {
            let why = format!("{disk} does not answer, and may have the same on it");
            refused(&shared, &why, Errno::EIO);
        }
        return Err(Errno::EIO);
    };
    result?;
    let ms = time::now().saturating_duration_since(start).as_millis();
    log!(Info, "Epitaph has its files at rest after {ms} ms");
    Ok(rest)
}

/// How many threads bring filesystems to rest at the same time. Most of the
/// time they wait for the flushes of their disks.
const THREADS: usize = 16;

/// One attempt of [`begin`], by threads that may wait for a disk for as long
/// as that takes, while who asked for it does not.
struct Trial {
    state: SpinLock<State>,
    over: WaitQueue,
}

struct State {
    /// Those at rest. `None` once nobody waits for the threads.
    rest: Option<Rest>,
    /// Those that no thread has begun with, of the ones that may come to rest
    /// at the same time.
    left: Vec<Arc<Shared>>,
    /// The ones on their way there.
    at: Vec<Arc<Shared>>,
    /// The ones that are there, and what each disk is known by.
    at_rest: Vec<(Arc<Shared>, ext4::Rest)>,
    /// One of those, and the disk that is read for whether it has the same on
    /// it.
    asked: Option<(Arc<Shared>, String)>,
    /// The first failure, after which no thread begins with another one.
    error: Option<Errno>,
    result: Option<Result<(), Errno>>,
}

impl Trial {
    /// Brings one of `waves` to rest after the other.
    fn bring_to_rest(self: &Arc<Self>, waves: Vec<Vec<Arc<Shared>>>) -> Result<(), Errno> {
        for wave in waves {
            let helpers = wave.len().min(THREADS) - 1;
            self.state.lock().left = wave;
            for _ in 0..helpers {
                let trial = self.clone();
                // This thread does the work of those that memory lacks for.
                if sched::spawn("files-at-rest", move || trial.work()).is_err() {
                    break;
                }
            }
            self.work();
            let is_over = || self.state.lock().at.is_empty().then_some(());
            self.over.wait_until(is_over);
            self.state.lock().error.map_or(Ok(()), Err)?;
        }
        // Another one may have come to rest just like it.
        let all = mem::take(&mut self.state.lock().at_rest);
        for (shared, known) in &all {
            let asks = |disk: &str| {
                let asked = Some((shared.clone(), disk.into()));
                self.state.lock().asked = asked;
            };
            let device = &shared.device;
            let sure = known::is_unmistakable(device, device.bytes(), *known, asks);
            sure.map_err(|why| refused(shared, &why, Errno::EBUSY))?;
        }
        Ok(())
    }

    /// Brings to rest what is left, until something fails.
    fn work(&self) {
        while let Some(shared) = self.next() {
            let done = self.bring_one_to_rest(&shared);
            {
                let mut state = self.state.lock();
                state.at.retain(|at| !Arc::ptr_eq(at, &shared));
                if let Err(err) = done {
                    state.error.get_or_insert(err);
                }
            }
            self.over.wake_all();
        }
    }

    fn next(&self) -> Option<Arc<Shared>> {
        let mut state = self.state.lock();
        if state.error.is_some() || state.rest.is_none() {
            return None;
        }
        let shared = state.left.pop()?;
        state.at.push(shared.clone());
        Some(shared)
    }

    fn bring_one_to_rest(&self, shared: &Arc<Shared>) -> Result<(), Errno> {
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
        let known = checked.map_err(|err| refused(shared, "is not at rest on its disk", err))?;
        let mut part = shared.part(known, is_frozen)?;
        // As the next kernel will. It could not go back.
        let read = resume::open(&shared.device, &part);
        let read = read.and_then(|_| known::is_in_table(&shared.device, part.len));
        read.map_err(|why| refused(shared, &why, Errno::EIO))?;
        let state = &mut *self.state.lock();
        if let Some(rest) = &mut state.rest {
            state.at_rest.push((shared.clone(), known));
            part.number = rest.parts.len() as u32 + 1;
            rest.parts.push(part);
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

/// Every filesystem, each after all that lie on it through a loop disk or a
/// mapped one. Those that come together do not lie on each other.
fn upper_first() -> Result<Vec<Vec<Arc<Shared>>>, Errno> {
    let mut left = in_use();
    let mut waves = Vec::new();
    while !left.is_empty() {
        let (mut wave, mut below) = (Vec::new(), Vec::new());
        for shared in &left {
            match has_one_above(shared, &left)? {
                true => below.push(shared.clone()),
                false => wave.push(shared.clone()),
            }
        }
        if wave.is_empty() {
            // No disk is on itself, so there always is one.
            return Err(Errno::EIO);
        }
        // Threads take them from the end.
        wave.reverse();
        waves.push(wave);
        left = below;
    }
    Ok(waves)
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
        let partition = self.device.partition.as_ref().map_or(0, |at| at.number);
        let whole = match partition {
            0 => self.device.clone(),
            _ => block::whole_of(&self.device).ok_or(Errno::ENXIO)?,
        };
        Ok(DiskFilesystem {
            number: 0,
            disk: bytes_of(self.device.disk.name.as_bytes())?,
            disk_device: whole.dev.encode(),
            is_disk_protected: whole.is_protected(),
            partition,
            device: self.device.dev.encode(),
            is_protected: partition != 0 && self.device.is_protected(),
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
