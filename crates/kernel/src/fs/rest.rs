//! Every filesystem at rest, before another kernel takes the machine: mounted,
//! and on the disk as if it were unmounted. The next kernel finds there all
//! that was written, and this one can go on if nothing comes of the change.
//!
//! It is what `FIFREEZE` does, for all of them. A loop disk writes to a file
//! of another filesystem, which has to take those changes until the ones on
//! the loop disk are at rest. So the upper ones come first. Those that do not
//! lie on each other come to rest at the same time, as each takes a few flushes
//! of its disk.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{mem, time::Duration};

use abi::Errno;
use handover::{
    parts::{CairnVolume, DiskFilesystem, LowerDisk},
    Record,
};

use super::{cairn, ext4, resume::Mark, vfat};
use crate::{
    block::{
        self, known, loop_device,
        lower::{self, Looked},
        mapper, stack, BlockDevice,
    },
    kexec::{
        memory::{bytes_of, list_of},
        programs,
    },
    log,
    mm::swap,
    process::leave::ahead::look_up_names,
    sched::{self, WaitQueue},
    sync::SpinLock,
    time,
};

/// A filesystem that has a disk.
pub(super) trait CanRest: Send + Sync {
    fn device(&self) -> &Arc<BlockDevice>;

    fn is_read_only(&self) -> bool;

    /// Whether a program froze it, so that nothing is written before that one
    /// thaws it.
    fn is_frozen(&self) -> bool;

    /// Writes out what programs changed, while they go on. All of it goes to
    /// where [`CanRest::freeze`] would have to bring it otherwise.
    fn write_ahead(&self) -> Result<(), Errno>;

    /// What keeps the filesystem from coming to rest with all that programs
    /// gave it.
    fn why_no_rest(&self) -> Option<String>;

    /// Puts all on the disk as if this were an unmount, and lets nothing change
    /// that. `EBUSY` if a program froze it, so that it is there already.
    fn freeze(&self) -> Result<(), Errno>;

    fn thaw(&self) -> Result<(), Errno>;

    /// What the next kernel needs to go on with it. Fails, with the reason, if
    /// its disk is not at rest, or if the next kernel would not take it. A
    /// program froze it if it `is_frozen`.
    fn leave(&self, is_frozen: bool) -> Result<Left, String>;
}

/// What a record says of one filesystem, whose number comes later.
pub(super) struct Left {
    pub part: DiskFilesystem,
    /// Of a volume of Cairn.
    pub volume: Option<CairnVolume>,
}

impl Left {
    /// What its disk is known by.
    fn mark(&self) -> Mark {
        Mark::of(&self.part, self.volume.as_slice())
    }
}

impl From<DiskFilesystem> for Left {
    fn from(part: DiskFilesystem) -> Self {
        Self { part, volume: None }
    }
}

/// What a record says of all of them.
#[derive(Default)]
pub struct Parts {
    pub filesystems: Vec<DiskFilesystem>,
    pub volumes: Vec<CairnVolume>,
}

impl Parts {
    fn with_room_for(count: usize) -> Result<Self, Errno> {
        Ok(Self {
            filesystems: list_of(count)?,
            volumes: list_of(count)?,
        })
    }

    /// Adds what one of them `left`, for which there is room.
    fn add(&mut self, left: Left) {
        let number = self.filesystems.len() as u32 + 1;
        let Left { mut part, volume } = left;
        part.number = number;
        self.filesystems.push(part);
        self.volumes.extend(volume.map(|volume| CairnVolume {
            filesystem: number,
            ..volume
        }));
    }

    pub fn leave(self, record: &mut Record) {
        record.disk_filesystems = self.filesystems;
        record.cairn_volumes = self.volumes;
    }
}

type Shared = dyn CanRest;

/// How often [`write_ahead`] goes over all files, unless a pass took no longer
/// than this. About as long takes what programs changed meanwhile, for which
/// they stand still.
const PASSES: usize = 5;
const SHORT: Duration = Duration::from_millis(20);

/// How long the disks may take for [`begin`], for which programs stand still,
/// and one request of [`write_ahead`]. A disk that does not answer has 30 s and
/// more until its driver gives up, or no end at all.
pub(crate) const LIMIT: Duration = match cfg!(feature = "ktest") {
    true => Duration::from_secs(3),
    false => Duration::from_secs(10),
};

/// Writes out all that programs changed, while they go on, so that little is
/// left for [`begin`], for which they stand still. Before that it has the disks
/// read the directories that the record of programs asks for names. Takes as
/// long as the disks need for it, but fails if one of them stops to answer.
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
        look_up_names();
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
            shared.device().disk.stats.inflight() != [0, 0] && done_by(shared) == *before
        };
        if let Some((shared, _)) = disks.find(is_silent) {
            let why = format!("its disk does not answer for {} s", LIMIT.as_secs());
            return Err(refused(&**shared, &why, Errno::EIO));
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
    shared.device().disk.stats.completed()
}

fn write_out(all: &[Arc<Shared>]) -> Result<(), Errno> {
    for _ in 0..PASSES {
        let start = time::now();
        for shared in all {
            let written = shared.write_ahead();
            written.map_err(|err| refused_with(&**shared, err))?;
        }
        if time::now().saturating_duration_since(start) <= SHORT {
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
    parts: Parts,
    /// What other disks are made of.
    lowers: Vec<LowerDisk>,
}

impl Rest {
    /// What the next kernel needs to go on with them, for its record.
    pub fn take_parts(&mut self) -> Parts {
        mem::take(&mut self.parts)
    }

    /// The disks that others are made of, for the same.
    pub fn take_lowers(&mut self) -> Vec<LowerDisk> {
        mem::take(&mut self.lowers)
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

/// [`begin_after`] for a caller that did not look at the disks.
#[cfg(feature = "ktest")]
pub fn begin() -> Result<Rest, Errno> {
    begin_after(Looked::default())
}

/// Brings every filesystem to rest and looks at the disks whether they are, and
/// whether they have the swap areas that are on. Others may be made of some,
/// which start with what was `looked` at while programs ran, or with what they
/// wrote since. No program runs. If it fails, or a disk does not answer in time,
/// all go on, and the log says which one did not come to rest and why.
pub(crate) fn begin_after(looked: Looked) -> Result<Rest, Errno> {
    let waves = upper_first()?;
    may_wait_for_disks(&waves.concat())?;
    let start = time::now();
    let count = waves.iter().map(Vec::len).sum();
    let trial = Arc::new(Trial {
        state: SpinLock::new(State {
            rest: Some(Rest {
                frozen: list_of(count)?,
                parts: Parts::with_room_for(count)?,
                lowers: Vec::new(),
            }),
            looked,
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
            refused(&**shared, &why, Errno::EIO);
        }
        match asked {
            None => {}
            Some(Asked::Disk(device, other)) => {
                refused_on(&device, &lower::why_silent(other.as_deref()), Errno::EIO);
            }
            Some(Asked::Made(name)) => {
                let limit = LIMIT.as_secs();
                programs::refused(&format_args!(
                    "disks: {name} has requests on their way for {limit} s"
                ));
                return Err(Errno::EBUSY);
            }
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

/// One attempt of [`begin_after`], by threads that may wait for a disk for as
/// long as that takes, while who asked for it does not.
struct Trial {
    state: SpinLock<State>,
    over: WaitQueue,
}

struct State {
    /// Those at rest. `None` once nobody waits for the threads.
    rest: Option<Rest>,
    looked: Looked,
    /// Those that no thread has begun with, of the ones that may come to rest
    /// at the same time.
    left: Vec<Arc<Shared>>,
    /// The ones on their way there.
    at: Vec<Arc<Shared>>,
    /// The ones that are there, and what each disk is known by.
    at_rest: Vec<(Arc<Shared>, Mark)>,
    asked: Option<Asked>,
    /// The first failure, after which no thread begins with another one.
    error: Option<Errno>,
    result: Option<Result<(), Errno>>,
}

/// What the thread waits for once the filesystems are at rest.
enum Asked {
    /// The disk of one of those, of a swap area or of other disks, which is read
    /// itself or, if there is one, the disk with this name for whether it has
    /// the same on it.
    Disk(Arc<BlockDevice>, Option<String>),
    /// The disk with this name, which is made of others, until its last request
    /// ends.
    Made(String),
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
            let device = shared.device();
            let asks = |disk: &str| self.asks(device, Some(disk));
            let sure = known::is_unmistakable(device, device.bytes(), *known, asks);
            sure.map_err(|why| refused(&**shared, &why, Errno::EBUSY))?;
        }
        // The files that are swap areas do not move any more.
        for area in swap::record::areas()? {
            let device = area.device();
            self.asks(device, None);
            let is_there = area.check_at_rest(|disk| self.asks(device, Some(disk)));
            is_there.map_err(|why| refused_on(device, &why, Errno::EBUSY))?;
        }
        // Nobody sends another one from here on, so what the disks below start
        // with stays as it is found.
        stack::settle(|name| {
            self.state.lock().asked = Some(Asked::Made(name));
        })?;
        let looked = mem::take(&mut self.state.lock().looked);
        let looked = looked.again(None, |device, other| self.asks(device, other))?;
        let lowers = looked.recorded()?;
        if let Some(rest) = &mut self.state.lock().rest {
            rest.lowers = lowers;
        }
        Ok(())
    }

    /// Notes what is read next, as in [`Asked::Disk`].
    fn asks(&self, device: &Arc<BlockDevice>, other: Option<&str>) {
        let asked = Asked::Disk(device.clone(), other.map(String::from));
        self.state.lock().asked = Some(asked);
    }

    /// Brings to rest what is left, until something fails.
    fn work(&self) {
        while let Some(shared) = self.next() {
            let done = self.bring_one_to_rest(&shared);
            {
                let mut state = self.state.lock();
                state
                    .at
                    .retain(|at| !Arc::ptr_eq(at.device(), shared.device()));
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
        may_rest(&**shared)?;
        let settled = loop_device::settle_above(&shared.device().disk, time::now() + LIMIT);
        settled.map_err(|name| {
            let why = format!("{name}, which is on it, does not come to rest");
            refused(&**shared, &why, Errno::EBUSY)
        })?;
        let is_frozen = match shared.freeze() {
            Ok(()) => self.is_at_rest(shared).map(|()| false)?,
            // A program did it.
            Err(Errno::EBUSY) => true,
            Err(err) => return Err(refused_with(&**shared, err)),
        };
        // What was lost on the way there counts as well.
        may_rest(&**shared)?;
        let left = shared.leave(is_frozen).and_then(|left| {
            known::is_in_table(shared.device(), left.part.len)?;
            Ok(left)
        });
        let left = left.map_err(|why| refused(&**shared, &why, Errno::EIO))?;
        let state = &mut *self.state.lock();
        if let Some(rest) = &mut state.rest {
            state.at_rest.push((shared.clone(), left.mark()));
            rest.parts.add(left);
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
        Some(format!("{}: {why}", shared.device().name))
    });
    lines.collect()
}

fn refused(shared: &Shared, why: &str, err: Errno) -> Errno {
    refused_on(shared.device(), why, err)
}

fn refused_on(device: &BlockDevice, why: &str, err: Errno) -> Errno {
    log!(
        Error,
        "Epitaph cannot leave its files: {}: {why}",
        device.name
    );
    err
}

/// Writing `shared` out failed with `err`, which may have a better reason.
fn refused_with(shared: &Shared, err: Errno) -> Errno {
    let why = shared.why_no_rest();
    let why = why.unwrap_or_else(|| format!("cannot be written: {err:?}"));
    refused(shared, &why, err)
}

fn may_rest(shared: &Shared) -> Result<(), Errno> {
    let why = shared.why_no_rest();
    why.map_or(Ok(()), |why| Err(refused(shared, &why, Errno::EBUSY)))
}

/// The filesystems that have their disks.
fn in_use() -> Vec<Arc<Shared>> {
    let all = ext4::rest::in_use().chain(vfat::rest::in_use());
    all.chain(cairn::rest::in_use()).collect()
}

/// Every filesystem, each after all that lie on it through a loop disk or a
/// mapped one. Those that come together do not lie on each other.
fn upper_first() -> Result<Vec<Vec<Arc<Shared>>>, Errno> {
    let mut left = in_use();
    let mut waves = Vec::new();
    while !left.is_empty() {
        let (mut wave, mut below) = (Vec::new(), Vec::new());
        for shared in &left {
            match has_one_above(&**shared, &left)? {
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
        if upper.device().disk.is_on(&shared.device().disk)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the record says of any filesystem on `device`. What it is known by,
/// and how it is mounted, is for its kind to say.
pub(super) fn part_on(device: &Arc<BlockDevice>) -> Result<DiskFilesystem, Errno> {
    let partition = device.partition.as_ref().map_or(0, |at| at.number);
    let whole = match partition {
        0 => device.clone(),
        _ => block::whole_of(device).ok_or(Errno::ENXIO)?,
    };
    Ok(DiskFilesystem {
        number: 0,
        disk: bytes_of(device.disk.name.as_bytes())?,
        disk_device: whole.dev.encode(),
        is_disk_protected: whole.is_protected(),
        partition,
        device: device.dev.encode(),
        is_protected: partition != 0 && device.is_protected(),
        len: device.bytes(),
        superblock: 0,
        sequence: 0,
        is_read_only: false,
        is_frozen: false,
        synchrony: 0,
        source: bytes_of(&[])?,
        options: bytes_of(&[])?,
        unnamed: Vec::new(),
        fat: None,
    })
}

/// Refuses a filesystem on another one that a program froze, or on a disk that
/// one suspended: what it writes would wait for a thaw or a resume that no
/// program is there to make.
fn may_wait_for_disks(all: &[Arc<Shared>]) -> Result<(), Errno> {
    for shared in all {
        if let Some(name) = mapper::record::suspended_in(&shared.device().disk) {
            let why = format!("is on {name}, which is suspended");
            return Err(refused(&**shared, &why, Errno::EBUSY));
        }
    }
    for lower in all.iter().filter(|shared| shared.is_frozen()) {
        for upper in all {
            let writes = !upper.is_frozen() && !upper.is_read_only();
            if writes && upper.device().disk.is_on(&lower.device().disk)? {
                let why = format!("is on {}, which is frozen", lower.device().name);
                return Err(refused(&**upper, &why, Errno::EBUSY));
            }
        }
    }
    Ok(())
}
