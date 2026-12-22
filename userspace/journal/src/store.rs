//! One runtime or persistent store, owned exclusively by the writer.
mod migrate;
use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io;
use std::thread::JoinHandle;
use std::time::SystemTime;

use crate::access::Access;
use crate::config::{Config, Mode};
use crate::directory::{Closing, Directory, Target};
use crate::format::{Cursor, Error};
use crate::handoff::RotationStats;
use crate::permissions::component;
use crate::policy::{Metrics, Timer};
use crate::vacuum::{charge, filesystem, page_size, Usage};
use crate::{Mapping, Storage, WriteError, Writer};
use unit::journal::{Id, Origin};
use unit::manager::Clock;
use unit::value::SEC;

const MAX_USERS: usize = 64;
// One older fence and its successor can run together. Each keeps a
// mapping, an encoder cache and a thread stack, even on a stalled disk.
// Rotating all user journals must not create one worker per user.
const MAX_CLOSING: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    Runtime,
    Persistent,
}

#[derive(Clone)]
pub struct Settings {
    pub machine: Id,
    pub boot: Id,
    pub config: Config,
    pub access: Access,
}

struct Spare {
    target: Target,
    worker: JoinHandle<Option<Writer<Mapping>>>,
}

struct Active {
    writer: Writer<Mapping>,
    last: u64,
    allocated: u64,
}

pub struct Store {
    dir: Directory,
    location: Location,
    settings: Settings,
    metrics: Metrics,
    files: BTreeMap<Target, Active>,
    // Ordered by the durable rename. No worker survives a batch barrier.
    closing: VecDeque<Closing>,
    // At most one unnamed inode. A slow or unsupported preparation
    // never holds up the next append or sync.
    spare: Option<Spare>,
    stats: RotationStats,
    timer: Timer,
    usage: Option<(Usage, SystemTime)>,
    /// How much the files may still grow by, and when that was found out.
    room: Option<(u64, u64)>,
    acl_warning: Option<io::Error>,
    pub sealing_keys: bool,
}

/// A maintenance failure after publication must never trigger a replay.
#[derive(Debug)]
pub struct Published {
    pub target: Target,
    pub cursor: Cursor,
    pub maintenance: io::Result<()>,
}

impl Store {
    /// The root descriptor is trusted. Before flush only Runtime is opened.
    /// Auto may decline persistent storage without creating its parent.
    pub fn open(
        root: &File,
        location: Location,
        settings: Settings,
        now: u64,
    ) -> io::Result<Option<Self>> {
        let mut store = Self::open_for_flush(root, location, settings, now)?;
        if let Some(s) = &mut store {
            s.vacuum(now)?
        }
        Ok(store)
    }

    /// Defer initial vacuum until interrupted migration has reconciled
    /// both copies. No archived source or destination can expire meanwhile.
    pub fn open_for_flush(
        root: &File,
        location: Location,
        settings: Settings,
        now: u64,
    ) -> io::Result<Option<Self>> {
        let config = &settings.config;
        let persistent = location == Location::Persistent;
        if config.storage == Mode::None || (persistent && config.storage == Mode::Volatile) {
            return Ok(None);
        }
        let create = !persistent || config.storage == Mode::Persistent;
        let base = if persistent { "var" } else { "run" };
        let parent = component(root, base, create)
            .and_then(|p| component(&p, "log", create))
            .and_then(|p| component(&p, "journal", create));
        let parent = match parent {
            Err(e) if !create && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        settings.access.directory(&parent)?;
        let fd = component(&parent, &settings.machine.to_string(), true)?;
        settings.access.directory(&fd)?;
        let dir = Directory::new(fd, settings.machine)?;
        let sealing_keys = dir.path().join("fss").symlink_metadata().is_ok();
        dir.take_over(now)?;
        let used = dir.usage()?.used;
        let total = filesystem(&dir.fd)?.0;
        let page = page_size()?;
        let metrics = if persistent {
            config.system.resolve(total, used, page)
        } else {
            config.resolve_runtime(total, used, page)
        };
        let store = Self {
            dir,
            location,
            settings,
            metrics,
            files: BTreeMap::new(),
            closing: VecDeque::new(),
            spare: None,
            stats: RotationStats::default(),
            timer: Timer::default(),
            usage: None,
            room: None,
            acl_warning: None,
            sealing_keys,
        };
        Ok(Some(store))
    }

    pub fn take_acl_warning(&mut self) -> Option<io::Error> {
        self.acl_warning.take()
    }

    pub fn wait(&self, clock: Clock) -> Option<u64> {
        self.timer.wait(clock)
    }

    pub fn stats(&self) -> RotationStats {
        self.stats
    }

    fn finish_oldest(&mut self) -> io::Result<()> {
        let closing = self.closing.pop_front().unwrap();
        closing.finish(&self.dir, &mut self.stats)
    }

    fn finish_archives(&mut self) -> io::Result<()> {
        // Even if a fence or its quarantine fails, drain every worker.
        // Keep the earliest error for the publisher.
        let mut result = Ok(());
        while !self.closing.is_empty() {
            result = result.and(self.finish_oldest());
            #[cfg(feature = "crash-test")]
            if self.closing.len() == 1 && result.is_ok() {
                crate::crash_point("overlap-one");
            }
        }
        result
    }

    pub fn vacuum(&mut self, now: u64) -> io::Result<()> {
        self.finish_archives()?;
        // Reclaim speculation before considering any archived history.
        if self.spare.as_ref().is_some_and(|s| s.worker.is_finished()) {
            self.spare = None;
        }
        self.usage = None;
        let retention = self.settings.config.retention;
        let usage = self.dir.vacuum(&self.metrics, now, retention, |_| false)?;
        self.timer.vacuum = usage.next_expiry;
        self.usage = Some((usage, self.dir.fd.metadata()?.modified()?));
        self.room = None;
        Ok(())
    }

    /// How many bytes the files may still grow by. As with journald, that is
    /// looked up every 30 seconds and after files have been removed.
    pub fn room(&mut self, now: u64) -> u64 {
        const MAX_AGE: u64 = 30 * SEC;
        let known = self
            .room
            .filter(|&(_, at)| now.saturating_sub(at) < MAX_AGE);
        let (room, _) = known.unwrap_or_else(|| {
            let room = self.measure_room().unwrap_or(0);
            *self.room.insert((room, now))
        });
        room
    }

    fn measure_room(&mut self) -> io::Result<u64> {
        self.check_directory()?;
        let used = match &self.usage {
            Some((usage, _)) => usage.used,
            None => self.dir.usage()?.used,
        };
        let available = filesystem(&self.dir.fd)?.1;
        Ok(self.metrics.limit(used, available).saturating_sub(used))
    }

    // Only the writer creates and grows active files. Invalidate cached
    // usage if another process added or removed files between operations.
    fn check_directory(&mut self) -> io::Result<()> {
        if let Some((_, stamp)) = self.usage.as_ref() {
            if *stamp != self.dir.fd.metadata()?.modified()? {
                self.usage = None;
            }
        }
        Ok(())
    }

    fn maintain(&mut self, now: u64) -> io::Result<()> {
        self.check_directory()?;
        if let Some((usage, _)) = &self.usage {
            let available = filesystem(&self.dir.fd)?.1;
            let limit = self.metrics.limit(usage.used, available);
            if (self.metrics.max_files == 0 || usage.files <= self.metrics.max_files)
                && (limit == 0 || usage.used <= limit)
                && self.timer.vacuum.is_none_or(|deadline| deadline > now)
            {
                return Ok(());
            }
        }
        self.vacuum(now)
    }

    fn allocated(&mut self, target: Target, created: bool, now: u64) -> io::Result<()> {
        let active = self.files.get_mut(&target).unwrap();
        let allocated = charge(&active.writer.storage.file.metadata()?);
        if let Some((usage, stamp)) = &mut self.usage {
            usage.used = usage
                .used
                .saturating_sub(active.allocated)
                .saturating_add(allocated);
            if created {
                usage.files += 1;
                *stamp = self.dir.fd.metadata()?.modified()?;
            }
        }
        active.allocated = allocated;
        self.maintain(now)
    }

    fn rotate_one(&mut self, target: Target, now: u64) -> io::Result<()> {
        self.retire(target, now, false)
    }

    fn retire(&mut self, target: Target, now: u64, concurrent: bool) -> io::Result<()> {
        let overlap = concurrent && self.location == Location::Persistent;
        if !overlap {
            self.finish_archives()?;
        } else if self.closing.len() == MAX_CLOSING {
            self.finish_oldest()?;
        }
        self.check_directory()?;
        if let Some(file) = self.files.remove(&target) {
            // A rename preserves both the file count and allocated blocks.
            // Empty files are removed. Retention needs the new archive age.
            let usage = self.usage.take();
            if let Some(closing) = self.dir.retire(target, file.writer, now, overlap)? {
                self.closing.push_back(closing);
                #[cfg(feature = "crash-test")]
                if self.closing.len() == 2 {
                    crate::crash_point("overlap");
                }
            }
            self.stats.rotations += u64::from(file.last != 0);
            if file.last != 0 && self.settings.config.retention == 0 {
                if let Some((usage, _)) = usage {
                    self.usage = Some((usage, self.dir.fd.metadata()?.modified()?));
                }
            }
        }
        Ok(())
    }

    pub fn rotate(&mut self, now: u64) -> io::Result<()> {
        self.finish_archives()?;
        let concurrent = self.files.len() > 1;
        let mut result = Ok(());
        while let Some(&target) = self.files.keys().next() {
            result = self.retire(target, now, concurrent);
            if result.is_err() {
                break;
            }
        }
        result.and(self.finish_archives())?;
        self.timer.sync = None;
        self.maintain(now)
    }

    fn options(&self) -> crate::FileOptions {
        crate::FileOptions {
            limit: self.metrics.file_limit,
            metrics: Some(self.metrics),
            compress: self.settings.config.compress,
        }
    }

    /// Called only after the input queue has stayed empty. Try once per
    /// near-full active file. A failed attempt is collected on rotation.
    pub fn idle(&mut self, now: u64) {
        if self.location != Location::Persistent || self.spare.is_some() {
            return;
        }
        let Some((usage, _)) = &self.usage else {
            return;
        };
        let used = usage.used;
        let age = self.settings.config.max_file_age;
        let Some((&target, _)) = self
            .files
            .iter()
            .find(|(_, f)| f.writer.near_rotation(now, age, self.metrics.file_limit))
        else {
            return;
        };
        let Ok(dir) = self.dir.fd.try_clone() else {
            return;
        };
        let options = self.options();
        let settings = self.settings.clone();
        let worker = std::thread::Builder::new().spawn(move || {
            options
                .spare(&dir, settings.machine, settings.boot, used, |file| {
                    settings.access.prepare(file, target)
                })
                .ok()
        });
        if let Ok(worker) = worker {
            self.spare = Some(Spare { target, worker });
        }
    }

    fn replacement(&mut self, target: Target) -> io::Result<Option<Writer<Mapping>>> {
        let Some(spare) = &self.spare else {
            return Ok(None);
        };
        // Even if rotation overtakes the worker, its unnamed file is
        // still suitable for a future rotation of this same target.
        if spare.target != target || !spare.worker.is_finished() {
            return Ok(None);
        }
        match self.spare.take().unwrap().worker.join() {
            Ok(Some(writer)) => writer.link(&self.dir.fd, target),
            _ => Ok(None),
        }
    }

    fn open_file(
        &mut self,
        target: Target,
        now: u64,
        replacing: bool,
    ) -> Result<Target, WriteError> {
        if self.files.contains_key(&target) {
            return Ok(target);
        }
        if target != Target::System && self.files.len() >= MAX_USERS {
            let users = self.files.iter().filter(|(k, _)| **k != Target::System);
            if users.clone().count() >= MAX_USERS {
                let oldest = *users.min_by_key(|(_, v)| v.last).unwrap().0;
                self.rotate_one(oldest, now)?;
            }
        }
        self.check_directory()?;
        let spare = self.replacement(target)?;
        // Only automatic persistent rollovers expect a prepared inode.
        // Opening a new store or a new user's journal is not a miss.
        if spare.is_some() {
            self.stats.spare_hits += 1;
        } else if replacing && self.location == Location::Persistent {
            self.stats.spare_misses += 1;
        }
        let mut writer = if let Some(writer) = spare {
            writer
        } else {
            let mut access_error = None;
            let result = Writer::install(
                &self.dir.fd,
                &target.name(),
                self.settings.machine,
                self.settings.boot,
                self.options(),
                true,
                |file| {
                    self.settings.access.prepare(file, target).inspect_err(|e| {
                        access_error = Some(io::Error::new(e.kind(), e.to_string()))
                    })
                },
            );
            if let (Target::User(_), Some(error)) = (target, access_error) {
                self.acl_warning = Some(error);
                return self.open_file(Target::System, now, false);
            }
            result?
        };
        // At most 2 MiB of charged hot fields across a full store.
        writer.set_cache_budget(if target == Target::System {
            1 << 20
        } else {
            (1 << 20) / MAX_USERS
        });
        self.files.insert(
            target,
            Active {
                writer,
                last: 0,
                allocated: 0,
            },
        );
        self.allocated(target, true, now)?;
        Ok(target)
    }

    fn isolate(&mut self, target: Target, now: u64) -> io::Result<()> {
        let Some(active) = self.files.remove(&target) else {
            return Ok(());
        };
        self.usage = None;
        let meta = active.writer.storage.file.metadata()?;
        self.dir.quarantine(target, &target.name(), &meta, now)
    }

    /// Only failures before publication are retryable. Reserve errors and
    /// clock regression get one rotation and vacuum, never an unbounded loop.
    pub fn append<'a>(
        &mut self,
        sequence: u64,
        clock: Clock,
        priority: u8,
        origin: Origin,
        fields: impl IntoIterator<Item = &'a [u8]> + Clone,
    ) -> Result<Published, WriteError> {
        let mut done = self.append_in_batch(sequence, clock, priority, origin, fields)?;
        done.maintenance = done
            .maintenance
            .and(self.finish_archives())
            .and_then(|()| self.poll(clock));
        Ok(done)
    }

    /// Publish a member of a bounded batch. The caller must service the
    /// sync deadline at the batch boundary, before acknowledging urgency.
    /// Finish every batch with post_change or sync to collect archive errors.
    pub fn append_in_batch<'a>(
        &mut self,
        sequence: u64,
        clock: Clock,
        priority: u8,
        origin: Origin,
        fields: impl IntoIterator<Item = &'a [u8]> + Clone,
    ) -> Result<Published, WriteError> {
        let mut target = if self.location == Location::Persistent && self.settings.config.split_uid
        {
            self.settings
                .access
                .user(origin)
                .map_or(Target::System, Target::User)
        } else {
            Target::System
        };
        let now = clock.realtime;
        if target != Target::System && self.settings.access.group.is_none() {
            self.acl_warning = Some(io::Error::other("systemd-journal group missing"));
            target = Target::System;
        }
        let mut replacing = self.files.get(&target).is_some_and(|f| {
            f.writer
                .needs_rotation(now, self.settings.config.max_file_age)
        });
        if replacing {
            self.retire(target, now, true)?;
        }
        let mut retried = false;
        loop {
            let result = self.open_file(target, now, replacing).and_then(|chosen| {
                target = chosen;
                let active = self.files.get_mut(&target).unwrap();
                let size = active.writer.storage.bytes().len();
                let cursor = active.writer.append(sequence, clock, fields.clone())?;
                active.last = sequence;
                Ok((cursor, size != active.writer.storage.bytes().len()))
            });
            match result {
                Ok((cursor, grew)) => {
                    if self.location == Location::Persistent {
                        self.timer.dirty(
                            clock.monotonic,
                            priority,
                            self.settings.config.sync_interval,
                        );
                    }
                    let maintenance = if grew {
                        self.allocated(target, false, now)
                    } else {
                        Ok(())
                    };
                    return Ok(Published {
                        target,
                        cursor,
                        maintenance,
                    });
                }
                Err(error) => {
                    let rollover =
                        matches!(error, WriteError::Format(Error::Full | Error::Regressed));
                    let space = matches!(&error,WriteError::Io(e) if matches!(e.raw_os_error(),Some(libc::ENOSPC|libc::EDQUOT)));
                    if !retried
                        && (space
                            || (rollover && self.files.get(&target).is_some_and(|f| f.last != 0)))
                    {
                        retried = true;
                        replacing = !space;
                        self.retire(target, now, replacing)?;
                        if space {
                            self.vacuum(now)?;
                        }
                        continue;
                    }
                    if matches!(error, WriteError::Io(_)) && !space {
                        self.isolate(target, now)?
                    }
                    return Err(error);
                }
            }
        }
    }

    fn apply(
        &mut self,
        now: u64,
        action: fn(&mut Writer<Mapping>) -> io::Result<()>,
    ) -> io::Result<()> {
        // Publication and sync both complete a batch. A failed old file
        // fence must reach the caller even if its replacement is healthy.
        self.finish_archives()?;
        for (&target, active) in &mut self.files {
            if let Err(error) = action(&mut active.writer) {
                self.isolate(target, now)?;
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn post_change(&mut self, now: u64) -> io::Result<()> {
        self.apply(now, Writer::post_change)
    }

    pub fn sync(&mut self, now: u64) -> io::Result<()> {
        self.apply(now, Writer::offline)?;
        self.timer.sync = None;
        Ok(())
    }

    pub fn poll(&mut self, clock: Clock) -> io::Result<()> {
        if self.timer.sync.is_some_and(|d| d <= clock.monotonic) {
            self.sync(clock.realtime)?
        }
        if self.timer.vacuum.is_some_and(|d| d <= clock.realtime) {
            self.vacuum(clock.realtime)?
        }
        Ok(())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // An unrelated append error can discard this store before the
        // batch ends. Never let a closer outlive the store on fallback.
        let _ = self.finish_archives();
        // Relinquishing /var must release the worker's descriptors too.
        if let Some(spare) = self.spare.take() {
            let _ = spare.worker.join();
        }
    }
}
