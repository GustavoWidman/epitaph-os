//! Damage that is found while the filesystem is in use: the log tells of it in
//! the words of Linux, and the superblock does, for `e2fsck`. Then the
//! filesystem goes on, takes no changes any more, or the machine panics, as
//! `errors=` or else the superblock says.
//!
//! Whoever finds it may be a reclaim, or hold any lock of the filesystem. So
//! that only leaves word, and the flusher does the rest.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt::{self, Display},
    mem,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    time::Duration,
};

use abi::Errno;
use ext4::{AllTold, Error, Fault, Faults, Filesystem, OnError, Told};
use klog::RateLimit;

use super::{mounted, now, report, Node, Shared, Source, Without};
use crate::{
    log,
    sched::{self, TaskId, WaitQueue},
    sync::SpinLock,
    sysfs::file::File,
    time,
};

/// How long a panic waits for the superblock to be on the disk: what a disk
/// has for a command before its driver gives it up.
const PANIC_WAITS: Duration = match cfg!(feature = "ktest") {
    true => Duration::from_millis(500),
    false => Duration::from_secs(35),
};

/// How many faults a filesystem tells the log of in [`PERIOD`] ns, as on Linux.
const MOST_TOLD: u32 = 10;
const PERIOD: u64 = 5_000_000_000;

/// How many times a filesystem would have had the machine panic.
#[cfg(feature = "ktest")]
pub(crate) static PANICS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The block that a thread found damaged last, for the report of the call that
/// fails with it.
pub(super) struct Blamed(SpinLock<Option<(TaskId, u64, Error)>>);

impl Default for Blamed {
    fn default() -> Self {
        Self(SpinLock::new(None))
    }
}

impl Blamed {
    pub(super) fn set(&self, block: u64, err: Error) {
        *self.0.lock() = Some((sched::current().id(), block, err));
    }

    /// The block for `err`, or 0 if that did not come from one.
    fn take(&self, err: Error) -> u64 {
        let me = sched::current().id();
        let mut last = self.0.lock();
        let own = last.take_if(|(thread, _, was)| *thread == me && *was == err);
        own.map_or(0, |(_, block, _)| block)
    }
}

/// The damage that was found and what is to come of it.
pub(super) struct Found {
    /// The superblock does not tell of `faults` yet. A read-only mount keeps
    /// them until it may write.
    any: AtomicBool,
    faults: SpinLock<Faults>,
    said: SpinLock<RateLimit>,
    pub(super) blamed: Arc<Blamed>,
    on_error: AtomicU8,
    /// What the superblock has for a mount that does not say.
    default: OnError,
    /// The filesystem takes no changes any more.
    has_ended: AtomicBool,
    /// The flusher has yet to end them on the disk.
    is_due: AtomicBool,
    /// It did so, as far as the disk let it.
    is_told: AtomicBool,
    /// The flusher waits here, and a panic.
    flusher: Arc<WaitQueue>,
    /// A thread waits to panic.
    has_watch: AtomicBool,
    /// The filesystem is unmounted, so nobody finds any more.
    is_over: AtomicBool,
}

impl Found {
    pub(super) fn new(blamed: Arc<Blamed>, default: OnError, flusher: Arc<WaitQueue>) -> Self {
        Self {
            any: AtomicBool::new(false),
            faults: SpinLock::new(Faults::new()),
            said: SpinLock::new(RateLimit::new()),
            blamed,
            on_error: AtomicU8::new(default as u8),
            default,
            has_ended: AtomicBool::new(false),
            is_due: AtomicBool::new(false),
            is_told: AtomicBool::new(false),
            flusher,
            has_watch: AtomicBool::new(false),
            is_over: AtomicBool::new(false),
        }
    }

    fn is_over(&self) -> bool {
        self.is_over.load(Ordering::Acquire)
    }

    /// Lets the thread go that waits to panic.
    pub(super) fn end(&self) {
        self.is_over.store(true, Ordering::Release);
        self.flusher.wake_all();
    }

    pub(super) fn on_error(&self) -> OnError {
        let now = self.on_error.load(Ordering::Relaxed);
        let all = [OnError::Continue, OnError::RemountRo, OnError::Panic];
        let is_now = |one: &OnError| *one as u8 == now;
        all.into_iter().find(is_now).unwrap_or(OnError::RemountRo)
    }

    pub(super) fn set_on_error(&self, on_error: OnError) {
        self.on_error.store(on_error as u8, Ordering::Relaxed);
    }

    /// What `errors=` says, if that is not what the superblock does.
    pub(super) fn option(&self) -> Option<&'static str> {
        let on_error = self.on_error();
        (on_error != self.default).then_some(match on_error {
            OnError::Continue => ",errors=continue",
            OnError::RemountRo => ",errors=remount-ro",
            OnError::Panic => ",errors=panic",
        })
    }

    /// The filesystem takes no changes any more for damage that was found.
    pub(super) fn has_ended(&self) -> bool {
        self.has_ended.load(Ordering::Acquire)
    }

    /// Whether damage was found that the superblock does not tell of yet.
    pub(super) fn has_untold(&self) -> bool {
        self.any.load(Ordering::Acquire)
    }

    pub(super) fn is_due(&self) -> bool {
        self.is_due.load(Ordering::Acquire)
    }

    fn add(&self, fault: Fault) {
        self.faults.lock().add(fault);
        self.any.store(true, Ordering::Release);
        self.act(fault.is_of_journal);
    }

    /// Ends the changes if damage is to, or if it `is_of_journal`, without
    /// which none can go on.
    pub(super) fn act(&self, is_of_journal: bool) {
        if self.on_error() == OnError::Continue && !is_of_journal {
            return;
        }
        if !self.has_ended.swap(true, Ordering::AcqRel) {
            self.is_due.store(true, Ordering::Release);
            self.flusher.wake_all();
        }
    }

    /// Whether the log is to have another line about damage now.
    fn may_say(&self) -> bool {
        let now = time::now().as_nanos();
        self.said.lock().admits(now, PERIOD, MOST_TOLD)
    }
}

/// Where a fault is, as Linux writes it.
struct At {
    ino: u32,
    block: u64,
}

impl Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ino != 0 {
            write!(f, "inode #{}: ", self.ino)?;
        }
        if self.block != 0 {
            write!(f, "block {}: ", self.block)?;
        }
        let comm = sched::current().comm();
        let len = comm.iter().position(|&byte| byte == 0);
        let comm = &comm[..len.unwrap_or(comm.len())];
        write!(f, "comm {}: ", comm.escape_ascii())
    }
}

impl Shared {
    /// [`report`] of an error of this filesystem.
    pub(super) fn report(&self, err: Error) -> Errno {
        self.report_of(0, err)
    }

    /// [`Shared::report`] of what was done with inode `ino`.
    pub(super) fn report_of(&self, ino: u32, err: Error) -> Errno {
        match self.keep_damage(ino, err) {
            true => super::errno(err),
            false => report(err),
        }
    }

    /// Keeps `err`, met with inode `ino`, for the superblock if it is damage,
    /// tells the log of it, and returns whether it is.
    pub(super) fn keep_damage(&self, ino: u32, err: Error) -> bool {
        let is_damage = matches!(err, Error::Corrupt(_) | Error::Checksum(_));
        if is_damage {
            self.add_damage(ino, err);
        }
        is_damage
    }

    /// [`Shared::report`] of reading inode `ino`. A disk that does not read it
    /// counts as damage, as on Linux, for `e2fsck` to write it anew.
    pub(super) fn report_inode(&self, ino: u32, err: Error) -> Errno {
        if err != Error::Io {
            return self.report_of(ino, err);
        }
        self.add_damage(ino, err);
        super::errno(err)
    }

    /// As on Linux, nothing more is told of a filesystem that takes no changes.
    fn add_damage(&self, ino: u32, err: Error) {
        let block = self.found.blamed.take(err);
        if self.takes_writes().is_err() {
            return;
        }
        if self.found.may_say() {
            log!(
                Critical,
                "EXT4-fs error (device {}): {}{err}",
                self.device.name,
                At { ino, block }
            );
        }
        self.found.add(Fault {
            ino,
            block,
            ..Fault::new(err, now())
        });
    }

    /// Reports `err`, which a commit or a checkpoint came to. Once the disk
    /// failed the journal no change can go on.
    pub(super) fn report_journal(&self, err: Error) -> Errno {
        let errno = self.report(err);
        if self.fs.takes_changes() || self.is_down() || self.found.has_ended() {
            return errno;
        }
        log!(
            Critical,
            "EXT4-fs error (device {}): {}journal has aborted: {err}",
            self.device.name,
            At { ino: 0, block: 0 }
        );
        self.found.add(Fault {
            is_of_journal: true,
            ..Fault::new(err, now())
        });
        errno
    }

    /// Tells the log of a group whose bitmap `damage` is about.
    pub(super) fn say_of_group(&self, damage: Option<(u32, Error)>) {
        if let Some((group, err)) = damage {
            log!(
                Critical,
                "EXT4-fs error (device {}): {err} in block group {group}, from which nothing \
                 more is allocated; run e2fsck on the filesystem",
                self.device.name
            );
        }
    }

    /// Fails once the filesystem takes nothing more: with `EIO` after a
    /// shutdown, and with `EROFS` after damage.
    pub(super) fn takes_writes(&self) -> Result<(), Errno> {
        self.is_up()?;
        match self.found.has_ended() {
            true => Err(Errno::EROFS),
            false => Ok(()),
        }
    }

    /// Has the next commit of `fs` tell of the damage found. What there is no
    /// memory for now is for the one after.
    pub(super) fn tell_faults(&self, fs: &mut Filesystem<Source>) {
        if !self.found.any.swap(false, Ordering::Acquire) {
            return;
        }
        let mut faults = mem::take(&mut *self.found.faults.lock());
        if fs.tell_faults(&faults).is_err() {
            let mut found = self.found.faults.lock();
            faults.join(*found);
            *found = faults;
            self.found.any.store(true, Ordering::Release);
        }
    }

    /// Ends the changes on the disk if damage that was found has yet to: once
    /// a commit on its way is over, nothing follows it but the superblock,
    /// which tells of the damage. The next mount finds the filesystem as that
    /// commit left it. A frozen disk has it after the thaw.
    pub(super) fn end_changes(&self) {
        if !self.found.is_due() {
            return;
        }
        let _still = self.freezing.hold_still();
        if self.freezing.is_frozen() {
            return;
        }
        {
            let _one = self.turn_to_commit();
            if !self.found.is_due() {
                return;
            }
            let damage = {
                let mut fs = self.fs.write();
                fs.abort();
                fs.take_damage()
            };
            self.say_of_group(damage);
            // A read-only mount leaves the disk as it is, and so does one that
            // is shut down.
            let is_read_only = self.read_only.load(Ordering::Relaxed) || self.device.read_only();
            if !is_read_only && !self.is_down() {
                self.tell_past_journal();
            }
            // Only here, so that an unmount waits for a flusher that is at it.
            self.found.is_due.store(false, Ordering::Release);
        }
        log!(
            Critical,
            "EXT4-fs ({}): Remounting filesystem read-only",
            self.device.name
        );
        self.found.is_told.store(true, Ordering::Release);
        self.found.flusher.wake_all();
        // Their pages would hold back who writes to other filesystems.
        let _ = self.write_back_all(Without::Fails);
    }

    fn tell_past_journal(&self) {
        let give_up = time::now() + PANIC_WAITS;
        self.found.any.store(false, Ordering::Relaxed);
        let faults = mem::take(&mut *self.found.faults.lock());
        let told = loop {
            let told = self.fs.read().tell_faults_in_place(&faults);
            if told != Err(Error::NoMemory) || time::now() >= give_up {
                break told;
            }
            sched::sleep(Duration::from_millis(1));
        };
        if let Err(err) = told {
            log!(
                Error,
                "EXT4-fs ({}): the superblock does not tell of the damage: {err}",
                self.device.name
            );
        }
    }

    /// Has a thread wait for damage to panic, which goes through though the
    /// flusher waits for a disk that does not answer.
    pub(super) fn watch_to_panic(self: &Arc<Self>) -> Result<(), Errno> {
        if self.found.on_error() != OnError::Panic
            || self.found.has_watch.swap(true, Ordering::AcqRel)
        {
            return Ok(());
        }
        let shared = self.clone();
        let spawned = sched::spawn("ext4-panic", move || panic_for_damage(&shared));
        spawned.map(drop).map_err(|_| {
            self.found.has_watch.store(false, Ordering::Release);
            Errno::ENOMEM
        })
    }
}

/// Panics once damage was found and the superblock tells of it, or cannot.
fn panic_for_damage(shared: &Shared) {
    let found = &shared.found;
    let is_asked = || found.has_ended() && found.on_error() == OnError::Panic;
    found
        .flusher
        .wait_until(|| (is_asked() || found.is_over()).then_some(()));
    if !is_asked() {
        return;
    }
    let deadline = time::now() + PANIC_WAITS;
    let is_told = || {
        let is_over = found.is_told.load(Ordering::Acquire) || shared.freezing.is_frozen();
        is_over.then_some(())
    };
    found.flusher.wait_until_deadline(Some(deadline), is_told);
    #[cfg(feature = "ktest")]
    PANICS.fetch_add(1, Ordering::Relaxed);
    #[cfg(not(feature = "ktest"))]
    panic!(
        "EXT4-fs (device {}): panic forced after error",
        shared.device.name
    );
}

/// A mounted filesystem, for its directory in `/sys/fs/ext4`.
pub(crate) struct Watched(Arc<Shared>);

impl Watched {
    /// The one on the device `name`.
    pub(crate) fn on(name: &str) -> Option<Self> {
        let mut all = mounted().into_iter().rev();
        all.find(|shared| shared.device.name == name && !shared.found.is_over())
            .map(Self)
    }

    pub(crate) fn names() -> Vec<String> {
        let all = mounted().into_iter();
        all.filter(|shared| !shared.found.is_over())
            .map(|shared| shared.device.name.clone())
            .collect()
    }

    fn say<T: Display>(&self, what: impl Fn(&AllTold) -> T) -> vfs::Result<String> {
        let fs = self.0.fs.read();
        let faults = *self.0.found.faults.lock();
        let told = fs.told(&faults).map_err(super::errno)?;
        Ok(format!("{}\n", what(&told)))
    }
}

fn name_of(told: &Told) -> String {
    let name = told.what.split(|&byte| byte == 0).next();
    String::from_utf8_lossy(name.unwrap_or_default()).into_owned()
}

/// What the superblock tells of damage, under the names of Linux.
pub(crate) const FILES: &[File<Watched>] = &[
    File::text("errors_count", |of| of.say(|all| all.count)),
    File::text("first_error_time", |of| of.say(|all| all.first.time)),
    File::text("first_error_ino", |of| of.say(|all| all.first.ino)),
    File::text("first_error_block", |of| of.say(|all| all.first.block)),
    File::text("first_error_func", |of| of.say(|all| name_of(&all.first))),
    File::text("first_error_line", |of| of.say(|all| all.first.line)),
    File::text("first_error_errcode", |of| of.say(|all| all.first.code)),
    File::text("last_error_time", |of| of.say(|all| all.last.time)),
    File::text("last_error_ino", |of| of.say(|all| all.last.ino)),
    File::text("last_error_block", |of| of.say(|all| all.last.block)),
    File::text("last_error_func", |of| of.say(|all| name_of(&all.last))),
    File::text("last_error_line", |of| of.say(|all| all.last.line)),
    File::text("last_error_errcode", |of| of.say(|all| all.last.code)),
];

impl Node {
    /// [`Shared::report`] of what was done with this file.
    pub(super) fn report(&self, err: Error) -> Errno {
        self.shared.report_of(self.ino, err)
    }
}
