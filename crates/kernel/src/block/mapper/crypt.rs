//! `crypt`: a range of a device with AES-XTS in between.
//!
//! A read goes straight into the memory it is for and is decrypted there
//! when it is done, a small one by the interrupt handler that ends it. A
//! write is encrypted by who submits it into pages of the target's
//! [`Pool`]. Threads help with what is large ([`workers`]).

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::{pin::Pin, time::Duration};

use ::mapper::{Key, Options, Reply, SECTOR};
use abi::Errno;
use aes::{Engine, Run, Xts};
use handover::{
    parts::{CryptKey, CryptTarget, Payload, RingKey},
    Bytes,
};
use random::Secret;
use vfs::PAGE_SIZE;

use super::{
    pool::{Pages, Pool},
    record,
    table::{Memory, Part},
    workers::{self, Pieces, Place, Shared},
    Parent,
};
use crate::{
    arch,
    block::{cache, Backend, Batch, Op, Segment},
    device::poll,
    kexec::memory::{bytes_of, list_of},
    sync::{IrqSpinLock, Mutex},
};

/// What one thread encrypts at a time.
const PIECE: usize = 64 << 10;
/// The largest read that is decrypted where it ends, which takes the CPU a
/// few microseconds.
const AT_ONCE: usize = 16 << 10;
/// The smallest write that threads help with. Below that, waking them takes
/// longer than they save.
const SHARED_WRITE: usize = 256 << 10;
/// How long threads have for the piece that each is at when the key goes.
const LAST_PIECES: Duration = Duration::from_secs(1);

pub(super) struct Crypt {
    pub(super) part: Part,
    pub(super) options: Options,
    /// The number of the target's first sector.
    pub(super) first: u64,
    /// `None` once the key was wiped.
    keys: IrqSpinLock<Option<Arc<Xts>>>,
    shown: Mutex<Shown>,
    pool: Arc<Pool>,
}

/// What a table line has for the key.
pub(super) enum Shown {
    Bytes(Secret),
    Ring {
        len: usize,
        kind: String,
        name: String,
    },
}

impl Shown {
    /// What is there for a key of `len` bytes that somebody wiped.
    fn wiped(len: usize) -> Self {
        Self::Bytes(Secret::new(vec![0; len]))
    }

    fn key(&self) -> Key<'_> {
        match self {
            Shown::Bytes(bytes) => Key::Bytes(Secret::new(bytes.to_vec())),
            Shown::Ring { len, kind, name } => Key::Ring {
                len: *len,
                kind,
                name,
            },
        }
    }

    fn len(&self) -> usize {
        match self {
            Shown::Bytes(bytes) => bytes.len(),
            Shown::Ring { len, .. } => *len,
        }
    }
}

/// The key that `key` says and what is shown for it. `ENOKEY` if the
/// caller's keyrings do not have it, `EINVAL` if it has another length.
fn expand(key: Key<'_>) -> Result<(Arc<Xts>, Shown), Errno> {
    match key {
        Key::Bytes(bytes) => Ok((schedule(&bytes)?, Shown::Bytes(bytes))),
        Key::Ring { len, kind, name } => {
            let bytes = crate::syscall::keys::payload(kind, name)?;
            if bytes.len() != len {
                return Err(Errno::EINVAL);
            }
            let shown = Shown::Ring {
                len,
                kind: kind.into(),
                name: name.into(),
            };
            Ok((schedule(&bytes)?, shown))
        }
    }
}

/// Room for a key of `len` bytes, which is wiped when it goes.
fn key_of(len: usize) -> Result<Payload, Errno> {
    let mut key = Payload(list_of(len)?);
    key.0.resize(len, 0);
    Ok(key)
}

/// The round keys of `key`, for what this CPU has.
fn schedule(key: &[u8]) -> Result<Arc<Xts>, Errno> {
    let engine = match arch::has_aes() {
        true => Engine::Hardware,
        false => Engine::Software,
    };
    Xts::new(key, engine).map(Arc::new).ok_or(Errno::EINVAL)
}

impl Crypt {
    pub(super) fn new(line: &str, sectors: u64) -> Result<Crypt, Errno> {
        let line = ::mapper::Crypt::parse(line, sectors)?;
        let (keys, shown) = expand(line.key)?;
        let part = Part::open(line.device, line.start, sectors)?;
        Crypt::of(part, line.options, line.first, Some(keys), shown)
    }

    /// One that shows its key as `shown`, and has `keys` unless that was wiped.
    fn of(
        part: Part,
        options: Options,
        first: u64,
        keys: Option<Arc<Xts>>,
        shown: Shown,
    ) -> Result<Crypt, Errno> {
        workers::start()?;
        Ok(Crypt {
            part,
            options,
            first,
            keys: IrqSpinLock::new(keys),
            shown: Mutex::new(shown),
            pool: Pool::new()?,
        })
    }

    /// The one that `target` of a record says, with its sectors in `part`.
    pub(super) fn again(target: &CryptTarget, part: Part) -> Result<Crypt, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let CryptTarget {
            part: _,
            key,
            first,
            unit,
            options,
        } = target;
        let (keys, shown) = match key {
            CryptKey::Bytes(key) => {
                let mut copy = Secret::new(vec![0; key.0.len()]);
                random::copy_long_key(&mut copy, &key.0);
                (Some(schedule(&copy)?), Shown::Bytes(copy))
            }
            CryptKey::Ring(RingKey { key, kind, name }) => {
                let text = |bytes: &Bytes| String::from_utf8(bytes.0.clone());
                let shown = Shown::Ring {
                    len: key.0.len(),
                    kind: text(kind).map_err(|_| Errno::EINVAL)?,
                    name: text(name).map_err(|_| Errno::EINVAL)?,
                };
                (Some(schedule(&key.0)?), shown)
            }
            CryptKey::Wiped(len) => (None, Shown::wiped(*len as usize)),
        };
        Crypt::of(part, record::options(*unit, *options), *first, keys, shown)
    }

    /// What the next kernel makes the same target of.
    pub(super) fn leave(&self) -> Result<CryptTarget, Errno> {
        let Crypt {
            part,
            options,
            first,
            keys,
            shown,
            pool: _,
        } = self;
        let shown = shown.lock();
        let keys = keys.lock().clone();
        let key = match (&*shown, keys) {
            (shown, None) => CryptKey::Wiped(shown.len() as u32),
            (Shown::Bytes(bytes), Some(_)) => {
                let mut copy = key_of(bytes.len())?;
                random::copy_long_key(&mut copy.0, bytes);
                CryptKey::Bytes(copy)
            }
            // The keyring may have another one by that name by now, or none.
            (Shown::Ring { len: _, kind, name }, Some(keys)) => {
                let mut key = key_of(keys.key_len())?;
                keys.write_key(&mut key.0);
                CryptKey::Ring(RingKey {
                    key,
                    kind: bytes_of(kind.as_bytes())?,
                    name: bytes_of(name.as_bytes())?,
                })
            }
        };
        Ok(CryptTarget {
            part: record::leave_part(part),
            key,
            first: *first,
            unit: options.unit,
            options: record::leave_options(options),
        })
    }

    pub(super) fn has_key(&self) -> bool {
        self.keys.lock().is_some()
    }

    /// The key for one piece of work. Whoever finds none ends the request
    /// with an error.
    fn keys(&self) -> Option<Arc<Xts>> {
        self.keys.lock().clone()
    }

    /// Wipes the key while requests are under way, which end with an error if
    /// they need it from here on. Fails if a thread does not get done with it.
    pub(super) fn forget(&self) -> Result<(), &'static str> {
        *self.shown.lock() = Shown::Bytes(Secret::default());
        let Some(mut keys) = self.keys.lock().take() else {
            return Ok(());
        };
        match poll(LAST_PIECES, || Arc::get_mut(&mut keys).is_some()) {
            true => Ok(()),
            false => Err("a thread is at work with the key of a disk"),
        }
    }

    /// `key wipe` and `key set <key>`, for a suspended disk. A new key is as
    /// long as the old one.
    pub(super) fn message(&self, words: &str) -> Result<(), Errno> {
        let mut words = ::mapper::Words::new(words);
        if words.word()? != "key" {
            return Err(Errno::EINVAL);
        }
        let mut shown = self.shown.lock();
        let (keys, new) = match words.word()? {
            "wipe" => (None, Shown::wiped(shown.len())),
            "set" => {
                let (keys, new) = expand(Key::parse(words.word()?)?)?;
                if new.len() != shown.len() {
                    return Err(Errno::EINVAL);
                }
                (Some(keys), new)
            }
            _ => return Err(Errno::EINVAL),
        };
        words.end()?;
        let old = core::mem::replace(&mut *self.keys.lock(), keys);
        *shown = new;
        drop(old);
        Ok(())
    }

    /// Writes the line that makes the target.
    pub(super) fn write(&self, out: &mut Reply) {
        let dev = self.part.device().dev;
        let shown = self.shown.lock();
        // A reply cuts off what does not fit.
        let _ = ::mapper::Crypt::write(
            out,
            &shown.key(),
            self.first,
            format_args!("{}:{}", dev.major, dev.minor),
            self.part.start(),
            &self.options,
        );
    }

    /// The units in `len` bytes from the target's sector `at` on.
    fn run(&self, at: u64, len: usize) -> Run {
        let unit = self.options.unit as usize;
        let sectors = unit as u64 / SECTOR;
        let number = self.first.wrapping_add(at);
        let (number, step) = match self.options.count_units {
            true => (number / sectors, 1),
            false => (number, sectors),
        };
        Run {
            number,
            step,
            unit,
            units: len / unit,
        }
    }

    fn is_whole(&self, memory: Memory<'_>) -> bool {
        let unit = self.options.unit;
        let whole = |segment: Segment| segment.len.is_multiple_of(unit);
        memory.pieces().all(whole)
    }

    /// Reads into `memory` from the target's sector `at` on.
    pub(super) fn read(
        self: &Arc<Self>,
        at: u64,
        memory: Memory<'_>,
        parent: &Arc<Parent>,
    ) -> Option<Batch<'_>> {
        if !self.has_key() || !self.is_whole(memory) {
            parent.end(false);
            return None;
        }
        let reading = Reading {
            crypt: self.clone(),
            at,
            segments: memory.pieces().collect(),
            len: memory.len,
            pieces: Pieces::new(memory.len.div_ceil(PIECE)),
            place: Place::new(),
            parent: parent.clone(),
        };
        let then = move |ok| reading.arrived(ok);
        self.part
            .transfer(Op::Read, at, memory.pieces(), false, then)
    }

    /// Writes `memory` to the target's sector `at` and on, or as much of it as
    /// there are pages for, and returns how many sectors that is. Waits while
    /// the target has too much on its way.
    pub(super) fn write_to(
        self: &Arc<Self>,
        at: u64,
        memory: Memory<'_>,
        fua: bool,
        parent: &Arc<Parent>,
    ) -> (u64, Option<Batch<'_>>) {
        if !self.has_key() || !self.is_whole(memory) {
            parent.end(false);
            return (memory.len as u64 / SECTOR, None);
        }
        let writing = self.writing(at, memory, fua, parent);
        let len = writing.len;
        if len >= SHARED_WRITE && self.shares_writes() {
            let helpers = writing.pieces.count().min(workers::cpus()) - 1;
            workers::ask(&writing, helpers);
        }
        let batch = match writing.work() {
            true => self.encrypted(writing),
            // The helper that is the last sends it.
            false => None,
        };
        (len as u64 / SECTOR, batch)
    }

    /// As much of a write of `memory` as there are pages for. Off the stack
    /// before the encryption, which needs a lot of it.
    #[inline(never)]
    fn writing(
        self: &Arc<Self>,
        at: u64,
        memory: Memory<'_>,
        fua: bool,
        parent: &Arc<Parent>,
    ) -> Arc<Writing> {
        let pages = self.pool.take(1, memory.len.div_ceil(PAGE_SIZE));
        let len = memory.len.min(pages.len() * PAGE_SIZE);
        let source = Memory { len, ..memory };
        Arc::new(Writing {
            pages,
            crypt: self.clone(),
            at,
            source: source.pieces().collect(),
            len,
            pieces: Pieces::new(len.div_ceil(PIECE)),
            place: Place::new(),
            fua,
            parent: parent.clone(),
        })
    }

    /// The requests that write out what `writing` encrypted, if that is all of
    /// it.
    #[inline(never)]
    fn encrypted(&self, writing: Arc<Writing>) -> Option<Batch<'_>> {
        if writing.parent.has_failed() {
            writing.parent.end(false);
            return None;
        }
        let this = writing.clone();
        let pages = writing
            .pages
            .iter()
            .enumerate()
            .map(|(index, page)| Segment {
                phys: cache::page_address(page, 0),
                len: PAGE_SIZE.min(writing.len - index * PAGE_SIZE) as u32,
            });
        let then = move |ok| this.parent.end(ok);
        self.part
            .transfer(Op::Write, writing.at, pages, writing.fua, then)
    }

    /// Whether another thread may send a write on. The file below a loop
    /// disk may wait for memory, which a helper must not.
    fn shares_writes(&self) -> bool {
        let below = &self.part.device().disk.driver;
        matches!(below, Backend::Hardware(_)) && !self.options.no_write_workqueue
    }
}

// The fields of both go in the order they are declared in: the parent keeps
// the table that the target belongs to, so it is the last.

/// A read on its way.
struct Reading {
    crypt: Arc<Crypt>,
    at: u64,
    segments: Vec<Segment>,
    len: usize,
    pieces: Pieces,
    place: Place,
    parent: Arc<Parent>,
}

impl Reading {
    /// The data is there, still encrypted, if `ok`.
    fn arrived(self, ok: bool) {
        let Some(keys) = self.crypt.keys().filter(|_| ok) else {
            return self.parent.end(false);
        };
        let quick = keys.engine() == Engine::Hardware
            && (self.len <= AT_ONCE || self.crypt.options.no_read_workqueue);
        if quick {
            self.decrypt(&keys, 0, self.len);
            drop(keys);
            return self.parent.end(true);
        }
        drop(keys);
        let helpers = self.pieces.count().min(workers::cpus());
        workers::ask(&Arc::new(self), helpers);
    }

    fn decrypt(&self, keys: &Xts, from: usize, len: usize) {
        let mut at = self.at + from as u64 / SECTOR;
        let memory = Memory {
            segments: &self.segments,
            from,
            len,
        };
        for segment in memory.pieces() {
            let run = self.crypt.run(at, segment.len as usize);
            let bytes = segment.memory();
            // SAFETY: the memory is the request's to write to until its
            // parent ends, the disk below is done with it, and no other
            // piece has these bytes.
            unsafe { keys.decrypt(run, bytes, bytes) };
            at += u64::from(segment.len) / SECTOR;
        }
    }
}

impl Shared for Reading {
    fn help(self: Arc<Self>) {
        let last = self.pieces.work(|piece| {
            let from = piece * PIECE;
            match self.crypt.keys() {
                Some(keys) => self.decrypt(&keys, from, PIECE.min(self.len - from)),
                None => self.parent.fail(),
            }
        });
        if last {
            self.parent.end(true);
        }
    }

    fn place(&self) -> Pin<&Place> {
        // SAFETY: each asks in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

/// A write on its way, of as much as its pages hold.
struct Writing {
    pages: Pages,
    crypt: Arc<Crypt>,
    at: u64,
    source: Vec<Segment>,
    len: usize,
    pieces: Pieces,
    place: Place,
    fua: bool,
    parent: Arc<Parent>,
}

impl Writing {
    fn encrypt(&self, keys: &Xts, mut from: usize, len: usize) {
        let memory = Memory {
            segments: &self.source,
            from,
            len,
        };
        for segment in memory.pieces() {
            let mut done = 0;
            while done < segment.len as usize {
                let (page, within) = (from / PAGE_SIZE, from % PAGE_SIZE);
                let len = (segment.len as usize - done).min(PAGE_SIZE - within);
                let run = self.crypt.run(self.at + from as u64 / SECTOR, len);
                // SAFETY: the source is the request's until its parent ends.
                // The page is this write's, whose pieces each have their own
                // part of it, and both ranges lie inside.
                unsafe {
                    let source = segment.memory().add(done);
                    let target = self.pages[page].as_ptr().add(within);
                    keys.encrypt(run, source, target);
                }
                done += len;
                from += len;
            }
        }
    }

    /// Encrypts the pieces that nobody has taken yet. Reports whether that
    /// was the end of all, so that the caller is the one to send them.
    fn work(&self) -> bool {
        self.pieces.work(|piece| {
            let from = piece * PIECE;
            match self.crypt.keys() {
                Some(keys) => self.encrypt(&keys, from, PIECE.min(self.len - from)),
                None => self.parent.fail(),
            }
        })
    }
}

impl Shared for Writing {
    fn help(self: Arc<Self>) {
        if self.work() {
            // Outlives the target here, so that whoever waits for the parent
            // finds the target unused.
            let parent = self.parent.clone();
            let crypt = self.crypt.clone();
            let batch = crypt.encrypted(self);
            if let Some(batch) = batch {
                batch.paid_by(parent.done.payer).submit();
            }
        }
    }

    fn place(&self) -> Pin<&Place> {
        // SAFETY: as above.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}
