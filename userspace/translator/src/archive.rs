//! The translations that earlier processes left behind. There is a file of
//! them for each file that a program runs code from: itself, its loader and
//! each library. A program that has never run so starts with those of libc.
//! They are read when the file is mapped. The checksum detects damage. Like
//! the translator itself, the directory must be trusted to supply native
//! machine code.
//!
//! What a unit has of this process, and what becomes of it:
//! - Its own address and all others in the same file are fields that the
//!   emitters name. They move by the distance between the two mappings,
//!   which is a number of whole pages. A unit whose instructions come from
//!   more than one file is not saved.
//! - An address in another file comes from the program's memory, where the
//!   loader put it, and is no part of a unit. A jump over a fixed distance
//!   out of the file moves with the unit, as the instruction does.
//! - The vDSO and memory without a file have no units here. A call into them
//!   goes by an address that the program loads.
//! - Links to other units, the exits and the tables of the translator are
//!   cleared before a unit is saved, and bound when it is installed. No link
//!   is ever saved, within a file or between two.
use crate::{access, mappings::Maps, system, ABI, GUEST, HOST};
use alloc::vec::Vec;
use core::ops::Range;
use translate::{Features, Unit};

mod file;
mod format;
mod records;
use file::{Directory, Name, Stamp};
pub use format::{trusted_auxv, Observations, AT_EGID, AT_EUID, AT_GID, AT_SECURE, AT_UID};
use records::{Records, Tag};

/// The largest file.
const LIMIT: usize = 128 << 20;
const CHECKSUM: usize = 8;

unsafe extern "C" {
    static translator_build_id: [u8; 20];
}

/// The sole policy for finding the cache. Returns `Some` for a matching
/// environment entry even when empty or too long, so callers stop at the
/// first occurrence as `getenv` does. Performs no filesystem I/O.
pub fn directory(entry: &[u8]) -> Option<Option<Vec<u8>>> {
    let name = entry.strip_prefix(b"EPITAPH_TRANSLATOR_CACHE=")?;
    if name.is_empty() || name.len() > 4000 {
        return Some(None);
    }
    Some(Some(name.to_vec()))
}

/// Names a file by what `stat` tells of it and by its first page, where the
/// headers are and, as linkers lay it out, the build ID. Images of file
/// systems without times of their own can agree in the former. A name says
/// which file is worth reading. It never makes a unit valid.
fn digits(status: [u64; 6], first: &[u8; system::PAGE]) -> u64 {
    let mut bytes = [0u8; 48 + system::PAGE];
    for (dst, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(status) {
        *dst = value.to_le_bytes();
    }
    bytes[48..].copy_from_slice(first);
    format::checksum(&bytes)
}

/// The units of one file that the program maps.
struct Image {
    name: Name,
    header: Vec<u8>,
    /// The file that `saved` came from.
    origin: Option<Stamp>,
    saved: Records,
    /// The records made since, one after the other.
    fresh: Vec<u8>,
}

impl Image {
    fn new(name: Name, header: Vec<u8>) -> Self {
        Self {
            name,
            saved: Records::new(&header),
            header,
            origin: None,
            fresh: Vec::new(),
        }
    }

    /// Starts from the file that is there.
    fn follow(&mut self, dir: &Directory) {
        // Also a file that cannot be used has to be the same one when a new
        // one takes its place.
        self.origin = dir.stamp(&self.name);
        let mut saved = None;
        if let Some((data, stamp)) = dir.read(&self.name, LIMIT) {
            self.origin = Some(stamp);
            saved = format::verify(data, &self.header)
                .and_then(|data| Records::parse(data, self.header.len()));
        }
        self.saved = saved.unwrap_or_else(|| Records::new(&self.header));
    }

    /// Adds what this process made to what the file has by now, and says
    /// whether that is worth writing.
    fn gather(&mut self, dir: &Directory) -> bool {
        if dir.stamp(&self.name) != self.origin {
            self.follow(dir);
            self.saved.keep();
        }
        self.saved.merge(&self.fresh);
        self.fresh = Vec::new();
        self.saved.trim(LIMIT - CHECKSUM);
        self.saved.grown()
    }

    /// Puts the new file in the place of the old one. Of two processes that
    /// do so at once the last wins, and what only the other had is made
    /// again by a later one.
    fn publish(&mut self, dir: &Directory) -> Option<()> {
        let new = self.saved.sealed(|data| dir.write(data))?;
        let stamp = dir.stamp(&new);
        dir.place(&new, &self.name)?;
        self.origin = stamp;
        self.saved.saved();
        Some(())
    }
}

pub struct Archive {
    path: Vec<u8>,
    directory: [u64; 2],
    uid: u32,
    /// What all headers begin with.
    header: Vec<u8>,
    /// Its checksum, in the names. What another build of the translator or
    /// another CPU saves goes beside it and not in its place.
    version: u64,
    images: Vec<Image>,
    /// Where they are mapped, the newest last. A file without a name still
    /// hides what was there before.
    places: Vec<(Range<u64>, Option<usize>)>,
    /// Whether the last attempt to save something failed.
    dirty: bool,
    closed: bool,
    generated: usize,
    restored: usize,
    relocated: usize,
}

impl Archive {
    pub fn open(path: &[u8], features: Features) -> Option<Self> {
        let uid = file::euid().filter(|&uid| file::ordinary(uid))?;
        let path = file::absolute(path)?;
        let dir = Directory::open(&path, uid)?;
        // SAFETY: the linker script names the descriptor of the allocated
        // GNU build-id note produced by --build-id=sha1.
        let build = unsafe { translator_build_id };
        let header = format::header(build, GUEST, HOST, ABI as u8, features);
        Some(Self {
            path,
            directory: dir.identity,
            uid,
            version: format::checksum(&header),
            header,
            images: Vec::new(),
            places: Vec::new(),
            dirty: false,
            closed: false,
            generated: 0,
            restored: 0,
            relocated: 0,
        })
    }

    /// The directory that was there at the start, for as long as this is
    /// the process that it was then.
    fn directory(&self) -> Option<Directory> {
        if self.closed || file::euid() != Some(self.uid) {
            return None;
        }
        Directory::open(&self.path, self.uid).filter(|dir| dir.identity == self.directory)
    }

    /// The program or its interpreter, which the kernel has mapped.
    pub fn start(&mut self, range: Range<u64>, path: &[u8]) {
        let mut first = [0; system::PAGE];
        access::read(range.start, &mut first);
        let digits = file::status(path).map(|status| digits(status, &first));
        self.place(range, digits, true);
    }

    /// A file that the program has just mapped to run code from it.
    /// `reads` says whether no other thread can meddle with the descriptors.
    pub fn map(&mut self, range: Range<u64>, descriptor: u64, reads: bool) {
        let mut digits = None;
        if !self.closed {
            digits = file::contents(descriptor).map(|(status, first)| self::digits(status, &first));
        }
        self.place(range, digits, reads);
    }

    fn place(&mut self, range: Range<u64>, digits: Option<u64>, reads: bool) {
        let image = digits.map(|digits| {
            let name = Name::snapshot(self.version, digits);
            if let Some(known) = self.images.iter().position(|image| image.name == name) {
                return known;
            }
            let header = [&self.header[..], &digits.to_le_bytes()].concat();
            let mut image = Image::new(name, header);
            if let Some(dir) = reads.then(|| self.directory()).flatten() {
                image.follow(&dir);
            }
            self.images.push(image);
            self.images.len() - 1
        });
        self.places
            .retain(|(old, _)| old.start < range.start || old.end > range.end);
        self.places.push((range, image));
    }

    /// Which image an address belongs to.
    fn owner(&self, address: u64) -> Option<usize> {
        let mut places = self.places.iter().rev();
        places.find(|(range, _)| range.contains(&address))?.1
    }

    /// `entered` says whether the program has run a unit at an address.
    pub fn lookup(
        &mut self,
        maps: &mut Maps,
        pc: u64,
        base: usize,
        private: bool,
        hot: bool,
        entered: impl Fn(u64) -> bool,
    ) -> Option<Unit> {
        if !maps.cacheable(pc) {
            return None;
        }
        let owner = self.owner(pc)?;
        let tag = Tag::new(pc, access::value::<u8>(pc)?, private, hot);
        let fits = |observed: &Observations| {
            observed
                .iter()
                .all(|&(offset, before)| entered(pc.wrapping_add(offset)) == before)
        };
        let (unit, moved) = self.images[owner]
            .saved
            .find(tag, LIMIT, fits, |mut unit| {
                let moved = unit.sources.first()?.0 != pc;
                (unit.guest == GUEST
                    && unit.targets_in_range(epitaph::translation::START)
                    && unit.relocate(HOST, pc, base).is_some()
                    && unit.targets_in_range(epitaph::translation::START)
                    && maps.validate(pc, &unit.sources))
                .then_some((unit, moved))
            })?;
        self.restored += 1;
        self.relocated += usize::from(moved);
        Some(unit)
    }

    pub fn record(
        &mut self,
        maps: &Maps,
        unit: &mut Unit,
        private: bool,
        observed: Option<&Observations>,
    ) {
        self.generated += 1;
        let none = Observations::new();
        let hot = observed.is_some();
        let observed = observed.unwrap_or(&none);
        // A unit that ends at an instruction nobody can read has no source.
        let Some((pc, source)) = unit.sources.first() else {
            return;
        };
        let Some(owner) = self.owner(*pc) else {
            return;
        };
        if self.closed
            || self.images[owner].fresh.len() > LIMIT
            || !maps.eligible(&unit.sources)
            || unit.sources.iter().any(|s| self.owner(s.0) != Some(owner))
            || !unit.validate(HOST)
            || !unit.targets_in_range(epitaph::translation::START)
            || observed.len() > format::MAX_OBSERVATIONS
        {
            return;
        }
        let tag = Tag::new(*pc, source[0], private, hot);
        let code = core::mem::take(&mut unit.text.code);
        records::write(
            &mut self.images[owner].fresh,
            tag,
            observed,
            unit,
            &code,
            |copy| unit.clear_bindings(HOST, 0, copy),
        );
        unit.text.code = code;
    }

    /// Ends all reading and writing of files. What was read stays of use.
    pub fn close(&mut self) {
        self.closed = true;
        for image in &mut self.images {
            image.fresh = Vec::new();
        }
    }

    /// Saves what this process added to each file, unless that is little.
    /// A program can map hundreds of libraries, and its end must not take
    /// long, so those with the most new come first and the rest can wait for
    /// another run.
    fn save(&mut self) -> Option<()> {
        const FILES: usize = 32;
        const BYTES: usize = 64 << 20;
        let dir = self.directory()?;
        let mut images: Vec<_> = self.images.iter_mut().collect();
        images.retain(|image| !image.fresh.is_empty());
        images.sort_by_key(|image| core::cmp::Reverse(image.fresh.len()));
        images.truncate(FILES);
        images.retain_mut(|image| image.gather(&dir));
        let sizes = images.iter().map(|image| image.saved.records().len());
        images.truncate(records::within(sizes, BYTES));
        if images.is_empty() {
            return Some(());
        }
        let size = images.iter().map(|image| image.saved.records().len()).sum();
        let names: Vec<_> = images.iter().map(|image| image.name).collect();
        dir.tidy(&names, size);
        let mut result = Some(());
        for image in images {
            result = image.publish(&dir).and(result);
        }
        result
    }

    pub fn flush(&mut self, log: bool) {
        if self.closed || self.images.iter().any(|image| !image.fresh.is_empty()) {
            self.dirty = self.save().is_none();
        }
        if log {
            system::log(format_args!(
                "translator: generated={} restored={} relocated={} dirty={}\n",
                self.generated, self.restored, self.relocated, self.dirty
            ));
        }
    }
}
