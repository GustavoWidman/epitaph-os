//! Damaged records whose checksum fits, as a kernel with an error would write
//! them. Reading one ends, takes no more memory than its length allows, and
//! gives an error or a record that has exactly these bytes, but for sections of an
//! unknown kind that say that they may be left out, and for the number of a
//! version whose bytes are those of the newest one.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    iter,
};

use super::{parse, sample, with_runs, written};
use crate::{
    parts::{CryptKey, Group, Handles, MemoryDisk, Payload, QueueEvents, Runs, TargetKind, READS},
    section::{Found, Section, Sink, Source},
    Record, Why,
};

/// Counts what each thread allocates, and keeps how much it was at most in one
/// piece.
struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    /// Whether it looks for [`SECRET`] in what is freed, and in how many blocks
    /// it was.
    static LOOKS: Cell<bool> = const { Cell::new(false) };
    static LEFT_BEHIND: Cell<usize> = const { Cell::new(0) };
}

const SECRET: [u8; 16] = *b"nobody reads it.";

// SAFETY: the system's allocator does everything.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATED.try_with(|sum| sum.set(sum.get() + layout.size()));
        let _ = LARGEST.try_with(|most| most.set(most.get().max(layout.size())));
        // SAFETY: the caller sees to what the other one asks for.
        match LOOKS.try_with(Cell::get) {
            Ok(true) => unsafe { System.alloc_zeroed(layout) },
            _ => unsafe { System.alloc(layout) },
        }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        if let Ok(true) = LOOKS.try_with(Cell::get) {
            // SAFETY: whoever looks frees only what it allocated meanwhile, all
            // of which was written.
            let bytes = unsafe { std::slice::from_raw_parts(at, layout.size()) };
            let has_it = bytes.windows(SECRET.len()).any(|bytes| bytes == SECRET);
            LEFT_BEHIND.set(LEFT_BEHIND.get() + usize::from(has_it));
        }
        // SAFETY: as above.
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// xorshift64*, for the same damage each time.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }

    /// A number as they stand in records, or one at the edge of what fits.
    fn number(&mut self) -> u64 {
        match self.below(4) {
            0 => self.below(9) as u64,
            1 => u64::MAX >> self.below(64),
            2 => 1 << self.below(64),
            _ => self.next(),
        }
    }
}

/// How long the pieces are that a record is in. Its sections begin anywhere in
/// them, and most end in another one, as those of a record in pages do.
const PIECE: usize = 100;

/// How often the record was read, and how often it even passed the checks.
#[derive(Default)]
struct Seen {
    read: usize,
    passed: usize,
}

/// The sections of a record, each with its head.
fn sections(mut record: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let len = u64::from_le_bytes(record.get(8..16)?.try_into().unwrap()) as usize;
        let (section, rest) = record.split_at(16 + len);
        record = rest;
        Some(section)
    })
}

/// The version that the object in `section` needs, whatever that says.
fn version_of<T: Section>(section: &[u8]) -> u16 {
    let mut source = Source::new(iter::once(section));
    let mut objects = Vec::<T>::new();
    let found = Found::next(&mut source).unwrap();
    found.read_into(&mut objects).unwrap();
    objects[0].version()
}

/// `record` as a kernel writes it that has read it: without the sections that
/// may be left out, and each of the others in the version that it needs.
fn rewritten(record: &[u8]) -> Vec<u8> {
    let mut rewritten = Vec::with_capacity(record.len());
    for section in sections(record) {
        if section[6] != 0 {
            let kind = u32::from_le_bytes(section[..4].try_into().unwrap());
            let reads = READS.iter().find(|reads| reads.kind == kind).unwrap();
            rewritten.extend_from_slice(&section[..4]);
            let version = match kind {
                MemoryDisk::KIND => version_of::<MemoryDisk>(section),
                Group::KIND => version_of::<Group>(section),
                Handles::KIND => version_of::<Handles>(section),
                QueueEvents::KIND => version_of::<QueueEvents>(section),
                _ => reads.newest,
            };
            rewritten.extend_from_slice(&version.to_le_bytes());
            rewritten.extend_from_slice(&section[6..]);
        }
    }
    rewritten
}

/// Takes what is the start of these bytes, and leaves the rest.
struct Same<'a>(&'a [u8]);

impl Sink for Same<'_> {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        self.0 = self.0.strip_prefix(bytes).expect("read as something else");
        Ok(())
    }
}

fn try_to_read(bytes: &[u8], seen: &mut Seen) {
    let before = ALLOCATED.get();
    let record = Record::parse(bytes.chunks(PIECE));
    let checked = record.as_ref().map(sample::check);
    let allocated = ALLOCATED.get() - before;
    let most = 4096 + 16 * bytes.len();
    assert!(allocated <= most, "{allocated} bytes for {}", bytes.len());
    let passed = matches!(checked, Ok(Ok(())));
    assert!(record == parse(bytes), "the pieces make a difference");
    if let Ok(record) = record {
        let rewritten = rewritten(bytes);
        let (left, _) = record.write(Same(&rewritten)).unwrap();
        assert!(left.0.is_empty(), "a part of it is lost");
        seen.read += 1;
        seen.passed += usize::from(passed);
    }
}

/// Without the sections that a record may lack.
fn least(mut record: Record) -> Vec<u8> {
    record.disk_settings.clear();
    record.lower_disks.clear();
    record.mapped_disks.clear();
    record.mapped_targets.clear();
    record.loop_disks.clear();
    record.memory_disks.clear();
    record.memory_frames.clear();
    record.disk_filesystems.clear();
    record.cairn_volumes.clear();
    record.memory_filesystems.clear();
    record.memory_inodes.clear();
    record.memory_names.clear();
    record.memory_attributes.clear();
    record.kernel_filesystems.clear();
    record.autofs.clear();
    record.devpts.clear();
    record.overlays.clear();
    record.overlay_files.clear();
    record.nfs_mounts.clear();
    record.nfs_files.clear();
    record.nfs_opens.clear();
    record.nfs_locks.clear();
    super::nfsd::clear(&mut record);
    record.fuse_connections.clear();
    record.fuse_files.clear();
    record.fuse_opens.clear();
    record.fuse_lock_owners.clear();
    record.autofs_files.clear();
    record.log = None;
    record.screens.clear();
    record.screen_texts.clear();
    record.console_control = None;
    record.consoles = None;
    record.virtual_consoles.clear();
    record.log_readers.clear();
    record.group_openings.clear();
    record.variable_files.clear();
    record.mounted_filesystems.clear();
    record.named_files.clear();
    record.mounts.clear();
    record.swap_areas.clear();
    record.next_numbers = None;
    written(&record).0
}

/// Every start of the record but for those that `known` has as well.
fn cut_off_anywhere(record: Record, known: &[u8]) {
    let bytes = least(record);
    let same = bytes
        .iter()
        .zip(known)
        .take_while(|(byte, known)| byte == known);
    let mut seen = Seen::default();
    for end in same.count()..bytes.len() {
        try_to_read(&bytes[..end], &mut seen);
    }
    // Only what ends where a section does is a record, and the registers are
    // the last section that must be there.
    assert_eq!(seen.passed, 0);
}

/// Changes the bytes of the sections that `known` does not have: every one of
/// `parts`, from the one with the number `part` on.
fn any_byte_changed(record: &Record, known: &[u8], part: usize, parts: usize) {
    let (mut bytes, _) = written(record);
    let mut places = Vec::new();
    let mut start = 0;
    for section in sections(&bytes) {
        let end = start + section.len();
        if !sections(known).any(|known| known == section) {
            places.extend(start..end);
        }
        start = end;
    }
    let places: Vec<_> = places.into_iter().skip(part).step_by(parts).collect();
    let mut seen = Seen::default();
    for &at in &places {
        let byte = bytes[at];
        let mut others = vec![byte ^ 1, byte ^ 0x80, 0, 0xff];
        others.sort_unstable();
        others.dedup();
        others.retain(|&other| other != byte);
        for other in others {
            bytes[at] = other;
            try_to_read(&bytes, &mut seen);
        }
        bytes[at] = byte;
    }
    // Most bytes are values, of which any will do.
    assert!(seen.read > places.len());
    assert!(seen.passed < seen.read);
}

fn any_byte_of_x86_changed(part: usize) {
    any_byte_changed(&sample::x86(), &[], part, 4);
}

/// Its registers. The other sections are those of x86.
fn any_byte_of_aarch64_alone_changed() {
    let (x86, _) = written(&sample::x86());
    any_byte_changed(&sample::aarch64(), &x86, 0, 1);
}

fn random_damage(record: &Record, seed: u64) {
    const ROUNDS: usize = 25_000;
    let (clean, _) = written(record);
    let mut random = Random(seed);
    let mut seen = Seen::default();
    for _ in 0..ROUNDS {
        let mut bytes = clean.clone();
        for _ in 0..=random.below(3) {
            let at = random.below(bytes.len() - 8);
            let len = 1 + random.below(8);
            match random.below(4) {
                0 => {
                    let number = random.number().to_le_bytes();
                    bytes[at..at + len].copy_from_slice(&number[..len]);
                }
                1 => drop(bytes.drain(at..at + len)),
                2 => {
                    let number = random.number().to_le_bytes();
                    bytes.splice(at..at, number[..len].iter().copied());
                }
                _ => {
                    let from = random.below(bytes.len() - 8);
                    bytes.copy_within(from..from + len, at);
                }
            }
        }
        try_to_read(&bytes, &mut seen);
    }
    assert!(seen.read > 0 && seen.read < ROUNDS);
}

/// One test for each, so that they run side by side.
macro_rules! damaged {
    ($($name:ident: $damage:expr;)*) => {$(
        #[test]
        fn $name() {
            $damage
        }
    )*};
}

damaged! {
    x86_records_cut_off: cut_off_anywhere(sample::x86(), &[]);
    aarch64_records_cut_off: cut_off_anywhere(sample::aarch64(), &least(sample::x86()));
    x86_records_with_a_changed_byte: any_byte_of_x86_changed(0);
    x86_records_with_another_changed_byte: any_byte_of_x86_changed(1);
    x86_records_with_a_third_changed_byte: any_byte_of_x86_changed(2);
    x86_records_with_a_fourth_changed_byte: any_byte_of_x86_changed(3);
    aarch64_records_with_a_changed_byte: any_byte_of_aarch64_alone_changed();
    x86_records_with_random_damage: random_damage(&sample::x86(), 0x5EED_0280);
    more_x86_records_with_random_damage: random_damage(&sample::x86(), 0x5EED_0281);
    aarch64_records_with_random_damage: random_damage(&sample::aarch64(), 0x5EED_0282);
    more_aarch64_records_with_random_damage: random_damage(&sample::aarch64(), 0x5EED_0283);
}

/// Free memory may be in small pieces by then, and there is no way back.
#[test]
fn a_long_record_takes_no_large_block() {
    let mut record = with_runs(Runs::MOST);
    record.runs = vec![record.runs[0].clone(); 8];
    let (bytes, sum) = written(&record);
    drop(record);
    LARGEST.set(0);
    let record = Record::read(bytes.chunks(4096), sum);
    let largest = LARGEST.get();
    assert_eq!(record.unwrap().runs.len(), 8);
    assert!(bytes.len() > 7 << 20 && largest < 2 << 20, "{largest}");
}

#[test]
fn bytes_that_are_no_record() {
    let mut random = Random(0x0BAD_0280);
    let mut seen = Seen::default();
    for _ in 0..20_000 {
        let len = random.below(200);
        let bytes: Vec<u8> = (0..len).map(|_| random.number() as u8).collect();
        try_to_read(&bytes, &mut seen);
    }
    assert_eq!(seen.read, 0);
}

/// Room for a record, which stays where it is.
struct Fixed<'a>(&'a mut Vec<u8>);

impl Sink for Fixed<'_> {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        assert!(self.0.capacity() - self.0.len() >= bytes.len());
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// The payload of a key, a key of WireGuard or that of a disk is in no memory
/// that anybody gets, wherever the record goes through.
#[test]
fn no_secret_stays_behind() {
    let mut bytes = Vec::with_capacity(1 << 20);
    LOOKS.set(true);
    {
        let mut record = sample::x86();
        let mut payload = Vec::with_capacity(SECRET.len() * 2000);
        (0..2000).for_each(|_| payload.extend_from_slice(&SECRET));
        record.keys.last_mut().unwrap().payload = Payload(payload);
        let device = record.wireguard_devices.first_mut().unwrap();
        let peer = record.wireguard_peers.first_mut().unwrap();
        let session = peer.current.as_mut().unwrap();
        let keys = [
            device.private.as_mut(),
            Some(&mut peer.preshared),
            session.sending.as_mut(),
            Some(&mut session.receiving),
        ];
        for key in keys {
            let bytes = key.unwrap().bytes_mut();
            *bytes = core::array::from_fn(|at| SECRET[at % SECRET.len()]);
        }
        let crypts = record.mapped_targets.iter_mut();
        let of_disks = crypts.filter_map(|target| match &mut target.kind {
            TargetKind::Crypt(crypt) => match &mut crypt.key {
                CryptKey::Bytes(key) => Some(key),
                CryptKey::Ring(ring) => Some(&mut ring.key),
                CryptKey::Wiped(_) => None,
            },
            _ => None,
        });
        let secrets = of_disks.map(|key| key.0.as_chunks_mut::<16>().0.fill(SECRET));
        assert_eq!(secrets.count(), 2);
        let (_, sum) = record.write(Fixed(&mut bytes)).unwrap();
        // One piece ends within the payload, and more than one does.
        for piece in [bytes.len() / 2, 4096, PIECE] {
            assert!(record.is_in(bytes.chunks(piece), sum).unwrap());
            assert!(Record::read(bytes.chunks(piece), sum).unwrap() == record);
        }
    }
    LOOKS.set(false);
    assert!(bytes.windows(SECRET.len()).any(|bytes| bytes == SECRET));
    assert_eq!(LEFT_BEHIND.get(), 0);
}
