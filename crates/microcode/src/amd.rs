//! AMD's files: containers, each with a table of CPUs and then its updates.

use sha2::{Digest, Sha256};

use crate::{length, word, Refusal, Update};

/// The file in the initramfs.
pub const NAME: &[u8] = b"kernel/x86/microcode/AuthenticAMD.bin";

const MAGIC: u32 = 0x0041_4d44;
const CONTAINER_HEADER: usize = 12;
const TABLE: u32 = 0;
const TABLE_ENTRY: usize = 16;
const UPDATE: u32 = 1;
const SECTION_HEADER: usize = 8;
const UPDATE_HEADER: usize = 64;

/// CPUs of family 0x10 with one of these take no other.
const FINAL: [u32; 3] = [0x0100_0098, 0x0100_009f, 0x0100_00af];

/// The last revisions, one for each CPU that had some, that check the signature
/// of an update in a way that a forged one can pass. Those after them come with
/// the firmware. What AMD publishes for them does not load on an older one, so
/// a file may have an update for either side.
const WEAK: [u32; 34] = [
    0x0800_1277,
    0x0800_820f,
    0x0830_107c,
    0x0860_010e,
    0x0860_8108,
    0x0870_1034,
    0x08a0_000a,
    0x0a00_107a,
    0x0a00_11da,
    0x0a00_1243,
    0x0a00_820e,
    0x0a10_1153,
    0x0a10_124e,
    0x0a10_8109,
    0x0a20_102f,
    0x0a20_1212,
    0x0a40_4109,
    0x0a50_0013,
    0x0a60_120a,
    0x0a70_4109,
    0x0a70_5208,
    0x0a70_8009,
    0x0a70_c009,
    0x0aa0_0116,
    0x0aa0_0218,
    0x0b00_2146,
    0x0b00_8111,
    0x0b10_1046,
    0x0b20_4031,
    0x0b40_4031,
    0x0b40_4101,
    0x0b60_0031,
    0x0b60_8031,
    0x0b70_0031,
];

/// The SHA-256 of each update for those that AMD has published in
/// linux-firmware, by its revision.
const KNOWN: &str = include_str!("digests.txt");

/// EAX of CPUID leaf 1.
#[derive(Clone, Copy)]
struct Signature(u32);

impl Signature {
    fn family(self) -> u32 {
        let family = self.0 >> 8 & 0xf;
        match family {
            0xf => family + (self.0 >> 20 & 0xff),
            _ => family,
        }
    }

    fn model(self) -> u32 {
        self.0 >> 4 & 0xf | self.0 >> 12 & 0xf0
    }

    /// Since Zen the revisions of a CPU begin with what it is.
    fn revisions(self) -> Option<u32> {
        let (extended, stepping) = (self.0 >> 20 & 0xff, self.0 & 0xf);
        let model = self.model();
        (self.family() >= 0x17)
            .then_some(extended << 16 | model >> 4 << 12 | (model & 0xf) << 4 | stepping)
    }

    /// Whether the CPU had revisions as in [`WEAK`].
    fn was_weak(self) -> bool {
        match self.family() {
            0x17 | 0x19 => true,
            0x1a => matches!(self.model(), 0..=0x2f | 0x40..=0x4f | 0x60..=0x7f),
            _ => false,
        }
    }

    /// How long an update may be.
    fn most(self) -> usize {
        match self.family() {
            0x10..=0x12 => 2048,
            0x14 => 1824,
            _ => usize::MAX,
        }
    }
}

/// The latest update in `file` for the CPU with `signature` in EAX of CPUID
/// leaf 1 that runs `revision`, unless it runs a later one.
pub fn choose(file: &[u8], signature: u32, revision: u32) -> Result<Option<Update<'_>>, Refusal> {
    let cpu = Signature(signature);
    if cpu.family() < 0x10 || FINAL.contains(&revision) {
        return Ok(None);
    }
    // Without any the CPU counts as one with its first.
    let revision = match (revision, cpu.revisions()) {
        (0, Some(revisions)) => revisions << 8,
        _ => revision,
    };
    let last_weak = WEAK.into_iter().find(|last| last >> 8 == revision >> 8);
    let is_weak = |revision| last_weak.is_none_or(|last| revision <= last);

    let mut found: Option<Update> = None;
    let mut rest = file;
    while !rest.is_empty() {
        let (table, mut updates) = container(rest).ok_or(Refusal::Damaged("a table of CPUs"))?;
        let number = number_in(table, signature);
        while word(updates, 0) == Some(UPDATE) {
            let (bytes, behind) = update(updates).ok_or(Refusal::Damaged("an update"))?;
            updates = behind;
            let this = Update {
                bytes,
                start: 0,
                revision: word(bytes, 4).unwrap_or(0),
            };
            let is_for_cpu = match cpu.revisions() {
                Some(revisions) => this.revision >> 8 == revisions,
                None => number.is_some() && word(bytes, 24).map(|word| word as u16) == number,
            };
            // Some of family 0x10 are for one chipset alone.
            let is_for_chipset = word(bytes, 16) != Some(0) || word(bytes, 20) != Some(0);
            if is_for_cpu
                && !is_for_chipset
                && bytes.len() <= cpu.most()
                && is_weak(this.revision) == is_weak(revision)
                && this.revision >= found.map_or(revision, |found| found.revision)
            {
                found = Some(this);
            }
        }
        rest = updates;
    }
    match found {
        Some(update) if cpu.was_weak() && is_weak(revision) && !is_known(&update) => {
            Err(Refusal::Unknown(update.revision))
        }
        found => Ok(found),
    }
}

/// The table of the container that `bytes` begin with, and what is behind it.
fn container(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if word(bytes, 0)? != MAGIC || word(bytes, 4)? != TABLE {
        return None;
    }
    let len = length(bytes, 8)?;
    bytes.get(CONTAINER_HEADER..)?.split_at_checked(len)
}

/// The update that `bytes` begin with, and what is behind it.
fn update(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = length(bytes, 4)?;
    let update = bytes.get(SECTION_HEADER..)?.split_at_checked(len)?;
    (len >= UPDATE_HEADER).then_some(update)
}

/// What the updates in the container of `table` have for the CPU, before Zen.
fn number_in(table: &[u8], signature: u32) -> Option<u16> {
    let mut entries = table.as_chunks::<TABLE_ENTRY>().0.iter();
    let entry = entries.find(|&entry| word(entry, 0) == Some(signature))?;
    word(entry, 12)
        .map(|word| word as u16)
        .filter(|&number| number != 0)
}

fn is_known(update: &Update) -> bool {
    let mut lines = KNOWN.lines().filter_map(|line| line.split_once(' '));
    let is_it = |revision| u32::from_str_radix(revision, 16) == Ok(update.revision);
    let Some((_, digest)) = lines.find(|(revision, _)| is_it(revision)) else {
        return false;
    };
    let digits = digest.as_bytes().chunks(2);
    let digest = digits.map(|two| u8::from_str_radix(str::from_utf8(two).ok()?, 16).ok());
    digest.eq(Sha256::digest(update.bytes).into_iter().map(Some))
}
