//! Intel's files: updates one behind the other, each for one CPU, and for more
//! of them if a table at its end says so.

use crate::{length, word, Refusal, Update};

/// The file in the initramfs.
pub const NAME: &[u8] = b"kernel/x86/microcode/GenuineIntel.bin";

const HEADER: usize = 48;
/// Of an update that does not say how long it is.
const DEFAULT_DATA: usize = 2000;
const TABLE_HEADER: usize = 20;
const TABLE_ENTRY: usize = 12;

/// The latest update in `file` for the CPU with `signature` in EAX of CPUID
/// leaf 1 and the bit `platform` for its socket that runs `revision`, unless it
/// runs a later one.
pub fn choose(
    file: &[u8],
    signature: u32,
    platform: u32,
    revision: u32,
) -> Result<Option<Update<'_>>, Refusal> {
    let mut found: Option<Update> = None;
    let mut rest = file;
    while !rest.is_empty() {
        let (bytes, table, behind) = update(rest).ok_or(Refusal::Damaged("an update"))?;
        rest = behind;
        let fits = |at: &[u8], signature_at, platforms_at| {
            let platforms = word(at, platforms_at).unwrap_or(0);
            word(at, signature_at) == Some(signature)
                && (platforms & platform != 0 || platforms == platform)
        };
        let mut others = table.get(TABLE_HEADER..).unwrap_or(&[]).chunks(TABLE_ENTRY);
        let is_for_cpu = fits(bytes, 12, 24) || others.any(|entry| fits(entry, 0, 4));
        let this = Update {
            bytes,
            start: HEADER,
            revision: word(bytes, 4).unwrap_or(0),
        };
        if !is_for_cpu || this.revision < found.map_or(revision, |found| found.revision) {
            continue;
        }
        if !is_whole(bytes, table) {
            return Err(Refusal::Damaged("the update for this CPU"));
        }
        found = Some(this);
    }
    Ok(found)
}

/// The update that `bytes` begin with, the table at its end, and what is behind
/// it.
fn update(bytes: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (data, total) = match length(bytes, 28)? {
        0 => (DEFAULT_DATA, HEADER + DEFAULT_DATA),
        data => (data, length(bytes, 32)?),
    };
    let (update, behind) = bytes.split_at_checked(total)?;
    let table = update.get(HEADER.checked_add(data)?..)?;
    let entries = match table.is_empty() {
        true => 0,
        false => length(table, 0)?,
    };
    let is_right = table.is_empty()
        || Some(table.len()) == entries.checked_mul(TABLE_ENTRY)?.checked_add(TABLE_HEADER);
    (data % 4 == 0 && is_right).then_some((update, table, behind))
}

/// Whether `update` is of the format that is known and adds up, and so does its
/// `table`, whose entries stand in for the CPU of the header.
fn is_whole(update: &[u8], table: &[u8]) -> bool {
    let sum = |bytes: &[u8]| {
        let words = bytes
            .as_chunks()
            .0
            .iter()
            .map(|&word| u32::from_le_bytes(word));
        words.fold(0, u32::wrapping_add)
    };
    let (header, own) = (word(update, 0), &update[..update.len() - table.len()]);
    let stands_for = |bytes: &[u8], at: [usize; 3]| {
        let words = at.map(|at| word(bytes, at).unwrap_or(0));
        words.into_iter().fold(0, u32::wrapping_add)
    };
    let first = stands_for(update, [12, 16, 24]);
    let mut others = table.get(TABLE_HEADER..).unwrap_or(&[]).chunks(TABLE_ENTRY);
    header == Some(1)
        && word(update, 20) == Some(1)
        && sum(own) == 0
        && sum(table) == 0
        && others.all(|entry| stands_for(entry, [0, 4, 8]) == first)
}
