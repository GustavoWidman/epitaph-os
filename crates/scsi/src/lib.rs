//! SCSI as a disk speaks it, without a transport: the commands a driver
//! sends, as command descriptor blocks, and what the target answers,
//! parsed into what the driver acts on.
//!
//! Everything a target returns is untrusted: a length it claims is cut to
//! the bytes it sent, a field outside its buffer is absent, and nothing
//! here panics or loops on what it reads.

#![no_std]

extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::ops::Range;

/// A command descriptor block, padded with zeros to the longest one used.
pub type Cdb = [u8; 16];

const TEST_UNIT_READY: u8 = 0x00;
const INQUIRY: u8 = 0x12;
const START_STOP_UNIT: u8 = 0x1b;
const READ_CAPACITY_10: u8 = 0x25;
const READ_10: u8 = 0x28;
const WRITE_10: u8 = 0x2a;
const SYNCHRONIZE_CACHE_10: u8 = 0x35;
const UNMAP: u8 = 0x42;
const MODE_SENSE_10: u8 = 0x5a;
const READ_16: u8 = 0x88;
const WRITE_16: u8 = 0x8a;
const WRITE_SAME_16: u8 = 0x93;
const SERVICE_ACTION_IN_16: u8 = 0x9e;
const REPORT_LUNS: u8 = 0xa0;

const READ_CAPACITY_16: u8 = 0x10;
/// Force unit access, in byte 1 of a write.
const FUA: u8 = 1 << 3;
/// Unmap rather than write, in byte 1 of `WRITE SAME`.
const WRITE_SAME_UNMAP: u8 = 1 << 3;

/// The vital product data page that lists the pages a target has.
pub const VPD_SUPPORTED: u8 = 0x00;
pub const VPD_BLOCK_LIMITS: u8 = 0xb0;
pub const VPD_PROVISIONING: u8 = 0xb2;

/// The bytes [`unmap_list`] returns.
pub const UNMAP_LIST_LEN: usize = 24;

pub fn test_unit_ready() -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = TEST_UNIT_READY;
    cdb
}

/// Has the disk spin up, and answer once it has.
pub fn start_unit() -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = START_STOP_UNIT;
    cdb[4] = 1;
    cdb
}

/// Asks for the standard inquiry data, up to `len` bytes of it.
pub fn inquiry(len: u16) -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = INQUIRY;
    cdb[3..5].copy_from_slice(&len.to_be_bytes());
    cdb
}

/// Asks for the vital product data page `page`.
pub fn vital_product_data(page: u8, len: u16) -> Cdb {
    let mut cdb = inquiry(len);
    cdb[1] = 1;
    cdb[2] = page;
    cdb
}

pub fn report_luns(len: u32) -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = REPORT_LUNS;
    cdb[6..10].copy_from_slice(&len.to_be_bytes());
    cdb
}

pub fn read_capacity_10() -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = READ_CAPACITY_10;
    cdb
}

pub fn read_capacity_16(len: u32) -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = SERVICE_ACTION_IN_16;
    cdb[1] = READ_CAPACITY_16;
    cdb[10..14].copy_from_slice(&len.to_be_bytes());
    cdb
}

/// Asks for the caching mode page, without block descriptors.
pub fn mode_sense_caching(len: u16) -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = MODE_SENSE_10;
    cdb[1] = 1 << 3;
    cdb[2] = CACHING_PAGE;
    cdb[7..9].copy_from_slice(&len.to_be_bytes());
    cdb
}

/// Which read and write commands a disk takes: one that does not know
/// `READ CAPACITY(16)` may not know `READ(16)` either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressing {
    Ten,
    Sixteen,
}

/// Reads `blocks` blocks from `lba`. With [`Addressing::Ten`] both must
/// fit its fields, as they do on a disk that reports its size in them.
pub fn read(addressing: Addressing, lba: u64, blocks: u32) -> Cdb {
    transfer(addressing, [READ_10, READ_16], 0, lba, blocks)
}

/// Writes `blocks` blocks at `lba`, durably when the command ends if `fua`.
pub fn write(addressing: Addressing, lba: u64, blocks: u32, fua: bool) -> Cdb {
    let flags = if fua { FUA } else { 0 };
    transfer(addressing, [WRITE_10, WRITE_16], flags, lba, blocks)
}

fn transfer(addressing: Addressing, opcodes: [u8; 2], flags: u8, lba: u64, blocks: u32) -> Cdb {
    let mut cdb = [0; 16];
    cdb[1] = flags;
    match addressing {
        Addressing::Ten => {
            cdb[0] = opcodes[0];
            cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
            cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
        }
        Addressing::Sixteen => {
            cdb[0] = opcodes[1];
            cdb[2..10].copy_from_slice(&lba.to_be_bytes());
            cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
        }
    }
    cdb
}

/// Makes every write that ended durable.
pub fn synchronize_cache() -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = SYNCHRONIZE_CACHE_10;
    cdb
}

/// Unmaps the range in the [`unmap_list`] sent as the command's data.
pub fn unmap() -> Cdb {
    let mut cdb = [0; 16];
    cdb[0] = UNMAP;
    cdb[7..9].copy_from_slice(&(UNMAP_LIST_LEN as u16).to_be_bytes());
    cdb
}

/// The data of an `UNMAP` of `blocks` blocks from `lba`.
pub fn unmap_list(lba: u64, blocks: u32) -> [u8; UNMAP_LIST_LEN] {
    let mut list = [0; UNMAP_LIST_LEN];
    list[0..2].copy_from_slice(&(UNMAP_LIST_LEN as u16 - 2).to_be_bytes());
    list[2..4].copy_from_slice(&16u16.to_be_bytes());
    list[8..16].copy_from_slice(&lba.to_be_bytes());
    list[16..20].copy_from_slice(&blocks.to_be_bytes());
    list
}

/// Unmaps `blocks` blocks from `lba` with `WRITE SAME`, whose data is one
/// block of zeros.
pub fn write_same_unmap(lba: u64, blocks: u32) -> Cdb {
    let mut cdb = transfer(Addressing::Sixteen, [0; 2], WRITE_SAME_UNMAP, lba, blocks);
    cdb[0] = WRITE_SAME_16;
    cdb
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Whether standard inquiry data describes a disk that is there: a direct
/// access block device whose logical unit is connected.
pub fn is_disk(inquiry: &[u8]) -> bool {
    inquiry.first() == Some(&0)
}

/// What the inquiry data of a unit calls it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub vendor: String,
    pub model: String,
    pub revision: String,
}

/// The names in `inquiry`, each as long as its field, with spaces at its end.
pub fn identity(inquiry: &[u8]) -> Identity {
    let text = |field: Range<usize>| {
        let bytes = inquiry.get(field).unwrap_or(&[]).iter();
        let shown = |&byte: &u8| match byte {
            b' '..=b'~' => char::from(byte),
            _ => ' ',
        };
        bytes.map(shown).collect()
    };
    Identity {
        vendor: text(8..16),
        model: text(16..32),
        revision: text(32..36),
    }
}

/// The logical units `REPORT LUNS` data lists, as the flat numbers a
/// transport takes, below `1 << 14`, in order and once each. Units
/// addressed any other way are left out.
pub fn luns(data: &[u8]) -> Vec<u16> {
    let listed = u32_at(data, 0).map_or(0, |len| len as usize);
    let entries = data.get(8..).unwrap_or(&[]);
    let mut luns: Vec<u16> = entries[..listed.min(entries.len())]
        .as_chunks::<8>()
        .0
        .iter()
        .filter(|entry| entry[2..].iter().all(|&byte| byte == 0))
        .filter_map(|entry| match entry[0] >> 6 {
            // Peripheral device addressing, on the target's own bus.
            0b00 if entry[0] == 0 => Some(u16::from(entry[1])),
            // Flat space addressing.
            0b01 => Some(u16::from(entry[0] & 0x3f) << 8 | u16::from(entry[1])),
            _ => None,
        })
        .collect();
    luns.sort_unstable();
    luns.dedup();
    luns
}

/// The bytes a `REPORT LUNS` buffer needs to hold the whole list `data`
/// starts.
pub fn luns_len(data: &[u8]) -> Option<u32> {
    u32_at(data, 0)?.checked_add(8)
}

/// How large a disk is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub blocks: u64,
    /// The logical block, in bytes.
    pub block_size: u32,
    /// The physical block, a power of two of logical ones, in bytes.
    pub physical_block_size: u32,
    /// Whether the disk provisions blocks as they are written, so that it
    /// may take an unmap.
    pub provisioning: bool,
}

/// `READ CAPACITY(10)` data. A disk too large for its fields says it has
/// the most blocks they hold, which this refuses: such a disk answers
/// `READ CAPACITY(16)`.
pub fn capacity_10(data: &[u8]) -> Option<Capacity> {
    let last = u32_at(data, 0).filter(|&last| last != u32::MAX)?;
    let block_size = u32_at(data, 4)?;
    Some(Capacity {
        blocks: u64::from(last) + 1,
        block_size,
        physical_block_size: block_size,
        provisioning: false,
    })
}

/// `READ CAPACITY(16)` data.
pub fn capacity_16(data: &[u8]) -> Option<Capacity> {
    let block_size = u32_at(data, 8)?;
    let exponent = data.get(13).map_or(0, |byte| u32::from(byte & 0xf));
    Some(Capacity {
        blocks: u64_at(data, 0)?.checked_add(1)?,
        block_size,
        physical_block_size: block_size.checked_mul(1 << exponent).unwrap_or(block_size),
        provisioning: data.get(14).is_some_and(|byte| byte & 0x80 != 0),
    })
}

/// The body of the vital product data page `page` in `data`, cut to what
/// arrived; `None` if the target answered with another page.
fn vpd_body(data: &[u8], page: u8) -> Option<&[u8]> {
    if *data.get(1)? != page {
        return None;
    }
    let len = usize::from(u16_at(data, 2)?);
    let body = data.get(4..)?;
    Some(&body[..len.min(body.len())])
}

/// Whether the list of supported pages in `data` names `page`.
pub fn vpd_has(data: &[u8], page: u8) -> bool {
    vpd_body(data, VPD_SUPPORTED).is_some_and(|pages| pages.contains(&page))
}

/// What the block limits page says of one command, in logical blocks; 0
/// where it gives no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockLimits {
    pub max_transfer: u32,
    /// The most blocks and ranges of an `UNMAP`.
    pub max_unmap: u32,
    pub max_unmap_ranges: u32,
    /// The blocks an `UNMAP` should cover a multiple of.
    pub unmap_granularity: u32,
    pub max_write_same: u64,
}

pub fn block_limits(data: &[u8]) -> BlockLimits {
    let body = vpd_body(data, VPD_BLOCK_LIMITS).unwrap_or(&[]);
    let field = |at: usize| u32_at(body, at).unwrap_or(0);
    BlockLimits {
        max_transfer: field(4),
        max_unmap: field(16),
        max_unmap_ranges: field(20),
        unmap_granularity: field(24),
        max_write_same: u64_at(body, 32).unwrap_or(0),
    }
}

/// How a disk that provisions blocks on demand gives them back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmap {
    /// `UNMAP`.
    List,
    /// `WRITE SAME(16)` with its unmap bit.
    WriteSame,
}

/// The unmap command the logical block provisioning page offers.
pub fn provisioning(data: &[u8]) -> Option<Unmap> {
    let offered = *vpd_body(data, VPD_PROVISIONING)?.get(1)?;
    if offered & 0x80 != 0 {
        Some(Unmap::List)
    } else if offered & 0x40 != 0 {
        Some(Unmap::WriteSame)
    } else {
        None
    }
}

/// What the mode parameters of a disk say of its writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caching {
    pub write_protected: bool,
    /// Whether writes may end in a volatile cache. `None` when the target
    /// did not send the caching page.
    pub write_cache: Option<bool>,
    /// Whether the disk takes the FUA bit.
    pub fua: bool,
}

const CACHING_PAGE: u8 = 0x08;

/// `MODE SENSE(10)` data with the caching page.
pub fn caching(data: &[u8]) -> Option<Caching> {
    let len = usize::from(u16_at(data, 0)?).checked_add(2)?;
    let data = &data[..len.min(data.len())];
    let device = *data.get(3)?;
    let descriptors = usize::from(u16_at(data, 6)?);
    Some(cache_page(
        device,
        data.get(8 + descriptors..).unwrap_or(&[]),
    ))
}

/// Reads write protection and the caching page from MODE SENSE(6).
/// Its header and descriptor length differ from those of MODE SENSE(10).
pub fn caching_6(data: &[u8]) -> Option<Caching> {
    let len = usize::from(*data.first()?) + 1;
    let data = &data[..len.min(data.len())];
    let device = *data.get(2)?;
    let descriptors = usize::from(*data.get(3)?);
    Some(cache_page(
        device,
        data.get(4 + descriptors..).unwrap_or(&[]),
    ))
}

fn cache_page(device: u8, mut pages: &[u8]) -> Caching {
    let mut write_cache = None;
    while let [first, second, ..] = *pages {
        let subpage = first & 0x40 != 0;
        let len = match subpage {
            true => 4 + u16_at(pages, 2).map_or(usize::MAX - 4, usize::from),
            false => 2 + usize::from(second),
        };
        if first & 0x3f == CACHING_PAGE && !subpage && len > 2 {
            write_cache = pages.get(2).map(|byte| byte & 0x04 != 0);
            break;
        }
        pages = pages.get(len..).unwrap_or(&[]);
    }
    Caching {
        write_protected: device & 0x80 != 0,
        write_cache,
        fua: device & 0x10 != 0,
    }
}

const STATUS_GOOD: u8 = 0x00;
const STATUS_CHECK_CONDITION: u8 = 0x02;
const STATUS_CONDITION_MET: u8 = 0x04;
const STATUS_BUSY: u8 = 0x08;
const STATUS_TASK_SET_FULL: u8 = 0x28;

pub const KEY_NO_SENSE: u8 = 0x0;
const KEY_RECOVERED: u8 = 0x1;
const KEY_NOT_READY: u8 = 0x2;
const KEY_ILLEGAL_REQUEST: u8 = 0x5;
const KEY_UNIT_ATTENTION: u8 = 0x6;
const KEY_ABORTED: u8 = 0xb;

/// Why a command ended with `CHECK CONDITION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sense {
    pub key: u8,
    /// The additional sense code and its qualifier.
    pub code: u8,
    pub qualifier: u8,
    /// Whether it tells of an earlier command that had already ended.
    pub deferred: bool,
}

/// Sense data in fixed or descriptor format; `None` for anything else.
pub fn sense(data: &[u8]) -> Option<Sense> {
    let response = data.first()? & 0x7f;
    let at = |index: usize| data.get(index).copied().unwrap_or(0);
    let (key, code, qualifier) = match response {
        0x70 | 0x71 => (data.get(2)? & 0xf, at(12), at(13)),
        0x72 | 0x73 => (data.get(1)? & 0xf, at(2), at(3)),
        _ => return None,
    };
    Some(Sense {
        key,
        code,
        qualifier,
        deferred: response & 1 != 0,
    })
}

/// What the end of a command means to the driver that sent it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// The target did not run it, or stopped it: it may be sent again.
    Retry,
    /// The target has no room for it, or is starting: it may be sent again
    /// a little later.
    Busy,
    /// The target lost what an earlier command, which had ended well,
    /// wrote, and did not run this one: it may be sent again.
    LostWrite,
    /// The target does not know the command or a field of it.
    Unsupported,
    Failed,
}

/// The outcome of a command that ended with `status` and the sense data
/// `data`.
pub fn outcome(status: u8, data: &[u8]) -> Outcome {
    match status {
        STATUS_GOOD | STATUS_CONDITION_MET => return Outcome::Done,
        STATUS_BUSY | STATUS_TASK_SET_FULL => return Outcome::Busy,
        STATUS_CHECK_CONDITION => {}
        _ => return Outcome::Failed,
    }
    let Some(sense) = sense(data) else {
        return Outcome::Retry;
    };
    if sense.deferred {
        return match sense.key {
            KEY_NO_SENSE | KEY_RECOVERED => Outcome::Retry,
            _ => Outcome::LostWrite,
        };
    }
    match sense.key {
        KEY_NO_SENSE | KEY_RECOVERED => Outcome::Done,
        KEY_UNIT_ATTENTION | KEY_ABORTED => Outcome::Retry,
        // In the process of becoming ready.
        KEY_NOT_READY if (sense.code, sense.qualifier) == (0x04, 0x01) => Outcome::Busy,
        KEY_ILLEGAL_REQUEST => Outcome::Unsupported,
        _ => Outcome::Failed,
    }
}
