//! The pages the identify commands return.

use alloc::vec::Vec;

use crate::HostMemory;

/// Bytes of an identify page.
pub(crate) const LEN: usize = 4096;

fn u16_at(page: &[u8; LEN], at: usize) -> u16 {
    u16::from_le_bytes([page[at], page[at + 1]])
}

fn u32_at(page: &[u8; LEN], at: usize) -> u32 {
    u32::from(u16_at(page, at)) | u32::from(u16_at(page, at + 2)) << 16
}

fn u64_at(page: &[u8; LEN], at: usize) -> u64 {
    u64::from(u32_at(page, at)) | u64::from(u32_at(page, at + 4)) << 32
}

/// What the driver uses of the identify controller page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    /// The most bytes one command moves; `None` without a limit.
    pub max_transfer: Option<u64>,
    /// How long it may take to shut down, in milliseconds; 0 if it does
    /// not say.
    pub shutdown_ms: u32,
    /// Whether it takes dataset management commands.
    pub deallocate: bool,
    /// Whether it has a volatile write cache.
    pub write_cache: bool,
    /// The blocks a write covers whole or not at all after a power cut.
    pub atomic_blocks: u32,
    pub host_memory: HostMemory,
    /// Above this it is too hot, in kelvin, if it says so.
    pub warm: Option<u16>,
    /// Above this it may stop or lose data, in kelvin, if it says so.
    pub hot: Option<u16>,
}

pub fn controller(page: &[u8; LEN]) -> Controller {
    // A power of two in units of the smallest page, which is 4 KiB on a
    // controller the driver takes.
    let max_transfer = match page[77] {
        0 => None,
        order => 4096u64
            .checked_shl(u32::from(order))
            .filter(|&max| max != 0),
    };
    Controller {
        max_transfer,
        shutdown_ms: u32_at(page, 88) / 1000,
        deallocate: u16_at(page, 520) & 1 << 2 != 0,
        write_cache: page[525] & 1 != 0,
        atomic_blocks: u32::from(u16_at(page, 528)) + 1,
        host_memory: HostMemory {
            preferred: u32_at(page, 272),
            least: u32_at(page, 276),
            least_block: u32_at(page, 332),
            most_blocks: u16_at(page, 336),
        },
        warm: Some(u16_at(page, 266)).filter(|&kelvin| kelvin != 0),
        hot: Some(u16_at(page, 268)).filter(|&kelvin| kelvin != 0),
    }
}

/// The active namespaces a list page holds, in order. A list that does not
/// count up ends where it stops doing so.
pub fn active_namespaces(page: &[u8; LEN]) -> Vec<u32> {
    let mut found: Vec<u32> = Vec::new();
    for at in (0..LEN).step_by(4) {
        let id = u32_at(page, at);
        if id <= found.last().copied().unwrap_or(0) {
            break;
        }
        found.push(id);
    }
    found
}

/// What the driver uses of an identify namespace page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub blocks: u64,
    /// `1 << block_shift` bytes a logical block: 512 to 4096.
    pub block_shift: u32,
    /// The logical blocks the namespace writes at once without reading.
    pub preferred_write: u32,
    /// The blocks a write covers whole or not at all after a power cut, if
    /// the namespace has a figure of its own.
    pub atomic_blocks: Option<u32>,
    pub write_protected: bool,
}

/// Reads a namespace the driver can use, or says why it cannot.
pub fn namespace(page: &[u8; LEN]) -> Result<Namespace, &'static str> {
    let blocks = u64_at(page, 0);
    if blocks == 0 {
        return Err("no blocks");
    }
    let formats = usize::from(page[25]) + 1;
    let in_use = page[26];
    let format = usize::from(in_use & 0xf) | usize::from(in_use >> 5 & 0b11) << 4;
    if format >= formats || format >= 64 {
        return Err("a format it does not list");
    }
    let format = u32_at(page, 128 + 4 * format);
    if format & 0xffff != 0 {
        return Err("a format with metadata");
    }
    if page[29] & 0b111 != 0 {
        return Err("end-to-end protection");
    }
    let block_shift = format >> 16 & 0xff;
    if !(9..=12).contains(&block_shift) {
        return Err("logical blocks outside 512 to 4096 bytes");
    }
    if blocks.checked_mul(1 << block_shift).is_none() {
        return Err("a size past 64 bits");
    }
    let features = page[24];
    Ok(Namespace {
        blocks,
        block_shift,
        preferred_write: match features & 1 << 4 != 0 {
            true => u32::from(u16_at(page, 64)) + 1,
            false => 1,
        },
        atomic_blocks: (features & 1 << 1 != 0).then(|| u32::from(u16_at(page, 36)) + 1),
        write_protected: page[99] & 1 != 0,
    })
}
