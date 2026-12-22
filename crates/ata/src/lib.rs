//! SATA disks, the task file they accept and AHCI's view of a command.
//! All addresses are bus addresses. No structure is overlaid on DMA memory.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;

/// ATA task file command codes.
pub mod command {
    pub const IDENTIFY: u8 = 0xec;
    pub const IDENTIFY_PACKET: u8 = 0xa1;
    pub const PACKET: u8 = 0xa0;
    pub const READ_LOG_EXT: u8 = 0x2f;
    pub const DATA_SET_MANAGEMENT: u8 = 0x06;
    pub const READ_FPDMA_QUEUED: u8 = 0x60;
    pub const WRITE_FPDMA_QUEUED: u8 = 0x61;
    pub const READ_DMA: u8 = 0xc8;
    pub const WRITE_DMA: u8 = 0xca;
    pub const READ_DMA_EXT: u8 = 0x25;
    pub const WRITE_DMA_EXT: u8 = 0x35;
    pub const WRITE_DMA_FUA_EXT: u8 = 0x3d;
    pub const FLUSH_CACHE: u8 = 0xe7;
    pub const FLUSH_CACHE_EXT: u8 = 0xea;
    pub const STANDBY_IMMEDIATE: u8 = 0xe0;
    pub const SMART: u8 = 0xb0;
}

/// Fields in the AHCI host capabilities register.
pub mod capability {
    pub const S64A: u32 = 1 << 31;
    pub const SNCQ: u32 = 1 << 30;
    const NCS: u32 = 31 << 8;
    const NP: u32 = 31;

    /// The number of command slots in each port.
    pub fn slots(cap: u32) -> u8 {
        ((cap & NCS) >> 8) as u8 + 1
    }

    /// Firmware that leaves PI empty implies every port up to CAP.NP.
    pub fn ports(cap: u32, implemented: u32) -> u32 {
        if implemented == 0 {
            u32::MAX >> (31 - (cap & NP))
        } else {
            implemented
        }
    }
}

mod feature {
    pub const DEVICE_TYPE: u16 = 0x1f << 8;
    pub const CD_ROM: u16 = 5 << 8;
    pub const PACKET_LENGTH: u16 = 3;
    pub const PACKET: u16 = 1 << 15;
    pub const LBA48: u16 = 1 << 10;
    pub const FLUSH_EXT: u16 = 1 << 13;
    pub const FUA: u16 = 1 << 6;
    pub const WWN: u16 = 1 << 8;
    pub const WRITE_CACHE: u16 = 1 << 5;
    pub const NCQ: u16 = 1 << 8;
    pub const TRIM: u16 = 1;
    pub const LONG_LOGICAL: u16 = 1 << 12;
    pub const MULTIPLE_LOGICAL: u16 = 1 << 13;
}

pub mod fis;
pub mod sat;

/// IDENTIFY DEVICE or IDENTIFY PACKET DEVICE. Sizes are in bytes, capacity
/// in logical sectors. A packet device gets its capacity from its medium.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identify {
    /// Whether the device accepts ATAPI packets.
    pub packet: bool,
    /// The model name reported by the device.
    pub model: String,
    /// The serial number assigned by the manufacturer.
    pub serial: String,
    /// The firmware revision.
    pub firmware: String,
    /// The capacity in logical sectors, or zero for removable media.
    pub sectors: u64,
    /// The logical sector size in bytes.
    pub logical: u32,
    /// The physical sector size in bytes.
    pub physical: u32,
    /// The byte offset of the first aligned logical sector.
    pub alignment: u32,
    /// The spindle speed in RPM, or one for solid-state media.
    pub rotation: Option<u16>,
    /// Whether commands can address 48-bit logical sectors.
    pub lba48: bool,
    /// Number of simultaneous FPDMA commands, or zero without NCQ.
    pub depth: u8,
    /// Whether writes support force unit access.
    pub fua: bool,
    /// Whether writes can finish in a volatile cache.
    pub cache: bool,
    /// Whether the device supports FLUSH CACHE EXT.
    pub flush_ext: bool,
    /// Maximum number of 512-byte descriptor blocks per DSM TRIM command.
    pub trim: u16,
    /// The 64-bit world wide name, when supplied.
    pub wwn: Option<u64>,
}

fn text(data: &[u8], start: usize, words: usize) -> String {
    (start * 2..(start + words) * 2)
        .map(|i| match data[i ^ 1] {
            b @ 32..=126 => char::from(b),
            _ => ' ',
        })
        .collect::<String>()
        .trim()
        .into()
}

fn valid(word: u16) -> bool {
    word >> 14 == 1
}

impl Identify {
    /// Decodes a single 512-byte IDENTIFY response.
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() != 512 {
            return Err("short identify page");
        }
        let word = |i: usize| u16::from_le_bytes([data[2 * i], data[2 * i + 1]]);
        let configuration = word(0);
        let packet = configuration & feature::PACKET != 0;
        if packet
            && (configuration & feature::DEVICE_TYPE != feature::CD_ROM
                || configuration & feature::PACKET_LENGTH > 1)
        {
            return Err("unsupported packet device");
        }
        let commands = word(83);
        let extensions = word(84);
        let lba48 = !packet && valid(commands) && commands & feature::LBA48 != 0;
        let sectors = if packet {
            0
        } else if lba48 {
            (100..104)
                .rev()
                .fold(0u64, |n, i| n << 16 | u64::from(word(i)))
        } else {
            u64::from(word(61)) << 16 | u64::from(word(60))
        };
        if !packet && (sectors == 0 || sectors > 1 << if lba48 { 48 } else { 28 }) {
            return Err("invalid disk capacity");
        }
        let sector_size = word(106);
        let logical = if packet {
            2048
        } else if valid(sector_size) && sector_size & feature::LONG_LOGICAL != 0 {
            match u32::from(word(118)) << 16 | u32::from(word(117)) {
                256 => 512,
                2048 => 4096,
                _ => return Err("unsupported logical sector size"),
            }
        } else {
            512
        };
        let physical =
            if !packet && valid(sector_size) && sector_size & feature::MULTIPLE_LOGICAL != 0 {
                logical << (sector_size & 15)
            } else {
                logical
            };
        let sector_alignment = word(209);
        let offset = u32::from(sector_alignment & 0x3fff) * logical;
        let alignment = if valid(sector_alignment) && offset < physical {
            (physical - offset) % physical
        } else {
            0
        };
        let sata = word(76);
        let enabled = word(85);
        // The validity bits in word 87 cover all three enabled feature words.
        let enabled_valid = valid(word(87));
        let management = word(169);
        let wwn = (108..112).fold(0u64, |n, i| n << 16 | u64::from(word(i)));
        Ok(Self {
            packet,
            model: text(data, 27, 20),
            serial: text(data, 10, 10),
            firmware: text(data, 23, 4),
            sectors,
            logical,
            physical,
            alignment,
            rotation: match word(217) {
                n @ (1 | 0x401..=0xfffe) => Some(n),
                _ => None,
            },
            lba48,
            depth: if lba48 && sata != 0xffff && sata & feature::NCQ != 0 {
                (word(75) as u8 & 31) + 1
            } else {
                0
            },
            fua: lba48 && valid(extensions) && extensions & feature::FUA != 0,
            cache: !packet && (!enabled_valid || enabled & feature::WRITE_CACHE != 0),
            flush_ext: lba48 && commands & feature::FLUSH_EXT != 0,
            trim: if lba48 && management != 0xffff && management & feature::TRIM != 0 {
                word(105).max(1)
            } else {
                0
            },
            wwn: (valid(extensions) && extensions & feature::WWN != 0 && wwn >> 60 == 5)
                .then_some(wwn),
        })
    }

    /// Settings such as the write cache can change during a reset. Only
    /// the device identity and the capacity used for addressing must match.
    pub fn same_device(&self, other: &Self) -> bool {
        self.packet == other.packet
            && self.model == other.model
            && self.serial == other.serial
            && self.sectors == other.sectors
            && self.logical == other.logical
    }

    /// The number of concurrent NCQ commands supported by both ends.
    pub fn queue_depth(&self, cap: u32) -> u8 {
        if cap & capability::SNCQ == 0 {
            0
        } else {
            self.depth.min(capability::slots(cap))
        }
    }
}

/// One 512-byte DSM block holds 64 ranges, each at most 65535 blocks.
pub const MAX_TRIM: u64 = 64 * 65535;

/// Encodes a range of logical sectors in one 512-byte TRIM payload.
pub fn trim(mut lba: u64, mut blocks: u64) -> Option<[u64; 64]> {
    if !(1..=MAX_TRIM).contains(&blocks) || lba.checked_add(blocks)? > 1 << 48 {
        return None;
    }
    let mut ranges = [0; 64];
    for entry in &mut ranges {
        let n = blocks.min(65535);
        *entry = n << 48 | lba;
        lba += n;
        blocks -= n;
        if blocks == 0 {
            break;
        }
    }
    Some(ranges)
}

/// The maximum byte count of a physical region descriptor.
pub const MAX_REGION: u32 = 1 << 22;

/// One AHCI physical region descriptor, with a zero-based byte count.
/// Interrupts come from command completion, never individual regions.
pub fn prd(address: u64, bytes: u32) -> Option<[u64; 2]> {
    if address & 1 != 0 || bytes & 1 != 0 || !(2..=MAX_REGION).contains(&bytes) {
        return None;
    }
    address.checked_add(u64::from(bytes) - 1)?;
    Some([address, u64::from(bytes - 1) << 32])
}

/// Builds an AHCI command header from the command table's bus address
/// and number of physical regions. The transferred byte count starts at zero.
pub fn header(table: u64, entries: u16, write: bool, packet: bool) -> [u64; 2] {
    [
        5 | (packet as u64) << 5 | (write as u64) << 6 | u64::from(entries) << 16,
        table,
    ]
}

/// Software's view of the port. AHCI reuses the command list for both
/// protocols. A queued command keeps its tag after PxCI clears, until
/// the device reports completion through PxSACT.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct Active {
    mask: u32,
    queued: bool,
}

impl Active {
    /// Each set bit names a slot owned by the controller.
    pub fn mask(self) -> u32 {
        self.mask
    }
    /// Whether PxSACT tracks the outstanding commands.
    pub fn queued(self) -> bool {
        self.queued
    }

    /// Reserve a tag for queued data or the only slot for an ordinary
    /// command. Depth zero selects ordinary commands even for data.
    pub fn reserve(&mut self, depth: u8, data: bool) -> Option<u8> {
        let queued = depth != 0 && data;
        if self.mask != 0 && !(self.queued && queued) {
            return None;
        }
        let slot = self.mask.trailing_ones() as u8;
        if slot >= depth.clamp(1, 32) {
            return None;
        }
        self.mask |= 1 << slot;
        self.queued = queued;
        Some(slot)
    }

    /// Consume a single PxSACT or PxCI snapshot. Bits that do not name
    /// outstanding transfers can neither complete nor create commands.
    pub fn reap(&mut self, remaining: u32) -> u32 {
        let done = self.mask & !remaining;
        self.mask &= remaining;
        done
    }
}

/// Returns the retry count for another attempt, or None to fail the command.
/// An NCQ error log identifies the one failed slot. Commands aborted with
/// it keep their retries, even if they have used the last one already.
pub fn retry(slot: usize, failed: u32, retries: u8) -> Option<u8> {
    const RETRIES: u8 = 5;
    if slot >= 32 || failed & (1 << slot) != 0 {
        None
    } else if failed != 0 {
        Some(retries)
    } else if retries < RETRIES {
        Some(retries + 1)
    } else {
        None
    }
}

/// The commands a stopped queue's error is put down to.
#[derive(Clone, Copy, Default)]
pub struct Blame {
    /// A mask of their slots, empty if none could be singled out.
    pub failed: u32,
    /// Their data was damaged on the cable, so another attempt can work.
    pub garbled: bool,
}

impl Blame {
    /// Like `retry`, but a command whose data the cable damaged uses up one
    /// of its retries instead of failing.
    pub fn retry(self, slot: usize, retries: u8) -> Option<u8> {
        let again = self.garbled && slot < 32 && self.failed & (1 << slot) != 0;
        retry(slot, if again { 0 } else { self.failed }, retries)
    }
}
