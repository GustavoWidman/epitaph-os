//! SATA register FISes and the NCQ command error log.

use super::command::*;

const PACKET_BYTE_LIMIT: u16 = 0xf800;
const DSM_TRIM: u8 = 1;
const REGISTER_H2D: u8 = 0x27;
const COMMAND: u8 = 0x80;
const LBA: u8 = 0x40;
const BUSY: u8 = 0x80;
const READY: u8 = 0x40;
const DEVICE_FAULT: u8 = 0x20;
const DATA_REQUEST: u8 = 8;
const ERROR: u8 = 1;
const INTERFACE_CRC: u8 = 0x80;
const UNCORRECTABLE: u8 = 0x40;
const ID_NOT_FOUND: u8 = 0x10;
const ABORTED: u8 = 4;

/// The 20 bytes of a host-to-device register FIS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command(pub [u8; 20]);

impl Command {
    /// Builds a register FIS with the given command byte.
    pub fn new(op: u8) -> Self {
        let mut fis = [0; 20];
        fis[0..3].copy_from_slice(&[REGISTER_H2D, COMMAND, op]);
        Self(fis)
    }

    /// Requests a 512-byte ATA or ATAPI identification page.
    pub fn identify(packet: bool) -> Self {
        Self::new(if packet { IDENTIFY_PACKET } else { IDENTIFY })
    }

    /// Issues an ATAPI packet with optional DMA data transfer.
    pub fn packet(dma: bool) -> Self {
        let mut fis = Self::new(PACKET);
        fis.0[3] = u8::from(dma);
        fis.0[5..7].copy_from_slice(&PACKET_BYTE_LIMIT.to_le_bytes());
        fis
    }

    /// Reads one 512-byte log page by number.
    pub fn log(page: u8) -> Self {
        let mut fis = Self::new(READ_LOG_EXT);
        fis.0[4] = page;
        fis.0[7] = LBA;
        fis.0[12] = 1;
        fis
    }

    /// Sends one 512-byte block of TRIM descriptors.
    pub fn trim() -> Self {
        let mut fis = Self::new(DATA_SET_MANAGEMENT);
        fis.0[3] = DSM_TRIM;
        fis.0[12] = 1;
        fis
    }

    /// Encodes a transfer in logical sectors with an optional NCQ tag.
    pub fn data(
        lba: u64,
        count: u32,
        write: bool,
        fua: bool,
        extended: bool,
        tag: Option<u8>,
    ) -> Option<Self> {
        if count == 0
            || count > if extended { 65536 } else { 256 }
            || lba.checked_add(u64::from(count))? > 1 << if extended { 48 } else { 28 }
            || fua && !(extended && write)
            || tag.is_some_and(|n| n >= 32 || !extended)
        {
            return None;
        }
        let op = match (tag, extended, write, fua) {
            (Some(_), _, false, _) => READ_FPDMA_QUEUED,
            (Some(_), _, true, _) => WRITE_FPDMA_QUEUED,
            (_, false, false, _) => READ_DMA,
            (_, false, true, _) => WRITE_DMA,
            (_, true, false, _) => READ_DMA_EXT,
            (_, true, true, false) => WRITE_DMA_EXT,
            (_, true, true, true) => WRITE_DMA_FUA_EXT,
        };
        let mut cmd = Self::new(op);
        let fis = &mut cmd.0;
        let addr = lba.to_le_bytes();
        fis[4..7].copy_from_slice(&addr[..3]);
        fis[7] = LBA;
        if extended {
            fis[8..11].copy_from_slice(&addr[3..6]);
        } else {
            fis[7] |= addr[3];
        }
        if let Some(n) = tag {
            fis[3] = count as u8;
            fis[11] = (count >> 8) as u8;
            fis[12] = n << 3;
            fis[7] |= (fua as u8) << 7;
        } else {
            fis[12] = count as u8;
            if extended {
                fis[13] = (count >> 8) as u8;
            }
        }
        Some(cmd)
    }
}

/// Byte offsets within the AHCI received-FIS area.
pub const PIO: usize = 0x20;
pub const D2H: usize = 0x40;
pub const SDB: usize = 0x58;

/// The status and error bytes of the ATA task file, in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub u8, pub u8);

impl Status {
    /// Reports task file errors and device faults.
    pub fn failed(self) -> bool {
        self.0 & (DEVICE_FAULT | ERROR) != 0
    }
    /// Whether a disk refused the data because the cable changed it on
    /// the way: worth sending again, unless the medium failed as well. A
    /// packet device keeps a sense key where a disk has this bit.
    pub fn garbled(self) -> bool {
        self.0 & (DEVICE_FAULT | ERROR) == ERROR
            && self.1 & (INTERFACE_CRC | UNCORRECTABLE) == INTERFACE_CRC
    }
    /// Whether the device ended the command with an error of its own, such as
    /// one for a command it does not know, and is ready for the next one. A
    /// reset does not help then. `packet` says that it is a packet device.
    pub fn refused(self, packet: bool) -> bool {
        self.failed()
            && self.0 & (BUSY | READY | DATA_REQUEST) == READY
            && (packet || self.1 & INTERFACE_CRC == 0)
    }
    /// Describes the first error indicated by the task file.
    pub fn reason(self) -> &'static str {
        match (self.0, self.1) {
            (status, _) if status & DEVICE_FAULT != 0 => "device fault",
            (status, _) if status & ERROR == 0 => "success",
            (_, error) if error & INTERFACE_CRC != 0 => "interface CRC error",
            (_, error) if error & UNCORRECTABLE != 0 => "uncorrectable data",
            (_, error) if error & ID_NOT_FOUND != 0 => "address not found",
            (_, error) if error & ABORTED != 0 => "command aborted",
            _ => "device error",
        }
    }
}

/// The command singled out by the NCQ command error log.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrorLog {
    /// The failed queue slot, numbered from zero.
    pub tag: u8,
    /// The device response to that command.
    pub status: Status,
    /// The failing logical sector number.
    pub lba: u64,
}

impl ErrorLog {
    /// Checks the 512-byte NCQ error log against the active tag mask.
    pub fn parse(page: &[u8], active: u32) -> Option<Self> {
        if page.len() != 512
            || page[0] & 0x80 != 0
            || page.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) != 0
        {
            return None;
        }
        let tag = page[0] & 31;
        let status = Status(page[2], page[3]);
        if active & (1 << tag) == 0 || !status.failed() {
            return None;
        }
        let lba = u64::from_le_bytes([page[4], page[5], page[6], page[8], page[9], page[10], 0, 0]);
        Some(Self { tag, status, lba })
    }
}
