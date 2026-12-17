//! The read-only subset of SCSI / ATA Translation for disk identification
//! and SMART. Construct the ATA task file from scratch. No caller-supplied
//! address, length or arbitrary opcode reaches the controller.
use super::{command, fis::Command, Identify};

pub const INQUIRY: u8 = 0x12;
pub const START_STOP_UNIT: u8 = 0x1b;
pub const CK_COND: u8 = 0x20;
const ATA_PASS_THROUGH_16: u8 = 0x85;
const ATA_PASS_THROUGH_12: u8 = 0xa1;
const SMART_SIGNATURE: [u8; 2] = [0x4f, 0xc2];
const READ_DATA: u8 = 0xd0;
const READ_THRESHOLDS: u8 = 0xd1;
pub const RETURN_STATUS: u8 = 0xda;

impl Identify {
    /// Returns the 36 bytes of a standard SCSI INQUIRY response.
    pub fn inquiry(&self) -> [u8; 36] {
        let mut reply = [0u8; 36];
        reply[..5].copy_from_slice(&[
            if self.packet { 5 } else { 0 },
            (self.packet as u8) << 7,
            5,
            2,
            31,
        ]);
        reply[8..].fill(b' ');
        reply[8..11].copy_from_slice(b"ATA");
        for (field, value) in [(16..32, &self.model), (32..36, &self.firmware)] {
            for (byte, b) in reply[field].iter_mut().zip(value.bytes()) {
                *byte = b;
            }
        }
        reply
    }
}

/// The read-only commands accepted through ATA pass-through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    Identify,
    LogDirectory,
    Smart(u8),
}

impl Query {
    /// Accepts only the supported 12-byte and 16-byte SCSI commands.
    pub fn parse(cdb: &[u8]) -> Option<Self> {
        let (op, feature) = match (cdb.first()?, cdb.len()) {
            (&ATA_PASS_THROUGH_16, 16) => (cdb[14], cdb[4]),
            (&ATA_PASS_THROUGH_12, 12) => (cdb[9], cdb[3]),
            _ => return None,
        };
        match op {
            command::IDENTIFY => Some(Self::Identify),
            // hdparm asks for the GPL directory. Reading arbitrary logs
            // can consume the error record needed by NCQ recovery.
            command::READ_LOG_EXT if cdb.len() == 16 && cdb[7..13] == [0; 6] => {
                Some(Self::LogDirectory)
            }
            command::SMART if matches!(feature, READ_DATA | READ_THRESHOLDS | RETURN_STATUS) => {
                Some(Self::Smart(feature))
            }
            _ => None,
        }
    }

    /// Builds the task file without copying arbitrary caller registers.
    pub fn command(self) -> Command {
        let feature = match self {
            Self::Identify => return Command::identify(false),
            Self::LogDirectory => return Command::log(0),
            Self::Smart(feature) => feature,
        };
        let mut fis = Command::new(command::SMART);
        fis.0[3] = feature;
        fis.0[5..7].copy_from_slice(&SMART_SIGNATURE);
        fis.0[12] = u8::from(feature != RETURN_STATUS);
        fis
    }
}

/// Descriptor sense with an ATA return descriptor for CK_COND.
pub fn sense(fis: &[u8; 20]) -> [u8; 22] {
    [
        0x72, 1, 0, 0x1d, 0, 0, 0, 14, 9, 12, 0, fis[3], fis[13], fis[12], fis[8], fis[4], fis[9],
        fis[5], fis[10], fis[6], fis[7], fis[2],
    ]
}
