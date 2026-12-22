//! Host and port register offsets in bytes, and their bit fields.

pub const ABAR: u8 = 5;
pub const CAP: usize = 0;
pub const GHC: usize = 4;
pub const IRQ: usize = 8;
pub const PI: usize = 12;
pub const CAP2: usize = 0x24;
pub const BOHC: usize = 0x28;
pub const PORT_BASE: usize = 0x100;
pub const PORT_SIZE: usize = 0x80;

pub const AE: u32 = 1 << 31;
pub const HR: u32 = 1;
pub const INTERRUPT_ENABLE: u32 = 1 << 1;
pub const ENABLE: u32 = AE | INTERRUPT_ENABLE;
pub const BIOS_HANDOFF: u32 = 1;
pub const BIOS_OWNED: u32 = 1;
pub const OS_OWNED: u32 = 1 << 1;
pub const BIOS_BUSY: u32 = 1 << 4;

pub const CLB: usize = 0;
pub const FB: usize = 8;
pub const IS: usize = 0x10;
pub const IE: usize = 0x14;
pub const CMD: usize = 0x18;
pub const TFD: usize = 0x20;
pub const SIG: usize = 0x24;
pub const SSTS: usize = 0x28;
pub const SCTL: usize = 0x2c;
pub const SERR: usize = 0x30;
pub const SACT: usize = 0x34;
pub const CI: usize = 0x38;

pub const ST: u32 = 1;
pub const SUD: u32 = 1 << 1;
pub const POD: u32 = 1 << 2;
pub const FRE: u32 = 1 << 4;
pub const FR: u32 = 1 << 14;
pub const CR: u32 = 1 << 15;
pub const ATAPI: u32 = 1 << 24;

pub const DET: u32 = 0xf;
pub const COMRESET: u32 = 1;
pub const LINK_UP: u32 = 3;
pub const NO_PARTIAL_OR_SLUMBER: u32 = 3 << 8;
pub const BSY: u32 = 1 << 7;
pub const DRQ: u32 = 1 << 3;
pub const ATA_SIGNATURE: u32 = 0x0000_0101;
pub const ATAPI_SIGNATURE: u32 = 0xeb14_0101;

const DHRS: u32 = 1;
const PSS: u32 = 1 << 1;
const SDBS: u32 = 1 << 3;
const PCS: u32 = 1 << 6;
const PRCS: u32 = 1 << 22;
const OFS: u32 = 1 << 24;
const IFS: u32 = 1 << 27;
const HBDS: u32 = 1 << 28;
const HBFS: u32 = 1 << 29;
pub const TFES: u32 = 1 << 30;
pub const LINK: u32 = PRCS | PCS;
/// Without the interface error that is not fatal, bit 26: the controller has
/// dealt with that itself.
pub const ERRORS: u32 = TFES | HBFS | HBDS | IFS | OFS | LINK;
pub const EVENTS: u32 = ERRORS | SDBS | PSS | DHRS;
