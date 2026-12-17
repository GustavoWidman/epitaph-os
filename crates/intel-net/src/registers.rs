//! BAR 0 byte offsets and register fields.
pub const WINDOW: usize = 0x10000;
pub const CTRL: usize = 0;
pub const STATUS: usize = 0x08;
pub const EECD: usize = 0x10;
pub const EERD: usize = 0x14;
pub const CTRL_EXT: usize = 0x18;
pub const MDIC: usize = 0x20;
pub const ICR: usize = 0xc0;
pub const ITR: usize = 0xc4;
pub const IMS: usize = 0xd0;
pub const IMC: usize = 0xd8;
pub const RCTL: usize = 0x100;
pub const TCTL: usize = 0x400;
pub const TIPG: usize = 0x410;
pub const RXCSUM: usize = 0x5000;
pub const RLPML: usize = 0x5004;
pub const RFCTL: usize = 0x5008;
pub const RAL: usize = 0x5400;
pub const RAH: usize = 0x5404;
pub const MRQC: usize = 0x5818;
pub const RETA: usize = 0x5c00;
pub const RSSRK: usize = 0x5c80;

pub const MASTER_DISABLE: u32 = 1 << 2;
pub const AUTO_SPEED: u32 = 1 << 5;
pub const LINK_UP: u32 = 1 << 6;
pub const FORCE_SPEED_DUPLEX: u32 = 3 << 11;
pub const RESET: u32 = 1 << 26;
pub const VLAN_STRIP: u32 = 1 << 30;
pub const DRIVER_LOADED: u32 = 1 << 28;
pub const FULL: u32 = 1;
pub const UP: u32 = 1 << 1;
pub const FAST: u32 = 1 << 6;
pub const GIGABIT: u32 = 1 << 7;
pub const MASTER_ACTIVE: u32 = 1 << 19;
pub const MULTIGIG: u32 = 1 << 22;
pub const AUTO_READ: u32 = 1 << 9;
pub const READ_START: u32 = 1;
pub const READ_DONE: u32 = 2;
pub const NVM_SUM: u16 = 0xbaba;
pub const NVM_WORDS: usize = 64;
pub const ADDRESS_VALID: u32 = 1 << 31;
pub const LSC: u32 = 1 << 2;
pub const RX_TIMER: u32 = 1 << 7;
pub const TX_WRITEBACK: u32 = 1;
pub const ENABLE: u32 = 1 << 1;
pub const UNICAST_PROMISC: u32 = 1 << 3;
pub const MULTICAST_PROMISC: u32 = 1 << 4;
pub const LONG_PACKET: u32 = 1 << 5;
pub const BROADCAST: u32 = 1 << 15;
pub const STRIP_CRC: u32 = 1 << 26;
pub const PAD: u32 = 1 << 3;
pub const COLLISION_THRESHOLD: u32 = 15 << 4;
pub const COLLISION_DISTANCE: u32 = 63 << 12;
pub const RETRANSMIT_LATE: u32 = 1 << 24;
pub const COPPER_GAP: u32 = 8 | (8 << 10) | (6 << 20);
pub const CHECKSUM: u32 = (1 << 8) | (1 << 9) | (1 << 13);
pub const RSS_FIELDS: u32 = 0x3f << 16;
pub const RSS_UDP: u32 = 3 << 22;
pub const EXTENDED_RX: u32 = 1 << 15;
pub const DISABLE_STORAGE: u32 = 1 | (1 << 6) | (1 << 7);
pub const BUFFER: usize = 4096;
pub const SIZE_4096: u32 = (1 << 25) | (3 << 16);

pub const fn rx(i: usize) -> usize {
    if i < 4 {
        0x2800 + 256 * i
    } else {
        0xc000 + 64 * i
    }
}

pub const fn tx(i: usize) -> usize {
    if i < 4 {
        0x3800 + 256 * i
    } else {
        0xe000 + 64 * i
    }
}
pub const BASE_HIGH: usize = 4;
pub const LENGTH: usize = 8;
pub const SPLIT: usize = 12;
pub const HEAD: usize = 16;
pub const TAIL: usize = 24;
pub const DCTL: usize = 40;
pub const ONE_BUFFER: u32 = 1 << 25;
pub const DROP_FULL: u32 = 1 << 31;
pub const QUEUE_ENABLE: u32 = 1 << 25;
pub const DESCRIPTOR_UNITS: u32 = 1 << 24;
pub const RX_THRESHOLDS: u32 = 8 | (8 << 8) | (1 << 16);
pub const TX_THRESHOLDS: u32 = 8 | (1 << 8) | (1 << 16);

// 82574 routes causes through four-bit fields.
pub const EIAC_74: usize = 0xdc;
pub const IVAR_74: usize = 0xe4;
pub const EITR_74: usize = 0xe8;
pub const RXQ: u32 = 1 << 20;
pub const TXQ: u32 = 1 << 22;
pub const OTHER: u32 = 1 << 24;
pub const VECTOR_74: u32 = 8;
pub const EVERY_WRITEBACK: u32 = 1 << 31;
pub const PBA_CLEAR: u32 = 1 << 31;
pub const AUTO_MASK: u32 = 1 << 27;
pub const EXT_AUTO_MASK: u32 = 1 << 24;

// 82576 and later mask vectors, independently of the legacy causes.
pub const GPIE: usize = 0x1514;
pub const EIMS: usize = 0x1524;
pub const EIMC: usize = 0x1528;
pub const EIAC: usize = 0x152c;
pub const EIAM: usize = 0x1530;
pub const EITR: usize = 0x1680;
pub const IVAR: usize = 0x1700;
pub const IVAR_MISC: usize = 0x1740;
pub const VECTOR: u32 = 1 << 7;
pub const MSIX_MODE: u32 = (1 << 31) | (1 << 30) | (1 << 4) | 1;
/// 64 ticks of 256 ns. A burst shares a vector for about 16 us.
pub const INTERVAL: u32 = 64;

// Management engine and PCH power management.
pub const EXTCNF: usize = 0xf00;
pub const SWFLAG: u32 = 1 << 5;
pub const H2ME: usize = 0x5b50;
pub const FWSM: usize = 0x5b54;
pub const FW_VALID: u32 = 1 << 15;
pub const ULP_DONE: u32 = 1 << 10;
pub const ULP: u32 = 1 << 11;
pub const ENFORCE: u32 = 1 << 12;
pub const FORCE_SMBUS: u32 = 1 << 11;
pub const FEXTNVM7: usize = 0xe4;
pub const SMB_PERST: u32 = 1 << 5;
pub const FEXTNVM11: usize = 0x5bbc;
pub const DISABLE_MULR_FIX: u32 = 1 << 13;
pub const TARC: usize = 0x3840;
pub const REQUEST_MASK: u32 = 3 << 28;
pub const TWO_REQUESTS: u32 = 2 << 28;
pub const PCI_RING_STATUS: u16 = 0xe4;
pub const FLUSH_REQUIRED: u16 = 1 << 8;
pub const FLUSH_THRESHOLDS: u32 = 31 | (1 << 8) | DESCRIPTOR_UNITS;
pub const THRESHOLD_MASK: u32 = (1 << 14) - 1;
pub const LTRV: usize = 0xf8;
pub const SEND_LTR: u32 = 1 << 30;
pub const LTR_REQUEST: u32 = 1 << 15;
pub const PHY_READ: u32 = 2 << 26;
pub const PHY_WRITE: u32 = 1 << 26;
pub const PHY_READY: u32 = 1 << 28;
pub const PHY_ERROR: u32 = 1 << 30;
pub const PHY_PAGE: u16 = 31;
pub const PHY_CONTROL: u16 = 0;
pub const POWER_DOWN: u16 = 1 << 11;
pub const ISOLATE: u16 = 1 << 10;
pub const NEGOTIATE: u16 = 1 << 12;
pub const RESTART: u16 = 1 << 9;
pub const SMB_CONTROL: (u16, u16) = (769, 23);
pub const SMB_FORCE: u16 = 1;
pub const POWER_CONTROL: (u16, u16) = (770, 17);
pub const K1: u16 = 1 << 14;
pub const ULP_CONTROL: (u16, u16) = (779, 16);
pub const ULP_OPTIONS: u16 = 0x1d74;
pub const ULP_START: u16 = 1;
