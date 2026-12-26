//! BAR 0 byte offsets and register fields.
pub const WINDOW: usize = 0x10000;
pub const CTRL: usize = 0;
pub const STATUS: usize = 0x08;
pub const EECD: usize = 0x10;
pub const EERD: usize = 0x14;
pub const CTRL_EXT: usize = 0x18;
pub const MDIC: usize = 0x20;
pub const ICR: usize = 0xc0;
pub const ICS: usize = 0xc8;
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
pub const DISABLE_ACK_INTERRUPT: u32 = 1 << 12;
pub const EXTENDED_RX: u32 = 1 << 15;
pub const DISABLE_STORAGE: u32 = 1 | (1 << 6) | (1 << 7);
pub const BUFFER: usize = 4096;
pub const SIZE_4096: u32 = (1 << 25) | (3 << 16);

pub const fn rx(i: usize) -> usize {
    if i < 4 {
        0x2800 + 256 * i
    } else {
        rx_advanced(i)
    }
}

pub const fn tx(i: usize) -> usize {
    if i < 4 {
        0x3800 + 256 * i
    } else {
        tx_advanced(i)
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
// SMB_CONTROL, POWER_CONTROL and ULP_CONTROL are (PHY page, register).
pub const SMB_CONTROL: (u16, u16) = (769, 23);
pub const SMB_FORCE: u16 = 1;
pub const POWER_CONTROL: (u16, u16) = (770, 17);
pub const K1: u16 = 1 << 14;
pub const ULP_CONTROL: (u16, u16) = (779, 16);
pub const ULP_OPTIONS: u16 = 0x1d74;
pub const ULP_START: u16 = 1;

pub const fn rx_advanced(i: usize) -> usize {
    0xc000 + 64 * i
}

pub const fn tx_advanced(i: usize) -> usize {
    0xe000 + 64 * i
}
pub const IOSFPC: usize = 0xf28;
pub const IOSF_READ_LIMIT: u32 = 1 << 16;
pub const TX_COUNT_DESCRIPTORS: u32 = 1 << 22;
pub const SOFTWARE_FLUSH: u32 = 1 << 26;

// Packet RAM, pause frames and firmware ownership.
pub const PBA: usize = 0x1000;
pub const RXPBS: usize = 0x2404;
pub const TXPBS: usize = 0x3404;
pub const RX_34K: u32 = 34 | (2 << 6);
pub const TX_20K: u32 = 20 | (4 << 24);
pub const RX_82580_KIB: [u32; 11] = [36, 72, 144, 1, 2, 4, 8, 16, 35, 70, 140];
pub const MAX_JUMBO: u32 = 0x2600;
pub const FCAL: usize = 0x28;
pub const FCAH: usize = 0x2c;
pub const FCT: usize = 0x30;
pub const PAUSE_LOW: u32 = 0x00c28001;
pub const PAUSE_HIGH: u32 = 0x0100;
pub const PAUSE_TYPE: u32 = 0x8808;
pub const FCTTV: usize = 0x170;
pub const FCRTL: usize = 0x2160;
pub const FCRTH: usize = 0x2168;
pub const PCH_LOW: u32 = 0x5048;
pub const PCH_HIGH: u32 = 0x5c20;
pub const XON: u32 = 1 << 31;
pub const REFRESH: usize = 0x5f40;
pub const RX_PAUSE: u32 = 1 << 27;
pub const TX_PAUSE: u32 = 1 << 28;
pub const MANC: usize = 0x5820;
pub const BLOCK_RESET: u32 = 1 << 18;
pub const RECEIVE_TCO: u32 = 1 << 17;
pub const IPV6_EX_DISABLE: u32 = 1 << 16;
pub const LENGTH_ERROR_FILTER: u32 = 1 << 18;
pub const SWSM: usize = 0x5b50;
pub const SMBI: u32 = 1;
pub const SWESMBI: u32 = 2;
pub const SW_FW_SYNC: usize = 0x5b5c;
pub const PHY_LOCK: [u32; 4] = [2, 4, 32, 64];
pub const EEPROM_LOCK: u32 = 1;
pub const PORT_SHIFT: u32 = 2;
pub const PHY_RESET: u32 = 1 << 31;
pub const PHY_PM: usize = 0xe14;
pub const LOW_POWER_LINK: u32 = (1 << 1) | (1 << 5);
pub const PHY_READY_225: u32 = 1 << 8;
pub const IPCNFG: usize = 0xe38;
pub const EEER: usize = 0xe30;
pub const EEE_ADVERTISE: u32 = 3 << 2;
pub const EEE_MULTIGIG: u32 = 1 << 4;
pub const EEE_ENABLE: u32 = 7 << 16;
pub const PHY_REVISION: u16 = 3;
pub const ADVERTISE: u16 = 4;
pub const PARTNER: u16 = 5;
pub const COPPER_MODES: u16 = 15 << 5;
pub const PAUSE: u16 = 1 << 10;
pub const ASYM: u16 = 1 << 11;
pub const GIG_CONTROL: u16 = 9;
pub const GIG_FULL: u16 = 1 << 9;
pub const GIG_HALF: u16 = 1 << 8;
pub const MMD_ACCESS: u16 = 13;
pub const MMD_DATA: u16 = 14;
pub const MMD_AN: u16 = 7;
pub const MMD_DATA_MODE: u16 = 1 << 14;
pub const MULTIGIG_AN: u16 = 32;
pub const MULTIGIG_FULL: u16 = 1 << 7;

// 82574 and chipset MAC workarounds.
pub const GCR: usize = 0x5b00;
pub const GCR2: usize = 0x5b64;
pub const GCR_REQUIRED: u32 = 1 << 22;
pub const PCIE_COMPLETION_FIX: u32 = 1;
pub const CTRL_RESERVED_74: u32 = 1 << 29;
pub const EXT_RESERVED_74: u32 = 1 << 23;
pub const EXT_REQUIRED: u32 = 1 << 22;
pub const EXT_PHY_POWER: u32 = 1 << 20;
pub const EXT_POWER_GATE: u32 = 1 << 3;
pub const TARC_RESERVED_74: u32 = 15 << 27;
pub const TARC_REQUIRED_74: u32 = 1 << 26;
pub const TARC1: usize = 0x3940;
pub const TARC_PCH: u32 = (3 << 23) | (3 << 26);
pub const TARC1_PCH: u32 = (1 << 24) | (1 << 26) | (1 << 28) | (1 << 30);
pub const PBECCSTS: usize = 0x100c;
pub const ECC_ENABLE: u32 = 1 << 16;
pub const MEMORY_ERRORS: u32 = 1 << 19;
pub const KABGTXD: usize = 0x3004;
pub const BIAS: u32 = 5 << 16;
pub const RESET_ALLOWED: u32 = 1 << 6;
pub const GATE_CONFIG: u32 = 1 << 7;
pub const LAN_INIT: u32 = 1 << 9;
pub const FEXTNVM3: usize = 0x3c;
pub const PHY_COUNTER: u32 = 3 << 26;
pub const PHY_50MS: u32 = 2 << 26;
pub const FEXTNVM4: usize = 0x24;
pub const BEACON_MASK: u32 = 7;
pub const BEACON_8US: u32 = 7;
pub const BEACON_16US: u32 = 3;
pub const FEXTNVM6: usize = 0x10;
pub const REQUEST_PLL: u32 = 1 << 8;
pub const EXTEND_K1: u32 = 1 << 9;
pub const K1_OFF: u32 = 1 << 31;
pub const PCIE_ANALOG: usize = 0xf18;
pub const KUMERAN: usize = 0x34;
pub const KUMERAN_READ: u32 = 1 << 21;
pub const KUMERAN_CONFIG: u32 = 7 << 16;
pub const KUMERAN_K1: u32 = 2;
pub const PCI_LTR: u16 = 0xa8;
pub const LTR_VALUE: u32 = 1023;
pub const GAP_MASK: u32 = 1023;

// PCH PHY addresses are (page, register). The page selector is on PHY 1.
pub const HOST_WAKE: (u16, u16) = (769, 17);
pub const WAKE_BIT: u16 = 1 << 4;
pub const INBAND: (u16, u16) = (770, 18);
pub const INBAND_TIMEOUT: u16 = 63 << 8;
pub const FIFO_CONTROL: (u16, u16) = (770, 16);
pub const PREAMBLE: u16 = 7 << 12;
pub const LPI_CONTROL: (u16, u16) = (772, 20);
pub const LPI_SPEEDS: u16 = 3 << 13;
pub const PLL_GATE: (u16, u16) = (772, 28);
pub const GATE_MASK: u16 = 2047;
pub const K1_CLOCK: u16 = 1 << 9;
pub const PTR_GAP: (u16, u16) = (776, 20);
pub const GAP_FIELD: u16 = 1023 << 2;
pub const GAP_SLOW: u16 = 0xc023;
pub const EMI_ADDRESS: u16 = 16;
pub const EMI_DATA: u16 = 17;
pub const RX_CONFIG_LV: u16 = 0x3412;
pub const RX_CONFIG_LPT: u16 = 0xb20c;
pub const LPI_TIMER: u16 = 0x4805;

// I210/I211 internal NVM and PLL calibration.
pub const SINGLE_PORT_WINDOW: usize = 0x13000;
pub const FLASH_PRESENT: u32 = 1 << 19;
pub const MDIC_CONFIG: usize = 0xe04;
pub const EXTERNAL_MDIO: u32 = 1 << 31;
pub const WUC: usize = 0x5800;
pub const INVM: usize = 0x12120;
pub const AUTOLOAD_BUS: usize = 0x12024;
pub const PLL_WORD: u32 = 10;
pub const PLL_DEFAULT: u32 = 0x202f;
pub const PLL_OVERRIDE: u32 = 1 << 4;
pub const PLL_PAGE_SELECT: u16 = 22;
pub const PLL_PAGE: u16 = 252;
pub const PLL_FREQUENCY: u16 = 14;
pub const EXT_SERDES_POWER: u32 = 1 << 18;
pub const PMCSR: u16 = 0x44;
pub const D3: u16 = 3;
pub const FEXTNVM12: usize = 0x5bc0;
pub const POWER_MODE: u32 = 3 << 22;
pub const POWER_P1: u32 = 2 << 22;
pub const PHY_TIMEOUTS: (u16, u16) = (770, 21);
pub const EXIT_TIMEOUT: u16 = 63 << 6;
pub const EXIT_P1: u16 = 60 << 6;
pub const MDIO_MODE: (u16, u16) = (769, 16);
pub const MDIO_SLOW: u16 = 1 << 10;
pub const MSE_THRESHOLD: u16 = 0x84f;
pub const MSE_LINK_DOWN: u16 = 0x2411;
pub const PHY_OVERRIDE: u32 = 1 << 16;
pub const PHY_VALUE: u32 = 1 << 17;
pub const LCD_READY: u32 = 1 << 2;
pub const FEXTNVM: usize = 0x28;
pub const SOFTWARE_CONFIG: u32 = 1 << 27;
pub const PHY_CTRL: usize = 0xf10;
pub const GBE_DISABLE: u32 = 1 << 6;
pub const OEM_BITS: (u16, u16) = (0, 25);
pub const OEM_LPLU: u16 = 1 << 2;
pub const OEM_GBE_DISABLE: u16 = 1 << 6;
pub const OEM_RESTART: u16 = 1 << 10;
pub const COPPER_CONFIG: u16 = 22;
pub const ASSERT_CRS: u16 = 1 << 15;
pub const DOWNSHIFT: u16 = 3 << 10;
pub const CROSSOVER: u16 = 18;
pub const CROSSOVER_MASK: u16 = 3 << 9;
pub const AUTO_CROSSOVER: u16 = 1 << 10;
pub const IGP_AUTO_CROSSOVER: u16 = 1 << 12;
pub const PHY_SOFT_RESET: u16 = 1 << 15;
pub const BM_REV2: u16 = 0xcb1;
pub const BM_DOWNSHIFT: u16 = 1 << 11;
pub const REVERSE_POLARITY: u16 = 2;
pub const BIAS_SELECT: u16 = 29;
pub const BIAS_DATA: u16 = 30;
pub const RECEIVE_ERRORS: u16 = 21;
pub const GIG_STATUS: u16 = 10;
pub const M88_CONTROL: u16 = 16;
pub const M88_CROSSOVER: u16 = 3 << 5;
pub const M88_CRS: u16 = 1 << 11;

pub const STREAM_INTERVAL: u32 = 196;
pub const BULK_INTERVAL: u32 = 976;
/// The longest gap, about 17 ms.
pub const LONGEST_INTERVAL: u32 = 0xffff;
pub const PRESERVE_COUNTER: u32 = 1 << 31;
