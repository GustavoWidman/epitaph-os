//! Intel's TCO timer. It counts down from its initial value twice, in steps
//! of 0.6 seconds. The first time it may tell the firmware by a system
//! management interrupt (SMI), and the second time it resets the machine.

use crate::{Function, Machine, Memory, Unusable};

const INTEL: u16 = 0x8086;
const ISA_BRIDGE: u16 = 0x0601;
const SMBUS: u16 = 0x0c05;

/// Where a chipset has the registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The ICH9 up to the chipsets of the fifth Core generation: behind the
    /// bridge to the ISA bus, with the bit that forbids a reset in memory.
    Bridge,
    /// Those of the eighth and later: behind the SMBus controller, with that
    /// bit in a register of the timer. The ones between have the bit where only
    /// the firmware is meant to reach it.
    Smbus,
}

/// The bridges by the upper bits of their number and a mask for those.
const BRIDGES: [(u16, u16); 14] = [
    (0x2910, 0xfff0), // ICH9
    (0x3a10, 0xfff0), // ICH10
    (0x3b00, 0xffe0), // 5 series
    (0x1c40, 0xffe0), // 6 series
    (0x1d40, 0xfffe), // C600
    (0x1e40, 0xffe0), // 7 series
    (0x8c40, 0xffe0), // 8 series
    (0x8cc0, 0xfff8), // 9 series
    (0x8d40, 0xffe0), // C610
    (0x9c40, 0xfff8), // 8 series, low power
    (0x9cc0, 0xfff0), // 9 series, low power
    (0x2310, 0xffff), // DH89xxCC
    (0x2390, 0xffff), // DH895xCC
    (0x2b9c, 0xffff), // Cougar Mountain
];

const SMBUSES: [u16; 25] = [
    0x02a3, 0x06a3, // Comet Lake
    0x18df, // Cedar Fork
    0x1bc9, // Emmitsburg
    0x34a3, 0x38a3, // Ice Lake
    0x43a3, 0xa0a3, // Tiger Lake
    0x4b23, // Elkhart Lake
    0x4d22, // Wildcat Lake
    0x4da3, // Jasper Lake
    0x51a3, 0x54a3, 0x7aa3, // Alder Lake
    0x6e23, // Nova Lake
    0x7722, // Arrow Lake
    0x7a23, // Raptor Lake
    0x7e22, 0x7f23, 0xae22, // Meteor Lake
    0x9da3, 0xa323, // Cannon Lake
    0xa822, // Lunar Lake
    0xe322, 0xe422, // Panther Lake
];

pub(crate) fn kind(function: &Function) -> Option<Kind> {
    if function.vendor != INTEL || function.device != 31 {
        return None;
    }
    match function.class {
        ISA_BRIDGE => BRIDGES
            .iter()
            .any(|(number, mask)| function.id & mask == *number)
            .then_some(Kind::Bridge),
        SMBUS => SMBUSES.contains(&function.id).then_some(Kind::Smbus),
        _ => None,
    }
}

/// Configuration registers of the bridge: the ports of power management and the
/// switch for them, and the memory with the chipset's own registers.
const PMBASE: u16 = 0x40;
const ACPI_CNTL: u16 = 0x44;
const ACPI_EN: u32 = 1 << 7;
const RCBA: u16 = 0xf0;
const RCBA_EN: u32 = 1 << 0;
/// General Control and Status, in that memory.
const GCS: u64 = 0x3410;
const GCS_NO_REBOOT: u32 = 1 << 5;

/// Configuration registers of the SMBus controller: the timer's ports and the
/// switch for them.
const TCOBASE: u16 = 0x50;
const TCOCTL: u16 = 0x54;
const TCO_BASE_EN: u32 = 1 << 8;

/// Among the ports of power management.
const SMI_EN: u16 = 0x30;
const GBL_SMI_EN: u32 = 1 << 0;
const TCO_EN: u32 = 1 << 13;
const TCO: u16 = 0x60;

/// Among the timer's ports. Any value written to the first one starts the count
/// over.
const TCO_RLD: u16 = 0x00;
const TCO1_STS: u16 = 0x04;
const TIMEOUT: u16 = 1 << 3;
const TCO2_STS: u16 = 0x06;
const SECOND_TO_STS: u16 = 1 << 1;
/// The machine did not even start after the reset.
const BOOT_STS: u16 = 1 << 2;
const TCO1_CNT: u16 = 0x08;
const NO_REBOOT: u16 = 1 << 0;
/// Reads as set after a write of 1 that did nothing but turn it over.
const NMI_NOW: u16 = 1 << 8;
const TCO_TMR_HLT: u16 = 1 << 11;
const TCO_TMR: u16 = 0x12;
const TICKS: u16 = 0x3ff;
/// The timer ignores less.
const LEAST_TICKS: u32 = 4;

pub struct Tco<M: Machine> {
    machine: M,
    /// The first of the timer's ports.
    ports: u16,
    /// Of power management, if they are known.
    power: Option<u16>,
    /// The register with [`GCS_NO_REBOOT`], in chipsets that have it there.
    gcs: Option<M::Memory>,
}

impl<M: Machine> Tco<M> {
    pub(crate) fn new(
        kind: Kind,
        config: impl Fn(u16) -> u32,
        machine: M,
    ) -> Result<Self, Unusable> {
        let (ports, power, gcs) = match kind {
            Kind::Bridge => {
                let power = (config(PMBASE) & 0xff80) as u16;
                let rcba = config(RCBA);
                if config(ACPI_CNTL) & ACPI_EN == 0 || power == 0 || rcba & RCBA_EN == 0 {
                    return Err(Unusable::NoRegisters);
                }
                let gcs = u64::from(rcba & 0xffff_c000) + GCS;
                let gcs = machine.map(gcs, 4).ok_or(Unusable::NoRegisters)?;
                (power + TCO, Some(power), Some(gcs))
            }
            Kind::Smbus => {
                let ports = (config(TCOBASE) & 0xffe0) as u16;
                if config(TCOCTL) & TCO_BASE_EN == 0 || ports == 0 {
                    return Err(Unusable::NoRegisters);
                }
                (ports, machine.event_port(), None)
            }
        };
        let tco = Self {
            machine,
            ports,
            power,
            gcs,
        };
        tco.allow_reset()?;
        Ok(tco)
    }

    fn read(&self, register: u16) -> u16 {
        self.machine.read_port16(self.ports + register)
    }

    fn write(&self, register: u16, value: u16) {
        self.machine.write_port16(self.ports + register, value);
    }

    fn control(&self) -> u16 {
        self.read(TCO1_CNT) & !NMI_NOW
    }

    /// Clears the bit that forbids a reset.
    fn allow_reset(&self) -> Result<(), Unusable> {
        let is_allowed = match &self.gcs {
            Some(gcs) => {
                gcs.write32(0, gcs.read32(0) & !GCS_NO_REBOOT);
                gcs.read32(0) & GCS_NO_REBOOT == 0
            }
            None => {
                self.write(TCO1_CNT, self.control() & !NO_REBOOT);
                self.control() & NO_REBOOT == 0
            }
        };
        is_allowed.then_some(()).ok_or(Unusable::NoReset)
    }

    /// Whether the firmware may hear of the end of the first count. It may
    /// reset the machine then, or start the timer over.
    fn tells_firmware(&self) -> bool {
        const BOTH: u32 = GBL_SMI_EN | TCO_EN;
        self.power
            .is_none_or(|power| self.machine.read_port32(power + SMI_EN) & BOTH == BOTH)
    }

    /// How many times it counts down before the time is over.
    fn counts(&self) -> u32 {
        match self.tells_firmware() {
            true => 1,
            false => 2,
        }
    }

    pub(crate) fn most(&self) -> u32 {
        u32::from(TICKS) * self.counts() * 3 / 5
    }

    /// The machine resets after twice the count. If the firmware hears of the
    /// first end, that alone takes the `seconds`, as nobody knows what it does.
    pub(crate) fn set(&self, seconds: u32) -> Result<(), Unusable> {
        self.allow_reset()?;
        let ticks = (seconds * 5).div_ceil(3 * self.counts());
        let ticks = ticks.clamp(LEAST_TICKS, TICKS.into()) as u16;
        self.write(TCO_TMR, self.read(TCO_TMR) & !TICKS | ticks);
        self.write(TCO_RLD, 1);
        // The end of a first count that is over counts no more.
        self.clear(TCO1_STS, TIMEOUT);
        self.write(TCO1_CNT, self.control() & !TCO_TMR_HLT);
        Ok(())
    }

    pub(crate) fn stop(&self) {
        self.write(TCO1_CNT, self.control() | TCO_TMR_HLT);
    }

    pub(crate) fn is_running(&self) -> bool {
        self.control() & TCO_TMR_HLT == 0
    }

    pub(crate) fn take_expired(&self) -> bool {
        let is_expired = self.read(TCO2_STS) & SECOND_TO_STS != 0;
        // The second bit can only be cleared after the first one.
        self.clear(TCO2_STS, SECOND_TO_STS);
        self.clear(TCO2_STS, BOOT_STS);
        is_expired
    }

    /// Clears one bit of a status register, which a 1 does. QEMU keeps the value
    /// as it is written, and a 0 does nothing to the others.
    fn clear(&self, register: u16, bit: u16) {
        self.write(register, bit);
        if self.read(register) & bit != 0 {
            self.write(register, 0);
        }
    }
}
