//! Reads the interrupt controller layout out of the ACPI MADT, the PCI
//! configuration windows out of the MCFG, the power-off method and the
//! general-purpose events out of the FADT, and QEMU's generation ID out of
//! an SSDT, and finds the table of the serial port. The firmware keeps its
//! tables in RAM, so they are read through the direct map.

use alloc::vec::Vec;

use ::random::vmgenid;

use crate::{
    mm::{PhysAddr, PAGE_SIZE},
    mmio::Registers,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    NoRsdp,
    BadRsdp,
    BadChecksum(&'static [u8; 4]),
    NoTable(&'static [u8; 4]),
}

/// The parts of the MADT the kernel uses.
#[derive(Debug, Default)]
pub struct Madt {
    pub io_apics: Vec<IoApic>,
    pub isa_overrides: Vec<IsaOverride>,
    pub gic_distributor: Option<u64>,
    /// Redistributor discovery ranges: base and length.
    pub gic_redistributors: Vec<(u64, u64)>,
    /// The physical bases of the GIC interrupt translation services, which
    /// turn a device's message-signalled interrupts into LPIs.
    pub gic_its: Vec<u64>,
    /// The GICv2m frames, which turn such interrupts into SPIs.
    pub gic_msi_frames: Vec<MsiFrame>,
    /// The processors the firmware lists as usable, in table order: local
    /// APIC IDs on `x86_64`, MPIDR affinity values on `aarch64`.
    pub cpus: Vec<u64>,
    /// QEMU made the tables, as it does for `virt`, but not for boards whose
    /// firmware brings its own.
    #[cfg(target_arch = "aarch64")]
    pub is_by_qemu: bool,
}

/// A GICv2m frame.
#[derive(Clone, Copy, Debug)]
pub struct MsiFrame {
    pub base: u64,
    /// The first SPI of the frame and how many it has, where the firmware
    /// overrides what its registers say.
    pub spis: Option<(u16, u16)>,
}

#[derive(Clone, Copy, Debug)]
pub struct IoApic {
    pub address: u64,
    pub gsi_base: u32,
}

/// An ISA IRQ wired to another GSI or with non-ISA polarity or trigger.
#[derive(Clone, Copy, Debug)]
pub struct IsaOverride {
    pub source: u8,
    pub gsi: u32,
    /// MPS INTI flags: bits 0-1 polarity, bits 2-3 trigger mode.
    pub flags: u16,
}

const SDT_HEADER_LEN: usize = 36;
/// Aff3 at bits 32-39 and Aff2 to Aff0 at bits 0-23 of MPIDR_EL1.
pub const MPIDR_AFFINITY: u64 = 0xff_00ff_ffff;

impl Madt {
    pub fn read(rsdp: u64) -> Result<Self, AcpiError> {
        Ok(Self::parse(find_table(rsdp, b"APIC")?))
    }

    fn parse(table: Bytes) -> Self {
        let mut madt = Madt {
            #[cfg(target_arch = "aarch64")]
            is_by_qemu: table.slice(10, 6) == b"BOCHS ",
            ..Madt::default()
        };
        let mut offset = 44;
        while offset + 2 <= table.len {
            let (kind, len) = (table.u8(offset), usize::from(table.u8(offset + 1)));
            if len < 2 || offset + len > table.len {
                break;
            }
            let entry = Bytes {
                base: table.base + offset as u64,
                len,
            };
            match kind {
                1 => madt.io_apics.push(IoApic {
                    address: u64::from(entry.u32(4)),
                    gsi_base: entry.u32(8),
                }),
                2 if entry.u8(2) == 0 => madt.isa_overrides.push(IsaOverride {
                    source: entry.u8(3),
                    gsi: entry.u32(4),
                    flags: entry.u16(8),
                }),
                // Processor local APIC and local x2APIC: enabled, or
                // online capable.
                0 if entry.u32(4) & 0b11 != 0 => madt.cpus.push(u64::from(entry.u8(3))),
                9 if entry.u32(8) & 0b11 != 0 => madt.cpus.push(u64::from(entry.u32(4))),
                // GICC: enabled, or online capable; the MPIDR at offset 68.
                0xb if entry.u32(12) & 0b1001 != 0 => {
                    madt.cpus.push(entry.u64(68) & MPIDR_AFFINITY)
                }
                0xc => madt.gic_distributor = Some(entry.u64(8)),
                0xd => madt.gic_msi_frames.push(MsiFrame {
                    base: entry.u64(8),
                    spis: (entry.u32(16) & 1 != 0).then(|| (entry.u16(22), entry.u16(20))),
                }),
                0xe => madt
                    .gic_redistributors
                    .push((entry.u64(4), u64::from(entry.u32(12)))),
                0xf => madt.gic_its.push(entry.u64(8)),
                _ => {}
            }
            offset += len;
        }
        madt
    }
}

/// The table that names the serial port of the firmware.
#[cfg(target_arch = "aarch64")]
pub fn serial_console(rsdp: u64) -> Option<&'static [u8]> {
    let table = find_table(rsdp, b"SPCR").ok()?;
    Some(table.slice(0, table.len))
}

/// One PCI segment's enhanced configuration window: the configuration
/// space of bus `b`, device `d`, function `f` lies at
/// `base + ((b - first_bus) << 20 | d << 15 | f << 12)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcamWindow {
    pub base: u64,
    pub segment: u16,
    pub first_bus: u8,
    pub last_bus: u8,
}

/// The windows the MCFG lists.
pub fn ecam_windows(rsdp: u64) -> Result<Vec<EcamWindow>, AcpiError> {
    const ENTRIES: usize = SDT_HEADER_LEN + 8;
    const ENTRY_LEN: usize = 16;
    let mcfg = find_table(rsdp, b"MCFG")?;
    Ok((ENTRIES..mcfg.len)
        .step_by(ENTRY_LEN)
        .filter(|offset| offset + ENTRY_LEN <= mcfg.len)
        .map(|offset| EcamWindow {
            base: mcfg.u64(offset),
            segment: mcfg.u16(offset + 8),
            first_bus: mcfg.u8(offset + 10),
            last_bus: mcfg.u8(offset + 11),
        })
        .filter(|window| window.first_bus <= window.last_bus)
        .collect())
}

/// What the kernel needs from the FADT to turn the machine off or reset
/// it.
#[derive(Clone, Debug)]
pub struct Fadt {
    pub soft_off: Option<SoftOff>,
    /// The sleep control register, which machines without PM1 registers have,
    /// and what turns the machine off there.
    pub sleep_control: Option<(ByteRegister, u8)>,
    pub psci: Option<PsciConduit>,
    /// The reset register and what resets the machine there.
    pub reset: Option<(ByteRegister, u8)>,
    /// The I/O port of the power management timer.
    pub timer: Option<u16>,
}

/// A register of one byte that the FADT names.
#[derive(Clone, Debug)]
pub enum ByteRegister {
    Port(u16),
    Memory(Registers),
}

/// Entering the S5 (soft off) sleep state through the PM1 control
/// registers.
#[derive(Clone, Copy, Debug)]
pub struct SoftOff {
    /// I/O ports of the PM1a and PM1b control registers.
    pub pm1a_control: u16,
    pub pm1b_control: Option<u16>,
    /// SLP_TYPa and SLP_TYPb from the DSDT's `_S5_` package.
    pub sleep_type_a: u16,
    pub sleep_type_b: u16,
    /// The SMI command port and the value that makes the firmware hand
    /// ACPI to the OS, when the firmware has a handover.
    pub acpi_enable: Option<(u16, u8)>,
}

/// The instruction that makes PSCI calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciConduit {
    Smc,
    Hvc,
}

impl Fadt {
    pub fn read(rsdp: u64) -> Result<Self, AcpiError> {
        let fadt = find_table(rsdp, b"FACP")?;
        const PSCI_COMPLIANT: u16 = 1 << 0;
        const PSCI_USE_HVC: u16 = 1 << 1;
        let psci = fadt
            .get::<u16>(129)
            .filter(|flags| flags & PSCI_COMPLIANT != 0)
            .map(|flags| match flags & PSCI_USE_HVC {
                0 => PsciConduit::Smc,
                _ => PsciConduit::Hvc,
            });
        let sleep_types = soft_off_types(fadt);
        Ok(Self {
            soft_off: sleep_types.and_then(|types| soft_off(fadt, types)),
            sleep_control: sleep_types.and_then(|(sleep_type, _)| sleep_control(fadt, sleep_type)),
            psci,
            reset: reset_register(fadt),
            timer: io_port(fadt, 208, 76),
        })
    }
}

/// The first block of general-purpose events.
#[derive(Clone, Copy, Debug)]
pub struct GeneralEvents {
    /// The ISA line that an event raises.
    pub line: u8,
    /// The I/O port of the first status register. As many registers that
    /// enable the events follow the last one.
    pub port: u16,
    pub registers: u16,
    /// The I/O ports of the registers that enable the fixed events, such as
    /// the power button, which raise the same line.
    pub fixed: [Option<u16>; 2],
}

/// The general-purpose events, if the machine has any behind I/O ports.
pub fn general_events(rsdp: u64) -> Option<GeneralEvents> {
    let fadt = find_table(rsdp, b"FACP").ok()?;
    // The upper half of each block of fixed events enables them.
    let half = u16::from(fadt.get::<u8>(88)? / 2);
    let enable = |port: u16| port.checked_add(half);
    Some(GeneralEvents {
        line: u8::try_from(fadt.get::<u16>(46)?).ok()?,
        port: io_port(fadt, 220, 80)?,
        registers: u16::from(fadt.get::<u8>(92)? / 2),
        fixed: [(148, 56), (160, 60)]
            .map(|(extended, legacy)| io_port(fadt, extended, legacy).and_then(enable)),
    })
}

/// The first I/O port of the fixed events, whose status register it is. On
/// Intel's chipsets the other registers of power management follow it.
#[cfg(target_arch = "x86_64")]
pub fn event_port(rsdp: u64) -> Option<u16> {
    io_port(find_table(rsdp, b"FACP").ok()?, 148, 56)
}

/// QEMU's device that tells the copies of a machine apart, if there is one.
pub fn generation_id(rsdp: u64) -> Option<vmgenid::Device> {
    tables(rsdp)
        .ok()?
        .filter(|&address| Bytes::at(address, 4).slice(0, 4) == b"SSDT")
        .filter_map(|address| table(address, b"SSDT").ok())
        .find_map(|ssdt| vmgenid::find(ssdt.slice(SDT_HEADER_LEN, ssdt.len - SDT_HEADER_LEN)))
}

/// SLP_TYPa and SLP_TYPb of the S5 sleep state, from the DSDT.
fn soft_off_types(fadt: Bytes) -> Option<(u16, u16)> {
    let dsdt = match fadt.get::<u64>(140) {
        Some(address) if address != 0 => address,
        _ => u64::from(fadt.get::<u32>(40)?),
    };
    let dsdt = table(dsdt, b"DSDT").ok()?;
    s5_sleep_types(dsdt.slice(SDT_HEADER_LEN, dsdt.len - SDT_HEADER_LEN))
}

fn soft_off(fadt: Bytes, (sleep_type_a, sleep_type_b): (u16, u16)) -> Option<SoftOff> {
    let pm1a_control = io_port(fadt, 172, 64)?;
    let smi_command = u16::try_from(fadt.get::<u32>(48)?).unwrap_or(0);
    let acpi_enable = fadt.get::<u8>(52)?;
    Some(SoftOff {
        pm1a_control,
        pm1b_control: io_port(fadt, 184, 68),
        sleep_type_a,
        sleep_type_b,
        acpi_enable: (smi_command != 0 && acpi_enable != 0).then_some((smi_command, acpi_enable)),
    })
}

/// The sleep control register and the byte that enters the sleep state with
/// `sleep_type` there.
fn sleep_control(fadt: Bytes, sleep_type: u16) -> Option<(ByteRegister, u8)> {
    const SLP_EN: u8 = 1 << 5;
    let value = (sleep_type as u8 & 0b111) << 2 | SLP_EN;
    Some((byte_register(fadt, 244)?, value))
}

/// The reset register, when the FADT flags say it has one.
fn reset_register(fadt: Bytes) -> Option<(ByteRegister, u8)> {
    const RESET_REG_SUP: u32 = 1 << 10;
    if fadt.get::<u32>(112)? & RESET_REG_SUP == 0 {
        return None;
    }
    Some((byte_register(fadt, 116)?, fadt.get::<u8>(128)?))
}

/// The register at the extended address at `offset`, or None when that is
/// empty or in a space other than memory and I/O.
fn byte_register(fadt: Bytes, offset: usize) -> Option<ByteRegister> {
    const SYSTEM_MEMORY: u8 = 0;
    const SYSTEM_IO: u8 = 1;
    let address = fadt.get::<u64>(offset + 4).filter(|&at| at != 0)?;
    match fadt.get::<u8>(offset)? {
        SYSTEM_MEMORY => {
            // SAFETY: the firmware has a register of the machine's there.
            let page = unsafe {
                Registers::map(PhysAddr::new(address & !(PAGE_SIZE as u64 - 1)), PAGE_SIZE)
            };
            let within = address as usize % PAGE_SIZE;
            Some(ByteRegister::Memory(page.ok()?.window(within, 1).ok()?))
        }
        SYSTEM_IO => Some(ByteRegister::Port(u16::try_from(address).ok()?)),
        _ => None,
    }
}

/// The I/O port of a FADT register block: the extended address when it is
/// a nonzero SystemIO one, else the 32-bit legacy field. None when absent.
fn io_port(fadt: Bytes, extended: usize, legacy: usize) -> Option<u16> {
    const SYSTEM_IO: u8 = 1;
    let port = match (fadt.get::<u8>(extended), fadt.get::<u64>(extended + 4)) {
        (Some(SYSTEM_IO), Some(address)) if address != 0 => address,
        _ => u64::from(fadt.get::<u32>(legacy)?),
    };
    u16::try_from(port).ok().filter(|&port| port != 0)
}

/// SLP_TYPa and SLP_TYPb of the `_S5_` object in DSDT AML:
/// `NameOp [\] _S5_ PackageOp PkgLength NumElements` and then the two
/// values.
fn s5_sleep_types(aml: &[u8]) -> Option<(u16, u16)> {
    const NAME_OP: u8 = 0x08;
    const PACKAGE_OP: u8 = 0x12;
    let name = aml.windows(6).position(|w| {
        matches!(w[0], NAME_OP | b'\\') && w[1..5] == *b"_S5_" && w[5] == PACKAGE_OP
    })?;
    let package = &aml[name + 6..];
    // The top two bits of PkgLength's lead byte count the bytes after it.
    let length_bytes = usize::from(*package.first()? >> 6);
    let elements = package.get(1 + length_bytes + 1..)?;
    let (a, rest) = aml_integer(elements)?;
    let (b, _) = aml_integer(rest)?;
    Some((a, b))
}

/// The constant integer at the start of `aml`, and the bytes after it.
fn aml_integer(aml: &[u8]) -> Option<(u16, &[u8])> {
    match *aml {
        [0x00, ref rest @ ..] => Some((0, rest)),
        [0x01, ref rest @ ..] => Some((1, rest)),
        [0x0a, value, ref rest @ ..] => Some((u16::from(value), rest)),
        [0x0b, low, high, ref rest @ ..] => Some((u16::from_le_bytes([low, high]), rest)),
        _ => None,
    }
}

/// The table with `signature`.
fn find_table(rsdp: u64, signature: &'static [u8; 4]) -> Result<Bytes, AcpiError> {
    let address = tables(rsdp)?
        .find(|&address| Bytes::at(address, 4).slice(0, 4) == signature)
        .ok_or(AcpiError::NoTable(signature))?;
    table(address, signature)
}

/// Where the tables are that the XSDT lists, or the RSDT on ACPI 1.0
/// firmware.
fn tables(rsdp: u64) -> Result<impl Iterator<Item = u64>, AcpiError> {
    if rsdp == 0 {
        return Err(AcpiError::NoRsdp);
    }
    let rsdp = Bytes::at(rsdp, 36);
    if rsdp.slice(0, 8) != b"RSD PTR " {
        return Err(AcpiError::BadRsdp);
    }
    let (root, entry_len) = if rsdp.u8(15) >= 2 && rsdp.u64(24) != 0 {
        (rsdp.u64(24), 8)
    } else {
        (u64::from(rsdp.u32(16)), 4)
    };
    let root = table(root, b"XSDT")?;
    Ok((SDT_HEADER_LEN..root.len)
        .step_by(entry_len)
        .map(move |offset| match entry_len {
            8 => root.u64(offset),
            _ => u64::from(root.u32(offset)),
        }))
}

/// Checks the header of the table at `address`. `signature` names the
/// table in errors; the RSDT/XSDT caller passes `XSDT` for either.
fn table(address: u64, signature: &'static [u8; 4]) -> Result<Bytes, AcpiError> {
    let len = Bytes::at(address, SDT_HEADER_LEN).u32(4) as usize;
    let table = Bytes::at(address, len);
    let sum = (0..len).fold(0u8, |sum, offset| sum.wrapping_add(table.u8(offset)));
    if len < SDT_HEADER_LEN || sum != 0 {
        return Err(AcpiError::BadChecksum(signature));
    }
    Ok(table)
}

/// A firmware structure in the direct map, read without alignment.
#[derive(Clone, Copy)]
pub(crate) struct Bytes {
    base: u64,
    len: usize,
}

impl Bytes {
    pub(crate) fn at(phys: u64, len: usize) -> Self {
        Self {
            base: PhysAddr::new(phys).to_virt().as_u64(),
            len,
        }
    }

    pub(crate) fn slice(self, offset: usize, len: usize) -> &'static [u8] {
        assert!(offset + len <= self.len);
        unsafe { core::slice::from_raw_parts((self.base + offset as u64) as *const u8, len) }
    }

    fn read<T: Copy>(self, offset: usize) -> T {
        self.get(offset).unwrap()
    }

    /// The value at `offset`, or None past the end, for fields that newer
    /// table revisions added.
    fn get<T: Copy>(self, offset: usize) -> Option<T> {
        (offset + size_of::<T>() <= self.len)
            .then(|| unsafe { ((self.base + offset as u64) as *const T).read_unaligned() })
    }

    fn u8(self, offset: usize) -> u8 {
        self.read(offset)
    }

    fn u16(self, offset: usize) -> u16 {
        self.read(offset)
    }

    fn u32(self, offset: usize) -> u32 {
        self.read(offset)
    }

    fn u64(self, offset: usize) -> u64 {
        self.read(offset)
    }
}
