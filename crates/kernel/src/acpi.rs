//! Reads the interrupt controller layout out of the ACPI MADT. The firmware
//! keeps its tables in RAM, so they are read through the direct map.

use alloc::vec::Vec;

use crate::mm::PhysAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    NoRsdp,
    BadRsdp,
    BadChecksum(&'static [u8; 4]),
    NoMadt,
}

/// The parts of the MADT the kernel uses.
#[derive(Debug, Default)]
pub struct Madt {
    pub io_apics: Vec<IoApic>,
    pub isa_overrides: Vec<IsaOverride>,
    pub gic_distributor: Option<u64>,
    /// Redistributor discovery ranges: base and length.
    pub gic_redistributors: Vec<(u64, u64)>,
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

impl Madt {
    pub fn read(rsdp: u64) -> Result<Self, AcpiError> {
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
        let madt = (SDT_HEADER_LEN..root.len)
            .step_by(entry_len)
            .map(|offset| match entry_len {
                8 => root.u64(offset),
                _ => u64::from(root.u32(offset)),
            })
            .find(|&address| Bytes::at(address, 4).slice(0, 4) == b"APIC")
            .ok_or(AcpiError::NoMadt)?;
        Ok(Self::parse(table(madt, b"APIC")?))
    }

    fn parse(table: Bytes) -> Self {
        let mut madt = Madt::default();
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
                0xc => madt.gic_distributor = Some(entry.u64(8)),
                0xe => madt
                    .gic_redistributors
                    .push((entry.u64(4), u64::from(entry.u32(12)))),
                _ => {}
            }
            offset += len;
        }
        madt
    }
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
struct Bytes {
    base: u64,
    len: usize,
}

impl Bytes {
    fn at(phys: u64, len: usize) -> Self {
        Self {
            base: PhysAddr::new(phys).to_virt().as_u64(),
            len,
        }
    }

    fn slice(self, offset: usize, len: usize) -> &'static [u8] {
        assert!(offset + len <= self.len);
        unsafe { core::slice::from_raw_parts((self.base + offset as u64) as *const u8, len) }
    }

    fn read<T: Copy>(self, offset: usize) -> T {
        assert!(offset + size_of::<T>() <= self.len);
        unsafe { ((self.base + offset as u64) as *const T).read_unaligned() }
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
