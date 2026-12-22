//! The tables that lead to the services. A pointer in them is a physical
//! address, as nobody tells the firmware of any other.

use crate::Guid;

/// `IBI SYST` and `RUNTSERV`.
const SYSTEM: u64 = 0x5453_5953_2049_4249;
const RUNTIME: u64 = 0x5652_4553_544e_5552;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Header {
    signature: u64,
    /// The major version in the upper half, and ten times the minor one with
    /// what follows it in the lower.
    pub revision: u32,
    size: u32,
    crc: u32,
    _reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemTable {
    pub header: Header,
    pub vendor: u64,
    pub firmware_revision: u32,
    _pad: u32,
    /// The consoles and their handles, which end with the boot services.
    _consoles: [u64; 6],
    pub runtime: u64,
    _boot: u64,
    pub entries: u64,
    pub configuration: u64,
}

impl SystemTable {
    pub fn is_valid(&self) -> bool {
        self.header.signature == SYSTEM && self.runtime != 0
    }
}

/// The addresses of the services, zero for one that is not there.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct RuntimeServices {
    pub header: Header,
    pub get_time: u64,
    pub set_time: u64,
    _wakeup: [u64; 2],
    pub set_virtual_address_map: u64,
    _convert_pointer: u64,
    pub get_variable: u64,
    pub get_next_variable_name: u64,
    pub set_variable: u64,
    _monotonic_count: u64,
    pub reset_system: u64,
    _capsules: [u64; 2],
    /// Only from version 2 on.
    query_variable_info: u64,
}

impl RuntimeServices {
    pub fn is_valid(&self) -> bool {
        self.header.signature == RUNTIME
    }

    pub fn query_variable_info(&self) -> u64 {
        match self.header.revision >> 16 {
            0 | 1 => 0,
            _ => self.query_variable_info,
        }
    }
}

/// An entry of the configuration table.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Configuration {
    pub guid: Guid,
    pub address: u64,
}

pub const ACPI: Guid = Guid::new("eb9d2d30-2d88-11d3-9a16-0090273fc14d");
pub const ACPI_20: Guid = Guid::new("8868e871-e4f1-11d3-bc22-0080c73c8881");
pub const SMBIOS: Guid = Guid::new("eb9d2d31-2d88-11d3-9a16-0090273fc14d");
pub const SMBIOS_3: Guid = Guid::new("f2fd1544-9794-4a2c-992e-e5bbcf20e394");

/// Which services work after the start, as `EFI_RT_PROPERTIES_TABLE` says.
/// Firmware without that table has all of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Supported(pub u32);

impl Supported {
    pub const GET_TIME: Self = Self(1 << 0);
    pub const SET_TIME: Self = Self(1 << 1);
    pub const GET_VARIABLE: Self = Self(1 << 4);
    pub const GET_NEXT_VARIABLE_NAME: Self = Self(1 << 5);
    pub const SET_VARIABLE: Self = Self(1 << 6);
    pub const RESET_SYSTEM: Self = Self(1 << 10);
    pub const QUERY_VARIABLE_INFO: Self = Self(1 << 13);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[cfg(test)]
mod tests {
    use core::mem::offset_of;

    use super::*;

    #[test]
    fn the_layouts_are_those_of_uefi() {
        assert_eq!(size_of::<Header>(), 24);
        assert_eq!(offset_of!(SystemTable, vendor), 24);
        assert_eq!(offset_of!(SystemTable, runtime), 88);
        assert_eq!(offset_of!(SystemTable, entries), 104);
        assert_eq!(size_of::<SystemTable>(), 120);
        assert_eq!(offset_of!(RuntimeServices, set_virtual_address_map), 56);
        assert_eq!(offset_of!(RuntimeServices, get_variable), 72);
        assert_eq!(offset_of!(RuntimeServices, reset_system), 104);
        assert_eq!(offset_of!(RuntimeServices, query_variable_info), 128);
        assert_eq!(size_of::<Configuration>(), 24);
    }

    #[test]
    fn signatures_are_checked() {
        let mut system = SystemTable::default();
        assert!(!system.is_valid());
        system.header.signature = u64::from_le_bytes(*b"IBI SYST");
        assert!(!system.is_valid());
        system.runtime = 0x1000;
        assert!(system.is_valid());
        let mut services = RuntimeServices::default();
        assert!(!services.is_valid());
        services.header.signature = u64::from_le_bytes(*b"RUNTSERV");
        assert!(services.is_valid());
    }

    #[test]
    fn old_firmware_has_no_service_past_the_end_of_its_table() {
        let mut services = RuntimeServices {
            query_variable_info: 0x1234,
            ..RuntimeServices::default()
        };
        services.header.revision = 1 << 16 | 10;
        assert_eq!(services.query_variable_info(), 0);
        services.header.revision = 2 << 16 | 70;
        assert_eq!(services.query_variable_info(), 0x1234);
    }
}
