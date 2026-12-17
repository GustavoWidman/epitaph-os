//! Wire formats shared by USB class drivers and the xHCI host.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod bulk;
pub mod cdc;
pub mod descriptor;
pub mod hid;
pub mod ncm;
pub mod rndis;
pub mod rtl;
pub mod xhci;

/// The eight bytes of the setup stage, in bus order.
#[derive(Clone, Copy, Debug)]
pub struct Setup(pub [u8; 8]);

impl Setup {
    /// Encodes bmRequestType, bRequest, wValue, wIndex and the data length in bytes.
    pub fn new(kind: u8, request: u8, value: u16, index: u16, len: u16) -> Self {
        let mut bytes = [kind, request, 0, 0, 0, 0, 0, 0];
        bytes[2..4].copy_from_slice(&value.to_le_bytes());
        bytes[4..6].copy_from_slice(&index.to_le_bytes());
        bytes[6..].copy_from_slice(&len.to_le_bytes());
        Self(bytes)
    }

    /// Requests up to `len` bytes of descriptor `number` of the given kind.
    pub fn descriptor(recipient: u8, kind: u8, number: u8, index: u16, len: u16) -> Self {
        Self::new(
            request::IN | recipient,
            request::GET_DESCRIPTOR,
            u16::from_be_bytes([kind, number]),
            index,
            len,
        )
    }

    /// Whether the device sends the data stage.
    pub fn input(self) -> bool {
        self.0[0] & request::IN != 0
    }
    /// The data stage length in bytes.
    pub fn length(self) -> usize {
        u16::from_le_bytes([self.0[6], self.0[7]]) as usize
    }
}

/// USB interface class, subclass and protocol codes.
pub mod class {
    pub const HID: u8 = 3;
    pub const HID_BOOT: u8 = 1;
    pub const HID_KEYBOARD: u8 = 1;
    pub const STORAGE: u8 = 8;
    pub const HUB: u8 = 9;
    pub const SCSI: u8 = 6;
    pub const BULK_ONLY: u8 = 0x50;
    pub const MULTI_TT: u8 = 2;
}

/// Endpoint transfer types and direction.
pub mod endpoint {
    pub const BULK: u8 = 2;
    pub const INTERRUPT: u8 = 3;
    pub const IN: u8 = 0x80;
}

/// Standard xHCI port speed IDs and their rates in kilobits per second.
pub mod speed {
    pub const FULL: u8 = 1;
    pub const LOW: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const SUPER: u8 = 4;
    pub const SUPER_PLUS: u8 = 5;
    pub const SUPER_PLUS_DUAL: u8 = 6;
    pub const LOW_KBPS: u32 = 1_500;
    pub const FULL_KBPS: u32 = 12_000;
    pub const HIGH_KBPS: u32 = 480_000;
    pub const SUPER_KBPS: u32 = 5_000_000;

    /// The nominal bit rate in kbit/s when the controller supplies no table.
    pub fn rate(id: u8) -> u32 {
        match id {
            LOW => LOW_KBPS,
            FULL => FULL_KBPS,
            HIGH => HIGH_KBPS,
            SUPER => SUPER_KBPS,
            SUPER_PLUS => 10_000_000,
            SUPER_PLUS_DUAL => 20_000_000,
            _ => 0,
        }
    }
}

/// Hub port status and feature selectors.
pub mod port {
    pub const CONNECTED: u32 = 1;
    pub const ENABLED: u32 = 1 << 1;
    pub const RESETTING: u32 = 1 << 4;
    pub const LOW_SPEED: u32 = 1 << 9;
    pub const HIGH_SPEED: u32 = 1 << 10;
    pub const CONNECTION_CHANGE: u32 = 1 << 16;
    pub const C_HUB_LOCAL_POWER: u16 = 0;
    pub const C_HUB_OVER_CURRENT: u16 = 1;
    pub const RESET: u16 = 4;
    pub const POWER: u16 = 8;
    pub const C_CONNECTION: u16 = 16;
    pub const C_RESET: u16 = 20;
    pub const C_LINK_STATE: u16 = 25;
    pub const C_CONFIG_ERROR: u16 = 26;
    pub const BH_RESET: u16 = 28;
    pub const C_BH_RESET: u16 = 29;

    /// The CLEAR_FEATURE selector for a bit of wPortChange.
    pub fn change(bit: u16, super_speed: bool) -> u16 {
        match (super_speed, bit) {
            (true, 5) => C_BH_RESET,
            (true, 6) => C_LINK_STATE,
            (true, 7) => C_CONFIG_ERROR,
            _ => C_CONNECTION + bit,
        }
    }

    /// Both PORTSC and SuperSpeed hub status encode the link in bits 5..8.
    pub fn needs_warm_reset(status: u32) -> bool {
        const INACTIVE: u32 = 6;
        const COMPLIANCE: u32 = 10;
        matches!(status >> 5 & 15, INACTIVE | COMPLIANCE)
    }

    /// An enabled port can accept traffic once reset has finished.
    pub fn ready(status: u32) -> bool {
        status & (CONNECTED | ENABLED | RESETTING) == CONNECTED | ENABLED
    }
}

/// Recipients, direction and request codes of control transfers.
pub mod request {
    pub const DEVICE: u8 = 0;
    pub const INTERFACE: u8 = 1;
    pub const ENDPOINT: u8 = 2;
    pub const CLASS: u8 = 0x20;
    pub const PORT: u8 = CLASS | 3;
    pub const IN: u8 = 0x80;
    pub const GET_STATUS: u8 = 0;
    pub const CLEAR_FEATURE: u8 = 1;
    pub const SET_FEATURE: u8 = 3;
    pub const GET_DESCRIPTOR: u8 = 6;
    pub const SET_CONFIGURATION: u8 = 9;
    pub const SET_INTERFACE: u8 = 11;
    pub const SET_HUB_DEPTH: u8 = 12;
    pub const SET_REPORT: u8 = 9;
    pub const SET_IDLE: u8 = 10;
    pub const SET_PROTOCOL: u8 = 11;
    pub const GET_MAX_LUN: u8 = 0xfe;
    pub const BULK_RESET: u8 = 0xff;
    pub const ENDPOINT_HALT: u16 = 0;
}

impl Setup {
    /// Selects a configuration by its bConfigurationValue.
    pub fn set_configuration(value: u8) -> Self {
        Self::new(
            request::DEVICE,
            request::SET_CONFIGURATION,
            value.into(),
            0,
            0,
        )
    }

    /// Selects the alternate setting of an interface.
    pub fn set_interface(interface: u8, alternate: u8) -> Self {
        Self::new(
            request::INTERFACE,
            request::SET_INTERFACE,
            alternate.into(),
            interface.into(),
            0,
        )
    }

    /// Tells a SuperSpeed hub how many hubs precede it.
    pub fn set_hub_depth(depth: u8) -> Self {
        Self::new(request::CLASS, request::SET_HUB_DEPTH, depth.into(), 0, 0)
    }

    /// Requests the two 16-bit status and change words for a port.
    pub fn port_status(port: u8) -> Self {
        Self::new(
            request::PORT | request::IN,
            request::GET_STATUS,
            0,
            port.into(),
            4,
        )
    }

    /// Clears a feature of the hub itself.
    pub fn clear_hub_feature(feature: u16) -> Self {
        Self::new(request::CLASS, request::CLEAR_FEATURE, feature, 0, 0)
    }

    /// Sets a feature on a one-based downstream port.
    pub fn set_port_feature(port: u8, feature: u16) -> Self {
        Self::new(request::PORT, request::SET_FEATURE, feature, port.into(), 0)
    }

    /// Clears a feature on a one-based downstream port.
    pub fn clear_port_feature(port: u8, feature: u16) -> Self {
        Self::new(
            request::PORT,
            request::CLEAR_FEATURE,
            feature,
            port.into(),
            0,
        )
    }

    /// Clears the halt and resets the toggle at the given endpoint address.
    pub fn clear_halt(address: u8) -> Self {
        Self::new(
            request::ENDPOINT,
            request::CLEAR_FEATURE,
            request::ENDPOINT_HALT,
            address.into(),
            0,
        )
    }

    /// Requests the highest logical unit number on a bulk-only interface.
    pub fn max_lun(interface: u8) -> Self {
        Self::new(
            request::IN | request::CLASS | request::INTERFACE,
            request::GET_MAX_LUN,
            0,
            interface.into(),
            1,
        )
    }

    /// Resets the command and status phases of a bulk-only interface.
    pub fn bulk_reset(interface: u8) -> Self {
        Self::new(
            request::CLASS | request::INTERFACE,
            request::BULK_RESET,
            0,
            interface.into(),
            0,
        )
    }
}
