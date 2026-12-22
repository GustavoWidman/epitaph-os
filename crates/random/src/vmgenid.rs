//! The generation ID of a virtual machine: 16 bytes that its hypervisor
//! changes when a copy of the machine starts to run, from a snapshot or a
//! clone. Every copy has the same generators, so the ID is what sets them
//! apart.
//!
//! The device is only described in ACPI's bytecode. The kernel does not
//! interpret that, so [`find`] knows the table that QEMU makes and no other.

/// How long an ID is.
pub const SIZE: usize = 16;

/// Where QEMU's device is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// The physical address of the ID.
    pub address: u64,
    /// The general-purpose event that tells of a new one, by its edge.
    pub event: u8,
}

/// `Name (_HID, "QEMUVGID")`.
const HARDWARE_ID: &[u8] = b"\x08_HID\x0dQEMUVGID\0";
/// `Name (VGIA, 0x…)`, up to the 32 bits of the number, which the firmware
/// fills in.
const BASE: &[u8] = b"\x08VGIA\x0c";
/// `Add (VGIA, 0x…)`, up to the byte of the number.
const OFFSET: &[u8] = b"\x72VGIA\x0a";
/// The name of `Method (\_GPE._E…)`, up to the two digits of the event.
const EVENT: &[u8] = b"\\\x2e_GPE_E";
/// The rest of the method: it takes nothing and does
/// `Notify (\_SB.VGEN, 0x80)`.
const NOTIFY: &[u8] = b"\0\x86\\\x2e_SB_VGEN\x0a\x80";

/// The device in the bytecode of one table, if it is the one for that and
/// the firmware gave the ID a place.
pub fn find(code: &[u8]) -> Option<Device> {
    after(code, HARDWARE_ID)?;
    let base = u32::from_le_bytes(*after(code, BASE)?.first_chunk()?);
    let offset = *after(code, OFFSET)?.first()?;
    let (digits, rest) = after(code, EVENT)?.split_first_chunk::<2>()?;
    if base == 0 || !rest.starts_with(NOTIFY) {
        return None;
    }
    let digit = |digit: u8| char::from(digit).to_digit(16);
    let event = digit(digits[0])? << 4 | digit(digits[1])?;
    Some(Device {
        address: u64::from(base) + u64::from(offset),
        event: event as u8,
    })
}

/// What follows the first `pattern` in `code`.
fn after<'a>(code: &'a [u8], pattern: &[u8]) -> Option<&'a [u8]> {
    let at = code
        .windows(pattern.len())
        .position(|part| part == pattern)?;
    Some(&code[at + pattern.len()..])
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// The bytecode that QEMU 10 makes, with the ID's page at `base`.
    fn table(base: u32) -> Vec<u8> {
        let mut code = Vec::from(*b"\x08VGIA\x0c");
        code.extend(base.to_le_bytes());
        code.extend(b"\x10\x4a\x07\\_SB_\x5b\x82\x42\x07VGEN");
        code.extend(b"\x08_HID\x0dQEMUVGID\0");
        code.extend(b"\x08_CID\x0dVM_Gen_Counter\0");
        code.extend(b"\x08_DDN\x0dVM_Gen_Counter\0");
        code.extend(b"\x14\x18_STA\0\x70\x0a\x0f\x60\xa0\x0b\x93VGIA\0\x70\0\x60\xa4\x60");
        code.extend(b"\x14\x21ADDR\0\x70\x12\x02\x02\x60");
        code.extend(b"\x70\x72VGIA\x0a\x28\0\x88\x60\0\0\x70\0\x88\x60\x01\0\xa4\x60");
        code.extend(b"\x14\x19\\\x2e_GPE_E05\0\x86\\\x2e_SB_VGEN\x0a\x80");
        code
    }

    #[test]
    fn a_table_of_qemu() {
        let device = Device {
            address: 0x7fbf_e028,
            event: 5,
        };
        assert_eq!(find(&table(0x7fbf_e000)), Some(device));
    }

    #[test]
    fn an_id_without_a_place() {
        assert_eq!(find(&table(0)), None);
    }

    /// Nothing that is cut short, or for another device, is taken for one.
    #[test]
    fn other_tables() {
        let whole = table(0x1000);
        for len in 0..whole.len() {
            assert_eq!(find(&whole[..len]), None, "the first {len} bytes");
        }
        let mut other = whole.clone();
        let at = other.windows(8).position(|part| part == b"QEMUVGID");
        other[at.unwrap()] = b'X';
        assert_eq!(find(&other), None);
        let mut other = whole;
        let digits = other.windows(4).position(|part| part == b"_E05");
        other[digits.unwrap() + 2] = b'X';
        assert_eq!(find(&other), None);
    }
}
