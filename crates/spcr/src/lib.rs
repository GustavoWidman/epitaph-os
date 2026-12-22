//! The serial port that the firmware talks through, as ACPI's Serial Port
//! Console Redirection table describes it.

#![no_std]

/// A serial port among the addresses of memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port {
    pub kind: Kind,
    pub address: u64,
    /// The input of the GIC that its interrupt goes to.
    pub interrupt: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// ARM's PL011.
    Pl011,
    /// The part of a PL011 that ARM's servers all have: its data, its flags
    /// and its interrupts, but not what sets the line up.
    Sbsa,
    /// A 16550, whose registers have a byte each but may be further apart.
    Ns16550(Width),
}

/// How far apart the registers of a 16550 are, and how many bytes an access
/// to one has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Width {
    Byte = 1,
    Half = 2,
    Word = 4,
}

const OEM: usize = 10;
const INTERFACE_TYPE: usize = 36;
const ADDRESS_SPACE: usize = 40;
const ACCESS_SIZE: usize = 43;
const ADDRESS: usize = 44;
const INTERRUPT_TYPE: usize = 52;
const GLOBAL_INTERRUPT: usize = 54;

/// The shared interrupts of a GIC, which is what a device has.
const SHARED_INTERRUPTS: core::ops::Range<u32> = 32..1020;

/// The port that `table` names, header included. `None` if it names none, or
/// one of a kind that is not known here.
pub fn parse(table: &[u8]) -> Option<Port> {
    const SYSTEM_MEMORY: u8 = 0;
    const GIC: u8 = 1 << 3;
    if *table.get(ADDRESS_SPACE)? != SYSTEM_MEMORY {
        return None;
    }
    let address = u64::from_le_bytes(field(table, ADDRESS)?);
    let kind = match table[INTERFACE_TYPE] {
        0x03 => Kind::Pl011,
        0x0d | 0x0e => Kind::Sbsa,
        0x00 | 0x01 | 0x05 | 0x12 => Kind::Ns16550(width(table)?),
        _ => return None,
    };
    let interrupt = field(table, GLOBAL_INTERRUPT)
        .map(u32::from_le_bytes)
        .filter(|_| table[INTERRUPT_TYPE] & GIC != 0)
        .filter(|interrupt| SHARED_INTERRUPTS.contains(interrupt));
    (address != 0).then_some(Port {
        kind,
        address,
        interrupt,
    })
}

/// The width that the table tells, or that of a byte where it tells none that
/// a port has.
fn width(table: &[u8]) -> Option<Width> {
    if is_x_gene(field(table, OEM)?) {
        return Some(Width::Word);
    }
    Some(match table[ACCESS_SIZE] {
        2 => Width::Half,
        3 => Width::Word,
        _ => Width::Byte,
    })
}

/// Whether the maker, the model and the revision are those of an X-Gene. Its
/// registers are four bytes apart, and its firmware says one.
fn is_x_gene(oem: [u8; 18]) -> bool {
    let (maker, rest) = oem.split_at(6);
    let (model, revision) = rest.split_at(8);
    matches!(maker, b"APMC0D" | b"HPE   ")
        && matches!(
            (model, revision),
            (b"XGENESPC", [0, 0, 0, 0]) | (b"ProLiant", [1, 0, 0, 0])
        )
}

fn field<const LEN: usize>(table: &[u8], offset: usize) -> Option<[u8; LEN]> {
    table.get(offset..offset + LEN)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What QEMU's `virt` has, up to its baud rate.
    fn virt() -> [u8; 80] {
        let mut table = [0; 80];
        table[..4].copy_from_slice(b"SPCR");
        table[4] = 80;
        table[8] = 2;
        table[10..24].copy_from_slice(b"BOCHS BXPC    ");
        table[24] = 1;
        table[INTERFACE_TYPE] = 3;
        table[ADDRESS_SPACE..ADDRESS].copy_from_slice(&[0, 32, 0, 3]);
        table[ADDRESS..52].copy_from_slice(&0x0900_0000u64.to_le_bytes());
        table[INTERRUPT_TYPE] = 1 << 3;
        table[GLOBAL_INTERRUPT..58].copy_from_slice(&33u32.to_le_bytes());
        table
    }

    #[test]
    fn a_pl011_with_its_interrupt() {
        let port = Port {
            kind: Kind::Pl011,
            address: 0x0900_0000,
            interrupt: Some(33),
        };
        assert_eq!(parse(&virt()), Some(port));
    }

    #[test]
    fn the_kinds_of_ports() {
        let kind = |number| {
            let mut table = virt();
            table[INTERFACE_TYPE] = number;
            parse(&table).map(|port| port.kind)
        };
        assert_eq!(kind(0x0d), Some(Kind::Sbsa));
        assert_eq!(kind(0x0e), Some(Kind::Sbsa));
        for number in [0x00, 0x01, 0x05, 0x12] {
            assert_eq!(kind(number), Some(Kind::Ns16550(Width::Word)));
        }
        // A debug channel of the CPU, and a number that nothing has.
        assert_eq!(kind(0x0f), None);
        assert_eq!(kind(0xff), None);
    }

    #[test]
    fn the_registers_of_a_16550() {
        let width = |size| {
            let mut table = virt();
            table[INTERFACE_TYPE] = 0x12;
            table[ACCESS_SIZE] = size;
            parse(&table).map(|port| port.kind)
        };
        // Not told, one byte, eight bytes and no size at all.
        for size in [0, 1, 4, 9] {
            assert_eq!(width(size), Some(Kind::Ns16550(Width::Byte)));
        }
        assert_eq!(width(2), Some(Kind::Ns16550(Width::Half)));
        assert_eq!(width(3), Some(Kind::Ns16550(Width::Word)));
    }

    #[test]
    fn an_x_gene_that_tells_one_byte() {
        let kind = |maker: &[u8; 6], model: &[u8; 8], revision| {
            let mut table = virt();
            table[INTERFACE_TYPE] = 0;
            table[ACCESS_SIZE] = 1;
            table[10..16].copy_from_slice(maker);
            table[16..24].copy_from_slice(model);
            table[24] = revision;
            parse(&table).map(|port| port.kind)
        };
        let word = Some(Kind::Ns16550(Width::Word));
        let byte = Some(Kind::Ns16550(Width::Byte));
        assert_eq!(kind(b"APMC0D", b"XGENESPC", 0), word);
        assert_eq!(kind(b"HPE   ", b"ProLiant", 1), word);
        assert_eq!(kind(b"HPE   ", b"ProLiant", 2), byte);
        assert_eq!(kind(b"BOCHS ", b"XGENESPC", 0), byte);
    }

    #[test]
    fn a_port_without_an_interrupt() {
        let interrupt = |kind, number: u32| {
            let mut table = virt();
            table[INTERRUPT_TYPE] = kind;
            table[GLOBAL_INTERRUPT..58].copy_from_slice(&number.to_le_bytes());
            parse(&table).expect("a port").interrupt
        };
        assert_eq!(interrupt(1 << 3, 40), Some(40));
        // Told to be none, one of a PC, and those of a CPU's own.
        assert_eq!(interrupt(0, 40), None);
        assert_eq!(interrupt(1 << 1, 40), None);
        assert_eq!(interrupt(1 << 3, 0), None);
        assert_eq!(interrupt(1 << 3, 1020), None);
    }

    #[test]
    fn no_port_in_memory() {
        let mut nowhere = virt();
        nowhere[ADDRESS..52].fill(0);
        assert_eq!(parse(&nowhere), None);
        let mut io = virt();
        io[ADDRESS_SPACE] = 1;
        assert_eq!(parse(&io), None);
    }

    #[test]
    fn a_table_that_ends_early() {
        let table = virt();
        for len in 0..52 {
            assert_eq!(parse(&table[..len]), None);
        }
        // Long enough for the address, but not for the interrupt.
        for len in 52..58 {
            assert_eq!(parse(&table[..len]).expect("a port").interrupt, None);
        }
        assert_eq!(parse(&table[..58]), parse(&table));
    }
}
