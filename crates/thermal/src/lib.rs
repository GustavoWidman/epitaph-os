//! What the registers of an x86 processor say of its temperature. All
//! temperatures are in thousandths of a degree Celsius, as in sysfs.

#![no_std]

/// The vendor of AMD's PCI functions.
const AMD: u16 = 0x1022;

/// Function 3 of the data fabric of each Zen processor.
const ZEN: [u16; 17] = [
    0x1463, 0x15eb, 0x1493, 0x13f3, 0x144b, 0x1443, 0x1727, 0x1653, 0x14b0, 0x167c, 0x166d, 0x14e3,
    0x14f3, 0x12fb, 0x12c3, 0x16fb, 0x124b,
];

/// Where the management network of a Zen processor has the register that
/// [`tctl`] reads.
pub const ZEN_TEMPERATURE: u32 = 0x0005_9800;

/// Whether the PCI function `device` of `vendor` says that this is a Zen
/// processor with the register at [`ZEN_TEMPERATURE`].
pub fn is_zen(vendor: u16, device: u16) -> bool {
    vendor == AMD && ZEN.contains(&device)
}

/// The temperature by which a Zen processor controls its fan, `Tctl`.
pub fn tctl(register: u32) -> i32 {
    /// What the other range of the register begins with.
    const BELOW: i32 = 49_000;
    let steps = (register >> 21) as i32;
    let is_other_range = register >> 19 & 1 != 0 || register >> 16 & 0b11 == 0b11;
    let below = if is_other_range { BELOW } else { 0 };
    (steps * 125 - below).max(0)
}

/// The temperatures at which an Intel processor does something, from
/// `IA32_TEMPERATURE_TARGET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// Where the fan should run at full speed.
    pub fan: i32,
    /// Where it slows down to stay whole, `TjMax`, which its sensors count
    /// down from.
    pub most: i32,
}

impl Target {
    /// `None` if the register does not say.
    pub fn read(register: u64) -> Option<Target> {
        let most = (register >> 16 & 0xff) as i32;
        let below = (register >> 8 & 0xff) as i32;
        (most != 0).then_some(Target {
            fan: (most - below) * 1000,
            most: most * 1000,
        })
    }

    /// The temperature that `IA32_PACKAGE_THERM_STATUS` has.
    pub fn package(&self, status: u64) -> i32 {
        self.most - (status >> 16 & 0x7f) as i32 * 1000
    }
}
