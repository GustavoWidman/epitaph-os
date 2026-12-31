//! What a kernel finds out about PCI functions when it starts.

use alloc::vec::Vec;

use crate::wire::fields;

fields! {
    /// A PCI function, and where it answers. To find out how long a region is a
    /// kernel takes the function off its addresses and puts it back, and the host
    /// of a virtual machine lays out the addresses of all functions anew each
    /// time, which takes milliseconds.
    pub struct PciFunction {
        /// Its segment in the upper half, then its bus, its device number with
        /// five bits, and its number there.
        pub address: u32,
        /// What its first register reads as: who made it, and which model it is.
        pub model: u32,
        /// In the order of their registers.
        pub regions: Vec<PciRegion>,
    }

    pub struct PciRegion {
        /// The register that says where it is, or the first of the two.
        pub register: u32,
        pub start: u64,
        pub len: u64,
        /// The low bits of the register, which say what kind of addresses.
        pub kind: u32,
    }
}

impl PciFunction {
    /// How long the region of a `register` is, if that reads as it did.
    pub fn len_of(&self, register: u32, start: u64, kind: u32) -> Option<u64> {
        let is_same =
            |own: &&PciRegion| (own.register, own.start, own.kind) == (register, start, kind);
        self.regions.iter().find(is_same).map(|own| own.len)
    }
}
