//! By the vendor, family, model and stepping that `cpuid` gives.

pub mod buffers;
pub mod leaks;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    Intel,
    Amd,
    Hygon,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpu {
    pub vendor: Vendor,
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
}

impl Cpu {
    /// The CPU with `ebx`, `ecx` and `edx` in leaf 0 and `signature` in EAX of
    /// leaf 1.
    pub fn new([ebx, ecx, edx]: [u32; 3], signature: u32) -> Self {
        let mut name = [0; 12];
        for (bytes, word) in name.as_chunks_mut().0.iter_mut().zip([ebx, edx, ecx]) {
            *bytes = word.to_le_bytes();
        }
        let vendor = match &name {
            b"GenuineIntel" => Vendor::Intel,
            b"AuthenticAMD" => Vendor::Amd,
            b"HygonGenuine" => Vendor::Hygon,
            _ => Vendor::Other,
        };
        let field = |shift: u32, bits: u32| (signature >> shift) & ((1 << bits) - 1);
        let mut family = field(8, 4);
        let mut model = field(4, 4);
        if family >= 6 {
            model |= field(16, 4) << 4;
        }
        if family == 0xf {
            family += field(20, 8);
        }
        Self {
            vendor,
            family,
            model,
            stepping: field(0, 4),
        }
    }

    /// The first revision of the microcode with which `invlpg` drops a global
    /// translation while PCIDs are on, if older ones may leave it.
    pub fn microcode_for_invlpg(&self) -> Option<u32> {
        if (self.vendor, self.family) != (Vendor::Intel, 6) {
            return None;
        }
        Some(match self.model {
            ALDER_LAKE | RAPTOR_LAKE_S => 0x2e,
            ALDER_LAKE_L => 0x42c,
            GRACEMONT => 0x11,
            RAPTOR_LAKE => 0x118,
            RAPTOR_LAKE_P => 0x4117,
            _ => return None,
        })
    }

    /// Whether `fxrstor` and `xrstor` leave the pointers to the last x87
    /// instruction and its data as they are unless an exception waits, so that
    /// the next program sees them. `has_pointers` is `XSaveErPtr` of leaf
    /// `0x8000_0008`, by which later CPUs say that they load them.
    pub fn keeps_x87_pointers(&self, has_pointers: bool) -> bool {
        self.vendor == Vendor::Amd && self.family >= 6 && !has_pointers
    }

    /// Whether the control register of the first bank of machine checks is
    /// another one, which belongs to the firmware.
    pub fn firmware_has_first_bank(&self) -> bool {
        self.vendor == Vendor::Intel && self.family == 6 && self.model < NEHALEM_EP
    }
}

const NEHALEM_EP: u32 = 0x1a;
const ALDER_LAKE: u32 = 0x97;
const ALDER_LAKE_L: u32 = 0x9a;
const RAPTOR_LAKE: u32 = 0xb7;
const RAPTOR_LAKE_P: u32 = 0xba;
const GRACEMONT: u32 = 0xbe;
const RAPTOR_LAKE_S: u32 = 0xbf;

#[cfg(test)]
mod tests {
    use super::*;

    const INTEL: [u32; 3] = [0x756e_6547, 0x6c65_746e, 0x4965_6e69];
    const AMD: [u32; 3] = [0x6874_7541, 0x444d_4163, 0x6974_6e65];

    #[test]
    fn identity() {
        let cpu = |vendor, family, model, stepping| Cpu {
            vendor,
            family,
            model,
            stepping,
        };
        // Alder Lake-S, Zen 3 (Milan), a Core 2 and a K8.
        for (words, signature, wanted) in [
            (INTEL, 0x9_0672, cpu(Vendor::Intel, 6, 0x97, 2)),
            (AMD, 0xa0_0f11, cpu(Vendor::Amd, 0x19, 0x01, 1)),
            (INTEL, 0x6fb, cpu(Vendor::Intel, 6, 0x0f, 0xb)),
            (AMD, 0xf4a, cpu(Vendor::Amd, 0xf, 0x04, 0xa)),
            ([0; 3], 0x543, cpu(Vendor::Other, 5, 0x04, 3)),
        ] {
            assert_eq!(Cpu::new(words, signature), wanted, "{signature:#x}");
        }
    }

    #[test]
    fn invlpg() {
        for (words, signature, wanted) in [
            (INTEL, 0x9_0672, Some(0x2e)),
            (INTEL, 0x9_06a3, Some(0x42c)),
            (INTEL, 0xb_0671, Some(0x118)),
            (INTEL, 0xb_06a2, Some(0x4117)),
            (INTEL, 0xb_06e0, Some(0x11)),
            (INTEL, 0xb_06f2, Some(0x2e)),
            // Sapphire Rapids, and an AMD CPU with a model of the list.
            (INTEL, 0x8_06f8, None),
            (AMD, 0x9_0672, None),
        ] {
            let cpu = Cpu::new(words, signature);
            assert_eq!(cpu.microcode_for_invlpg(), wanted, "{signature:#x}");
        }
    }

    #[test]
    fn x87_pointers() {
        // Piledriver, then Zen, which says that it loads them.
        assert!(Cpu::new(AMD, 0x60_0f20).keeps_x87_pointers(false));
        assert!(!Cpu::new(AMD, 0x80_0f11).keeps_x87_pointers(true));
        assert!(!Cpu::new(INTEL, 0x9_0672).keeps_x87_pointers(false));
    }

    #[test]
    fn first_bank() {
        // A Core 2, Nehalem-EP, Alder Lake-S, a Pentium 4 and a K8.
        for (words, signature, wanted) in [
            (INTEL, 0x6fb, true),
            (INTEL, 0x1_06a5, false),
            (INTEL, 0x9_0672, false),
            (INTEL, 0xf43, false),
            (AMD, 0xf4a, false),
        ] {
            let cpu = Cpu::new(words, signature);
            assert_eq!(cpu.firmware_has_first_bank(), wanted, "{signature:#x}");
        }
    }
}
