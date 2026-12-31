//! What `cpuid` tells a guest. The lists here have what the kernel saves,
//! switches or checks for a guest. What is on none of them is 0, and so is the
//! new feature of a new CPU.

use alloc::vec::Vec;

use abi::Errno;

use crate::control;

/// EAX, EBX, ECX and EDX.
pub type Words = [u32; 4];
const EAX: usize = 0;
const EBX: usize = 1;
const ECX: usize = 2;
const EDX: usize = 3;

/// How many entries an owner may give.
pub const MOST: usize = 256;

/// About the registers that `xsave` saves.
const STATE: u32 = 0xd;
const LAST_BASIC: u32 = STATE;
/// Where a hypervisor has its leaves, here Linux's, and its features.
const HYPERVISOR: u32 = 0x4000_0000;
const EXTENDED: u32 = 0x8000_0000;
const LAST_EXTENDED: u32 = 0x8000_0021;
/// Guest addresses have as many bits as four levels of tables lead to.
const MOST_ADDRESS_BITS: u32 = 48;

/// One leaf, or one part of a leaf that has several.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub leaf: u32,
    pub part: u32,
    /// Whether ECX says which part a program asks for. Otherwise the CPU does
    /// not look at it.
    pub has_parts: bool,
    pub words: Words,
}

/// The CPU that runs the guests.
pub struct Host<F> {
    /// What it says for a leaf and a part.
    pub cpuid: F,
    /// What the kernel has in `XCR0`.
    pub states: u64,
    /// A guest can have `SPEC_CTRL` for itself, with no exit.
    pub has_own_speculation: bool,
}

const fn bits<const N: usize>(list: [u32; N]) -> u32 {
    let (mut all, mut at) = (0, 0);
    while at < N {
        all |= 1 << list[at];
        at += 1;
    }
    all
}

/// SSE3, `pclmulqdq`, SSSE3, FMA, `cmpxchg16b`, PCID, SSE4.1, SSE4.2, `movbe`,
/// `popcnt`, AES, `xsave`, AVX, F16C and `rdrand`.
const LEAF1_ECX: u32 = bits([0, 1, 9, 12, 13, 17, 19, 20, 22, 23, 25, 26, 28, 29, 30]);
/// That there is a hypervisor, which no CPU says of itself.
const HAS_HYPERVISOR: u32 = 1 << 31;
/// `CR4.OSXSAVE`, as the guest has it.
const OSXSAVE: u32 = 1 << 27;
/// The size of a cache line.
const LEAF1_EBX: u32 = 0xff00;
/// The features that every CPU with 64 bits has, and `clflush`. Threads,
/// sensors and debug stores are not among them.
const LEAF1_EDX: u32 = COMMON | bits([11, 19, 25, 26]);
const APIC: u32 = 1 << 9;
/// Those that AMD's CPUs name in two leaves: from the x87 to the APIC, MTRR,
/// global pages, machine checks, `cmov`, PAT, PSE-36, MMX and `fxsave`.
const COMMON: u32 = bits([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 17, 23, 24]);

/// The timer of the APIC goes on while a CPU is idle.
const LEAF6_EAX: u32 = 1 << 2;

/// `fsgsbase`, `TSC_ADJUST`, BMI1, AVX2, what x87 exceptions keep, SMEP, BMI2,
/// `rep movsb`, `invpcid`, `rdseed`, ADX, SMAP, `clflushopt`, `clwb`, SHA and
/// AVX-512 with F, DQ, IFMA, CD, BW and VL.
const LEAF7_EBX: u32 = bits([
    0, 1, 3, 5, 6, 7, 8, 9, 10, 13, 16, 17, 18, 19, 20, 21, 23, 24, 28, 29, 30, 31,
]);
/// The kernel has it for the guest, whatever the CPU has.
const TSC_ADJUST: u32 = 1 << 1;
/// UMIP, GFNI, VAES, `vpclmulqdq`, `rdpid`, and AVX-512's VBMI, VBMI2, VNNI,
/// BITALG and VPOPCNTDQ.
const LEAF7_ECX: u32 = bits([1, 2, 6, 8, 9, 10, 11, 12, 14, 22]);
/// Short `rep movsb`, and AVX-512's VP2INTERSECT.
const LEAF7_EDX: u32 = bits([4, 8]);
/// VNNI and BF16, three more ways in which strings are fast, and IFMA.
const LEAF7_1_EAX: u32 = bits([4, 5, 10, 11, 12, 23]);

/// What the kernel saves with AVX, and what with AVX-512.
const AVX_LEAF1_ECX: u32 = bits([12, 28, 29]);
const AVX_LEAF7_EBX: u32 = bits([5]);
const AVX_LEAF7_ECX: u32 = bits([9, 10]);
const AVX_LEAF7_1_EAX: u32 = bits([4, 23]);
const AVX_EXTENDED1_ECX: u32 = bits([11, 16]);
const AVX512_LEAF7_EBX: u32 = bits([16, 17, 21, 28, 30, 31]);
const AVX512_LEAF7_ECX: u32 = bits([1, 6, 11, 12, 14]);
const AVX512_LEAF7_EDX: u32 = bits([8]);
const AVX512_LEAF7_1_EAX: u32 = bits([5]);

/// `xsaveopt`, `xsavec` and `xgetbv` with 1. `xsaves` would have registers
/// that the kernel does not switch.
const STATE_1_EAX: u32 = bits([0, 1, 2]);
const XSAVEC: u32 = 1 << 1;
/// These registers start on a multiple of 64 in an image without holes.
const IS_ALIGNED: u32 = 1 << 1;

/// `lahf`, `CR8` through a lock, `lzcnt`, SSE4A, unaligned SSE, `prefetchw`,
/// XOP, FMA4, TBM and the leaves about caches and cores.
const EXTENDED1_ECX: u32 = bits([0, 4, 5, 6, 7, 8, 11, 16, 21, 22]);
/// `syscall`, NX, MMX's extensions, a faster `fxsave`, pages of 1 GiB,
/// `rdtscp` and 64 bits.
const EXTENDED1_EDX: u32 = COMMON | bits([11, 20, 22, 25, 26, 27, 29]);
/// The TSC runs at one speed.
const EXTENDED7_EDX: u32 = 1 << 8;
/// `clzero`, `fxrstor` of all x87 pointers, the barrier for branches, whether
/// it forgets returns, and two leaks that a CPU says it does not have.
const EXTENDED8_EBX: u32 = bits([0, 2, 12, 26, 29, 30]);
/// The bits of `SPEC_CTRL`, and how they are best used.
const SPECULATION_EBX: u32 = bits([14, 15, 17, 19, 24, 28]);
/// Properties of a CPU rather than features, among them which leaks it does
/// not have, and the guard that `EFER.AIBRSE` turns on.
const EXTENDED21_EAX: u32 = bits([0, 2, 5, 6, 8, 9, 27, 28, 29, 30]);
const EXTENDED21_ECX: u32 = bits([1, 2]);

impl<F: Fn(u32, u32) -> Words> Host<F> {
    /// Hands `each` everything that a guest may be told.
    pub fn supported(&self, mut each: impl FnMut(Entry) -> Result<(), Errno>) -> Result<(), Errno> {
        for first in [0, HYPERVISOR, EXTENDED] {
            let last = self.supported_words(first, 0)[EAX];
            for leaf in first..=last {
                let parts = match leaf {
                    7 => 2,
                    STATE => 64,
                    _ => 1,
                };
                for part in 0..parts {
                    let words = self.supported_words(leaf, part);
                    if words != [0; 4] {
                        each(Entry {
                            leaf,
                            part,
                            has_parts: parts > 1,
                            words,
                        })?;
                    }
                }
            }
        }
        Ok(())
    }

    fn supported_words(&self, leaf: u32, part: u32) -> Words {
        if !matches!(leaf, 7 | STATE) && part != 0 {
            return [0; 4];
        }
        let own = (self.cpuid)(leaf, part);
        let masked = |mask: Words| -> Words { core::array::from_fn(|at| own[at] & mask[at]) };
        let [eax, ebx, ecx, edx] = own;
        let has = |state: u64, bits: u32| match self.states & state == state {
            true => 0,
            false => bits,
        };
        let without =
            |avx: u32, avx512: u32| !(has(control::AVX, avx) | has(control::AVX512, avx512));
        match leaf {
            0 => [eax.min(LAST_BASIC), ebx, ecx, edx],
            1 => {
                let xsave = has(control::X87, 1 << 26);
                let ecx = ecx & LEAF1_ECX & without(AVX_LEAF1_ECX, 0) & !xsave;
                let edx = edx & LEAF1_EDX;
                [eax, ebx & LEAF1_EBX, ecx | HAS_HYPERVISOR, edx]
            }
            6 => [LEAF6_EAX, 0, 0, 0],
            7 if part == 0 => [
                eax.min(1),
                ebx & LEAF7_EBX & without(AVX_LEAF7_EBX, AVX512_LEAF7_EBX) | TSC_ADJUST,
                ecx & LEAF7_ECX & without(AVX_LEAF7_ECX, AVX512_LEAF7_ECX),
                edx & LEAF7_EDX & without(0, AVX512_LEAF7_EDX),
            ],
            7 if (self.cpuid)(7, 0)[EAX] >= 1 => {
                let with = without(AVX_LEAF7_1_EAX, AVX512_LEAF7_1_EAX);
                masked([LEAF7_1_EAX & with, 0, 0, 0])
            }
            STATE => self.supported_state(part, own),
            HYPERVISOR => {
                let name = *b"KVMKVMKVM\0\0\0";
                let [b, c, d] = *name.as_chunks().0 else {
                    unreachable!("12 bytes")
                };
                let [b, c, d] = [b, c, d].map(u32::from_le_bytes);
                // One more, which names none of Linux's features.
                [HYPERVISOR + 1, b, c, d]
            }
            EXTENDED => [eax.min(LAST_EXTENDED), ebx, ecx, edx],
            0x8000_0001 => {
                let ecx = ecx & EXTENDED1_ECX & without(AVX_EXTENDED1_ECX, 0);
                [eax, 0, ecx, edx & EXTENDED1_EDX]
            }
            // The name of the CPU, and its caches and TLBs.
            0x8000_0002..=0x8000_0006 | 0x8000_0019 => own,
            0x8000_0007 => masked([0, 0, 0, EXTENDED7_EDX]),
            0x8000_0008 => {
                let bits = (eax & 0xff).min(MOST_ADDRESS_BITS) | 48 << 8;
                let speculation = match self.has_own_speculation {
                    true => SPECULATION_EBX,
                    false => 0,
                };
                [bits, ebx & (EXTENDED8_EBX | speculation), 0, 0]
            }
            // How it runs wide registers.
            0x8000_001a => masked([0b111, 0, 0, 0]),
            0x8000_0021 => masked([EXTENDED21_EAX, 0, EXTENDED21_ECX, 0]),
            _ => [0; 4],
        }
    }

    fn supported_state(&self, part: u32, own: Words) -> Words {
        let States { all, .. } = self.places();
        match part {
            _ if self.states == 0 => [0; 4],
            0 => {
                let size = self.places().size(all);
                [all as u32, size, size, 0]
            }
            1 => [own[EAX] & STATE_1_EAX, 0, 0, 0],
            2..64 if all & 1 << part != 0 => [own[EAX], own[EBX], own[ECX] & IS_ALIGNED, 0],
            _ => [0; 4],
        }
    }

    fn places(&self) -> States {
        let mut places = [Place::default(); PLACES];
        for (part, place) in (0..).zip(&mut places).skip(2) {
            if self.states & 1 << part != 0 {
                let [size, start, flags, _] = (self.cpuid)(STATE, part);
                *place = Place {
                    start,
                    size,
                    is_aligned: flags & IS_ALIGNED != 0,
                };
            }
        }
        States {
            all: self.states & ((1 << PLACES) - 1),
            places,
        }
    }
}

/// As many registers of `XCR0` as the kernel may know.
const PLACES: usize = 8;

/// Where in an image of `xsave` the registers of a bit are.
#[derive(Clone, Copy, Debug, Default)]
struct Place {
    start: u32,
    size: u32,
    is_aligned: bool,
}

#[derive(Clone, Copy, Debug)]
struct States {
    all: u64,
    places: [Place; PLACES],
}

impl States {
    /// What every image has: the registers of `fxsave`, and the header.
    const LEAST: u32 = 576;

    fn of(&self, states: u64) -> impl Iterator<Item = &Place> {
        let is_there = move |at: &(usize, &Place)| states & 1 << at.0 != 0;
        let places = self.places.iter().enumerate().skip(2);
        places.filter(is_there).map(|(_, place)| place)
    }

    /// The size of an image with `states`.
    fn size(&self, states: u64) -> u32 {
        let ends = self.of(states).map(|place| place.start + place.size);
        ends.fold(Self::LEAST, u32::max)
    }

    /// The same without holes.
    fn compact_size(&self, states: u64) -> u32 {
        self.of(states).fold(Self::LEAST, |end, place| {
            let start = match place.is_aligned {
                true => end.next_multiple_of(64),
                false => end,
            };
            start + place.size
        })
    }
}

/// The registers of a guest that show in what `cpuid` says.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub cr4: u64,
    pub xcr0: u64,
    pub has_apic: bool,
}

/// What a guest may do, as the owner told it and the kernel supports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    /// The bits of these that it may set.
    pub cr4: u64,
    pub efer: u64,
    pub xcr0: u64,
    pub speculation: u64,
    pub prediction: u64,
    /// `rdtscp` or `rdpid` read `TSC_AUX`.
    pub tsc_aux: bool,
    /// How many bits an address of its memory has.
    pub address_bits: u32,
}

/// What the owner of a guest has it be told.
pub struct Told {
    entries: Vec<Entry>,
    states: States,
    pub allowed: Allowed,
}

impl Told {
    /// Before the owner says anything, the CPU of the guest has no features.
    pub fn new<F: Fn(u32, u32) -> Words>(
        entries: Vec<Entry>,
        host: &Host<F>,
    ) -> Result<Told, Errno> {
        if entries.len() > MOST {
            return Err(Errno::E2BIG);
        }
        let mut told = Told {
            entries,
            states: host.places(),
            allowed: Allowed::default(),
        };
        let words = |leaf: u32, part: u32| -> Words {
            let supported = host.supported_words(leaf, part);
            let told = told.entry(leaf, part).map_or([0; 4], |entry| entry.words);
            core::array::from_fn(|at| told[at] & supported[at])
        };
        let given = told
            .entry(0x8000_0008, 0)
            .map_or(0, |entry| entry.words[EAX]);
        // Linux takes only what a CPU may say: nothing, or 48 or 57 bits.
        if !matches!(given >> 8 & 0xff, 0 | 48) {
            return Err(Errno::EINVAL);
        }
        let most = host.supported_words(0x8000_0008, 0)[EAX] & 0xff;
        let address_bits = match given & 0xff {
            0 => 36,
            bits => bits.clamp(32, most.max(32)),
        };
        told.allowed = Allowed {
            address_bits,
            ..allowed(words)
        };
        Ok(told)
    }

    fn entry(&self, leaf: u32, part: u32) -> Option<&Entry> {
        let is_it = |entry: &&Entry| entry.leaf == leaf && (!entry.has_parts || entry.part == part);
        self.entries.iter().find(is_it)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// What `cpuid` says for EAX and ECX as `leaf` and `part`.
    pub fn answer(&self, leaf: u32, part: u32, now: &Now) -> Words {
        let Some(entry) = self.entry(leaf, part) else {
            // Of cores there is always a next level, which has nothing.
            let first = self.entry(leaf, 1).filter(|_| matches!(leaf, 0xb | 0x1f));
            return first.map_or([0; 4], |first| [0, 0, part & 0xff, first.words[EDX]]);
        };
        let mut words = entry.words;
        match (leaf, part) {
            (1, _) => {
                let is_on = now.cr4 & control::CR4_OSXSAVE != 0;
                words[ECX] = words[ECX] & !OSXSAVE | if is_on { OSXSAVE } else { 0 };
                if !now.has_apic {
                    words[EDX] &= !APIC;
                }
            }
            (STATE, 0) => words[EBX] = self.states.size(now.xcr0),
            (STATE, 1) if words[EAX] & XSAVEC != 0 => {
                words[EBX] = self.states.compact_size(now.xcr0);
            }
            _ => {}
        }
        words
    }
}

fn allowed(words: impl Fn(u32, u32) -> Words) -> Allowed {
    let [_, _, features, _] = words(1, 0);
    let [_, structured, more, _] = words(7, 0);
    let [_, _, _, extended] = words(0x8000_0001, 0);
    let [_, speculation, _, _] = words(0x8000_0008, 0);
    let [properties, ..] = words(0x8000_0021, 0);
    let collect = |start: u64, list: &[(u32, u32, u64)]| {
        let given = list.iter().filter(|(word, bit, _)| word & 1 << bit != 0);
        given.fold(start, |all, (.., bits)| all | bits)
    };
    let has_xsave = features & 1 << 26 != 0;
    Allowed {
        cr4: collect(
            control::CR4_ALWAYS,
            &[
                (features, 17, control::CR4_PCIDE),
                (features, 26, control::CR4_OSXSAVE),
                (structured, 0, control::CR4_FSGSBASE),
                (structured, 7, control::CR4_SMEP),
                (structured, 20, control::CR4_SMAP),
                (more, 2, control::CR4_UMIP),
            ],
        ),
        efer: collect(
            0,
            &[
                (extended, 11, control::EFER_SCE),
                (extended, 20, control::EFER_NXE),
                (extended, 25, control::EFER_FFXSR),
                (extended, 29, control::EFER_LME | control::EFER_LMA),
                (properties, 8, control::EFER_AIBRSE),
            ],
        ),
        xcr0: match has_xsave {
            true => words(STATE, 0)[EAX].into(),
            false => 0,
        },
        speculation: collect(
            0,
            &[
                (speculation, 14, 1 << 0),
                (speculation, 15, 1 << 1),
                (speculation, 24, 1 << 2),
                (speculation, 28, 1 << 7),
            ],
        ),
        prediction: collect(0, &[(speculation, 12, 1 << 0), (properties, 27, 1 << 7)]),
        tsc_aux: extended & 1 << 27 != 0 || more & 1 << 22 != 0,
        address_bits: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// A CPU that has everything there is.
    fn everything(leaf: u32, part: u32) -> Words {
        match (leaf, part) {
            (0 | EXTENDED, _) => [leaf + 0x30, 0x6874_7541, 0x444d_4163, 0x6974_6e65],
            (STATE, 2) => [256, 576, 0, 0],
            (STATE, 5) => [64, 832, 0, 0],
            (STATE, 6) => [512, 896, 0, 0],
            (STATE, 7) => [1024, 1408, IS_ALIGNED, 0],
            (STATE, 9) => [8, 2432, 0, 0],
            (0x8000_0008, _) => [0x30_3934, !0, !0, !0],
            _ => [!0; 4],
        }
    }

    const AVX_ONLY: u64 = 0b111;
    const WITH_AVX512: u64 = 0b1110_0111;

    fn host(states: u64) -> Host<fn(u32, u32) -> Words> {
        Host {
            cpuid: everything,
            states,
            has_own_speculation: false,
        }
    }

    fn supported<F: Fn(u32, u32) -> Words>(host: &Host<F>) -> Vec<Entry> {
        let mut all = Vec::new();
        host.supported(|entry| {
            all.push(entry);
            Ok(())
        })
        .unwrap();
        all
    }

    fn told(states: u64) -> Told {
        let host = host(states);
        Told::new(supported(&host), &host).unwrap()
    }

    const NOW: Now = Now {
        cr4: 0,
        xcr0: 1,
        has_apic: true,
    };

    #[test]
    fn features_that_a_guest_may_not_have_are_not_named() {
        let told = told(WITH_AVX512);
        for (leaf, part, register, bit, what) in [
            (1, 0, ECX, 3, "monitor"),
            (1, 0, ECX, 5, "vmx"),
            (1, 0, ECX, 21, "x2apic"),
            (1, 0, ECX, 24, "the deadline of the TSC"),
            (1, 0, EDX, 28, "threads"),
            (5, 0, EAX, 0, "monitor's lines"),
            (7, 0, ECX, 3, "protection keys"),
            (7, 0, ECX, 7, "shadow stacks"),
            (7, 0, ECX, 16, "five levels"),
            (7, 0, EDX, 20, "indirect branch tracking"),
            (7, 0, EDX, 26, "Intel's SPEC_CTRL"),
            (0xa, 0, EAX, 0, "counters"),
            (STATE, 0, EAX, 9, "keys in XCR0"),
            (STATE, 1, EAX, 3, "xsaves"),
            (HYPERVISOR + 1, 0, EAX, 0, "KVM's clock"),
            (0x8000_0001, 0, ECX, 2, "svm"),
            (0x8000_0001, 0, ECX, 12, "skinit"),
            (0x8000_0001, 0, ECX, 23, "more counters"),
            (0x8000_0001, 0, ECX, 29, "monitorx"),
            (0x8000_0008, 0, EBX, 3, "invlpgb"),
            (0x8000_0008, 0, EBX, 4, "rdpru"),
            (0x8000_0008, 0, EBX, 14, "SPEC_CTRL"),
            (0x8000_000a, 0, EDX, 0, "nested pages"),
            (0x8000_001b, 0, EAX, 0, "sampling"),
            (0x8000_001f, 0, EAX, 1, "encryption"),
        ] {
            let words = told.answer(leaf, part, &NOW);
            assert_eq!(words[register] & 1 << bit, 0, "{what}");
        }
        assert_eq!(told.answer(0, 0, &NOW)[EAX], 0xd);
        assert_eq!(told.answer(EXTENDED, 0, &NOW)[EAX], 0x8000_0021);
        assert_eq!(told.answer(0x8000_0008, 0, &NOW)[EAX], 0x3030);
        // Nothing for a CPU that has nothing.
        let nothing = Host {
            cpuid: |leaf, _| [if leaf & 0xffff == 0 { leaf + 0x21 } else { 0 }, 0, 0, 0],
            states: 0,
            has_own_speculation: true,
        };
        let words: Vec<(u32, Words)> = supported(&nothing)
            .iter()
            .map(|entry| (entry.leaf, entry.words))
            .filter(|(leaf, _)| leaf & 0xffff != 0)
            .collect();
        let made = [
            (1, [0, 0, HAS_HYPERVISOR, 0]),
            (6, [LEAF6_EAX, 0, 0, 0]),
            (7, [0, TSC_ADJUST, 0, 0]),
            (0x8000_0008, [48 << 8, 0, 0, 0]),
        ];
        assert_eq!(words, made);
    }

    #[test]
    fn vectors_need_registers_that_the_kernel_saves() {
        let vectors = |states: u64| {
            let told = told(states);
            let ecx = |leaf: u32| told.answer(leaf, 0, &NOW)[ECX];
            let [_, structured, more, _] = told.answer(7, 0, &NOW);
            let avx = [
                ecx(1) & AVX_LEAF1_ECX,
                structured & AVX_LEAF7_EBX,
                more & AVX_LEAF7_ECX,
                ecx(0x8000_0001) & AVX_EXTENDED1_ECX,
                told.answer(7, 1, &NOW)[EAX] & AVX_LEAF7_1_EAX,
            ];
            let avx512 = [
                structured & AVX512_LEAF7_EBX,
                more & AVX512_LEAF7_ECX,
                told.answer(7, 0, &NOW)[EDX] & AVX512_LEAF7_EDX,
                told.answer(7, 1, &NOW)[EAX] & AVX512_LEAF7_1_EAX,
            ];
            let all = |words: &[u32]| match words.iter().filter(|word| **word != 0).count() {
                0 => false,
                count => {
                    assert_eq!(count, words.len(), "some of them");
                    true
                }
            };
            let has_xsave = ecx(1) & 1 << 26 != 0;
            (has_xsave, all(&avx), all(&avx512), told.allowed.xcr0)
        };
        assert_eq!(vectors(0), (false, false, false, 0));
        assert_eq!(vectors(0b11), (true, false, false, 0b11));
        assert_eq!(vectors(AVX_ONLY), (true, true, false, AVX_ONLY));
        assert_eq!(vectors(WITH_AVX512), (true, true, true, WITH_AVX512));
    }

    #[test]
    fn sizes_follow_what_the_guest_turned_on() {
        let told = told(WITH_AVX512);
        let sizes = |xcr0: u64| {
            let now = Now { xcr0, ..NOW };
            let [all, size, most, _] = told.answer(STATE, 0, &now);
            assert_eq!((all, most), (WITH_AVX512 as u32, 2432));
            (size, told.answer(STATE, 1, &now)[EBX])
        };
        assert_eq!(sizes(1), (576, 576));
        assert_eq!(sizes(AVX_ONLY), (832, 832));
        // The masks take 64 bytes, so what follows is on a multiple of 64.
        assert_eq!(sizes(WITH_AVX512), (2432, 2432));
        // Without AVX there is a hole, which the short form leaves out.
        assert_eq!(sizes(WITH_AVX512 & !4), (2432, 2176));
        assert_eq!(told.answer(STATE, 2, &NOW), [256, 576, 0, 0]);
        assert_eq!(told.answer(STATE, 9, &NOW), [0; 4]);
    }

    #[test]
    fn the_owner_can_only_take_away() {
        let entry = |leaf: u32, words: Words| Entry {
            leaf,
            words,
            ..Entry::default()
        };
        let host = host(AVX_ONLY);
        let with = |entries: &[Entry]| Told::new(entries.to_vec(), &host);
        assert_eq!(with(&[]).unwrap().allowed.efer, 0);
        assert_eq!(with(&[]).unwrap().allowed.cr4, control::CR4_ALWAYS);
        // Names all there is, also what nobody may have.
        let greedy = with(&[
            entry(1, [!0; 4]),
            entry(7, [!0; 4]),
            entry(STATE, [!0; 4]),
            entry(0x8000_0001, [!0; 4]),
            entry(0x8000_0008, [0x3034, !0, !0, !0]),
            entry(0x8000_0021, [!0; 4]),
        ])
        .unwrap();
        // The guest is told, but it gets no more than from the kernel's list.
        assert_eq!(greedy.answer(1, 0, &NOW)[ECX], !OSXSAVE);
        assert_eq!(greedy.allowed, self::told(AVX_ONLY).allowed);
        assert_eq!(greedy.allowed.address_bits, 48);
        assert_eq!(greedy.allowed.speculation, 0);
        assert_eq!(greedy.allowed.prediction, 0x81);
        assert_eq!(greedy.allowed.efer & 1 << 12, 0, "SVM");
        let less = with(&[
            entry(1, [0, 0, 1 << 26, 0]),
            entry(STATE, [0b11, 0, 0, 0]),
            entry(0x8000_0001, [0, 0, 0, 1 << 20]),
        ])
        .unwrap();
        assert_eq!(less.allowed.xcr0, 0b11);
        assert_eq!(less.allowed.efer, control::EFER_NXE);
        assert_eq!(less.allowed.cr4, control::CR4_ALWAYS | control::CR4_OSXSAVE);
        assert!(!less.allowed.tsc_aux);
        let refused = |entries: &[Entry]| with(entries).err();
        let five_levels = entry(0x8000_0008, [57 << 8 | 48, 0, 0, 0]);
        assert_eq!(refused(&[five_levels]), Some(Errno::EINVAL));
        assert_eq!(refused(&[five_levels; MOST + 1]), Some(Errno::E2BIG));
    }

    #[test]
    fn answers_show_registers_of_the_guest() {
        let mut entries = supported(&host(AVX_ONLY));
        for (part, words) in [(0, [1, 2, 0x100, 7]), (1, [4, 8, 0x201, 7])] {
            entries.push(Entry {
                leaf: 0xb,
                part,
                has_parts: true,
                words,
            });
        }
        let told = Told::new(entries, &host(AVX_ONLY)).unwrap();
        let on = Now {
            cr4: control::CR4_OSXSAVE,
            ..NOW
        };
        assert_eq!(told.answer(1, 0, &NOW)[ECX] & OSXSAVE, 0);
        // Of a leaf without parts the CPU does not look at ECX.
        assert_eq!(told.answer(1, 77, &on)[ECX] & OSXSAVE, OSXSAVE);
        assert_eq!(told.answer(1, 0, &NOW)[EDX] & APIC, APIC);
        let off = Now {
            has_apic: false,
            ..NOW
        };
        assert_eq!(told.answer(1, 0, &off)[EDX] & APIC, 0);
        assert_eq!(told.answer(0xb, 1, &NOW), [4, 8, 0x201, 7]);
        assert_eq!(told.answer(0xb, 5, &NOW), [0, 0, 5, 7]);
        assert_eq!(told.answer(0x1f, 0, &NOW), [0; 4]);
        assert_eq!(told.answer(0x1234, 0, &NOW), [0; 4]);
    }

    #[test]
    fn a_full_list_ends_the_question() {
        let mut room = 3;
        let result = host(AVX_ONLY).supported(|_| {
            room -= 1;
            if room == 0 {
                Err(Errno::E2BIG)
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err(Errno::E2BIG));
        assert_eq!(room, 0);
    }
}
