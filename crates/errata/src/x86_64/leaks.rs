//! What a program can find out through the CPU that it may not read, and what
//! the kernel sets against it: a few registers, and what [`super::buffers`]
//! clears. It has none of the other guards that cost time at each system call or
//! switch, and says so.

use core::fmt::{self, Write};

use super::{
    buffers::{Buffers, Guard},
    Cpu, Vendor,
};
use crate::leaks::{Leak, NOT_AFFECTED, VULNERABLE};

/// What a CPU says of itself, a word of `cpuid` each but for the last two.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub cpu: Cpu,
    /// ECX of leaf 1.
    pub leaf1_ecx: u32,
    /// EBX and EDX of leaf 7.
    pub leaf7_ebx: u32,
    pub leaf7_edx: u32,
    /// EDX of leaf 7, subleaf 2.
    pub leaf7_2_edx: u32,
    /// EAX of leaf `0x1a`: the kind of core, on a CPU that has two.
    pub leaf1a_eax: u32,
    /// EBX of leaf `0x8000_0008`.
    pub extended8_ebx: u32,
    /// EAX and ECX of leaf `0x8000_0021`.
    pub extended21_eax: u32,
    pub extended21_ecx: u32,
    /// Whether a core runs more than one thread.
    pub has_threads: bool,
    /// The revision of the microcode, where it counts: on AMD's CPUs.
    pub microcode: u32,
    /// `IA32_ARCH_CAPABILITIES`, or 0.
    pub capabilities: u64,
    /// `IA32_MCU_OPT_CTRL`, or 0.
    pub options: u64,
}

/// Bits to set in the registers of a CPU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registers {
    /// In `IA32_SPEC_CTRL`.
    pub speculation: u64,
    /// In `IA32_EFER`.
    pub efer: u64,
    /// In AMD's `DE_CFG`.
    pub decode: u64,
    pub programs: Programs,
    /// What [`Facts::buffers`] said, if the kernel does it.
    pub buffers: Buffers,
}

/// How a program that asks is kept apart from others in what the CPU guesses
/// of their branches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Programs {
    /// `IA32_PRED_CMD` has the CPU forget the targets.
    pub barrier: bool,
    /// But not where calls return to, which takes calls to push out.
    pub keeps_returns: bool,
    /// The threads of a core.
    pub threads: Threads,
}

impl Programs {
    /// Whether it makes a difference that a program asks.
    pub fn can_ask(&self) -> bool {
        self.barrier || self.threads != Threads::Together
    }
}

/// Whether the threads of a core use each other's guesses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Threads {
    /// They do, or there is one, or what keeps programs from the branches of
    /// the kernel sees to it.
    #[default]
    Together,
    /// `STIBP` keeps them apart while a program runs that asked.
    Ask,
    /// It always does, which the CPU says costs nothing.
    Apart,
}

/// Programs choose no targets for the branches of the kernel.
const IBRS: u64 = 1 << 0;
/// The threads of a core do not use each other's guesses of branches.
pub const STIBP: u64 = 1 << 1;
/// Nor does the history of branches that they leave.
const BHI_DIS_S: u64 = 1 << 10;
/// What IBRS does, with no register to write at each entry.
const EFER_AIBRSE: u64 = 1 << 21;
/// Keeps `vzeroupper` from leaving the registers of another program readable.
const FP_BACKUP_FIX: u64 = 1 << 9;

// `IA32_ARCH_CAPABILITIES`.
const RDCL_NO: u64 = 1 << 0;
const IBRS_ALL: u64 = 1 << 1;
const RSBA: u64 = 1 << 2;
const SSB_NO: u64 = 1 << 4;
const MDS_NO: u64 = 1 << 5;
const PSCHANGE_MC_NO: u64 = 1 << 6;
const TSX_CTRL: u64 = 1 << 7;
const TAA_NO: u64 = 1 << 8;
/// `SBDR_SSDP_NO`, `FBSDP_NO` and `PSDP_NO`.
const MMIO_NO: u64 = 0b111 << 13;
const PBRSB_NO: u64 = 1 << 24;
const GDS_CTRL: u64 = 1 << 25;
const GDS_NO: u64 = 1 << 26;
const RFDS_NO: u64 = 1 << 27;
const RFDS_CLEAR: u64 = 1 << 28;
const ITS_NO: u64 = 1 << 62;

// `IA32_MCU_OPT_CTRL`.
const RNGDS_MITG_DIS: u64 = 1 << 0;
const GDS_MITG_DIS: u64 = 1 << 4;
const GDS_MITG_LOCK: u64 = 1 << 5;

/// Leaks by the lists of models: a bit each.
mod is {
    pub const NO_MELTDOWN: u32 = 1 << 0;
    pub const NO_L1TF: u32 = 1 << 1;
    pub const NO_MDS: u32 = 1 << 2;
    pub const NO_STORE_BYPASS: u32 = 1 << 3;
    pub const NO_ITLB: u32 = 1 << 4;
    pub const NO_MMIO: u32 = 1 << 5;
    pub const NO_PBRSB: u32 = 1 << 6;
    pub const NO_BHI: u32 = 1 << 7;
    /// It guesses at nothing.
    pub const IN_ORDER: u32 = 1 << 8;

    pub const SRBDS: u32 = 1 << 0;
    pub const MMIO: u32 = 1 << 1;
    pub const SBDS: u32 = 1 << 2;
    pub const RETBLEED: u32 = 1 << 3;
    pub const SRSO: u32 = 1 << 4;
    pub const GDS: u32 = 1 << 5;
    pub const RFDS: u32 = 1 << 6;
    pub const ITS: u32 = 1 << 7;
    pub const TSA: u32 = 1 << 8;
    pub const VMSCAPE: u32 = 1 << 9;
}

impl Cpu {
    /// The leaks that no CPU of the model has.
    fn never(&self) -> u32 {
        use is::*;
        const AMD: u32 = NO_MELTDOWN | NO_L1TF | NO_MDS | NO_ITLB | NO_MMIO | NO_BHI;
        match (self.vendor, self.family, self.model) {
            (Vendor::Amd, 0x0f..=0x12, _) => AMD | NO_STORE_BYPASS,
            (Vendor::Amd | Vendor::Hygon, ..) => AMD | NO_PBRSB,
            (Vendor::Intel, 6, model) => match model {
                // Tiger Lake and Alder Lake.
                0x8c | 0x8d | 0x97 | 0x9a => NO_MMIO,
                // Atoms: Bonnell and Saltwell.
                0x1c | 0x26 | 0x27 | 0x35 | 0x36 => IN_ORDER | NO_ITLB,
                // Silvermont, Airmont and Xeon Phi.
                0x37 | 0x4a | 0x4c | 0x4d | 0x57 | 0x5a | 0x75 | 0x85 => {
                    NO_STORE_BYPASS | NO_L1TF | NO_ITLB
                }
                // Goldmont and Goldmont Plus.
                0x5c | 0x5f => NO_MDS | NO_L1TF | NO_ITLB | NO_MMIO,
                0x7a => NO_MDS | NO_L1TF | NO_ITLB | NO_MMIO | NO_PBRSB,
                // Tremont.
                0x96 | 0x9c => NO_PBRSB,
                0x86 => NO_ITLB | NO_PBRSB,
                _ => 0,
            },
            _ => 0,
        }
    }

    /// The leaks that CPUs of the model have, unless they say otherwise.
    fn listed(&self) -> u32 {
        use is::*;
        const SKYLAKE: u32 = MMIO | RETBLEED | GDS | VMSCAPE;
        let later = |first, bits| if self.stepping >= first { bits } else { 0 };
        match (self.vendor, self.family) {
            (Vendor::Amd, 0x15 | 0x16) => RETBLEED,
            (Vendor::Amd, 0x17) | (Vendor::Hygon, 0x18) => RETBLEED | SRSO | VMSCAPE,
            (Vendor::Amd, 0x19) => SRSO | TSA | VMSCAPE,
            (Vendor::Amd, 0x1a) => SRSO | TSA | VMSCAPE,
            (Vendor::Intel, 6) => match self.model {
                // Sandy Bridge and Ivy Bridge.
                0x2a | 0x2d | 0x3e => VMSCAPE,
                0x3a => SRBDS | VMSCAPE,
                // Haswell and Broadwell.
                0x3c | 0x45 | 0x46 | 0x3d | 0x47 => SRBDS | VMSCAPE,
                0x3f | 0x56 | 0x4f => MMIO | VMSCAPE,
                // Skylake, Cascade Lake, Kaby Lake and Coffee Lake.
                0x55 => SKYLAKE | later(6, ITS),
                0x4e | 0x5e => SKYLAKE | SRBDS,
                0x8e => SKYLAKE | SRBDS | later(0xc, ITS),
                0x9e => SKYLAKE | SRBDS | later(0xd, ITS),
                // Cannon Lake, Ice Lake, Comet Lake, Tiger Lake, Lakefield and
                // Rocket Lake.
                0x66 => RETBLEED | VMSCAPE,
                0x7e => MMIO | SBDS | RETBLEED | GDS | ITS,
                0x6a | 0x6c => MMIO | GDS | ITS,
                0xa5 => SKYLAKE | SBDS | ITS,
                0xa6 => MMIO | RETBLEED | ITS | VMSCAPE | later(1, SBDS | GDS),
                0x8c | 0x8d => GDS | ITS,
                0x8a => MMIO | SBDS | RETBLEED,
                0xa7 => MMIO | RETBLEED | GDS | ITS,
                // Alder Lake and Raptor Lake, with small cores in most.
                0x97 | 0xb7 | 0x9a | 0xba | 0xbf | 0xbe => RFDS | VMSCAPE,
                // Meteor Lake, Arrow Lake, Lunar Lake, and Sapphire, Emerald
                // and Granite Rapids.
                0xaa | 0xc5 | 0xc6 | 0xb5 | 0xbd | 0x8f | 0xcf | 0xad => VMSCAPE,
                // Tremont, Goldmont and Crestmont.
                0x96 | 0x9c => MMIO | SBDS | RFDS,
                0x86 => MMIO | RFDS,
                0x5c | 0x5f | 0x7a => RFDS,
                0xaf => VMSCAPE,
                _ => 0,
            },
            _ => 0,
        }
    }

    fn is_zen5(&self) -> bool {
        let models = matches!(self.model, 0x00..=0x2f | 0x40..=0x4f | 0x60..=0x7f | 0xd0..=0xd7);
        (self.vendor, self.family) == (Vendor::Amd, 0x1a) && models
    }

    pub fn is_zen2(&self) -> bool {
        let models = matches!(self.model, 0x30..=0x4f | 0x60..=0x7f | 0x90 | 0x91 | 0xa0..=0xaf);
        (self.vendor, self.family) == (Vendor::Amd, 0x17) && models
    }

    /// The first revision of the microcode with which Zen 2 keeps what other
    /// programs have in vector registers to itself.
    fn microcode_for_vectors(&self) -> Option<u32> {
        Some(match self.model {
            0x30..=0x3f => 0x0830_107b,
            0x60..=0x67 => 0x0860_010c,
            0x68..=0x6f => 0x0860_8107,
            0x70..=0x7f => 0x0870_1033,
            0xa0..=0xaf => 0x08a0_0009,
            _ => return None,
        })
    }
}

impl Facts {
    fn can(&self, capability: u64) -> bool {
        self.capabilities & capability != 0
    }

    pub(super) fn is_guest(&self) -> bool {
        self.leaf1_ecx & 1 << 31 != 0
    }

    fn has_auto_ibrs(&self) -> bool {
        self.extended21_eax & 1 << 8 != 0
    }

    /// Whether IBRS holds once it is on, without a write at each entry.
    fn has_lasting_ibrs(&self) -> bool {
        self.can(IBRS_ALL) || self.has_auto_ibrs()
    }

    fn has_bhi_control(&self) -> bool {
        self.leaf7_2_edx & 1 << 4 != 0
    }

    /// `IA32_PRED_CMD`, by Intel's bit or AMD's.
    fn has_barrier(&self) -> bool {
        self.leaf7_edx & 1 << 26 != 0 || self.extended8_ebx & 1 << 12 != 0
    }

    fn has_stibp(&self) -> bool {
        self.leaf7_edx & 1 << 27 != 0 || self.extended8_ebx & 1 << 15 != 0
    }

    fn programs(&self, speculation: u64) -> Programs {
        const STIBP_ALWAYS: u32 = 1 << 17;
        const RETURNS_TOO: u32 = 1 << 30;
        let has_amd_barrier = self.extended8_ebx & 1 << 12 != 0;
        // Intel's IBRS does it as well while it is on.
        let is_needed = self.has_threads && speculation & IBRS == 0;
        Programs {
            barrier: self.has_barrier(),
            keeps_returns: has_amd_barrier && self.extended8_ebx & RETURNS_TOO == 0,
            threads: match self.has_stibp() && is_needed {
                false => Threads::Together,
                true if self.extended8_ebx & STIBP_ALWAYS != 0 => Threads::Apart,
                true => Threads::Ask,
            },
        }
    }

    pub(super) fn has_rtm(&self) -> bool {
        self.leaf7_ebx & 1 << 11 != 0
    }

    /// Whether the CPU has `leak`, whatever the kernel does.
    pub fn has(&self, leak: Leak) -> bool {
        let never = |bits| self.cpu.never() & (bits | is::IN_ORDER) != 0;
        let listed = |bits| self.cpu.listed() & bits != 0;
        let is_amd = matches!(self.cpu.vendor, Vendor::Amd | Vendor::Hygon);
        let says = |word: u32, bit: u32| word & 1 << bit != 0;
        match leak {
            Leak::Meltdown => !never(is::NO_MELTDOWN) && !self.can(RDCL_NO),
            Leak::L1tf => self.has(Leak::Meltdown) && !never(is::NO_L1TF),
            Leak::SpectreV1 | Leak::SpectreV2 => !never(0),
            Leak::StoreBypass => {
                !never(is::NO_STORE_BYPASS) && !self.can(SSB_NO) && !says(self.extended8_ebx, 26)
            }
            Leak::Mds => !never(is::NO_MDS) && !self.can(MDS_NO),
            Leak::TsxAsyncAbort => {
                !never(0) && !self.can(TAA_NO) && (self.has_rtm() || self.can(TSX_CTRL))
            }
            Leak::ItlbMultihit => self.cpu.never() & is::NO_ITLB == 0 && !self.can(PSCHANGE_MC_NO),
            Leak::Srbds => {
                let has_random = says(self.leaf1_ecx, 30) || says(self.leaf7_ebx, 18);
                has_random && listed(is::SRBDS | is::SBDS)
            }
            Leak::MmioStaleData => listed(is::MMIO) && self.capabilities & MMIO_NO != MMIO_NO,
            Leak::Retbleed => {
                let is_safe = never(0) || says(self.extended8_ebx, 29);
                !is_safe && (listed(is::RETBLEED) || self.can(RSBA))
            }
            Leak::ReturnStackOverflow => listed(is::SRSO) && !says(self.extended21_eax, 29),
            Leak::GatherDataSampling => {
                listed(is::GDS) && !self.can(GDS_NO) && says(self.leaf1_ecx, 28)
            }
            Leak::RegisterFileDataSampling => {
                !self.can(RFDS_NO)
                    && (self.can(RFDS_CLEAR) || listed(is::RFDS) && self.has_small_cores())
            }
            Leak::IndirectTargetSelection => {
                !never(0)
                    && self.cpu.vendor == Vendor::Intel
                    && !self.can(ITS_NO)
                    && !self.has_bhi_control()
                    && (self.is_guest() || listed(is::ITS))
            }
            Leak::Tsa => {
                // The two kinds of Zen 3 and 4, and the one of Zen 5. A guest may
                // move to another CPU, and goes by the bits alone.
                let is_zen5 = self.cpu.is_zen5() || self.is_guest();
                let is_zen3 = self.cpu.family == 0x19 || is_zen5;
                let is_safe = (says(self.extended21_ecx, 1) && says(self.extended21_ecx, 2)
                    || !is_zen3)
                    && (says(self.extended21_ecx, 7) || !is_zen5);
                let is_zen = is_amd && self.cpu.family >= 0x17;
                self.cpu.vendor == Vendor::Amd
                    && !is_safe
                    && (listed(is::TSA) || self.is_guest() && is_zen)
            }
            Leak::VmScape => listed(is::VMSCAPE) && !self.is_guest(),
            // Of a RISC-V CPU.
            Leak::GhostWrite => false,
        }
    }

    /// The desktop models of Alder Lake and Raptor Lake come without small
    /// cores too. The other ones on the list have some, or no others.
    fn has_small_cores(&self) -> bool {
        const ATOM: u32 = 0x20;
        let is_hybrid = self.leaf7_edx & 1 << 15 != 0;
        !matches!(self.cpu.model, 0x97 | 0xb7) || is_hybrid || self.leaf1a_eax >> 24 == ATOM
    }

    fn has_history_injection(&self) -> bool {
        let is_exposed = self.has_lasting_ibrs() || self.is_guest();
        self.cpu.never() & (is::NO_BHI | is::IN_ORDER) == 0 && is_exposed
    }

    /// What to set on the CPU. `guards` is off for who wants the speed that the
    /// guards against leaks cost.
    pub fn registers(&self, guards: bool) -> Registers {
        let mut registers = Registers::default();
        if guards && self.has(Leak::SpectreV2) {
            if self.has_auto_ibrs() {
                registers.efer |= EFER_AIBRSE;
            } else if self.can(IBRS_ALL) {
                registers.speculation |= IBRS;
            }
            if self.has_history_injection() && self.has_bhi_control() {
                registers.speculation |= BHI_DIS_S;
            }
            registers.programs = self.programs(registers.speculation);
            if registers.programs.threads == Threads::Apart {
                registers.speculation |= STIBP;
            }
        }
        // A hypervisor sees to it for its guests. The microcode costs less, so
        // only a CPU with an older one needs the bit, and without it no
        // program is safe from another, whatever the kernel does.
        let is_old = |first| self.microcode < first;
        let has_avx = self.leaf1_ecx & 1 << 28 != 0;
        if self.cpu.is_zen2()
            && !self.is_guest()
            && has_avx
            && self.cpu.microcode_for_vectors().is_none_or(is_old)
        {
            registers.decode |= FP_BACKUP_FIX;
        }
        registers
    }

    /// Writes what Linux would say of `leak` if it did what this kernel does,
    /// without the end of the line. `set` are the registers as they are, and
    /// `programs_load_bpf` says whether every user may load BPF programs.
    pub fn tell(
        &self,
        leak: Leak,
        set: &Registers,
        programs_load_bpf: bool,
        out: &mut dyn Write,
    ) -> fmt::Result {
        if !self.has(leak) {
            return out.write_str(NOT_AFFECTED);
        }
        out.write_str(match leak {
            Leak::SpectreV1 => {
                "Mitigation: usercopy/swapgs barriers and __user pointer sanitization"
            }
            Leak::SpectreV2 => return self.tell_branches(set, programs_load_bpf, out),
            Leak::Mds => {
                let threads = match (self.threads(), set.buffers.mds) {
                    ("vulnerable", guard) if guard.clears() && self.cpu.leaks_stores_alone() => {
                        "mitigated"
                    }
                    (threads, _) => threads,
                };
                return write!(out, "{}; SMT {threads}", cleared(set.buffers.mds));
            }
            Leak::TsxAsyncAbort if !self.has_rtm() => "Mitigation: TSX disabled",
            Leak::TsxAsyncAbort => return self.tell_cleared(set.buffers.tsx_async_abort, out),
            Leak::MmioStaleData => return self.tell_cleared(set.buffers.mmio_stale_data, out),
            Leak::RegisterFileDataSampling => match set.buffers.reg_file_data_sampling {
                Guard::On => "Mitigation: Clear Register File",
                guard => cleared(guard),
            },
            Leak::Tsa => cleared(set.buffers.tsa),
            Leak::ItlbMultihit => "Processor vulnerable",
            Leak::Srbds => self.random_numbers(),
            Leak::GatherDataSampling => self.gathers(),
            Leak::Retbleed if self.cpu.vendor == Vendor::Intel && set.speculation & IBRS != 0 => {
                "Mitigation: Enhanced IBRS"
            }
            Leak::ReturnStackOverflow if self.cpu.family < 0x19 && !self.has_threads => {
                "Mitigation: SMT disabled"
            }
            // Other CPUs run no guests here.
            Leak::VmScape if self.cpu.vendor == Vendor::Amd && set.programs.barrier => {
                "Mitigation: IBPB before exit to userspace"
            }
            _ => VULNERABLE,
        })
    }

    fn tell_cleared(&self, guard: Guard, out: &mut dyn Write) -> fmt::Result {
        out.write_str(cleared(guard))?;
        match guard {
            Guard::Off => Ok(()),
            _ => write!(out, "; SMT {}", self.threads()),
        }
    }

    fn threads(&self) -> &'static str {
        match (self.is_guest(), self.has_threads) {
            (true, _) => "Host state unknown",
            (_, true) => "vulnerable",
            (_, false) => "disabled",
        }
    }

    fn tell_branches(
        &self,
        set: &Registers,
        programs_load_bpf: bool,
        out: &mut dyn Write,
    ) -> fmt::Result {
        let is_auto = set.efer & EFER_AIBRSE != 0;
        let is_on = is_auto || set.speculation & IBRS != 0;
        if is_on && programs_load_bpf {
            return out.write_str("Vulnerable: eIBRS with unprivileged eBPF");
        }
        out.write_str(match is_on {
            true => "Mitigation: Enhanced / Automatic IBRS",
            false => VULNERABLE,
        })?;
        if self.has_barrier() {
            out.write_str(match set.programs.barrier {
                true => "; IBPB: conditional",
                false => "; IBPB: disabled",
            })?;
        }
        if !is_on || is_auto {
            out.write_str(match set.programs.threads {
                Threads::Together => "; STIBP: disabled",
                Threads::Ask => "; STIBP: conditional",
                Threads::Apart => "; STIBP: always-on",
            })?;
        }
        let has_pbrsb =
            self.has_lasting_ibrs() && self.cpu.never() & is::NO_PBRSB == 0 && !self.can(PBRSB_NO);
        out.write_str(match has_pbrsb {
            true => "; PBRSB-eIBRS: Vulnerable",
            false => "; PBRSB-eIBRS: Not affected",
        })?;
        out.write_str(match self.has_history_injection() {
            false => "; BHI: Not affected",
            true if set.speculation & BHI_DIS_S != 0 => "; BHI: BHI_DIS_S",
            true => "; BHI: Vulnerable",
        })
    }

    /// Later microcode guards `rdrand` unless it is told not to.
    fn random_numbers(&self) -> &'static str {
        const SRBDS_CTRL: u32 = 1 << 9;
        if self.can(MDS_NO) && !self.has_rtm() && !self.has(Leak::MmioStaleData) {
            "Mitigation: TSX disabled"
        } else if self.is_guest() {
            "Unknown: Dependent on hypervisor status"
        } else if self.leaf7_edx & SRBDS_CTRL == 0 {
            "Vulnerable: No microcode"
        } else if self.options & RNGDS_MITG_DIS != 0 {
            VULNERABLE
        } else {
            "Mitigation: Microcode"
        }
    }

    /// And so it does the gathers.
    fn gathers(&self) -> &'static str {
        if self.is_guest() {
            "Unknown: Dependent on hypervisor status"
        } else if !self.can(GDS_CTRL) {
            "Vulnerable: No microcode"
        } else if self.options & GDS_MITG_LOCK != 0 {
            "Mitigation: Microcode (locked)"
        } else if self.options & GDS_MITG_DIS != 0 {
            VULNERABLE
        } else {
            "Mitigation: Microcode"
        }
    }

    /// Whether `IA32_MCU_OPT_CTRL` is there to be read.
    pub fn has_options(leaf7_edx: u32, capabilities: u64) -> bool {
        const SRBDS_CTRL: u32 = 1 << 9;
        leaf7_edx & SRBDS_CTRL != 0 || capabilities & GDS_CTRL != 0
    }
}

/// What clearing the buffers makes of a leak.
fn cleared(guard: Guard) -> &'static str {
    match guard {
        Guard::Off => VULNERABLE,
        Guard::Missing => "Vulnerable: No microcode",
        Guard::Tried => "Vulnerable: Clear CPU buffers attempted, no microcode",
        Guard::On => "Mitigation: Clear CPU buffers",
        Guard::Programs => "Mitigation: Clear CPU buffers: user/kernel boundary",
        Guard::Guests => "Mitigation: Clear CPU buffers: VM",
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;

    use super::*;
    use crate::x86_64::buffers::{Wish, Wishes};

    const AVX: u32 = 1 << 28;
    const RDRAND: u32 = 1 << 30;
    const GUEST: u32 = 1 << 31;
    const RTM: u32 = 1 << 11;
    const IBPB: u32 = 1 << 26;
    const HAS_STIBP: u32 = 1 << 27;
    const LEAKS: [Leak; 18] = [
        Leak::GatherDataSampling,
        Leak::GhostWrite,
        Leak::IndirectTargetSelection,
        Leak::ItlbMultihit,
        Leak::L1tf,
        Leak::Mds,
        Leak::Meltdown,
        Leak::MmioStaleData,
        Leak::RegisterFileDataSampling,
        Leak::Retbleed,
        Leak::ReturnStackOverflow,
        Leak::SpectreV1,
        Leak::SpectreV2,
        Leak::Srbds,
        Leak::StoreBypass,
        Leak::Tsa,
        Leak::TsxAsyncAbort,
        Leak::VmScape,
    ];

    fn facts(vendor: Vendor, family: u32, model: u32, stepping: u32) -> Facts {
        Facts {
            cpu: Cpu {
                vendor,
                family,
                model,
                stepping,
            },
            leaf1_ecx: AVX | RDRAND,
            leaf7_ebx: 0,
            leaf7_edx: 0,
            leaf7_2_edx: 0,
            leaf1a_eax: 0,
            extended8_ebx: 0,
            extended21_eax: 0,
            extended21_ecx: 0,
            has_threads: true,
            microcode: 0,
            capabilities: 0,
            options: 0,
        }
    }

    fn told(facts: &Facts, leak: Leak, guards: bool) -> String {
        let mut text = String::new();
        let set = Registers {
            buffers: facts.buffers(guards, &Wishes::default()),
            ..facts.registers(guards)
        };
        facts.tell(leak, &set, false, &mut text).unwrap();
        text
    }

    fn check(facts: &Facts, wanted: &[(Leak, &str)]) {
        for leak in LEAKS {
            let text = told(facts, leak, true);
            let known = wanted.iter().find(|(name, _)| *name == leak);
            let known = known.map_or(NOT_AFFECTED, |(_, text)| text);
            assert_eq!(text, known, "{leak:?} of {:x?}", facts.cpu);
        }
    }

    const V1: (Leak, &str) = (
        Leak::SpectreV1,
        "Mitigation: usercopy/swapgs barriers and __user pointer sanitization",
    );

    #[test]
    fn skylake() {
        let mut cpu = facts(Vendor::Intel, 6, 0x5e, 3);
        cpu.leaf7_ebx = RTM;
        cpu.leaf7_edx = IBPB | HAS_STIBP | 1 << 9;
        check(
            &cpu,
            &[
                V1,
                (Leak::Meltdown, VULNERABLE),
                (Leak::L1tf, VULNERABLE),
                (
                    Leak::Mds,
                    "Vulnerable: Clear CPU buffers attempted, no microcode; SMT vulnerable",
                ),
                (
                    Leak::TsxAsyncAbort,
                    "Vulnerable: Clear CPU buffers attempted, no microcode; SMT vulnerable",
                ),
                (Leak::ItlbMultihit, "Processor vulnerable"),
                (
                    Leak::MmioStaleData,
                    "Vulnerable: Clear CPU buffers attempted, no microcode; SMT vulnerable",
                ),
                (Leak::Retbleed, VULNERABLE),
                (Leak::GatherDataSampling, "Vulnerable: No microcode"),
                (Leak::Srbds, "Mitigation: Microcode"),
                (Leak::StoreBypass, VULNERABLE),
                (Leak::VmScape, VULNERABLE),
                (
                    Leak::SpectreV2,
                    "Vulnerable; IBPB: conditional; STIBP: conditional; \
                     PBRSB-eIBRS: Not affected; BHI: Not affected",
                ),
            ],
        );
        let on_request = Registers {
            programs: Programs {
                barrier: true,
                keeps_returns: false,
                threads: Threads::Ask,
            },
            ..Default::default()
        };
        assert_eq!(cpu.registers(true), on_request);
        assert_eq!(cpu.registers(false), Registers::default());
        assert!(!cpu.registers(false).programs.can_ask());
        cpu.has_threads = false;
        assert_eq!(cpu.registers(true).programs.threads, Threads::Together);
    }

    #[test]
    fn sapphire_rapids_as_a_guest() {
        let mut cpu = facts(Vendor::Intel, 6, 0x8f, 8);
        cpu.leaf1_ecx |= GUEST;
        cpu.leaf7_edx = IBPB | HAS_STIBP;
        cpu.leaf7_2_edx = 1 << 4;
        cpu.capabilities = RDCL_NO | IBRS_ALL | MDS_NO | TAA_NO | PSCHANGE_MC_NO | PBRSB_NO;
        check(
            &cpu,
            &[
                V1,
                (Leak::StoreBypass, VULNERABLE),
                (
                    Leak::SpectreV2,
                    "Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; \
                     PBRSB-eIBRS: Not affected; BHI: BHI_DIS_S",
                ),
            ],
        );
        let both = Registers {
            speculation: IBRS | BHI_DIS_S,
            // IBRS keeps the threads of a core apart.
            programs: Programs {
                barrier: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(cpu.registers(true), both);
        assert_eq!(cpu.registers(false), Registers::default());
        assert!(told(&cpu, Leak::SpectreV2, false).starts_with("Vulnerable; IBPB"));
        let mut text = String::new();
        cpu.tell(Leak::SpectreV2, &both, true, &mut text).unwrap();
        assert_eq!(text, "Vulnerable: eIBRS with unprivileged eBPF");
    }

    #[test]
    fn zen() {
        // Zen 4, on the machine itself.
        let mut cpu = facts(Vendor::Amd, 0x19, 0x11, 1);
        cpu.extended8_ebx = 1 << 12 | 1 << 15 | 1 << 17 | 1 << 29 | 1 << 30;
        cpu.extended21_eax = 1 << 8;
        check(
            &cpu,
            &[
                V1,
                (Leak::ReturnStackOverflow, VULNERABLE),
                (Leak::StoreBypass, VULNERABLE),
                (Leak::Tsa, "Vulnerable: No microcode"),
                (Leak::VmScape, "Mitigation: IBPB before exit to userspace"),
                (
                    Leak::SpectreV2,
                    "Mitigation: Enhanced / Automatic IBRS; IBPB: conditional; STIBP: always-on; \
                     PBRSB-eIBRS: Not affected; BHI: Not affected",
                ),
            ],
        );
        assert_eq!(told(&cpu, Leak::VmScape, false), VULNERABLE);
        assert_eq!(cpu.registers(true).efer, EFER_AIBRSE);
        assert_eq!(cpu.registers(true).speculation, STIBP);
        assert!(!cpu.registers(true).programs.keeps_returns);
        cpu.extended8_ebx = 1 << 12;
        assert!(cpu.registers(true).programs.keeps_returns);
        assert!(told(&cpu, Leak::SpectreV2, true).contains("; STIBP: disabled"));

        // Zen 2, whose microcode is a revision too old and then new enough.
        let mut cpu = facts(Vendor::Amd, 0x17, 0x31, 0);
        cpu.microcode = 0x0830_107a;
        assert_eq!(cpu.registers(false).decode, FP_BACKUP_FIX);
        cpu.microcode += 1;
        assert_eq!(cpu.registers(false).decode, 0);
        cpu.microcode = 0;
        cpu.leaf1_ecx |= GUEST;
        assert_eq!(cpu.registers(true).decode, 0);
        assert_eq!(told(&cpu, Leak::Retbleed, true), VULNERABLE);
        assert_eq!(told(&cpu, Leak::ReturnStackOverflow, true), VULNERABLE);
        cpu.has_threads = false;
        let alone = told(&cpu, Leak::ReturnStackOverflow, true);
        assert_eq!(alone, "Mitigation: SMT disabled");
    }

    /// Where a `verw` goes: before programs, guests and halts.
    fn places(facts: &Facts, guards: bool, wishes: &Wishes) -> [bool; 3] {
        let buffers = facts.buffers(guards, wishes);
        [buffers.programs, buffers.guests, buffers.halts]
    }

    #[test]
    fn buffers_of_zen() {
        const CLEARS: &str = "Mitigation: Clear CPU buffers";
        let none = Wishes::default();
        // Zen 3 goes by the revision, which a guest does not know.
        let mut cpu = facts(Vendor::Amd, 0x19, 0x21, 2);
        cpu.microcode = 0x0a20_1210;
        assert_eq!(told(&cpu, Leak::Tsa, true), "Vulnerable: No microcode");
        assert_eq!(places(&cpu, true, &none), [false; 3]);
        cpu.microcode += 1;
        assert_eq!(told(&cpu, Leak::Tsa, true), CLEARS);
        assert_eq!(places(&cpu, true, &none), [true; 3]);
        assert_eq!(told(&cpu, Leak::Tsa, false), VULNERABLE);
        assert_eq!(places(&cpu, false, &none), [false; 3]);
        let tsa = |text| Wishes {
            tsa: Wish::read(text),
            ..Wishes::default()
        };
        for (text, guards, wanted) in [
            ("off", true, [false; 3]),
            ("on", false, [true; 3]),
            ("user", true, [true, false, true]),
            ("vm", true, [false, true, true]),
            ("what", true, [true; 3]),
        ] {
            assert_eq!(places(&cpu, guards, &tsa(text)), wanted, "tsa={text}");
        }
        cpu.has_threads = false;
        assert_eq!(places(&cpu, true, &none), [true, true, false]);
        cpu.leaf1_ecx |= GUEST;
        assert_eq!(places(&cpu, true, &none), [false; 3]);
        cpu.extended21_eax = 1 << 5;
        assert_eq!(told(&cpu, Leak::Tsa, true), CLEARS);

        // The bits of a CPU without the leaks, one of which is Zen 5's alone.
        let mut cpu = facts(Vendor::Amd, 0x19, 0x21, 2);
        cpu.extended21_ecx = 0b110;
        assert!(!cpu.has(Leak::Tsa));
        cpu.leaf1_ecx |= GUEST;
        assert!(cpu.has(Leak::Tsa));
        cpu.extended21_ecx |= 1 << 7;
        assert!(!cpu.has(Leak::Tsa));
        let mut cpu = facts(Vendor::Amd, 0x1a, 0x44, 0);
        cpu.extended21_ecx = 0b110;
        assert!(cpu.has(Leak::Tsa));
        assert!(!facts(Vendor::Amd, 0x1a, 0x50, 0).has(Leak::Tsa));
        assert!(!facts(Vendor::Amd, 0x17, 0x71, 0).has(Leak::Tsa));
    }

    #[test]
    fn buffers_of_intel() {
        const MD_CLEAR: u32 = 1 << 10;
        const FLUSH_L1D: u32 = 1 << 28;
        const FB_CLEAR: u64 = 1 << 17;
        let none = Wishes::default();
        let off = |mds, tsx_async_abort, mmio_stale_data| Wishes {
            mds,
            tsx_async_abort,
            mmio_stale_data,
            ..Wishes::default()
        };
        // Skylake whose hypervisor does not say what the microcode has.
        let mut cpu = facts(Vendor::Intel, 6, 0x5e, 3);
        cpu.leaf1_ecx |= GUEST;
        assert_eq!(cpu.buffers(true, &none).mds, Guard::Tried);
        assert_eq!(places(&cpu, true, &none), [true; 3]);
        assert_eq!(places(&cpu, false, &none), [false; 3]);

        // With the microcode. Devices may see its buffers when it halts.
        let mut cpu = facts(Vendor::Intel, 6, 0x5e, 3);
        cpu.leaf7_ebx = RTM;
        cpu.leaf7_edx = MD_CLEAR | FLUSH_L1D;
        for leak in [Leak::Mds, Leak::TsxAsyncAbort, Leak::MmioStaleData] {
            let text = told(&cpu, leak, true);
            assert_eq!(text, "Mitigation: Clear CPU buffers; SMT vulnerable");
        }
        assert_eq!(places(&cpu, true, &none), [true; 3]);
        // One guard brings the others along, unless all of them are off.
        let one = off(Wish::Off, Wish::Off, Wish::None);
        assert_eq!(cpu.buffers(true, &one).mds, Guard::On);
        let all = off(Wish::Off, Wish::Off, Wish::Off);
        assert_eq!(cpu.buffers(true, &all), Buffers::default());

        // Ice Lake has no MDS, and stale data of devices is for guests alone.
        let mut cpu = facts(Vendor::Intel, 6, 0x6a, 6);
        cpu.capabilities = RDCL_NO | MDS_NO | TAA_NO | FB_CLEAR;
        assert_eq!(places(&cpu, true, &none), [false, true, true]);
        cpu.capabilities |= 1 << 14;
        assert_eq!(places(&cpu, true, &none), [false, true, false]);

        // Cascade Lake with TSX, whose microcode says that it clears, and does
        // not before it has a register to turn TSX off.
        let mut cpu = facts(Vendor::Intel, 6, 0x55, 7);
        cpu.leaf7_ebx = RTM;
        cpu.leaf7_edx = MD_CLEAR;
        cpu.capabilities = RDCL_NO | MDS_NO | MMIO_NO;
        assert_eq!(cpu.buffers(true, &none).tsx_async_abort, Guard::Tried);
        cpu.capabilities |= TSX_CTRL;
        assert_eq!(cpu.buffers(true, &none).tsx_async_abort, Guard::On);
        assert_eq!(places(&cpu, true, &none), [true, true, false]);

        // Gracemont.
        let mut cpu = facts(Vendor::Intel, 6, 0xbe, 0);
        cpu.capabilities = RDCL_NO | MDS_NO | TAA_NO;
        let leak = Leak::RegisterFileDataSampling;
        assert_eq!(told(&cpu, leak, true), "Vulnerable: No microcode");
        assert_eq!(places(&cpu, true, &none), [false; 3]);
        cpu.capabilities |= RFDS_CLEAR;
        assert_eq!(told(&cpu, leak, true), "Mitigation: Clear Register File");
        assert_eq!(places(&cpu, true, &none), [true, true, false]);

        // Silvermont shows stores alone, and none to a thread that halts.
        let mut cpu = facts(Vendor::Intel, 6, 0x37, 8);
        cpu.leaf7_edx = MD_CLEAR;
        let text = told(&cpu, Leak::Mds, true);
        assert_eq!(text, "Mitigation: Clear CPU buffers; SMT mitigated");
        assert_eq!(places(&cpu, true, &none), [true; 3]);
    }

    #[test]
    fn small_cores() {
        // A desktop Alder Lake with large cores alone, then one with both.
        let mut cpu = facts(Vendor::Intel, 6, 0x97, 5);
        assert!(!cpu.has(Leak::RegisterFileDataSampling));
        cpu.leaf7_edx = 1 << 15;
        assert!(cpu.has(Leak::RegisterFileDataSampling));
        cpu.capabilities = RFDS_NO;
        assert!(!cpu.has(Leak::RegisterFileDataSampling));
        // Gracemont alone says nothing of a second kind.
        assert!(facts(Vendor::Intel, 6, 0xbe, 0).has(Leak::RegisterFileDataSampling));
    }

    #[test]
    fn steppings() {
        // Skylake-SP and Cascade Lake are one model.
        for (stepping, is_affected) in [(4, false), (7, true)] {
            let cpu = facts(Vendor::Intel, 6, 0x55, stepping);
            assert_eq!(cpu.has(Leak::IndirectTargetSelection), is_affected);
        }
        // An Atom that guesses at nothing.
        let cpu = facts(Vendor::Intel, 6, 0x1c, 2);
        check(&cpu, &[]);
    }
}
