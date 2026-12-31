//! What stays behind in the buffers inside a core, where a program may find
//! what the kernel or another program had. With the right microcode, `verw`
//! clears them. The rules are Linux's.

use super::{leaks::Facts, Vendor};
use crate::leaks::Leak;

/// What the command line has for one leak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Wish {
    /// As it is best, unless `mitigations=off` is there.
    #[default]
    None,
    Off,
    On,
    /// `tsa=user`: only on the way to a program.
    Programs,
    /// `tsa=vm`: only on the way to a guest.
    Guests,
}

/// What it has for each of them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wishes {
    pub mds: Wish,
    pub tsx_async_abort: Wish,
    pub mmio_stale_data: Wish,
    pub reg_file_data_sampling: Wish,
    pub tsa: Wish,
}

/// What is done about one leak.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Guard {
    #[default]
    Off,
    /// The microcode does not have it.
    Missing,
    /// The microcode does not say that it has it. The kernel clears all the same,
    /// as a hypervisor may only not pass that on.
    Tried,
    On,
    Programs,
    Guests,
}

/// What is done about all of them, and where that takes a `verw`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Buffers {
    pub mds: Guard,
    pub tsx_async_abort: Guard,
    pub mmio_stale_data: Guard,
    pub reg_file_data_sampling: Guard,
    pub tsa: Guard,
    /// Before a program goes on.
    pub programs: bool,
    /// Before a guest does.
    pub guests: bool,
    /// Before a CPU halts, as the other thread of its core then gets its part
    /// of the buffers, or devices may see them.
    pub halts: bool,
}

// EDX of leaf 7.
const MD_CLEAR: u32 = 1 << 10;
const FLUSH_L1D: u32 = 1 << 28;
// `IA32_ARCH_CAPABILITIES`.
const MDS_NO: u64 = 1 << 5;
const TSX_CTRL: u64 = 1 << 7;
const FBSDP_NO: u64 = 1 << 14;
const FB_CLEAR: u64 = 1 << 17;
const RFDS_CLEAR: u64 = 1 << 28;
/// EAX of leaf `0x8000_0021`.
const VERW_CLEAR: u32 = 1 << 5;

impl Wish {
    /// What stands behind the `=` of an option. One that is not known is as good
    /// as none. No thread of a core is turned off for `nosmt`.
    pub fn read(text: &str) -> Wish {
        match text {
            "off" => Wish::Off,
            "on" | "full" | "full,nosmt" => Wish::On,
            "user" => Wish::Programs,
            "vm" => Wish::Guests,
            _ => Wish::None,
        }
    }

    /// The guard that it asks for. `guards` is off with `mitigations=off`.
    fn guard(self, guards: bool) -> Guard {
        match self {
            Wish::Off => Guard::Off,
            Wish::None if !guards => Guard::Off,
            Wish::None | Wish::On => Guard::On,
            Wish::Programs => Guard::Programs,
            Wish::Guests => Guard::Guests,
        }
    }
}

impl Guard {
    /// The same if the microcode has what it takes, or else `without`.
    fn with(self, has_microcode: bool, without: Guard) -> Guard {
        match self {
            Guard::Off => Guard::Off,
            _ if !has_microcode => without,
            _ => self,
        }
    }

    /// Whether the kernel clears for programs and guests alike.
    pub(super) fn clears(self) -> bool {
        matches!(self, Guard::On | Guard::Tried)
    }
}

impl Facts {
    /// What to do about the leaks, and where. `guards` is off for who wants the
    /// speed that it costs.
    pub fn buffers(&self, guards: bool, wishes: &Wishes) -> Buffers {
        let can = |capability| self.capabilities & capability != 0;
        let asked = |leak, wish: Wish| self.has(leak) && wish.guard(guards) != Guard::Off;
        let has_mds = self.has(Leak::Mds);
        let has_taa = self.has(Leak::TsxAsyncAbort) && self.has_rtm();
        // What clears for one of them does so for the others.
        let is_chosen = asked(Leak::Mds, wishes.mds)
            || has_taa && asked(Leak::TsxAsyncAbort, wishes.tsx_async_abort)
            || (has_mds || has_taa) && asked(Leak::MmioStaleData, wishes.mmio_stale_data)
            || can(RFDS_CLEAR)
                && asked(
                    Leak::RegisterFileDataSampling,
                    wishes.reg_file_data_sampling,
                );
        let guard = |leak, wish, has_microcode, without| {
            let is_wanted = is_chosen && self.has(leak) || asked(leak, wish);
            match is_wanted {
                true => Guard::On.with(has_microcode, without),
                false => Guard::Off,
            }
        };

        let clears = self.leaf7_edx & MD_CLEAR != 0;
        let mds = guard(Leak::Mds, wishes.mds, clears, Guard::Tried);
        // Older microcode says that it clears, and does not where there is no
        // need for MDS.
        let clears_for_taa = clears && (!can(MDS_NO) || can(TSX_CTRL));
        let tsx_async_abort = match has_taa {
            true => guard(
                Leak::TsxAsyncAbort,
                wishes.tsx_async_abort,
                clears_for_taa,
                Guard::Tried,
            ),
            false => Guard::Off,
        };
        let clears_fill =
            can(FB_CLEAR) || clears && self.leaf7_edx & FLUSH_L1D != 0 && !can(MDS_NO);
        let mmio_stale_data = guard(
            Leak::MmioStaleData,
            wishes.mmio_stale_data,
            clears_fill,
            Guard::Tried,
        );
        let reg_file_data_sampling = guard(
            Leak::RegisterFileDataSampling,
            wishes.reg_file_data_sampling,
            can(RFDS_CLEAR),
            Guard::Missing,
        );
        let tsa = match self.has(Leak::Tsa) {
            true => wishes
                .tsa
                .guard(guards)
                .with(self.clears_for_tsa(), Guard::Missing),
            false => Guard::Off,
        };

        // Without the others, stale data of devices is for guests alone, as
        // programs reach no registers of devices.
        let intel = mds.clears()
            || tsx_async_abort.clears()
            || is_chosen && mmio_stale_data.clears()
            || reg_file_data_sampling.clears();
        let has_neighbor = self.has_threads;
        Buffers {
            mds,
            tsx_async_abort,
            mmio_stale_data,
            reg_file_data_sampling,
            tsa,
            programs: intel || matches!(tsa, Guard::On | Guard::Programs),
            guests: intel || mmio_stale_data.clears() || matches!(tsa, Guard::On | Guard::Guests),
            // Where MDS leaks more than stores, the threads of a core see each
            // other's in any case.
            halts: mds.clears() && has_neighbor && self.cpu.leaks_stores_alone()
                || mmio_stale_data.clears() && !can(FBSDP_NO)
                || has_neighbor && !matches!(tsa, Guard::Off | Guard::Missing),
        }
    }

    /// Whether `verw` clears what TSA leaks. Some microcode does not say so.
    fn clears_for_tsa(&self) -> bool {
        let least = self.cpu.microcode_for_tsa();
        let is_new = !self.is_guest() && least.is_some_and(|least| self.microcode >= least);
        self.extended21_eax & VERW_CLEAR != 0 || is_new
    }
}

impl super::Cpu {
    /// Whether MDS shows what a core stored, and nothing else: on Silvermont,
    /// Airmont and Xeon Phi.
    pub(super) fn leaks_stores_alone(&self) -> bool {
        let models = matches!(
            self.model,
            0x37 | 0x4a | 0x4c | 0x4d | 0x57 | 0x5a | 0x75 | 0x85
        );
        (self.vendor, self.family) == (Vendor::Intel, 6) && models
    }

    /// The first revision of the microcode of Zen 3 and 4 with which `verw`
    /// clears.
    fn microcode_for_tsa(&self) -> Option<u32> {
        if (self.vendor, self.family) != (Vendor::Amd, 0x19) {
            return None;
        }
        Some(match (self.model, self.stepping) {
            (0x01, 1) => 0x0a00_11d7,
            (0x01, 2) => 0x0a00_123b,
            (0x08, 2) => 0x0a00_820d,
            (0x11, 1) => 0x0a10_114c,
            (0x11, 2) => 0x0a10_124c,
            (0x18, 1) => 0x0a10_8109,
            (0x21, 0) => 0x0a20_102e,
            (0x21, 2) => 0x0a20_1211,
            (0x44, 1) => 0x0a40_4108,
            (0x50, 0) => 0x0a50_0012,
            (0x61, 2) => 0x0a60_120a,
            (0x74, 1) => 0x0a70_4108,
            (0x75, 2) => 0x0a70_5208,
            (0x78, 0) => 0x0a70_8008,
            (0x7c, 0) => 0x0a70_c008,
            (0xa0, 2) => 0x0aa0_0216,
            _ => return None,
        })
    }
}
