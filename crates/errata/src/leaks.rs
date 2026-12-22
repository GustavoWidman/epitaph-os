//! The ways in which a CPU lets a program find out what it may not read, by
//! the names that they have in `/sys/devices/system/cpu/vulnerabilities`.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leak {
    GatherDataSampling,
    GhostWrite,
    IndirectTargetSelection,
    ItlbMultihit,
    L1tf,
    Mds,
    Meltdown,
    MmioStaleData,
    RegisterFileDataSampling,
    Retbleed,
    ReturnStackOverflow,
    SpectreV1,
    SpectreV2,
    Srbds,
    StoreBypass,
    Tsa,
    TsxAsyncAbort,
    VmScape,
}

pub const NOT_AFFECTED: &str = "Not affected";
pub const VULNERABLE: &str = "Vulnerable";
