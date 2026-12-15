//! What the kernel tells a program of the machine: the auxiliary vector as
//! `/proc/<pid>/auxv` has it, and the ID registers of an aarch64 processor,
//! whose reads by a program the kernel answers.

use std::ffi::c_ulong;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use cases::fail;
use cases::identity::{become_user, expect, isolated};

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PAGESZ: u64 = 6;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_HWCAP: u64 = 16;
const AT_RANDOM: u64 = 25;
const AT_HWCAP2: u64 = 26;

extern "C" {
    fn getauxval(kind: c_ulong) -> c_ulong;
}

/// The pairs that the vector of process `pid` consists of.
fn vector(pid: impl std::fmt::Display) -> Result<Vec<(u64, u64)>, Option<i32>> {
    let bytes = fs::read(format!("/proc/{pid}/auxv")).map_err(|err| err.raw_os_error())?;
    let word = |bytes: &[u8]| u64::from_ne_bytes(bytes.try_into().unwrap_or_default());
    let pairs = bytes.chunks(16);
    Ok(pairs
        .map(|pair| (word(&pair[..8]), word(&pair[8..])))
        .collect())
}

fn main() {
    let own = vector("self").unwrap_or_else(|err| fail(format!("auxv: {err:?}")));
    expect(own.last(), Some(&(AT_NULL, 0)), "the last pair");
    let ends = own.iter().filter(|(kind, _)| *kind == AT_NULL);
    expect(ends.count(), 1, "the ends");
    for kind in [
        AT_PHDR, AT_PAGESZ, AT_ENTRY, AT_UID, AT_HWCAP, AT_RANDOM, AT_HWCAP2,
    ] {
        let found = own.iter().find(|pair| pair.0 == kind);
        // SAFETY: getauxval takes any number.
        let told = unsafe { getauxval(kind as c_ulong) } as u64;
        expect(found, Some(&(kind, told)), "a pair");
    }
    let mode = fs::metadata("/proc/self/auxv").map(|meta| meta.permissions().mode());
    expect(mode.ok(), Some(0o100400), "its mode");

    let root = std::process::id();
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(vector(root).err(), Some(Some(13)), "another user's");
    });
    #[cfg(target_arch = "aarch64")]
    registers();
}

#[cfg(target_arch = "aarch64")]
fn registers() {
    use std::arch::asm;

    use cases::sys;

    const ATOMICS: u64 = 1 << 8;
    const CPUID: u64 = 1 << 11;

    macro_rules! read {
        ($name:literal) => {{
            let value: u64;
            // SAFETY: the kernel answers the read, or ends the test.
            unsafe { asm!(concat!("mrs {}, ", $name), out(reg) value) };
            value
        }};
    }
    // SAFETY: getauxval takes any number.
    let capabilities = unsafe { getauxval(AT_HWCAP as c_ulong) } as u64;
    expect(capabilities & CPUID, CPUID, "that there are ID registers");
    expect(read!("midr_el1") != 0, true, "which processor it is");
    expect(read!("mpidr_el1"), 1 << 31, "its number");
    expect(read!("revidr_el1"), 0, "its revision");
    let atomics = read!("id_aa64isar0_el1") >> 20 & 0xf >= 2;
    expect(atomics, capabilities & ATOMICS != 0, "its atomics");
    expect(read!("id_aa64pfr0_el1") & 0xff, 0x11, "its modes");
    // CRm 4 and op2 7, which no register has.
    expect(read!("S3_0_C0_C4_7"), 0, "a register without a name");
    // SAFETY: the zero register takes the value.
    unsafe { asm!("mrs xzr, id_aa64isar0_el1") };
    let child = sys::spawn(|| {
        // SAFETY: this ends the child with a signal.
        unsafe { asm!("mrs {}, sctlr_el1", out(reg) _) };
        0
    });
    expect(
        sys::wait(child) & 0x7f,
        4,
        "a register that is the kernel's",
    );
}
