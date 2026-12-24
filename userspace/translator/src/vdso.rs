//! A guest lookup resolves to a trapping instruction. Only an entry at the
//! matching address has vDSO semantics. The host always writes to a temporary,
//! so an invalid guest pointer cannot fault inside the machine's vDSO.
use crate::{
    access,
    system::{self, EXEC, PAGE, READ, WRITE},
    ABI, GUEST, SP,
};
use abi::{Pod, Sysno, Timespec};
use core::sync::atomic::{AtomicU64, Ordering};
use epitaph::translation::program_call;
use translate::{Arch, State};

static BASE: AtomicU64 = AtomicU64::new(0);
static CLOCK: AtomicU64 = AtomicU64::new(0);
const EFAULT: i64 = -14;

// The symbol names, versions and ELF tables come from the kernel's
// architecture-independent assembly. Each function occupies one word.
macro_rules! image {
    ($symbols:literal,$trap:literal) => {
        core::arch::global_asm!(
            include_str!($symbols),
            ".set VDSO_APART, 0",
            include_str!("../../../crates/kernel/src/asm/vdso_elf.S"),
            ".global traps",
            "traps:",
            ".macro trap name, function",
            "\\function:",
            $trap,
            ".endm",
            "vdso_each_symbol trap",
            ".global vdso_image_end",
            "vdso_image_end:",
            ".popsection",
            options(raw)
        );
    };
}
#[cfg(target_arch = "aarch64")]
image!(
    "../../../crates/kernel/src/asm/vdso_x86_64.S",
    ".long 0x0b0f"
); // UD2
#[cfg(target_arch = "x86_64")]
image!("../../../crates/kernel/src/asm/vdso_aarch64.S", ".long 0"); // UDF

unsafe extern "C" {
    static vdso_image_start: u8;
    static vdso_image_end: u8;
    static traps: u8;
}

fn offset(symbol: *const u8) -> usize {
    symbol.addr() - (&raw const vdso_image_start).addr()
}

pub fn install(host: u64) -> u64 {
    if host == 0 {
        return 0;
    }
    // The shared ELF template puts PT_DYNAMIC second and clock_gettime
    // first in both symbol lists. Follow DT_SYMTAB to its st_value.
    let word = |at: u64| {
        // SAFETY: the kernel supplies an immutable ELF image of one page.
        assert!(at <= PAGE as u64 - 8 && at.is_multiple_of(8));
        unsafe { ((host + at) as *const u64).read() }
    };
    let dynamic = word(64 + 56 + 8);
    let symbols = word(dynamic + 2 * 16 + 8);
    let clock = word(symbols + 24 + 8);
    assert!(clock < PAGE as u64);
    let len = offset(&raw const vdso_image_end);
    assert!(len <= PAGE);
    let args = [0, PAGE as u64, READ | WRITE, 0x22, u64::MAX, 0];
    // SAFETY: a non-fixed private mapping belongs to the program. It is
    // untouched until our copy and protection change are both complete.
    unsafe {
        let Ok(base) = program_call(ABI.syscall_number(Sysno::mmap).unwrap().into(), args) else {
            return 0;
        };
        core::ptr::copy_nonoverlapping(&raw const vdso_image_start, base as *mut u8, len);
        let protect = [base, PAGE as u64, READ | EXEC, 0, 0, 0];
        if program_call(ABI.syscall_number(Sysno::mprotect).unwrap().into(), protect).is_err() {
            return 0;
        }
        CLOCK.store(host + clock, Ordering::Relaxed);
        BASE.store(base + offset(&raw const traps) as u64, Ordering::Release);
        base
    }
}

pub fn clock(id: u64) -> Result<Timespec, i64> {
    let address = CLOCK.load(Ordering::Relaxed);
    let mut time = Timespec::zeroed();
    if address == 0 {
        // SAFETY: the kernel fills the local timespec on success.
        unsafe {
            epitaph::call(
                system::number(Sysno::clock_gettime),
                [id, &raw mut time as u64, 0, 0, 0, 0],
            )
        }
        .map_err(|e| -i64::from(e.0))?;
    } else {
        // SAFETY: install read the function from the kernel's own symbol
        // table. Its ABI takes a clock ID and one writable timespec.
        let call: extern "C" fn(i32, &mut Timespec) -> i32 =
            unsafe { core::mem::transmute(address as usize) };
        let result = call(id as i32, &mut time);
        if result != 0 {
            return Err(i64::from(result));
        }
    }
    Ok(time)
}

#[cfg(target_arch = "x86_64")]
pub fn restorer() -> Option<u64> {
    let first = BASE.load(Ordering::Acquire);
    (first != 0).then_some(first + 3 * 4)
}

pub fn handle(s: &mut State) -> bool {
    let first = BASE.load(Ordering::Acquire);
    let delta = s.pc.wrapping_sub(first);
    if first == 0
        || delta >= offset(&raw const vdso_image_end) as u64 - offset(&raw const traps) as u64
        || !delta.is_multiple_of(4)
    {
        return false;
    }
    let args = match GUEST {
        Arch::X86 => [7, 6, 2, 1, 8, 9],
        Arch::Arm => [0, 1, 2, 3, 4, 5],
    }
    .map(|r| s.r[r]);
    let [a, b, ..] = args;
    let result = match (GUEST, delta / 4) {
        (_, 0) => clock(a).map(|time| if access::write(b, &time) { 0 } else { EFAULT }),
        (_, 1) if b == 0 => clock(0).map(|time| {
            let tv = [time.tv_sec, time.tv_nsec / 1000];
            if a == 0 || access::write(a, &tv) {
                0
            } else {
                EFAULT
            }
        }),
        (Arch::X86, 2) => clock(0).map(|time| {
            if a == 0 || access::write(a, &time.tv_sec) {
                time.tv_sec
            } else {
                EFAULT
            }
        }),
        (Arch::Arm, 3) => {
            crate::signal::restore(s);
            return true;
        }
        _ => {
            let op = match (GUEST, delta / 4) {
                (_, 1) => Sysno::gettimeofday,
                (Arch::X86, 3) | (Arch::Arm, 2) => Sysno::clock_getres,
                (Arch::X86, 4) => Sysno::getcpu,
                _ => Sysno::getrandom,
            };
            // The fifth argument selects the opaque-state query. A
            // successful zero-byte read would leave its output uninitialized.
            if op == Sysno::getrandom && a == 0 && args[4] == u64::MAX {
                Err(-38)
            } else {
                if op == Sysno::getrandom {
                    crate::dispatch::unprotect(a, b);
                }
                // SAFETY: the selected calls take the program's own pointers.
                unsafe { program_call(ABI.syscall_number(op).unwrap().into(), args) }
                    .map(|v| v as i64)
                    .map_err(|e| -i64::from(e.0))
            }
        }
    };
    s.r[0] = result.unwrap_or_else(|e| e) as u64;
    s.pc = match GUEST {
        Arch::Arm => s.r[30],
        Arch::X86 => {
            let mut bytes = [0; 8];
            if access::read(s.r[SP], &mut bytes) != 8 {
                crate::signal::deliver(s, Some(&crate::signal::fault(11, s.r[SP])));
                return true;
            }
            s.r[SP] = s.r[SP].wrapping_add(8);
            u64::from_le_bytes(bytes)
        }
    };
    true
}
