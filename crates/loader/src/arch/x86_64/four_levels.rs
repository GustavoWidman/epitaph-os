//! Out of paging with five levels, which firmware may leave on for a machine
//! with a lot of memory, and which the kernel does not know. The CPU changes
//! the number of levels only while paging is off, and so not in 64-bit code:
//! a piece of 32-bit code turns paging off, `CR4.LA57` off and paging on again.
//! The code, and the root table that it loads, have to be below 4 GiB.

use core::{
    arch::{asm, global_asm},
    ptr, slice,
    sync::atomic::{AtomicU64, Ordering},
};

use uefi::{
    boot::{self, AllocateType, MemoryType},
    println, Status,
};

use crate::paging::PAGE_SIZE;

const CR4_LA57: u64 = 1 << 12;

/// The page with the code, and one for the root table after it.
static LOW: AtomicU64 = AtomicU64::new(0);

// `rcx` has the address of the copy of this in the low page, and the page
// after that the root. A switch to 32-bit code leaves only the lower halves of
// the registers, so what the end needs waits in memory.
global_asm!(
    ".set SWITCH_CODE32, 0x08",
    ".set SWITCH_DATA, 0x10",
    ".set SWITCH_CODE64, 0x18",
    ".balign 16",
    ".global loader_switch_start",
    "loader_switch_start:",
    ".code32",
    "mov eax, SWITCH_DATA",
    "mov ds, eax",
    "mov eax, cr0",
    "and eax, 0x7fffffff",
    "mov cr0, eax",
    "mov eax, cr4",
    "and eax, ~0x1000",
    "mov cr4, eax",
    "lea eax, [ecx + 0x1000]",
    "mov cr3, eax",
    "mov eax, cr0",
    "or eax, 0x80000000",
    "mov cr0, eax",
    // jmp far dword [ecx + SWITCH_FAR]
    ".byte 0xff, 0xa9",
    ".long loader_switch_far - loader_switch_start",
    ".code64",
    "loader_switch_long:",
    "mov rdi, [rip + loader_switch_arguments]",
    "mov rsi, [rip + loader_switch_arguments + 8]",
    "mov rdx, [rip + loader_switch_arguments + 16]",
    "mov cr3, rdx",
    "jmp rsi",
    ".balign 8",
    ".global loader_switch_gdt",
    "loader_switch_gdt:",
    ".quad 0",
    ".quad 0x00cf9b000000ffff",
    ".quad 0x00cf93000000ffff",
    ".quad 0x00af9b000000ffff",
    ".global loader_switch_far",
    "loader_switch_far:",
    ".long loader_switch_long - loader_switch_start",
    ".word SWITCH_CODE64",
    ".balign 8",
    ".global loader_switch_arguments",
    "loader_switch_arguments:",
    ".quad 0, 0, 0",
    ".global loader_switch_end",
    "loader_switch_end:",
);

unsafe extern "C" {
    static loader_switch_start: u8;
    static loader_switch_gdt: u8;
    static loader_switch_far: u8;
    static loader_switch_arguments: u8;
    static loader_switch_end: u8;
}

const GDT_LIMIT: u16 = 4 * 8 - 1;

fn is_on() -> bool {
    let cr4: u64;
    // SAFETY: this only reads the register.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    cr4 & CR4_LA57 != 0
}

/// Finds a place for the code while the firmware still gives out memory.
pub(super) fn prepare() -> Result<(), Status> {
    if !is_on() {
        return Ok(());
    }
    let low = AllocateType::MaxAddress(u32::MAX.into());
    let page = boot::allocate_pages(low, MemoryType::LOADER_CODE, 2).map_err(|err| {
        println!("the firmware runs with five-level paging, and no memory below 4 GiB is left to turn it off");
        err.status()
    })?;
    LOW.store(page.as_ptr() as u64, Ordering::Relaxed);
    Ok(())
}

/// Jumps to `entry` with `argument` and the tables at `root`, by way of the
/// low page if the CPU has five levels now. Returns if it has four.
///
/// # Safety
///
/// Interrupts are masked, and the tables map `entry`, and the low page where
/// it is.
pub(super) unsafe fn enter(argument: u64, entry: u64, root: u64) {
    if !is_on() {
        return;
    }
    let low = LOW.load(Ordering::Relaxed);
    // SAFETY: `prepare` got both pages for this alone, and nothing else is in
    // them. The symbols are in the order of the code above.
    unsafe {
        let start = &raw const loader_switch_start;
        let place = |symbol: *const u8| low + (symbol as u64 - start as u64);
        let code = slice::from_raw_parts(
            start,
            (&raw const loader_switch_end).offset_from_unsigned(start),
        );
        ptr::copy_nonoverlapping(code.as_ptr(), low as *mut u8, code.len());
        ptr::copy_nonoverlapping(
            root as *const u8,
            (low + PAGE_SIZE) as *mut u8,
            PAGE_SIZE as usize,
        );
        let far = place(&raw const loader_switch_far) as *mut u32;
        far.write_unaligned(far.read_unaligned() + low as u32);
        (place(&raw const loader_switch_arguments) as *mut [u64; 3]).write([argument, entry, root]);
        let mut gdtr = [0u8; 10];
        gdtr[..2].copy_from_slice(&GDT_LIMIT.to_le_bytes());
        gdtr[2..].copy_from_slice(&place(&raw const loader_switch_gdt).to_le_bytes());
        asm!(
            "lgdt [{gdtr}]",
            "push 0x08",
            "push rcx",
            "retfq",
            gdtr = in(reg) &gdtr,
            in("rcx") low,
            options(noreturn),
        )
    }
}
