use core::{arch::asm, cell::UnsafeCell, sync::atomic::AtomicU64};

#[cfg(debug_assertions)]
use super::fpu;
use crate::mm::{frame::Purpose, stack::KernelStack};

pub(super) const KERNEL_CODE_SELECTOR: u16 = 0x08;
const KERNEL_DATA_SELECTOR: u16 = 0x10;
/// `sysret` loads SS from STAR[63:48] + 8 and CS from STAR[63:48] + 16, so
/// user data sits right below user code. Both are where Linux has them:
/// debuggers tell a 64-bit program by its code selector.
pub const USER_DATA_SELECTOR: u16 = 0x28 | 3;
pub const USER_CODE_SELECTOR: u16 = 0x30 | 3;
const TSS_SELECTOR: u16 = 0x38;
const TSS_INDEX: usize = TSS_SELECTOR as usize / 8;

const KERNEL_CODE: u64 = 0x00af_9b00_0000_ffff;
const KERNEL_DATA: u64 = 0x00cf_9300_0000_ffff;
const USER_DATA: u64 = 0x00cf_f300_0000_ffff;
const USER_CODE: u64 = 0x00af_fb00_0000_ffff;

/// Null, kernel code, kernel data, for exceptions before the heap exists.
/// The firmware's GDT lives in low memory, which the kernel unmaps. The
/// accessed bits are preset because the table sits in read-only memory and
/// the CPU would otherwise write them on the first segment load.
static EARLY_GDT: [u64; 3] = [0, KERNEL_CODE, KERNEL_DATA];

pub(super) const DOUBLE_FAULT_IST: u8 = 1;
pub(super) const NMI_IST: u8 = 2;
pub(super) const DEBUG_IST: u8 = 3;
pub(super) const MACHINE_CHECK_IST: u8 = 4;
const IST_STACK_PAGES: usize = 4;
/// What each of these stacks keeps free above the first push: the address of
/// the CPU's block, where an entry finds it whatever the GS base is, and
/// nothing, as the CPU aligns the stack to 16 bytes.
const IST_STACK_HEAD: usize = 16;
const TSS_WORDS: usize = 26;

/// Each CPU's GDT and TSS, in writable memory: the CPU marks the TSS
/// descriptor busy and the kernel updates RSP0 on every switch.
pub struct CpuLocal {
    /// The base of GS for programs that the kernel last wrote to the CPU or
    /// read from it, where they do not write it. No other CPU reads it.
    pub(crate) gs_base: AtomicU64,
    gdt: UnsafeCell<[u64; TSS_INDEX + 2]>,
    /// The 104-byte 64-bit TSS as 32-bit words; its 64-bit fields sit at
    /// 4-byte alignment.
    tss: UnsafeCell<[u32; TSS_WORDS]>,
    ist_stacks: [KernelStack; 4],
    #[cfg(debug_assertions)]
    pub(super) spare: fpu::Spare,
}

// SAFETY: only the owning CPU writes the tables, with interrupts masked.
unsafe impl Sync for CpuLocal {}

impl CpuLocal {
    pub(super) fn new() -> Self {
        let stack = || {
            KernelStack::new(IST_STACK_PAGES, Purpose::Kernel).expect("no memory for an IST stack")
        };
        let ist_stacks = [stack(), stack(), stack(), stack()];
        let local = Self {
            gs_base: AtomicU64::new(0),
            gdt: UnsafeCell::new([
                0,
                KERNEL_CODE,
                KERNEL_DATA,
                0,
                0,
                USER_DATA,
                USER_CODE,
                0,
                0,
            ]),
            tss: UnsafeCell::new([0; TSS_WORDS]),
            ist_stacks,
            #[cfg(debug_assertions)]
            spare: fpu::Spare::new(),
        };
        for (index, stack) in (1..).zip(&local.ist_stacks) {
            local.set_tss_u64(ist_word(index), (stack.top() - IST_STACK_HEAD) as u64);
        }
        local.set_percpu(0);
        // No I/O permission bitmap: the offset points past the TSS limit.
        unsafe { (*local.tss.get())[TSS_WORDS - 1] = (size_of::<[u32; TSS_WORDS]>() as u32) << 16 };
        local
    }

    /// # Safety
    ///
    /// Runs on the CPU that owns `self`, with interrupts masked.
    pub(super) unsafe fn load(&'static self) {
        let tss = self.tss.get() as u64;
        let limit = (size_of::<[u32; TSS_WORDS]>() - 1) as u64;
        let gdt = unsafe { &mut *self.gdt.get() };
        gdt[TSS_INDEX] = (limit & 0xffff)
            | ((tss & 0xff_ffff) << 16)
            | (0x89 << 40)
            | ((limit >> 16) << 48)
            | (((tss >> 24) & 0xff) << 56);
        gdt[TSS_INDEX + 1] = tss >> 32;
        load_gdt(gdt.as_ptr(), size_of_val(gdt));
        unsafe { asm!("ltr {:x}", in(reg) TSS_SELECTOR, options(nostack, preserves_flags)) };
    }

    /// Has an exception with a stack of its own take `percpu` for the GS base.
    pub(super) fn set_percpu(&self, percpu: usize) {
        for stack in &self.ist_stacks {
            let head = (stack.top() - IST_STACK_HEAD) as *mut usize;
            // SAFETY: the word is aligned and on the stack, which starts below
            // it, and only the entries of the CPU that owns `self` read it.
            unsafe { head.write_volatile(percpu) };
        }
    }

    pub(super) fn set_rsp0(&self, top: usize) {
        self.set_tss_u64(1, top as u64);
    }

    fn set_tss_u64(&self, word: usize, value: u64) {
        let tss = unsafe { &mut *self.tss.get() };
        tss[word] = value as u32;
        tss[word + 1] = (value >> 32) as u32;
    }
}

const fn ist_word(index: u8) -> usize {
    9 + 2 * (index as usize - 1)
}

pub(super) fn load_early() {
    load_gdt(EARLY_GDT.as_ptr(), size_of_val(&EARLY_GDT));
}

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

/// Loads a GDT and reloads every segment register. FS and GS get the null
/// selector, which zeroes their bases; the per-CPU GS base is set after.
fn load_gdt(gdt: *const u64, bytes: usize) {
    let pointer = DescriptorTablePointer {
        limit: (bytes - 1) as u16,
        base: gdt as u64,
    };
    unsafe {
        asm!(
            "lgdt [{pointer}]",
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {data:x}",
            "mov es, {data:x}",
            "mov ss, {data:x}",
            "mov fs, {null:x}",
            "mov gs, {null:x}",
            pointer = in(reg) &pointer,
            code = in(reg) u64::from(KERNEL_CODE_SELECTOR),
            data = in(reg) u64::from(KERNEL_DATA_SELECTOR),
            null = in(reg) 0u64,
            tmp = out(reg) _,
        );
    }
}
