use core::cell::UnsafeCell;

pub(super) struct SyncUnsafeCell<T>(pub(super) UnsafeCell<T>);

unsafe impl<T> Sync for SyncUnsafeCell<T> {}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub(super) struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    pub(super) const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            attributes: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    pub(super) fn set_ist(&mut self, index: u8) {
        self.ist = index;
    }

    pub(super) fn new(handler: usize, selector: u16, attributes: u8) -> Self {
        let offset = handler as u64;
        Self {
            offset_low: offset as u16,
            selector,
            ist: 0,
            attributes,
            offset_mid: (offset >> 16) as u16,
            offset_high: (offset >> 32) as u32,
            zero: 0,
        }
    }
}

#[repr(C, packed)]
pub(super) struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

pub(super) fn load(idt: &[IdtEntry; 256]) {
    point_at(DescriptorTablePointer {
        limit: (core::mem::size_of::<[IdtEntry; 256]>() - 1) as u16,
        base: idt.as_ptr() as u64,
    });
}

/// Leaves this CPU without a handler for any vector.
pub(super) fn unload() {
    point_at(DescriptorTablePointer { limit: 0, base: 0 });
}

fn point_at(descriptor: DescriptorTablePointer) {
    unsafe {
        core::arch::asm!("lidt [{0}]", in(reg) &descriptor, options(readonly, nostack, preserves_flags));
    }
}

#[repr(C)]
pub(super) struct SavedRegisters {
    pub(super) r15: u64,
    pub(super) r14: u64,
    pub(super) r13: u64,
    pub(super) r12: u64,
    pub(super) r11: u64,
    pub(super) r10: u64,
    pub(super) r9: u64,
    pub(super) r8: u64,
    pub(super) rdi: u64,
    pub(super) rsi: u64,
    pub(super) rbp: u64,
    pub(super) rbx: u64,
    pub(super) rdx: u64,
    pub(super) rcx: u64,
    pub(super) rax: u64,
}

#[repr(C)]
pub(super) struct InterruptFrame {
    pub(super) rip: u64,
    pub(super) cs: u64,
    pub(super) rflags: u64,
    pub(super) rsp: u64,
    pub(super) ss: u64,
}
