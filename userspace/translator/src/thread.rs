//! One private mapping per thread. The table and the stacks are demand
//! paged. The first entry to the dispatcher touches none of their trailing pages.
use crate::system::{map, READ, WRITE};
use epitaph::translation::{set_area, Area};
use translate::State;

pub const SLOTS: usize = 4096;
pub type Table = [[u64; 2]; SLOTS];

#[repr(C, align(16))]
pub struct Thread {
    own: usize,
    pub state: State,
    pub area: Area,
    pub raised: abi::Siginfo,
    pub lookup: Table,
}

// The stacks are outside the Rust borrow of the thread. Both the
// dispatcher and the kernel may write to them during that borrow.
const FAULT_STACK: usize = 64 << 10;
const HOST_STACK: usize = 512 << 10;
const BLOCK: usize = size_of::<Thread>() + FAULT_STACK + HOST_STACK;

impl Thread {
    pub fn new(state: State) -> *mut Self {
        let ptr = map(BLOCK, READ | WRITE).unwrap() as *mut Self;
        // SAFETY: the fresh zeroed mapping is aligned. Writing the fields
        // separately keeps a block-sized temporary off the host stack.
        unsafe {
            (*ptr).own = ptr as usize;
            (&raw mut (*ptr).state).write(state);
            (*ptr).area.stack = (Self::stack(ptr) - HOST_STACK) as u64;
        }
        ptr
    }

    pub fn stack(ptr: *mut Self) -> usize {
        ptr as usize + BLOCK
    }

    pub fn current() -> *mut Self {
        let ptr: *mut Self;
        // SAFETY: register installs the block as the host thread pointer.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("mrs {},tpidr_el0",out(reg)ptr,options(nostack));
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("mov {},fs:[0]",out(reg)ptr,options(nostack));
        }
        ptr
    }

    pub const SIGNAL: u16 =
        (core::mem::offset_of!(Self, area) - core::mem::offset_of!(Self, state)) as u16;

    fn notification() -> &'static core::sync::atomic::AtomicU32 {
        // SAFETY: the word is aligned and this thread's mapping remains
        // reserved through GONE. The kernel writes only this four-byte word.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(&raw mut (*Self::current()).area.state) }
    }
    pub fn pending() -> bool {
        Self::notification().load(core::sync::atomic::Ordering::Acquire)
            == epitaph::translation::SIGNALLED
    }
    pub fn acknowledge() {
        // The kernel will either include another signal in its selection
        // or announce it again after the call.
        Self::notification().store(0, core::sync::atomic::Ordering::Release);
    }

    pub fn register(&mut self) {
        // SAFETY: the freestanding translator owns host TLS. The guest
        // thread pointer is an independent register in State.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("msr tpidr_el0,{}",in(reg)self.own,options(nostack));
            #[cfg(target_arch = "x86_64")]
            epitaph::call(
                crate::system::number(abi::Sysno::arch_prctl),
                [0x1002, self.own as u64, 0, 0, 0, 0],
            )
            .unwrap();
        }
        self.area.handler = crate::access::handler();
        // SAFETY: the block outlives the kernel's registration, through GONE.
        unsafe { set_area(&raw const self.area) }.unwrap();
    }
}
