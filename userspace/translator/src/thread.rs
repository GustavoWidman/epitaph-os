//! One private mapping per thread. The table and the stacks are demand
//! paged. The first entry to the dispatcher touches none of their trailing pages.
use crate::system::{map, READ, WRITE};
use abi::Pod;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use epitaph::translation::{set_area, Area};
use translate::State;

pub const SLOTS: usize = 4096;
pub type Table = [[AtomicU64; 2]; SLOTS];

/// What an x86 CPU says of an exception. Linux keeps the last one of each
/// thread and shows it in the frames of later signals too.
#[derive(Clone, Copy, Default)]
#[cfg_attr(
    target_arch = "x86_64",
    allow(dead_code, reason = "no Arm frame has it")
)]
pub struct Trap {
    pub number: u64,
    pub error: u64,
}

impl Trap {
    pub const DIVIDE: Self = Self::exception(0);
    pub const BREAKPOINT: Self = Self::exception(3);
    pub const INVALID: Self = Self::exception(6);
    const PRESENT: u64 = 1;
    const WRITE: u64 = 2;
    const USER: u64 = 4;
    const FETCH: u64 = 16;

    const fn exception(number: u64) -> Self {
        Self { number, error: 0 }
    }

    pub const fn protection(error: u64) -> Self {
        Self { number: 13, error }
    }

    /// `present` when the page is there and forbids the access.
    pub fn access(present: bool, write: bool) -> Self {
        let mut error = Self::USER;
        if present {
            error |= Self::PRESENT;
        }
        if write {
            error |= Self::WRITE;
        }
        Self { number: 14, error }
    }

    pub fn fetch(present: bool) -> Self {
        let mut trap = Self::access(present, false);
        trap.error |= Self::FETCH;
        trap
    }
}

#[repr(C, align(16))]
pub struct Thread {
    own: usize,
    pub state: State,
    pub area: Area,
    pub raised: abi::Siginfo,
    /// The last exception of the program, as its signal frames tell it.
    pub trap: Trap,
    pub lookup: Table,
    pub epoch: AtomicU64,
    exiting: AtomicBool,
}

// The stacks are outside the Rust borrow of the thread. Both the
// dispatcher and the kernel may write to them during that borrow.
const FAULT_STACK: usize = 64 << 10;
const HOST_STACK: usize = 512 << 10;
const BLOCK: usize = size_of::<Thread>() + FAULT_STACK + HOST_STACK;

impl Thread {
    pub const HOST_STACK: usize = HOST_STACK;
    pub fn new(state: State) -> epitaph::Result<*mut Self> {
        let ptr = map(BLOCK, READ | WRITE)? as *mut Self;
        // SAFETY: the fresh zeroed mapping is aligned. Writing the fields
        // separately keeps a block-sized temporary off the host stack.
        unsafe {
            (*ptr).own = ptr as usize;
            (&raw mut (*ptr).state).write(state);
            (*ptr).area.stack = (Self::stack(ptr) - HOST_STACK) as u64;
        }
        Ok(ptr)
    }

    fn gone(ptr: *mut Self) -> bool {
        // SAFETY: pool mappings stay live. Acquire pairs with the kernel
        // publishing GONE after its last use of the block.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(&raw mut (*ptr).area.state) }
            .load(Ordering::Acquire)
            == epitaph::translation::GONE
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

// Blocks remain mapped, including those available for reuse. The kernel
// publishes GONE after the last possible use of either stack. Only the
// dispatcher may turn a free block back into a registered one.
#[derive(Default)]
pub struct Pool {
    blocks: alloc::vec::Vec<usize>,
}
impl Pool {
    pub fn new(first: *mut Thread) -> Self {
        Self {
            blocks: alloc::vec![first as usize],
        }
    }
    pub fn allocate(&mut self, state: State) -> epitaph::Result<*mut Thread> {
        for &address in &self.blocks {
            let ptr = address as *mut Thread;
            if Thread::gone(ptr) {
                // SAFETY: GONE transfers both stacks and all state to the
                // pool. The lock prevents a second reservation.
                unsafe {
                    (*ptr).epoch.store(0, Ordering::SeqCst);
                    (*ptr).exiting.store(false, Ordering::Release);
                    (&raw mut (*ptr).state).write(state);
                    (&raw mut (*ptr).raised).write(abi::Siginfo::zeroed());
                    (&raw mut (*ptr).trap).write(Trap::default());
                    (&raw mut (*ptr).area.state).write(0);
                    (&raw mut (*ptr).lookup).write_bytes(0, 1);
                }
                return Ok(ptr);
            }
        }
        let ptr = Thread::new(state)?;
        self.blocks.push(ptr as usize);
        Ok(ptr)
    }
    pub fn after_fork(&mut self) {
        for &address in &self.blocks {
            let ptr = address as *mut Thread;
            if ptr != Thread::current() {
                Self::release(ptr);
            }
        }
    }
    /// Whether no other thread shares the memory, and so perhaps the
    /// descriptors.
    pub fn alone(&self) -> bool {
        self.blocks.iter().all(|&address| {
            let ptr = address as *mut Thread;
            ptr == Thread::current() || Thread::gone(ptr)
        })
    }
    pub fn exit(&self, current: *mut Thread) -> bool {
        // SAFETY: current stays mapped in the pool until GONE.
        unsafe { (*current).exiting.store(true, Ordering::Release) };
        self.blocks.iter().all(|&address| {
            let ptr = address as *mut Thread;
            if ptr == current || Thread::gone(ptr) {
                return true;
            }
            // SAFETY: pool mappings stay mapped and exiting is atomic.
            unsafe { (*ptr).exiting.load(Ordering::Acquire) }
        })
    }

    pub fn cancel_exit(current: *mut Thread) {
        // SAFETY: current is the live calling thread.
        unsafe { (*current).exiting.store(false, Ordering::Release) };
    }

    pub fn release(ptr: *mut Thread) {
        // SAFETY: a failed clone never started. A fork child has private
        // copies of every other block and no kernel thread using them.
        unsafe {
            (&raw mut (*ptr).area.state).write(epitaph::translation::GONE);
        }
    }
    pub fn oldest(&self) -> u64 {
        self.blocks
            .iter()
            .filter_map(|&address| {
                let ptr = address as *mut Thread;
                if Thread::gone(ptr) {
                    return None;
                }
                // SAFETY: pool mappings persist and the epoch is always atomic.
                let epoch = unsafe { (*ptr).epoch.load(Ordering::SeqCst) };
                (epoch != 0).then_some(epoch)
            })
            .min()
            .unwrap_or(u64::MAX)
    }

    /// An empty notification makes a back edge return to the dispatcher.
    /// Leave existing signals and the kernel's GONE marker intact. The
    /// calling thread is outside generated code.
    pub fn interrupt(&self) {
        for &address in &self.blocks {
            let ptr = address as *mut Thread;
            if ptr == Thread::current() {
                continue;
            }
            // SAFETY: the kernel and dispatcher access this aligned word
            // atomically while the pool retains the mapping.
            let state =
                unsafe { core::sync::atomic::AtomicU32::from_ptr(&raw mut (*ptr).area.state) };
            let _ = state.compare_exchange(
                0,
                epitaph::translation::SIGNALLED,
                Ordering::SeqCst,
                // A thread that is just taking its last notification finds
                // the retired unit gone when it looks for its next one.
                Ordering::SeqCst,
            );
        }
    }
    pub fn clear(&self, pc: u64) {
        for &address in &self.blocks {
            let ptr = address as *mut Thread;
            if Thread::gone(ptr) {
                continue;
            }
            // SAFETY: every block stays mapped. A racing publisher checks
            // the live bit again after storing its address.
            let table = unsafe { &(*ptr).lookup };
            table[(pc as usize >> 2) % SLOTS][1].store(0, Ordering::SeqCst);
        }
    }
}
