//! TLB shootdown: after a translation changes, no CPU may keep using the
//! old one, and the frame it named stays allocated until none can.
//!
//! Each CPU records the user root it translates through. A CPU that
//! switches to a kernel thread keeps the root it had (the kernel thread
//! never touches user addresses), so switching back to the same address
//! space costs nothing; it stays a target of that root's shootdowns
//! meanwhile. A change in a user root flushes every CPU whose recorded
//! root it is; a change in the kernel half flushes every CPU.
//!
//! On `x86_64` a flush reaches another CPU through an IPI: the sender
//! leaves a request in a slot of the target's block, one slot per sender,
//! interrupts it, and waits until every target has flushed. While it
//! waits, and while any CPU spins on a lock, it serves requests sent to
//! itself, so two CPUs that shoot at each other, or a target spinning on a
//! lock the sender holds, cannot deadlock. On `aarch64` the TLB maintenance
//! instructions broadcast to every CPU, so only leaving a root that is
//! about to be freed needs a request.

use alloc::vec::Vec;
use core::{
    hint::spin_loop,
    ptr::null_mut,
    sync::atomic::{fence, AtomicPtr, AtomicU64, AtomicUsize, Ordering},
};

use super::{frame, paging::kernel_root, PhysAddr, VirtAddr};
use crate::{
    arch::{CurrentArch, Paging},
    percpu::{self, MAX_CPUS},
    smp,
};

/// Pages one flush names one by one; more flush the whole TLB.
const BATCH_PAGES: usize = 16;
/// Frames a batch holds back before it flushes early to free them.
const BATCH_FRAMES: usize = 512;

/// One CPU's shootdown state.
pub struct CpuTlb {
    /// The user root this CPU translates through, or 0 for none.
    active_root: AtomicU64,
    /// Bit `n` is set while CPU `n` has a request in `slots[n]`.
    pending: AtomicU64,
    slots: [AtomicPtr<Request>; MAX_CPUS],
}

impl CpuTlb {
    pub const fn new() -> Self {
        Self {
            active_root: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            slots: [const { AtomicPtr::new(null_mut()) }; MAX_CPUS],
        }
    }

    /// The user root this CPU translates through, if any.
    pub fn active_root(&self) -> Option<PhysAddr> {
        match self.active_root.load(Ordering::Relaxed) {
            0 => None,
            root => Some(PhysAddr::new(root)),
        }
    }
}

impl Default for CpuTlb {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum Pages {
    Some([u64; BATCH_PAGES], usize),
    All,
}

/// A shootdown on its sender's stack, which outlives every target's use of
/// it: the sender returns only once `remaining` is zero.
struct Request {
    /// The user root whose translations changed, or the kernel root.
    root: u64,
    pages: Pages,
    /// Leave `root` instead of flushing it, because it is about to be freed.
    leave: bool,
    remaining: AtomicUsize,
}

/// Makes this CPU translate user addresses through `root`, recording it
/// first, so that a shootdown that does not see the record comes before
/// the switch and changes nothing the switch keeps.
pub fn activate(root: PhysAddr) {
    let tlb = &percpu::this().tlb;
    if tlb.active_root.load(Ordering::Relaxed) == root.as_u64() {
        return;
    }
    tlb.active_root.store(root.as_u64(), Ordering::SeqCst);
    fence(Ordering::SeqCst);
    CurrentArch::switch_user_root(Some(root));
}

/// Leaves no user address mapped on this CPU.
pub fn deactivate() {
    let tlb = &percpu::this().tlb;
    tlb.active_root.store(0, Ordering::SeqCst);
    CurrentArch::switch_user_root(None);
}

/// Changed translations in one address space, flushed together, and the
/// frames to free once they are.
pub struct Batch {
    root: PhysAddr,
    pages: Pages,
    frames: Vec<PhysAddr>,
}

impl Batch {
    pub fn new(root: PhysAddr) -> Self {
        Self {
            root,
            pages: Pages::Some([0; BATCH_PAGES], 0),
            frames: Vec::new(),
        }
    }

    /// The translation of `virt` changed.
    pub fn page(&mut self, virt: VirtAddr) {
        if let Pages::Some(pages, count) = &mut self.pages {
            if *count < BATCH_PAGES {
                pages[*count] = virt.as_u64();
                *count += 1;
            } else {
                self.pages = Pages::All;
            }
        }
    }

    /// Drops a reference to `frame` once no CPU can reach it any more.
    pub fn release(&mut self, frame: PhysAddr) {
        self.frames.push(frame);
        if self.frames.len() >= BATCH_FRAMES {
            self.flush();
        }
    }

    /// Flushes the changed translations from every CPU that may hold them,
    /// then frees the frames held back.
    pub fn flush(&mut self) {
        let pages = core::mem::replace(&mut self.pages, Pages::Some([0; BATCH_PAGES], 0));
        if !matches!(pages, Pages::Some(_, 0)) {
            shoot(self.root, pages, false);
        }
        for frame in self.frames.drain(..) {
            frame::put_frames(frame);
        }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Flushes `virt` in `root` from every CPU that may hold it.
pub fn flush_page(root: PhysAddr, virt: VirtAddr) {
    let mut batch = Batch::new(root);
    batch.page(virt);
    batch.flush();
}

/// Makes every CPU that translates through `root` leave it, so its tables
/// can be freed.
pub fn release_root(root: PhysAddr) {
    shoot(root, Pages::All, true);
}

/// Every CPU besides this one that may hold translations of `root`.
fn targets(root: u64) -> u64 {
    let me = percpu::this().id;
    let kernel = root == kernel_root().as_u64();
    let mut targets = 0;
    for cpu in percpu::all() {
        if cpu.id != me && (kernel || cpu.tlb.active_root.load(Ordering::SeqCst) == root) {
            targets |= 1 << cpu.id;
        }
    }
    targets
}

fn shoot(root: PhysAddr, pages: Pages, leave: bool) {
    let request = Request {
        root: root.as_u64(),
        pages,
        leave,
        remaining: AtomicUsize::new(0),
    };
    handle(&request);
    if !percpu::ready() || (CurrentArch::FLUSH_BROADCASTS && !leave) {
        return;
    }
    // The entries changed before this; a CPU that records `root` after
    // this load switches to it afterwards and sees them.
    fence(Ordering::SeqCst);
    let targets = targets(root.as_u64());
    if targets == 0 {
        return;
    }
    let me = percpu::this().id;
    request
        .remaining
        .store(targets.count_ones() as usize, Ordering::Relaxed);
    let pointer = &request as *const Request as *mut Request;
    for cpu in percpu::CpuSet(targets).iter().filter_map(percpu::get) {
        cpu.tlb.slots[me].store(pointer, Ordering::Relaxed);
        cpu.tlb.pending.fetch_or(1 << me, Ordering::Release);
        smp::kick(cpu);
    }
    while request.remaining.load(Ordering::Acquire) != 0 {
        poll();
        spin_loop();
    }
}

/// Serves the shootdowns other CPUs sent this one. The IPI handler calls
/// it, and so does every loop that spins with interrupts masked.
pub fn poll() {
    let tlb = &percpu::this().tlb;
    if tlb.pending.load(Ordering::Relaxed) == 0 {
        return;
    }
    let mut pending = tlb.pending.swap(0, Ordering::Acquire);
    while pending != 0 {
        let sender = pending.trailing_zeros() as usize;
        pending &= pending - 1;
        let request = unsafe { &*tlb.slots[sender].load(Ordering::Relaxed) };
        handle(request);
        request.remaining.fetch_sub(1, Ordering::Release);
    }
}

/// Carries out `request` on this CPU.
fn handle(request: &Request) {
    let active = if percpu::ready() {
        percpu::this().tlb.active_root.load(Ordering::Relaxed)
    } else {
        0
    };
    if request.leave {
        if active == request.root {
            deactivate();
        }
        return;
    }
    // A CPU that switched away from the root has dropped its entries.
    let kernel = request.root == kernel_root().as_u64();
    if !kernel && active != request.root && !CurrentArch::FLUSH_BROADCASTS {
        return;
    }
    match request.pages {
        Pages::Some(pages, count) => {
            for &page in &pages[..count] {
                CurrentArch::flush_page(VirtAddr::new(page));
            }
        }
        Pages::All => CurrentArch::flush_all(),
    }
}
