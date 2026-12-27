//! `/sys/kernel/debug/kcov`, through which a fuzzer learns what its system
//! calls ran, with Linux's interface. Only a kernel built for that has it: with
//! the `kcov` feature, and with a compiler pass that calls
//! `__sanitizer_cov_trace_pc` from every edge of the kernel's code. See
//! docs/testing.md.
//!
//! A program has the kernel make a buffer, maps it and turns the trace on for
//! the calling thread. The first word of the buffer counts the addresses that
//! follow.

use alloc::{sync::Arc, vec::Vec};
use core::{
    arch::global_asm,
    mem::offset_of,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

use abi::Errno;
use spin::Once;
use vfs::{Dev, FileOps, FileType, Inode, Metadata, OpenFile, PollEvents, Result, SetAttr};

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    fs::attributes::Attributes,
    mm::{stack::TASK_STACK_PAGES, user::KernelPages, PAGE_SIZE},
    percpu::{self, PerCpu, PERCPU_KERNEL_STACK_TOP},
    sched::{self, Task},
};

pub(crate) const DEV: Dev = Dev::new(10, 243);
pub(crate) const NAME: &[u8] = b"kcov";

const KCOV_INIT_TRACE: u32 = 0x8008_6301;
const KCOV_ENABLE: u32 = 0x6364;
const KCOV_DISABLE: u32 = 0x6365;
/// The one kind of trace there is: the addresses.
const KCOV_TRACE_PC: u64 = 0;

const WORD: usize = size_of::<u64>();
const WORDS: usize = PAGE_SIZE / WORD;

/// No code runs traced before some thread asks for it. Until then a CPU may
/// have no per-CPU block for the trace to look at.
static WANTED: AtomicBool = AtomicBool::new(false);

/// A buffer. The trace reads the first two fields.
#[repr(C)]
pub(crate) struct Area {
    /// How many words it has, that of the count among them.
    words: usize,
    /// Where the kernel reaches each page.
    table: *const *mut u64,
    _table: Vec<*mut u64>,
    pages: Arc<KernelPages>,
    /// A thread writes to it.
    is_used: AtomicBool,
}

// SAFETY: `table` points into `_table`, which nobody changes, and the pages
// it names live as long as `pages`.
unsafe impl Send for Area {}
// SAFETY: as above; the pages are written with whole words by the trace alone.
unsafe impl Sync for Area {}

const _: () = assert!(offset_of!(Area, words) == 0 && offset_of!(Area, table) == WORD);
const _: () = assert!(WORDS == 512);

// The compiler takes this for a call of a C function, so the registers that
// such a one may change are free. What an interrupt handler runs says nothing
// of the thread's calls, and is on another stack than the thread's. A thread
// that moves to another CPU halfway goes on with its own buffer, which it
// keeps until it turns the trace off itself or is gone. The program may write
// any count at any time, which is why it is compared each time.
global_asm!(
    ".global __sanitizer_cov_trace_pc",
    "__sanitizer_cov_trace_pc:",
    "cmp byte ptr [rip + {wanted}], 0",
    "je 2f",
    "mov rax, qword ptr gs:[{area}]",
    "test rax, rax",
    "je 2f",
    "mov rcx, qword ptr gs:[{top}]",
    "sub rcx, rsp",
    "cmp rcx, {stack}",
    "jae 2f",
    "mov rdx, qword ptr [rax + 8]",
    "mov r8, qword ptr [rdx]",
    "mov rcx, qword ptr [r8]",
    "inc rcx",
    "cmp rcx, qword ptr [rax]",
    "jae 2f",
    "mov r9, rcx",
    "shr r9, 9",
    "mov r9, qword ptr [rdx + 8 * r9]",
    "mov r10d, ecx",
    "and r10d, 511",
    "mov r11, qword ptr [rsp]",
    "mov qword ptr [r9 + 8 * r10], r11",
    "mov qword ptr [r8], rcx",
    "2: ret",
    wanted = sym WANTED,
    area = const offset_of!(PerCpu, traced),
    top = const PERCPU_KERNEL_STACK_TOP,
    stack = const TASK_STACK_PAGES * PAGE_SIZE,
);

impl Area {
    fn new(words: usize) -> Result<Arc<Area>> {
        let pages = KernelPages::new(words.div_ceil(WORDS)).ok_or(Errno::ENOMEM)?;
        let table: Vec<*mut u64> = (0..pages.len())
            .map(|index| pages.frame(index).to_virt().as_ptr())
            .collect();
        Ok(Arc::new(Area {
            words,
            table: table.as_ptr(),
            _table: table,
            pages: Arc::new(pages),
            is_used: AtomicBool::new(false),
        }))
    }
}

/// The buffer a task writes to, if any, with a reference of its own.
pub(crate) struct Traced(AtomicPtr<Area>);

impl Traced {
    pub const fn new() -> Self {
        Self(AtomicPtr::new(null_mut()))
    }

    /// Lets go of the buffer. Returns whether there was one.
    fn end(&self) -> bool {
        let area = self.0.swap(null_mut(), Ordering::AcqRel);
        if area.is_null() {
            return false;
        }
        // SAFETY: `begin` left a reference here, which the swap took.
        let area = unsafe { Arc::from_raw(area) };
        area.is_used.store(false, Ordering::Release);
        true
    }
}

impl Drop for Traced {
    fn drop(&mut self) {
        self.end();
    }
}

/// Has the calling CPU trace what `task` runs, which it switches to.
pub(crate) fn follow(cpu: &PerCpu, task: &Task) {
    let area = task.traced.0.load(Ordering::Acquire);
    cpu.traced.store(area, Ordering::Relaxed);
}

/// Traces the calling thread into `area`.
fn begin(area: &Arc<Area>) -> Result<()> {
    sched::with_current(|task| {
        if !task.traced.0.load(Ordering::Acquire).is_null()
            || area.is_used.swap(true, Ordering::AcqRel)
        {
            return Err(Errno::EBUSY);
        }
        WANTED.store(true, Ordering::Release);
        let interrupts = CurrentArch::cpu().disable_interrupts();
        let own = Arc::into_raw(area.clone()).cast_mut();
        task.traced.0.store(own, Ordering::Release);
        follow(percpu::this(), task);
        CurrentArch::cpu().restore_interrupts(interrupts);
        Ok(())
    })
}

/// Ends the trace of the calling thread if it goes into `area`.
fn end(area: &Arc<Area>) -> Result<()> {
    sched::with_current(|task| {
        if !core::ptr::eq(task.traced.0.load(Ordering::Acquire), Arc::as_ptr(area)) {
            return Err(Errno::EINVAL);
        }
        // The CPU forgets the buffer before the task does.
        let interrupts = CurrentArch::cpu().disable_interrupts();
        percpu::this().traced.store(null_mut(), Ordering::Relaxed);
        task.traced.end();
        CurrentArch::cpu().restore_interrupts(interrupts);
        Ok(())
    })
}

/// The file in debugfs.
pub(crate) struct Node(Attributes);

impl Default for Node {
    fn default() -> Self {
        Self(Attributes::new(0o600, 0, 0))
    }
}

impl Node {
    /// Whether nobody changed who may do what with it.
    pub fn is_new(&self) -> bool {
        self.0.are_new(0o600, 0, 0)
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        self.0.metadata(2, FileType::CharDevice, DEV)
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.0.set(attr)
    }
}

/// One opening of it.
#[derive(Default)]
pub(crate) struct Kcov(Once<Arc<Area>>);

/// The buffer of `file`, to be mapped; `None` if it is another kind of file.
pub(crate) fn map(file: &OpenFile, offset: u64) -> Result<Option<Arc<KernelPages>>> {
    let Some(kcov) = file.ops_as::<Kcov>() else {
        return Ok(None);
    };
    match kcov.0.get() {
        Some(area) if offset == 0 => Ok(Some(area.pages.clone())),
        _ => Err(Errno::EINVAL),
    }
}

impl FileOps for Kcov {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        crate::dev::mem::ALWAYS_READY
    }

    fn ioctl(&self, _: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        match cmd {
            KCOV_INIT_TRACE => {
                if self.0.get().is_some() {
                    return Err(Errno::EBUSY);
                }
                if arg < 2 || arg > i32::MAX as u64 / WORD as u64 {
                    return Err(Errno::EINVAL);
                }
                let area = Area::new(arg as usize)?;
                self.0.call_once(|| area);
            }
            KCOV_ENABLE if arg == KCOV_TRACE_PC => begin(self.0.get().ok_or(Errno::EINVAL)?)?,
            KCOV_ENABLE => return Err(Errno::EINVAL),
            KCOV_DISABLE if arg == 0 => end(self.0.get().ok_or(Errno::EINVAL)?)?,
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }
}
