//! AMD's CPUs with a guest: what turns that on, the entry into the guest and
//! the way back, and the registers that the kernel switches for it by hand.
//!
//! The CPU has the kernel's part of its registers in a page of its own while
//! the guest runs. `vmrun` leaves out the general registers, which the entry
//! switches; the bases of FS and GS and those for system calls, which `vmsave`
//! and `vmload` do; and those of [`Others`], which stay the guest's until
//! [`Loaded`] goes.

use alloc::vec::Vec;
use core::{
    arch::{asm, x86_64::__cpuid},
    marker::PhantomData,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, Ordering},
};

use ::kvm::{
    cpuid::{Allowed, Words},
    run::Registers,
    svm::{self, exit, Block, Tag, Tags},
};
use abi::Errno;
use errata::{leaks::Leak, x86_64::Vendor};
use ptrace::xsave::{self, FXSAVE_SIZE, X87};
use spin::Once;

use super::{
    apic, clock, control,
    cpu::{self, read_msr, write_msr},
    debug,
    fpu::{self, Area},
    leaks,
};
use crate::{
    mm::{asked, frame, nested::Memory, PhysAddr, PAGE_SIZE},
    percpu::{self, MAX_CPUS},
    process::Mm,
    sched,
    sync::IrqSpinLock,
};

const VM_CR: u32 = 0xc001_0114;
/// The firmware turned it off.
const VM_CR_IS_OFF: u64 = 1 << 4;
/// Where the CPU keeps the kernel's registers.
const VM_HSAVE_PA: u32 = 0xc001_0117;

/// ECX of leaf 0x8000_0001.
const CPUID_SVM: u32 = 1 << 2;
const CPUID_SVM_LEAF: u32 = 0x8000_000a;
/// EDX of that leaf.
const CPUID_NESTED_PAGES: u32 = 1 << 0;
const CPUID_NEXT_RIP: u32 = 1 << 3;
const CPUID_OWN_SPECULATION: u32 = 1 << 20;

const RAX: usize = 0;
const RSP: usize = 4;

/// Frames that go with this.
struct Frames {
    at: PhysAddr,
    order: usize,
}

impl Frames {
    fn new(bytes: usize) -> Result<Frames, Errno> {
        let order = bytes.div_ceil(PAGE_SIZE).next_power_of_two().ilog2() as usize;
        let at = frame::alloc_zeroed_frames(order).ok_or(Errno::ENOMEM)?;
        Ok(Frames { at, order })
    }

    /// A map in which the guest may do nothing.
    fn closed(bytes: usize) -> Result<Frames, Errno> {
        let mut map = Self::new(bytes)?;
        map.bytes().fill(0xff);
        Ok(map)
    }

    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: nobody else has the frames.
        unsafe {
            core::slice::from_raw_parts_mut(self.at.to_virt().as_ptr(), PAGE_SIZE << self.order)
        }
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        frame::free_frames(self.at, self.order);
    }
}

/// What all guests have together.
struct Common {
    ports: Frames,
    /// Without and with `SPEC_CTRL`.
    registers: [Frames; 2],
    /// How many tags a CPU has, with the kernel's.
    tags: u32,
    has_next_rip: bool,
    has_tsc_aux: bool,
    /// The CPU would guess the branches of a guest's owner by what the guest
    /// did.
    forgets_guests: bool,
}

static COMMON: Once<Common> = Once::new();

fn common() -> &'static Common {
    COMMON.get().expect("a guest before `prepare`")
}

/// Whether the entry does it with `verw`, or the guest finds out what the
/// kernel had in the CPU's buffers.
static CLEARS_BUFFERS: AtomicBool = AtomicBool::new(false);
/// Which segment `verw` looks at makes no difference.
static ANY_SEGMENT: u16 = 0x10;

/// What a CPU has for guests.
struct Own {
    /// See [`VM_HSAVE_PA`].
    kept: Frames,
    /// Where `vmsave` puts the kernel's registers.
    saved: Frames,
    is_on: AtomicBool,
    tags: IrqSpinLock<Tags>,
}

static OWN: [Once<Own>; MAX_CPUS] = [const { Once::new() }; MAX_CPUS];

/// Why this machine can have no guests, if it cannot.
pub(crate) fn missing() -> Option<&'static str> {
    if cpu::identity().vendor != Vendor::Amd {
        return Some("a CPU of AMD's");
    }
    let has_svm =
        __cpuid(0x8000_0000).eax >= CPUID_SVM_LEAF && __cpuid(0x8000_0001).ecx & CPUID_SVM != 0;
    if !has_svm {
        return Some("SVM");
    }
    if read_msr(VM_CR) & VM_CR_IS_OFF != 0 {
        return Some("SVM, which the firmware turned off");
    }
    match __cpuid(CPUID_SVM_LEAF).edx & CPUID_NESTED_PAGES {
        0 => Some("nested page tables"),
        _ => None,
    }
}

/// Makes what the CPUs need for their first guest. Each turns itself on when
/// it gets one.
pub(crate) fn prepare() -> Result<(), Errno> {
    if missing().is_some() {
        return Err(Errno::ENODEV);
    }
    // Two that come at the same time both make it, and one is dropped.
    if !COMMON.is_completed() {
        let common = Common::new()?;
        let clears_buffers = leaks::clears_for_guests();
        CLEARS_BUFFERS.store(clears_buffers, Ordering::Relaxed);
        COMMON.call_once(|| common);
    }
    for own in percpu::online().iter().map(|cpu| &OWN[cpu]) {
        if !own.is_completed() {
            let new = Own::new()?;
            own.call_once(|| new);
        }
    }
    Ok(())
}

impl Common {
    fn new() -> Result<Common, Errno> {
        let leaf = __cpuid(CPUID_SVM_LEAF);
        let mut registers = [Frames::closed(svm::MSR_MAP)?, Frames::closed(svm::MSR_MAP)?];
        for (map, speculation) in registers.iter_mut().zip([0, 1]) {
            let allowed = Allowed {
                speculation,
                ..Allowed::default()
            };
            svm::open_own(map.bytes(), &allowed);
        }
        Ok(Common {
            ports: Frames::closed(svm::PORT_MAP)?,
            registers,
            tags: leaf.ebx,
            has_next_rip: leaf.edx & CPUID_NEXT_RIP != 0,
            has_tsc_aux: cpu::has_tsc_aux(),
            forgets_guests: leaks::guards() && leaks::has(Leak::VmScape),
        })
    }
}

impl Own {
    fn new() -> Result<Own, Errno> {
        Ok(Own {
            kept: Frames::new(PAGE_SIZE)?,
            saved: Frames::new(PAGE_SIZE)?,
            is_on: AtomicBool::new(false),
            tags: IrqSpinLock::new(Tags::default()),
        })
    }

    /// Has the CPU that runs this, whose it is, take the instructions.
    fn turn_on(&self) {
        if !self.is_on.load(Ordering::Relaxed) {
            write_msr(
                control::IA32_EFER,
                read_msr(control::IA32_EFER) | control::EFER_SVME,
            );
            write_msr(VM_HSAVE_PA, self.kept.at.as_u64());
            self.is_on.store(true, Ordering::Relaxed);
        }
    }
}

/// Has this CPU take the instructions no more, for another kernel.
pub(super) fn turn_off() {
    if let Some(own) = OWN[percpu::this().id].get() {
        if own.is_on.swap(false, Ordering::Relaxed) {
            write_msr(VM_HSAVE_PA, 0);
            write_msr(
                control::IA32_EFER,
                read_msr(control::IA32_EFER) & !control::EFER_SVME,
            );
        }
    }
}

/// What `cpuid` says on this CPU, or zeros for a leaf that it does not have.
pub(crate) fn cpuid(leaf: u32, part: u32) -> Words {
    let words = leaks::leaf(leaf, part);
    [words.eax, words.ebx, words.ecx, words.edx]
}

/// What the kernel has in `XCR0`, or nothing on a CPU without it.
pub(crate) fn states() -> u64 {
    fpu::layout().map_or(0, |layout| layout.features())
}

/// Whether the CPU switches `SPEC_CTRL` for a guest.
pub(crate) fn has_own_speculation() -> bool {
    __cpuid(CPUID_SVM_LEAF).edx & CPUID_OWN_SPECULATION != 0
}

/// The TSC of the CPU, by which that of a guest goes.
pub(crate) fn tsc() -> u64 {
    cpu::read_tsc_unordered()
}

/// How many thousand times a second it counts.
pub(crate) fn tsc_khz() -> u64 {
    clock::tsc_hz() / 1000
}

/// Has the CPU do `value` of `PRED_CMD`, which it has.
pub(crate) fn forget_branches(value: u64) {
    write_msr(leaks::IA32_PRED_CMD, value);
}

/// The control block in a frame of its own.
struct Control(Frames);

impl Deref for Control {
    type Target = Block;

    fn deref(&self) -> &Block {
        // SAFETY: the frame has a block, whose fields take any bytes. The CPU
        // writes there only while `Loaded::enter` has it for itself.
        unsafe { &*self.0.at.to_virt().as_ptr() }
    }
}

impl DerefMut for Control {
    fn deref_mut(&mut self) -> &mut Block {
        // SAFETY: as above.
        unsafe { &mut *self.0.at.to_virt().as_ptr() }
    }
}

/// The registers of a guest that the CPU has from [`Hardware::load`] on.
struct Others {
    area: Area,
    xcr0: u64,
    /// `DR0` to `DR3`.
    breakpoints: [u64; 4],
    tsc_aux: u32,
}

/// One CPU of a guest, as the CPU that runs it sees it.
pub(crate) struct Hardware {
    control: Control,
    /// Those that the CPU has in the block are there only during an entry.
    pub(crate) registers: Registers,
    others: Others,
    /// The vector registers of whoever runs the guest, meanwhile.
    owner: Area,
    owner_aux: u64,
    has_speculation: bool,
    tag: Tag,
}

impl Hardware {
    /// After [`prepare`].
    pub(crate) fn new() -> Result<Hardware, Errno> {
        let mut control = Control(Frames::new(size_of::<Block>())?);
        control.control.set_up();
        Ok(Hardware {
            control,
            registers: Registers::default(),
            others: Others {
                area: Area::try_new()?,
                xcr0: X87,
                breakpoints: [0; 4],
                tsc_aux: 0,
            },
            owner: Area::try_new()?,
            owner_aux: 0,
            has_speculation: false,
            tag: Tag::default(),
        })
    }

    pub(crate) fn block(&self) -> &Block {
        &self.control
    }

    pub(crate) fn block_mut(&mut self) -> &mut Block {
        &mut self.control
    }

    /// Whether the guest gets to `SPEC_CTRL`, on a CPU with
    /// [`has_own_speculation`].
    pub(crate) fn give_speculation(&mut self, is_given: bool) {
        self.has_speculation = is_given && has_own_speculation();
    }

    pub(crate) fn xcr0(&self) -> u64 {
        self.others.xcr0
    }

    /// Takes what [`::kvm::control::check_xcr0`] does.
    pub(crate) fn keep_xcr0(&mut self, value: u64) {
        self.others.xcr0 = value;
    }

    pub(crate) fn breakpoints(&mut self) -> &mut [u64; 4] {
        &mut self.others.breakpoints
    }

    /// The guest's x87 and vector registers.
    pub(crate) fn vectors(&mut self) -> &mut Area {
        &mut self.others.area
    }

    /// The same as an image of `xsave`, or of `fxsave` on a CPU without that.
    pub(crate) fn image(&self) -> Result<Vec<u8>, Errno> {
        let saved = self.others.area.bytes();
        let layout = fpu::layout();
        let mut image = asked::room(layout.map_or(FXSAVE_SIZE, |layout| layout.size()))?;
        match layout {
            Some(layout) => layout.read_to(saved, &mut image),
            None => image.extend_from_slice(&saved[..FXSAVE_SIZE]),
        }
        Ok(image)
    }

    /// Refuses an image that the CPU would not take.
    pub(crate) fn set_image(&mut self, image: &[u8]) -> Result<(), Errno> {
        let mut fresh = Area::try_new()?;
        match fpu::layout() {
            Some(layout) => {
                let image = image.get(..layout.size()).ok_or(Errno::EINVAL)?;
                layout.write(image, fresh.bytes_mut(), fpu::mxcsr_mask())?;
            }
            None => {
                let image = image.get(..FXSAVE_SIZE).ok_or(Errno::EINVAL)?;
                if !xsave::is_mxcsr(image, fpu::mxcsr_mask()) {
                    return Err(Errno::EINVAL);
                }
                fresh.bytes_mut()[..FXSAVE_SIZE].copy_from_slice(image);
            }
        }
        self.others.area = fresh;
        Ok(())
    }

    /// Something changed that the guest's translations depend on.
    pub(crate) fn forget_translations(&mut self) {
        self.tag = Tag::default();
    }

    /// What comes after the instruction of `length` bytes that the guest was
    /// left for.
    pub(crate) fn after(&self, length: u64) -> u64 {
        match common().has_next_rip {
            true => self.control.control.next_rip,
            false => self.registers.rip + length,
        }
    }

    /// Gives this CPU the registers of the guest that an entry does not switch.
    /// Until what this returns is gone, the caller neither sleeps nor has
    /// another thread run.
    pub(crate) fn load(&mut self) -> Loaded<'_> {
        sched::with_current(|task| {
            // The guest leaves with the breakpoints off. The thread puts its
            // own back on its way to user mode.
            let thread = task.user().filter(|thread| thread.trace().disarm());
            if let Some(thread) = thread {
                thread.notify();
            }
        });
        self.owner.save();
        self.others.area.load();
        debug::set_addresses(self.others.breakpoints);
        if common().has_tsc_aux {
            self.owner_aux = read_msr(cpu::TSC_AUX);
            write_msr(cpu::TSC_AUX, self.others.tsc_aux.into());
        }
        set_xcr0(self.others.xcr0);
        Loaded {
            hardware: self,
            cpu: percpu::this().id,
            _stays: PhantomData,
        }
    }
}

/// Has the CPU save and load the registers of `value`, which the kernel has all
/// of in its own.
fn set_xcr0(value: u64) {
    if states() == 0 {
        return;
    }
    assert!(value & !states() == 0 && value & X87 != 0, "no XCR0");
    // SAFETY: the CPU has them. Those that one needs another for come from
    // `check_xcr0`, and the CPU raises an exception otherwise.
    unsafe {
        asm!("xsetbv", in("ecx") 0, in("eax") value as u32, in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags));
    }
}

/// The CPU has the guest's registers. It gets back those of the thread when
/// this goes.
pub(crate) struct Loaded<'a> {
    hardware: &'a mut Hardware,
    cpu: usize,
    /// No other CPU has them.
    _stays: PhantomData<*mut ()>,
}

impl Deref for Loaded<'_> {
    type Target = Hardware;

    fn deref(&self) -> &Hardware {
        self.hardware
    }
}

impl DerefMut for Loaded<'_> {
    fn deref_mut(&mut self) -> &mut Hardware {
        self.hardware
    }
}

impl Loaded<'_> {
    /// Takes what [`::kvm::control::check_xcr0`] does.
    pub(crate) fn set_xcr0(&mut self, value: u64) {
        set_xcr0(value);
        self.others.xcr0 = value;
    }

    pub(crate) fn set_tsc_aux(&mut self, value: u32) {
        if common().has_tsc_aux {
            write_msr(cpu::TSC_AUX, value.into());
        }
        self.others.tsc_aux = value;
    }

    /// Runs the guest, whose memory is `memory` of the program with `mm`, until
    /// something has the CPU leave it: the first interrupt at the latest, which
    /// comes once the caller, who masked them, lets it. With `at_once` that is
    /// before the first instruction.
    pub(crate) fn enter(&mut self, memory: &Memory, mm: &Mm, at_once: bool) {
        debug_assert_eq!(self.cpu, percpu::this().id, "another CPU has the registers");
        let common = common();
        let own = OWN[self.cpu].get().expect("a CPU that came later");
        own.turn_on();
        if at_once {
            apic::kick_self();
        }

        // From here on whoever takes memory away has this CPU leave.
        let changes = memory.about_to_enter(mm);
        let (cpu, hardware) = (self.cpu, &mut *self.hardware);
        let (tag, drops_all) = own
            .tags
            .lock()
            .enter(&mut hardware.tag, cpu, changes, common.tags);
        let map = &common.registers[usize::from(hardware.has_speculation)];
        let block = &mut *hardware.control;
        block.control.ports = common.ports.at.as_u64();
        block.control.msrs = map.at.as_u64();
        block.control.root = memory.top().as_u64();
        block.control.tag = tag;
        block.control.flush = drops_all.into();

        let registers = &mut hardware.registers;
        block.state.rax = registers.general[RAX];
        block.state.rsp = registers.general[RSP];
        block.state.rip = registers.rip;
        block.state.rflags = registers.flags;
        let at = hardware.control.0.at;
        // SAFETY: `prepare` found that the CPU has the instructions, and the
        // block, the maps and the tables are as it wants them.
        unsafe { switch(at, own.saved.at, &raw mut registers.general) };
        let block = &*hardware.control;
        registers.general[RAX] = block.state.rax;
        registers.general[RSP] = block.state.rsp;
        registers.rip = block.state.rip;
        registers.flags = block.state.rflags;

        if block.control.exit_code == exit::EXCEPTION + u64::from(svm::MACHINE_CHECK) {
            // The CPU left the guest instead of telling the kernel.
            // SAFETY: the handler is that of the exception.
            unsafe { asm!("int 0x12") };
        }
    }
}

impl Drop for Loaded<'_> {
    fn drop(&mut self) {
        debug_assert_eq!(self.cpu, percpu::this().id, "another CPU has the registers");
        // The guest may have hidden registers behind its own value, and they
        // would not be saved.
        if states() != 0 {
            set_xcr0(states());
        }
        let hardware = &mut *self.hardware;
        hardware.others.area.save();
        hardware.owner.load();
        hardware.others.breakpoints = debug::addresses();
        debug::clear_status();
        if common().has_tsc_aux {
            write_msr(cpu::TSC_AUX, hardware.owner_aux);
        }
        // Whoever runs next in user mode may be the guest's owner.
        if common().forgets_guests {
            leaks::forget_branches();
        }
    }
}

/// Unmasks the interrupts of this CPU, and comes back once those that waited
/// were served.
pub(crate) fn serve_interrupts() {
    // SAFETY: no interrupt changes what the interrupted code relies on. None
    // comes before the instruction after `sti` is over.
    unsafe { asm!("sti", "nop") };
}

/// Runs the guest of the block at `block` with the registers at `registers`,
/// but RAX and RSP, which the block has.
///
/// # Safety
///
/// The CPU is on, and its interrupts are masked. The block leads to maps and
/// tables that stay. `saved` is a page of this CPU's.
unsafe fn switch(block: PhysAddr, saved: PhysAddr, registers: *mut [u64; 16]) {
    // SAFETY: from `clgi` to `stgi` nothing interrupts the CPU, not even an
    // NMI. In between GS is not the kernel's, so nothing but this runs.
    unsafe {
        asm!(
            "push rbx",
            "push rbp",
            "clgi",
            "push rdx",
            "push rsi",
            "mov rax, rdx",
            "vmsave rax",
            "mov rax, rdi",
            "vmload rax",
            "mov rcx, [rsi + 8]",
            "mov rdx, [rsi + 16]",
            "mov rbx, [rsi + 24]",
            "mov rbp, [rsi + 40]",
            "mov rdi, [rsi + 56]",
            "mov r8, [rsi + 64]",
            "mov r9, [rsi + 72]",
            "mov r10, [rsi + 80]",
            "mov r11, [rsi + 88]",
            "mov r12, [rsi + 96]",
            "mov r13, [rsi + 104]",
            "mov r14, [rsi + 112]",
            "mov r15, [rsi + 120]",
            "mov rsi, [rsi + 48]",
            "cmp byte ptr [rip + {clears_buffers}], 0",
            "je 2f",
            "verw word ptr [rip + {any_segment}]",
            "2:",
            // The kernel's flag decides whether an interrupt ends the guest.
            "sti",
            "vmrun rax",
            "cli",
            // RAX and RSP are the kernel's again, and the rest is the guest's.
            "vmsave rax",
            "mov rax, [rsp + 8]",
            "vmload rax",
            "pop rax",
            "mov [rax + 8], rcx",
            "mov [rax + 16], rdx",
            "mov [rax + 24], rbx",
            "mov [rax + 40], rbp",
            "mov [rax + 48], rsi",
            "mov [rax + 56], rdi",
            "mov [rax + 64], r8",
            "mov [rax + 72], r9",
            "mov [rax + 80], r10",
            "mov [rax + 88], r11",
            "mov [rax + 96], r12",
            "mov [rax + 104], r13",
            "mov [rax + 112], r14",
            "mov [rax + 120], r15",
            // Nothing of the guest's is left for a wrong guess of the kernel.
            "xor ecx, ecx",
            "xor edx, edx",
            "xor esi, esi",
            "xor edi, edi",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "xor r12d, r12d",
            "xor r13d, r13d",
            "xor r14d, r14d",
            "xor r15d, r15d",
            "pop rax",
            "stgi",
            "pop rbp",
            "pop rbx",
            clears_buffers = sym CLEARS_BUFFERS,
            any_segment = sym ANY_SEGMENT,
            inout("rdi") block.as_u64() => _,
            inout("rsi") registers => _,
            inout("rdx") saved.as_u64() => _,
            out("rax") _,
            out("rcx") _,
            out("r8") _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
            out("r12") _,
            out("r13") _,
            out("r14") _,
            out("r15") _,
        );
    }
}

/// The registers of the kernel on this CPU that a guest has values of its own
/// for. The base of GS for programs is among them, but not that of FS.
#[cfg(feature = "ktest")]
pub(crate) fn kernels_own() -> [u64; 14] {
    const REGISTERS: [u32; 12] = [
        0x174,
        0x175,
        0x176,
        0x277,
        0xc000_0081,
        0xc000_0082,
        0xc000_0083,
        0xc000_0084,
        0xc000_0100,
        0xc000_0101,
        0xc000_0102,
        cpu::TSC_AUX,
    ];
    let mut values = [0; 14];
    for (value, register) in values.iter_mut().zip(REGISTERS) {
        *value = read_msr(register);
    }
    values[12] = control::read_cr0();
    values[13] = control::read_cr4();
    values
}

/// The vector registers that the CPU has.
#[cfg(feature = "ktest")]
pub(crate) fn vectors() -> Vec<u8> {
    Area::current().bytes().to_vec()
}
