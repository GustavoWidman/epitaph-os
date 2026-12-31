//! Guests of a few instructions, on a CPU that has what it takes. They run in
//! protected mode without paging, where an address is one of the guest's
//! memory.

use alloc::{sync::Arc, vec::Vec};
use core::{
    arch::asm,
    slice,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use ::kvm::{
    control::{self, Control},
    msr,
    slots::Slot,
    svm::{exit, At, Segment},
};
use abi::Errno;
use cred::UserNs;

use super::{check, nested::wait_for, rounds_of_race, sched::Join, smp::only, Test, TestResult};
use crate::{
    arch::x86_64::svm,
    kvm::{host, Cpu, Exit, Port, Special},
    mm::{
        frame,
        nested::Memory,
        user::{
            Access, AddressSpace, Advice, Backing, Fault, Placement, Protection, Sharing, VmaName,
        },
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    percpu::{self, CpuSet},
    process::Mm,
    sched, time,
};

pub(super) const TESTS: &[Test] = &[
    ("exits", exits),
    ("exceptions", exceptions),
    ("events", events),
    ("msrs", msrs),
    ("registers", registers),
    ("refused", refused),
    ("gives_way", gives_way),
    ("loses_memory", loses_memory),
];

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);
/// How much memory a guest has, from address 0 on.
const PAGES: u64 = 64;
const CODE: u64 = 0x1000;
const GDT: u64 = 0x2000;
const IDT: u64 = 0x3000;
/// The handlers, each with as much room as the last three bytes of an address
/// name.
const HANDLERS: u64 = 0x4000;
const HANDLER_SIZE: u64 = 8;
const STACK: u64 = 0x8000;
const DATA: u64 = 0x1_0000;

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RSP: usize = 4;
const RSI: usize = 6;

/// Where the interrupt controller has its registers, which no slot has.
const DEVICE: u64 = 0xfee0_0000;

/// The bytes of a guest's code, which has no address in it.
macro_rules! code {
    ($($line:literal),+ $(,)?) => {{
        let (start, end): (*const u8, *const u8);
        // SAFETY: the code only lies there.
        unsafe {
            asm!(
                ".pushsection .rodata.guest, \"a\"",
                ".code32",
                "77:",
                $($line,)+
                "78:",
                ".code64",
                ".popsection",
                "lea {start}, [rip + 77b]",
                "lea {end}, [rip + 78b]",
                start = out(reg) start,
                end = out(reg) end,
                options(nomem, nostack, preserves_flags),
            );
            slice::from_raw_parts(start, end.offset_from(start) as usize)
        }
    }};
}

/// Says why there are no guests here, if so.
fn has_guests() -> bool {
    let missing = svm::missing();
    if let Some(what) = missing {
        crate::log!(Info, "no guest runs here without {what}");
    }
    missing.is_none()
}

/// The memory of a guest, and the program that owns it.
struct Machine {
    mm: Arc<Mm>,
    memory: Memory,
    base: u64,
}

impl Machine {
    fn new() -> Result<Machine, &'static str> {
        let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        let (len, place) = ((PAGES * PAGE) as usize, Placement::Anywhere);
        let base = space
            .map(
                place,
                len,
                RW,
                Sharing::Private,
                Backing::Anonymous,
                VmaName::Anonymous,
            )
            .map_err(|_| "mmap failed")?
            .as_u64();
        let root = space.root().clone();
        let mm = Mm::new(space, UserNs::INITIAL);
        let memory = Memory::new(&root).map_err(|_| "no memory for a machine")?;
        let slot = Slot {
            number: 0,
            guest: 0,
            owner: base,
            size: PAGES * PAGE,
            is_read_only: false,
            is_logged: false,
        };
        memory.set_slot(slot).map_err(|_| "a slot was refused")?;
        Ok(Machine { mm, memory, base })
    }

    fn own(&self, guest: u64) -> VirtAddr {
        VirtAddr::new(self.base + guest)
    }

    fn write(&self, guest: u64, bytes: &[u8]) -> TestResult {
        let at = self.own(guest);
        let written = self.mm.with_faults(|space| space.copy_to_user(at, bytes));
        written.map_err(|_| "the owner cannot write")
    }

    fn read<const N: usize>(&self, guest: u64) -> Result<[u8; N], &'static str> {
        let mut bytes = [0; N];
        let at = self.own(guest);
        let read = self
            .mm
            .with_faults(|space| space.copy_from_user(at, &mut bytes));
        read.map(|()| bytes).map_err(|_| "the owner cannot read")
    }

    /// The frame that the guest has at `guest`, if any. It stays what it is
    /// until the caller puts it, though nobody else may have it any more.
    fn hold_frame(&self, guest: u64) -> Option<PhysAddr> {
        // No fault puts another there meanwhile.
        self.mm.with(|_| {
            let (frame, _) = self.memory.frame_at(guest)?;
            frame::page_info(frame).get();
            Some(frame)
        })
    }

    fn fault(&self, at: VirtAddr, access: Access) -> Result<(), Fault> {
        self.mm.with_faults(|space| space.handle_fault(at, access))
    }

    /// Has the handler of each interrupt and exception store to the port with
    /// its number, and go back.
    fn set_up_handlers(&self) -> TestResult {
        const WITH_ERROR: [u64; 7] = [8, 10, 11, 12, 13, 14, 17];
        for vector in 0..64 {
            let mut handler = Vec::from([0xe6, vector as u8]);
            if WITH_ERROR.contains(&vector) {
                handler.extend_from_slice(code!("add esp, 4"));
            }
            handler.extend_from_slice(code!("iretd"));
            let at = HANDLERS + vector * HANDLER_SIZE;
            self.write(at, &handler)?;
            // An interrupt gate to the code segment.
            let gate = at | 8 << 16 | 0x8e << 40;
            self.write(IDT + 8 * vector, &gate.to_le_bytes())?;
        }
        for (at, segment) in [(8, 0x00cf_9b00_0000_ffff_u64), (16, 0x00cf_9300_0000_ffff)] {
            self.write(GDT + at, &segment.to_le_bytes())?;
        }
        Ok(())
    }
}

struct Guest {
    machine: Arc<Machine>,
    cpu: Cpu,
    asks_for_open: bool,
}

fn special() -> Special {
    let flat = |selector: u16, attributes: u16| Segment {
        selector,
        attributes,
        limit: u32::MAX,
        base: 0,
    };
    let table = |base: u64| Segment {
        limit: 0xfff,
        base,
        ..Segment::default()
    };
    let mut segments = [flat(16, 0xc93); 10];
    segments[At::Cs as usize] = flat(8, 0xc9b);
    segments[At::Gdt as usize] = table(GDT);
    segments[At::Idt as usize] = table(IDT);
    segments[At::Ldt as usize] = Segment::default();
    segments[At::Task as usize] = Segment {
        attributes: 0x8b,
        limit: 0x67,
        ..Segment::default()
    };
    Special {
        segments,
        control: Control {
            // Protected mode, with x87 errors as exceptions.
            cr0: control::CR0_PE | 1 << 4 | 1 << 5,
            ..Control::default()
        },
        cr2: 0,
        cr8: 0,
    }
}

impl Guest {
    fn new(code: &[u8]) -> Result<Guest, &'static str> {
        let machine = Arc::new(Machine::new()?);
        machine.set_up_handlers()?;
        machine.write(CODE, code)?;
        Guest::on(&machine)
    }

    /// Everything that a guest can be told of, and the start of the code.
    fn on(machine: &Arc<Machine>) -> Result<Guest, &'static str> {
        let mut cpu = Cpu::new(true, None).map_err(|_| "no memory for a CPU")?;
        let mut entries = Vec::new();
        let told = host().supported(|entry| {
            entries.push(entry);
            Ok(())
        });
        check(told.is_ok(), "nothing to tell a guest")?;
        cpu.tell(entries).map_err(|_| "a guest is told nothing")?;
        cpu.set_special(&special())
            .map_err(|_| "registers were refused")?;
        let mut guest = Guest {
            machine: machine.clone(),
            cpu,
            asks_for_open: false,
        };
        guest.go_to(CODE);
        Ok(guest)
    }

    fn go_to(&mut self, code: u64) {
        let registers = self.cpu.registers_mut();
        registers.rip = code;
        registers.general[RSP] = STACK;
    }

    fn set_flag(&mut self, flag: u64) {
        self.cpu.registers_mut().flags |= flag;
    }

    /// Runs the guest until it wants something, and fails if that takes long.
    fn run(&mut self) -> Result<Exit, &'static str> {
        const LIMIT: Duration = Duration::from_secs(10);
        let since = time::raw();
        let Guest {
            machine,
            cpu,
            asks_for_open,
        } = self;
        loop {
            let exit = cpu.run(
                &machine.memory,
                &machine.mm,
                *asks_for_open,
                || time::raw() - since > LIMIT,
                |at, access| machine.fault(at, access),
            );
            match exit {
                Ok(Exit::Wanted) if time::raw() - since > LIMIT => {
                    return Err("a guest does not come back")
                }
                Ok(Exit::Wanted) => sched::reschedule_if_needed(),
                Ok(exit) => return Ok(exit),
                Err(_) => return Err("a fault of the guest failed"),
            }
        }
    }

    /// The port that the guest stores to next, and what.
    fn port(&mut self) -> Result<(u16, u32), &'static str> {
        match self.run()? {
            Exit::Port(Port {
                number,
                value,
                is_load: false,
                is_string: false,
                ..
            }) => Ok((number, value)),
            other => {
                let registers = self.cpu.registers();
                crate::log!(Error, "{other:x?} with {registers:x?}");
                Err("a guest did something else than to store to a port")
            }
        }
    }

    /// Fails unless the guest stores to `ports`, one after another.
    fn comes_by(&mut self, ports: &[u16]) -> TestResult {
        for &wanted in ports {
            let (port, _) = self.port()?;
            if port != wanted {
                crate::log!(Error, "port {port:#x} instead of {wanted:#x}");
                return Err("a guest came by another port");
            }
        }
        Ok(())
    }
}

/// Each reason for the owner to do something has what it needs for that, and
/// the guest goes on after it.
fn exits() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    let mut guest = Guest::new(code!(
        "cpuid",
        "out 0xe0, eax",
        "mov eax, 0x11223344",
        "in al, 0xe1",
        "out 0xe2, eax",
        "mov edx, 0x1234",
        "in ax, dx",
        "out dx, ax",
        "hlt",
        "wbinvd",
        // For a value that no CPU takes it raises an exception by itself.
        "mov eax, 0x200",
        "out 0xe3, al",
        "mov cr4, eax",
    ))?;
    const HYPERVISOR: u32 = 0x4000_0000;
    guest.cpu.registers_mut().general[RAX] = HYPERVISOR.into();
    guest.comes_by(&[0xe0])?;
    let [_, rcx, rdx, rbx, ..] = guest.cpu.registers().general;
    let name = [rbx, rcx, rdx].map(|word| (word as u32).to_le_bytes());
    check(
        name.as_flattened() == b"KVMKVMKVM\0\0\0",
        "a guest is not told who runs it",
    )?;

    for (number, size, answer, stored) in [
        (0xe1, 1, 0xffff_ff5a, (0xe2, 0x1122_335a)),
        (0x1234, 2, 0x7777_8888, (0x1234, 0x8888)),
    ] {
        let exit = guest.run()?;
        let is_right = matches!(exit, Exit::Port(port)
            if port.is_load && !port.is_string && (port.number, port.size) == (number, size));
        check(is_right, "a guest loads from another port")?;
        guest.cpu.answer_port(answer);
        check(guest.port()? == stored, "a guest got another answer")?;
    }

    check(guest.run()? == Exit::Halted, "a guest does not halt")?;
    guest.comes_by(&[0xe3])?;
    let at = guest.cpu.registers().rip;
    let is_there = guest.run()? == Exit::Instruction(exit::WRITE_CR + 4);
    check(
        is_there && guest.cpu.registers().rip == at,
        "a guest writes CR4 by itself",
    )?;

    // Where there is no memory.
    let load = code!("mov eax, [ebx]", "mov [ebx + 0xb0], eax");
    guest.machine.write(CODE, load)?;
    guest.go_to(CODE);
    guest.cpu.registers_mut().general[3] = DEVICE;
    for (at, is_store) in [(0, false), (0xb0, true)] {
        let wanted = Exit::Device {
            guest: DEVICE + at,
            is_store,
        };
        check(guest.run()? == wanted, "a guest found no device")?;
        // The first of them has two bytes.
        guest.cpu.registers_mut().rip = CODE + 2;
    }
    Ok(())
}

/// What a guest may not do gets it the exception that a CPU without the
/// instruction has. What it may do alone the kernel does not hear of.
fn exceptions() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    const INVALID: u16 = 6;
    const PROTECTION: u16 = 13;
    // The first comes to a handler that nothing of is in the guest's tables, so
    // the CPU leaves it on the way there more than once.
    let instructions: [(&[u8], u16); 13] = [
        (code!("ud2"), INVALID),
        (code!("int3"), 3),
        (code!("vmrun eax"), INVALID),
        (code!("vmmcall"), INVALID),
        (code!("vmload eax"), INVALID),
        (code!("vmsave eax"), INVALID),
        (code!("stgi"), INVALID),
        (code!("clgi"), INVALID),
        (code!("monitor"), INVALID),
        (code!("mwait"), INVALID),
        (code!("rdpmc"), PROTECTION),
        (code!("rsm"), INVALID),
        // `CR4.OSXSAVE` is off.
        (code!("xsetbv"), INVALID),
    ];
    let mut guest = Guest::new(&[])?;
    for (instruction, vector) in instructions {
        guest.machine.write(CODE, instruction)?;
        guest.go_to(CODE);
        guest.comes_by(&[vector])?;
    }

    // A step over an instruction that the kernel does ends behind it.
    let steps = code!(
        "pushfd",
        "or dword ptr [esp], 0x100",
        "popfd",
        "cpuid",
        "nop",
    );
    guest.machine.write(CODE, steps)?;
    guest.go_to(CODE);
    guest.comes_by(&[1])?;
    let stack = guest.cpu.registers().general[RSP];
    let after = u32::from_le_bytes(guest.machine.read(stack)?);
    let before: [u8; 2] = guest.machine.read(u64::from(after) - 2)?;
    check(before == [0x0f, 0xa2], "a step ended elsewhere")?;

    // No handler for the exception, nor for the failure to find one, nor for
    // that.
    let mut special = special();
    special.segments[At::Idt as usize].limit = 0;
    guest
        .cpu
        .set_special(&special)
        .map_err(|_| "registers were refused")?;
    guest.machine.write(CODE, code!("ud2"))?;
    guest.go_to(CODE);
    check(
        guest.run()? == Exit::Shutdown,
        "a guest goes on after three exceptions in a row",
    )
}

/// Interrupts wait until the guest takes them, and NMIs until the handler of
/// the last one is over.
fn events() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    let opens = code!(
        "out 0xe0, al",
        "sti",
        "nop",
        "out 0xe1, al",
        "cli",
        "out 0xe2, al",
        "hlt",
    );
    let mut guest = Guest::new(opens)?;
    let sent = guest.cpu.events_mut().interrupt(0x30);
    check(sent.is_ok(), "an interrupt was refused")?;
    guest.comes_by(&[0xe0, 0x30, 0xe1, 0xe2])?;

    // The owner asks when it may send one.
    guest.go_to(CODE);
    guest.asks_for_open = true;
    check(!guest.cpu.takes_interrupt(), "a guest takes interrupts")?;
    guest.comes_by(&[0xe0])?;
    check(guest.run()? == Exit::Open, "a guest takes no interrupts")?;
    guest.asks_for_open = false;
    let is_open = guest.cpu.takes_interrupt();
    let sent = guest.cpu.events_mut().interrupt(0x31);
    check(is_open && sent.is_ok(), "an interrupt was refused")?;
    guest.comes_by(&[0x31, 0xe1, 0xe2])?;

    // One comes at once, whatever the guest takes, and of those that come while
    // it is handled only one is left.
    guest.go_to(CODE);
    guest.cpu.events_mut().nmi();
    guest.comes_by(&[2])?;
    for _ in 0..3 {
        guest.cpu.events_mut().nmi();
    }
    let sent = guest.cpu.events_mut().interrupt(0x32);
    check(sent.is_ok(), "an interrupt was refused")?;
    guest.comes_by(&[2, 0xe0, 0x32, 0xe1, 0xe2])?;

    // Both at once, for a guest that takes both.
    const INTERRUPTS: u64 = 1 << 9;
    guest.go_to(CODE);
    guest.set_flag(INTERRUPTS);
    guest.cpu.events_mut().nmi();
    let sent = guest.cpu.events_mut().interrupt(0x33);
    check(sent.is_ok(), "an interrupt was refused")?;
    guest.comes_by(&[2, 0x33, 0xe0, 0xe1, 0xe2])
}

/// A guest has the registers that are its own, and gets to no other.
fn msrs() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    const STORES: u64 = CODE + 0x10;
    const STAR: u32 = 0xc000_0081;
    const KERNEL_GS_BASE: u32 = 0xc000_0102;
    const EFER_SVME: u64 = 1 << 12;
    let before = svm::kernels_own();
    let mut guest = Guest::new(code!("rdmsr", "out 0xe0, al"))?;
    guest
        .machine
        .write(STORES, code!("wrmsr", "out 0xe0, al"))?;
    // What the guest gets, or `None` for a `#GP`.
    let touch = |guest: &mut Guest, number: u32, stored: Option<u64>| {
        guest.go_to(if stored.is_some() { STORES } else { CODE });
        let general = &mut guest.cpu.registers_mut().general;
        let value = stored.unwrap_or(0);
        general[RCX] = number.into();
        (general[RAX], general[RDX]) = (value & 0xffff_ffff, value >> 32);
        let (port, _) = guest.port()?;
        let general = &guest.cpu.registers().general;
        Ok::<_, &'static str>((port == 0xe0).then_some(general[RDX] << 32 | general[RAX]))
    };
    // What has a machine run guests, SMM, performance counters, the sampler
    // and one that there is not.
    let never = [
        0xc001_0114,
        0xc001_0117,
        0xc001_0111,
        0xc001_1030,
        0x1234_5678,
    ];
    for number in never {
        for stored in [None, Some(0)] {
            if touch(&mut guest, number, stored)?.is_some() {
                crate::log!(Error, "register {number:#x}");
                return Err("a guest got to a register of the CPU");
            }
        }
    }
    check(
        touch(&mut guest, msr::EFER, None)? == Some(0),
        "a guest sees that it is one",
    )?;
    let stores = touch(&mut guest, msr::EFER, Some(EFER_SVME))?;
    check(stores.is_none(), "a guest may run guests")?;

    for number in [STAR, KERNEL_GS_BASE] {
        let value = 0x1234_5678_9abc;
        let stored = touch(&mut guest, number, Some(value))?;
        check(stored.is_some(), "a guest has no register of its own")?;
        check(
            touch(&mut guest, number, None)? == Some(value) && guest.cpu.msr(number) == Ok(value),
            "a register of a guest has another value",
        )?;
        let set = guest.cpu.set_msr(number, 7);
        check(
            set.is_ok() && touch(&mut guest, number, None)? == Some(7),
            "a guest does not have what its owner set",
        )?;
    }
    check(
        guest.cpu.set_msr(KERNEL_GS_BASE, 1 << 47).is_err(),
        "a guest has a base that is no address",
    )?;
    check(
        svm::kernels_own() == before,
        "a guest left something in the kernel's registers",
    )
}

/// The registers that the CPU does not switch are the guest's while it runs,
/// and nobody else's.
fn registers() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    let has_avx = svm::states() & control::AVX != 0;
    if !has_avx {
        crate::log!(Info, "no AVX, which a guest could hide from the kernel");
        return Ok(());
    }
    let mut guest = Guest::new(code!(
        "xor ecx, ecx",
        "xor edx, edx",
        "mov eax, 7",
        "xsetbv",
        "pcmpeqd xmm1, xmm1",
        "vinsertf128 ymm1, ymm1, xmm1, 1",
        // An owner that saves only what is on would lose the upper half.
        "mov eax, 3",
        "xsetbv",
        "out 0xe0, al",
        "mov eax, 7",
        "xsetbv",
        "vextractf128 xmm2, ymm1, 1",
        "vmovd eax, xmm2",
        "out 0xe1, eax",
        "mov ecx, 0xc0000103",
        "mov eax, 77",
        "wrmsr",
        "rdtscp",
        "mov eax, ecx",
        "out 0xe2, eax",
        "mov eax, 0x1234",
        "mov dr0, eax",
        "out 0xe3, al",
        "mov eax, dr0",
        "out 0xe4, eax",
        // `XCR0` without x87, which no CPU takes.
        "xor ecx, ecx",
        "xor edx, edx",
        "mov eax, 6",
        "xsetbv",
    ))?;
    let mut special = special();
    special.control.cr4 = 1 << 9 | control::CR4_OSXSAVE;
    guest
        .cpu
        .set_special(&special)
        .map_err(|_| "registers were refused")?;
    let before = (svm::kernels_own(), svm::vectors());
    let is_kept = |before: &([u64; 14], Vec<u8>)| {
        check(
            svm::kernels_own() == before.0,
            "a guest left something in the kernel's registers",
        )?;
        check(
            svm::vectors() == before.1,
            "a guest left something in a program's registers",
        )
    };
    for wanted in [
        (0xe0, 3),
        (0xe1, u32::MAX),
        (0xe2, 77),
        (0xe3, 0x34),
        (0xe4, 0x1234),
    ] {
        check(guest.port()? == wanted, "a guest lost a register")?;
        is_kept(&before)?;
    }
    guest.comes_by(&[13])
}

/// Registers with which no guest may run are refused, by the kernel or by the
/// CPU.
fn refused() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    let mut guest = Guest::new(code!("out 0xe0, al"))?;
    let changes: [fn(&mut Special); 6] = [
        // Not this one, whatever the CPU has.
        |special| special.control.cr4 |= 1 << 13,
        |special| special.control.efer |= 1 << 12,
        |special| special.control.cr0 = control::CR0_PG,
        |special| special.segments[At::Fs as usize].base = 1 << 47,
        |special| special.segments[At::Task as usize].base = 1 << 63,
        |special| special.cr8 = 16,
    ];
    for change in changes {
        let mut special = special();
        change(&mut special);
        check(
            guest.cpu.set_special(&special) == Err(Errno::EINVAL),
            "a guest has registers that it may not have",
        )?;
    }
    guest.comes_by(&[0xe0])?;

    // Code of 64 bits that has operands of 32 as well.
    let mut special = special();
    special.control = Control {
        cr0: control::CR0_PE | control::CR0_PG,
        cr3: DATA,
        cr4: control::CR4_PAE,
        efer: control::EFER_LME | control::EFER_LMA,
    };
    let code = &mut special.segments[At::Cs as usize];
    code.attributes |= Segment::IS_LONG;
    guest
        .cpu
        .set_special(&special)
        .map_err(|_| "registers were refused")?;
    check(guest.run()? == Exit::Refused, "the CPU runs such a guest")
}

/// A guest that never does anything leaves the CPU to others.
fn gives_way() -> TestResult {
    if !has_guests() {
        return Ok(());
    }
    let mut guest = Guest::new(code!("2:", "jmp 2b"))?;
    let me = percpu::this().id;
    let task = sched::current();
    sched::set_affinity(&task, only(me));
    let (join, had_turn) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let mut test = || {
        let has_turn = had_turn.clone();
        join.spawn_on(only(me), move || {
            has_turn.store(true, Ordering::Release);
            Ok(())
        })?;
        let machine = guest.machine.clone();
        while !had_turn.load(Ordering::Acquire) {
            let exit = guest.cpu.run(
                &machine.memory,
                &machine.mm,
                false,
                || false,
                |at, access| machine.fault(at, access),
            );
            check(exit == Ok(Exit::Wanted), "a guest did something")?;
            sched::reschedule_if_needed();
        }
        join.wait(1)
    };
    let result = test();
    sched::set_affinity(&task, CpuSet::ALL);
    result
}

/// While a guest stores to its memory without a pause, its owner gives pages
/// away and takes rights back. From then on the guest stores nothing where they
/// were.
fn loses_memory() -> TestResult {
    const STORED: u64 = 16;
    let me = percpu::this().id;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != me) else {
        return Ok(());
    };
    if !has_guests() {
        return Ok(());
    }
    let mut guest = Guest::new(code!(
        "2:",
        "mov ecx, 16",
        "mov ebx, 0x10000",
        "3:",
        "inc dword ptr [ebx]",
        "add ebx, 0x1000",
        "dec ecx",
        "jnz 3b",
        "inc esi",
        "jmp 2b",
    ))?;
    let machine = guest.machine.clone();
    let (join, is_over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let task = sched::current();
    sched::set_affinity(&task, only(me));
    {
        let (machine, is_over) = (machine.clone(), is_over.clone());
        join.spawn_on(only(other), move || {
            while !is_over.load(Ordering::Acquire) {
                let exit = guest.cpu.run(
                    &machine.memory,
                    &machine.mm,
                    false,
                    || is_over.load(Ordering::Acquire),
                    |at, access| machine.fault(at, access),
                );
                match exit {
                    Ok(Exit::Wanted) => sched::reschedule_if_needed(),
                    // The owner has it back in a moment.
                    Err(Errno::EFAULT) => sched::yield_now(),
                    _ => return Err("a guest did something else than to store"),
                }
            }
            let rounds = guest.cpu.registers().general[RSI];
            check(rounds > 0, "a guest never came around")
        })?;
    }
    let owner = || {
        // The last page of the first time around.
        let last = DATA + (STORED - 1) * PAGE;
        let has_begun = || {
            let stored = machine.read(last).ok()?;
            (stored != [0; 4]).then_some(())
        };
        wait_for(has_begun).ok_or("a guest never came around")?;
        for round in 0..rounds_of_race(600) as u64 {
            let guest = DATA + round * 5 % STORED * PAGE;
            let frame = wait_for(|| machine.hold_frame(guest))
                .ok_or("a guest does not get its memory back")?;
            let changed = take_away(&machine, guest, round % 3, frame);
            frame::put_frames(frame);
            changed?;
        }
        Ok(())
    };
    let result = owner();
    is_over.store(true, Ordering::Release);
    // Has the guest leave the CPU.
    let discarded = discard(&machine, DATA);
    sched::set_affinity(&task, CpuSet::ALL);
    join.wait(1)?;
    result.and(discarded)
}

fn discard(machine: &Machine, guest: u64) -> TestResult {
    let start = machine.own(guest).as_u64();
    let discarded = machine
        .mm
        .advise(start..start + PAGE, Advice::Discard { locked: false });
    discarded.map_err(|_| "madvise failed")
}

/// Takes the page at `guest`, which is in `frame`, or the right to store there
/// from the owner, in one of three ways. Fails if something is stored in the
/// frame after that.
fn take_away(machine: &Machine, guest: u64, way: u64, frame: PhysAddr) -> TestResult {
    let mm = &machine.mm;
    let protect = |protection: Protection| {
        let changed = mm.with(|space| space.protect(machine.own(guest), PAGE_SIZE, protection));
        changed.map_err(|_| "mprotect failed")
    };
    // SAFETY: the caller holds the frame.
    let number = || unsafe { frame.to_virt().as_ptr::<u32>().read_volatile() };
    let stays = || {
        let before = number();
        for _ in 0..2000 {
            core::hint::spin_loop();
        }
        check(number() == before, "a guest stores where its memory was")
    };
    match way {
        0 => {
            discard(machine, guest)?;
            stays()
        }
        1 => {
            protect(Protection::READ)?;
            let stays = stays();
            protect(RW)?;
            stays
        }
        _ => {
            // Whichever of the two stores first gets another frame.
            let child = mm.fork().map_err(|_| "no fork")?;
            let stays = stays();
            drop(child);
            stays
        }
    }
}
