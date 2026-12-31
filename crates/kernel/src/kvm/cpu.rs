//! One CPU of a guest: the loop that runs it, and what the kernel does for it
//! without its owner.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use ::kvm::{
    control::{self, Control},
    cpuid::{Entry, Host, Now, Told, Words},
    events::{Events, Open},
    is_canonical,
    msr::{self, Effect, Msrs, Own, Who},
    run::Registers,
    svm::{self, exit, At, Segment},
    Refused,
};
use abi::Errno;

use crate::{
    arch::{
        x86_64::svm::{self as hardware, Hardware, Loaded},
        Arch as _, Cpu as _, CurrentArch,
    },
    mm::{
        nested::{Filled, Memory},
        user::{Access, Fault},
        VirtAddr,
    },
    percpu,
    process::Mm,
    sched,
};

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;

const INVALID_OPCODE: u8 = 6;
const PROTECTION: u8 = 13;

/// `RFLAGS`: this bit is always one, the guest stops after an instruction, and
/// it does not stop at the one that it comes back to.
const FLAGS_ALWAYS: u64 = 1 << 1;
const FLAGS_STEP: u64 = 1 << 8;
const FLAGS_RESUME: u64 = 1 << 16;
/// In `DR6`: it was a step.
const WAS_STEP: u64 = 1 << 14;
/// `DR6` and `DR7` when nothing happened and nothing is on.
const DR6_CLEAR: u64 = 0xffff_0ff0;
const DR7_CLEAR: u64 = 0x400;

/// EAX of CPUID leaf 0x8000_0021.
const CPUID_LFENCE_WAITS: u32 = 1 << 2;

/// Why the owner of the guest has to do something, or the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// The caller is wanted elsewhere: others want the CPU, or it said so.
    Wanted,
    /// The guest takes an interrupt now, as the owner asked to know.
    Open,
    /// The guest waits for an interrupt.
    Halted,
    Port(Port),
    /// The guest wants something of the device at this address. It is before
    /// the instruction.
    Device {
        guest: u64,
        is_store: bool,
    },
    /// The guest is before an instruction that somebody has to stand in for:
    /// one that writes `CR0` or `CR4`, or switches to another task. It has the
    /// number of the [`exit`].
    Instruction(u64),
    /// It failed three times in a row to handle an exception.
    Shutdown,
    /// The CPU takes no guest with these registers.
    Refused,
}

/// The guest is behind the instruction, but if the whole is a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port {
    pub number: u16,
    /// In bytes: 1, 2 or 4.
    pub size: u8,
    /// The owner has to [answer](Cpu::answer_port).
    pub is_load: bool,
    pub is_string: bool,
    /// What the guest stores, unless it is a string.
    pub value: u32,
}

impl Port {
    /// What the CPU says of an exit, with `rax` of the guest.
    fn new(info: u64, rax: u64) -> Port {
        let size = (info >> 4 & 7) as u8;
        Port {
            number: (info >> 16) as u16,
            size,
            is_load: info & 1 != 0,
            is_string: info & 1 << 2 != 0,
            value: rax as u32 & u32::MAX >> (32 - 8 * u32::from(size)),
        }
    }
}

/// The registers that say how the guest reads addresses and code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Special {
    /// In the order of [`At`].
    pub segments: [Segment; 10],
    pub control: Control,
    pub cr2: u64,
    /// The rank below which it takes no interrupts.
    pub cr8: u64,
}

pub struct Cpu {
    hardware: Hardware,
    events: Events,
    msrs: Msrs,
    told: Told,
    /// Of the port that the guest waits for an answer from.
    loads: Option<Port>,
}

/// What to do after an exit.
enum Next {
    Enter,
    /// The guest faulted at this address of its memory.
    Fill(u64, bool),
    Leave(Exit),
}

impl From<Exit> for Next {
    fn from(exit: Exit) -> Next {
        Next::Leave(exit)
    }
}

/// The CPUs that run guests here.
pub fn host() -> Host<impl Fn(u32, u32) -> Words> {
    Host {
        cpuid: hardware::cpuid,
        states: hardware::states(),
        has_own_speculation: hardware::has_own_speculation(),
    }
}

impl Cpu {
    /// A CPU as after a reset, but that its owner still has to say where it
    /// starts. `is_first` of the CPUs of the machine.
    pub fn new(is_first: bool) -> Result<Cpu, Errno> {
        hardware::prepare()?;
        let mut hardware = Hardware::new()?;
        let state = &mut hardware.block_mut().state;
        (state.dr6, state.dr7) = (DR6_CLEAR, DR7_CLEAR);
        hardware.registers.flags = FLAGS_ALWAYS;
        let [properties, ..] = hardware::cpuid(0x8000_0021, 0);
        Ok(Cpu {
            hardware,
            events: Events::default(),
            msrs: Msrs::new(is_first, properties & CPUID_LFENCE_WAITS != 0),
            told: Told::new(Vec::new(), &host())?,
            loads: None,
        })
    }

    /// Has `cpuid` tell the guest this, which says what it may do as well.
    pub fn tell(&mut self, entries: Vec<Entry>) -> Result<(), Errno> {
        self.told = Told::new(entries, &host())?;
        let has_speculation = self.told.allowed.speculation != 0;
        self.hardware.give_speculation(has_speculation);
        Ok(())
    }

    pub fn registers(&self) -> &Registers {
        &self.hardware.registers
    }

    pub fn registers_mut(&mut self) -> &mut Registers {
        &mut self.hardware.registers
    }

    pub fn special(&self) -> Special {
        let block = self.hardware.block();
        Special {
            segments: block.state.segments,
            control: control_of(&self.hardware),
            cr2: block.state.cr2,
            cr8: block.control.cr8(),
        }
    }

    /// Refuses what the CPU would not check, and what the guest may not have.
    pub fn set_special(&mut self, special: &Special) -> Result<(), Errno> {
        let Special {
            segments,
            control,
            cr2,
            cr8,
        } = special;
        let is_long_code = segments[At::Cs as usize].attributes & Segment::IS_LONG != 0;
        let is_fine = control.check(is_long_code, &self.told.allowed).is_ok()
            && segments.iter().all(|segment| is_canonical(segment.base))
            && *cr8 < 16;
        if !is_fine {
            return Err(Errno::EINVAL);
        }
        let block = self.hardware.block_mut();
        block.control.set_cr8(*cr8);
        let state = &mut block.state;
        state.segments = *segments;
        for segment in &mut state.segments {
            segment.attributes &= Segment::ATTRIBUTES;
        }
        state.level = (segments[At::Ss as usize].attributes >> 5 & 3) as u8;
        (state.cr0, state.cr3, state.cr4) = (control.cr0, control.cr3, control.cr4);
        state.efer = control.efer | EFER_SVME;
        state.cr2 = *cr2;
        self.hardware.forget_translations();
        Ok(())
    }

    /// The machine-specific register `number`, as the owner reads it.
    pub fn msr(&self, number: u32) -> Result<u64, Refused> {
        let allowed = &self.told.allowed;
        match Own::at(number) {
            Some(own) if own.is_there(allowed) => Ok(self.hardware.block().state.own(own)),
            Some(_) => Err(Refused),
            None if number == msr::EFER => Ok(control_of(&self.hardware).efer),
            None => self.msrs.read(Who::Owner, number, hardware::tsc(), allowed),
        }
    }

    pub fn set_msr(&mut self, number: u32, value: u64) -> Result<(), Refused> {
        let allowed = &self.told.allowed;
        if let Some(own) = Own::at(number) {
            own.check(value, allowed)?;
            *self.hardware.block_mut().state.own_mut(own) = value;
        } else if number == msr::EFER {
            let control = control_of(&self.hardware);
            let efer = control.write_efer(value, allowed)?;
            self.hardware.block_mut().state.efer = efer | EFER_SVME;
            self.hardware.forget_translations();
        } else {
            let tsc = hardware::tsc();
            let effect = self.msrs.write(Who::Owner, number, value, tsc, allowed)?;
            match effect {
                // Every entry has these from `msrs`, and the CPU has them
                // from the next `load`.
                Effect::None | Effect::Tsc => {}
                Effect::TscAux => self.hardware.load().set_tsc_aux(self.msrs.tsc_aux),
                Effect::Forget(value) => hardware::forget_branches(value),
            }
        }
        Ok(())
    }

    /// What waits for the guest.
    pub fn events_mut(&mut self) -> &mut Events {
        &mut self.events
    }

    /// Whether an interrupt that the owner sends gets to the guest at once.
    pub fn takes_interrupt(&self) -> bool {
        self.events.takes_interrupt(self.open())
    }

    fn open(&self) -> Open {
        open_of(&self.hardware)
    }

    /// What the port has that the guest waits for.
    pub fn answer_port(&mut self, value: u32) {
        if let Some(port) = self.loads.take() {
            let rax = &mut self.hardware.registers.general[RAX];
            *rax = match port.size {
                4 => value.into(),
                size => {
                    let mask = (1 << (8 * size)) - 1;
                    *rax & !mask | u64::from(value) & mask
                }
            };
        }
    }

    /// Runs the guest, whose memory is `memory` and that of the program with
    /// `mm`, until somebody else has to do something. The program is the
    /// caller's, or no other uses the address space.
    ///
    /// `asks_for_open` has it come back once the guest takes interrupts.
    /// `is_wanted` says, with interrupts masked, whether there is something
    /// else to do. Whoever changes that interrupts this CPU. `fault` is as for
    /// [`Memory::fill`], whose errors this has.
    pub fn run(
        &mut self,
        memory: &Memory,
        mm: &Mm,
        asks_for_open: bool,
        is_wanted: impl Fn() -> bool,
        fault: impl Fn(VirtAddr, Access) -> Result<(), Fault>,
    ) -> Result<Exit, Errno> {
        loop {
            // The guest's registers leave the CPU before a fault, which may
            // sleep.
            match self.run_loaded(memory, mm, asks_for_open, &is_wanted) {
                Next::Leave(exit) => return Ok(exit),
                Next::Enter => {}
                Next::Fill(guest, is_store) => {
                    if memory.fill(mm, guest, is_store, &fault)? == Filled::Device {
                        return Ok(Exit::Device { guest, is_store });
                    }
                }
            }
        }
    }

    fn run_loaded(
        &mut self,
        memory: &Memory,
        mm: &Mm,
        asks_for_open: bool,
        is_wanted: &impl Fn() -> bool,
    ) -> Next {
        let mut running = Running {
            hardware: self.hardware.load(),
            events: &mut self.events,
            msrs: &mut self.msrs,
            told: &self.told,
            loads: &mut self.loads,
        };
        loop {
            let open = open_of(&running.hardware);
            if asks_for_open && running.events.takes_interrupt(open) {
                return Exit::Open.into();
            }
            // Whoever wants the CPU from here on interrupts the guest.
            CurrentArch::cpu().disable_interrupts();
            if sched::is_wanted_back() || is_wanted() {
                CurrentArch::cpu().enable_interrupts();
                return Exit::Wanted.into();
            }
            let steps = running.enter(memory, mm, asks_for_open);
            // What ended the guest gets to its handler. The time until then
            // was the guest's.
            let cpu = percpu::this();
            cpu.has_run_guest.store(true, Ordering::Relaxed);
            hardware::serve_interrupts();
            cpu.has_run_guest.store(false, Ordering::Relaxed);
            match running.left(steps) {
                Next::Enter => {}
                next => return next,
            }
        }
    }
}

/// `EFER` has it while a guest runs, which does not see it.
const EFER_SVME: u64 = 1 << 12;

fn control_of(hardware: &Hardware) -> Control {
    let state = &hardware.block().state;
    Control {
        cr0: state.cr0,
        cr3: state.cr3,
        cr4: state.cr4,
        efer: state.efer & !EFER_SVME,
    }
}

fn open_of(hardware: &Hardware) -> Open {
    Open {
        interrupts: hardware.registers.flags & svm::FLAGS_INTERRUPTS != 0,
        shadow: hardware.block().control.has_shadow(),
    }
}

/// A CPU of a guest whose registers this one has.
struct Running<'a> {
    hardware: Loaded<'a>,
    events: &'a mut Events,
    msrs: &'a mut Msrs,
    told: &'a Told,
    loads: &'a mut Option<Port>,
}

impl Running<'_> {
    /// Returns whether the guest does one instruction only, unknown to it.
    fn enter(&mut self, memory: &Memory, mm: &Mm, asks_for_open: bool) -> bool {
        let plan = self.events.enter(open_of(&self.hardware), asks_for_open);
        let steps = plan.one_step && self.hardware.registers.flags & FLAGS_STEP == 0;
        if steps {
            self.hardware.registers.flags |= FLAGS_STEP;
        }
        let (tsc_offset, pat) = (self.msrs.tsc_offset, self.msrs.pat);
        let block = self.hardware.block_mut();
        block.state.pat = pat;
        let control = &mut block.control;
        control.tsc_offset = tsc_offset;
        control.inject(plan.event);
        control.leave_when_open(plan.until_open);
        control.intercept(exit::IRET, plan.until_return);
        self.hardware.enter(memory, mm, plan.at_once);
        steps
    }

    /// Does what the guest was left for, as far as the kernel can alone.
    fn left(&mut self, steps: bool) -> Next {
        if steps {
            self.hardware.registers.flags &= !FLAGS_STEP;
        }
        let control = &self.hardware.block().control;
        let (code, [info, more]) = (control.exit_code, control.exit_info);
        let broken_off = control.broken_off();
        self.events.left(self.hardware.registers.rip, broken_off);
        const DEBUG: u64 = exit::EXCEPTION + svm::DEBUG as u64;
        const ALIGNMENT: u64 = exit::EXCEPTION + svm::ALIGNMENT as u64;
        const MACHINE_CHECK: u64 = exit::EXCEPTION + svm::MACHINE_CHECK as u64;
        const WRITE_CR4: u64 = exit::WRITE_CR + 4;
        match code {
            exit::INTERRUPT | exit::NMI | exit::SMI | exit::OPEN | MACHINE_CHECK => Next::Enter,
            exit::MEMORY => Next::Fill(more, info & svm::MEMORY_STORE != 0),
            DEBUG => self.stopped(steps),
            ALIGNMENT => self.raise(svm::ALIGNMENT, Some(0)),
            exit::IRET => {
                self.events.returns(self.hardware.registers.rip);
                Next::Enter
            }
            exit::CPUID => self.cpuid(),
            exit::MSR => self.msr(info & 1 != 0),
            exit::XSETBV => self.xsetbv(),
            exit::PORT => self.port(info, more),
            exit::HLT => {
                let next = self.skip(1);
                let is_open = open_of(&self.hardware).interrupts;
                match next {
                    Next::Enter if !self.events.wakes(is_open) => Exit::Halted.into(),
                    next => next,
                }
            }
            // Its caches are those of the CPU, which keeps them true.
            exit::INVD | exit::WBINVD => self.skip(2),
            exit::RDPMC => self.raise(PROTECTION, Some(0)),
            exit::WRITE_CR0 | WRITE_CR4 | exit::TASK_SWITCH => Exit::Instruction(code).into(),
            exit::SHUTDOWN => Exit::Shutdown.into(),
            exit::REFUSED => Exit::Refused.into(),
            // What it was not told of.
            _ => self.raise(INVALID_OPCODE, None),
        }
    }

    fn raise(&mut self, vector: u8, error: Option<u32>) -> Next {
        match self.events.raise(vector, error) {
            Ok(()) => Next::Enter,
            Err(_) => Exit::Shutdown.into(),
        }
    }

    /// The guest is behind the instruction of `length` bytes that the kernel
    /// did for it.
    fn skip(&mut self, length: u64) -> Next {
        let next = self.hardware.after(length);
        self.go_on_at(next)
    }

    fn go_on_at(&mut self, rip: u64) -> Next {
        self.hardware.registers.rip = rip;
        self.hardware.registers.flags &= !FLAGS_RESUME;
        self.hardware.block_mut().control.end_shadow();
        if self.hardware.registers.flags & FLAGS_STEP == 0 {
            return Next::Enter;
        }
        self.hardware.block_mut().state.dr6 |= WAS_STEP;
        self.raise(svm::DEBUG, None)
    }

    /// A debug exception. Its cause is in `DR6`.
    fn stopped(&mut self, steps: bool) -> Next {
        const CAUSES: u64 = 0xf | 1 << 13 | 1 << 15;
        let state = &mut self.hardware.block_mut().state;
        if steps {
            state.dr6 &= !WAS_STEP;
            if state.dr6 & CAUSES == 0 {
                return Next::Enter;
            }
        }
        self.raise(svm::DEBUG, None)
    }

    fn cpuid(&mut self) -> Next {
        let now = Now {
            cr4: self.hardware.block().state.cr4,
            xcr0: self.hardware.xcr0(),
            has_apic: self.msrs.has_apic(),
        };
        let general = &mut self.hardware.registers.general;
        let (leaf, part) = (general[RAX] as u32, general[RCX] as u32);
        let words = self.told.answer(leaf, part, &now);
        for (register, word) in [RAX, RBX, RCX, RDX].into_iter().zip(words) {
            general[register] = word.into();
        }
        self.skip(2)
    }

    fn msr(&mut self, is_store: bool) -> Next {
        let general = &self.hardware.registers.general;
        let number = general[RCX] as u32;
        let value = general[RDX] << 32 | general[RAX] & 0xffff_ffff;
        let done = match is_store {
            true => self.write_msr(number, value),
            false => self.read_msr(number).map(|value| {
                let general = &mut self.hardware.registers.general;
                general[RAX] = value & 0xffff_ffff;
                general[RDX] = value >> 32;
            }),
        };
        match done {
            Ok(()) => self.skip(2),
            Err(Refused) => self.raise(PROTECTION, Some(0)),
        }
    }

    fn read_msr(&self, number: u32) -> Result<u64, Refused> {
        if number == msr::EFER {
            return Ok(control_of(&self.hardware).efer);
        }
        let tsc = hardware::tsc();
        self.msrs.read(Who::Guest, number, tsc, &self.told.allowed)
    }

    fn write_msr(&mut self, number: u32, value: u64) -> Result<(), Refused> {
        let allowed = &self.told.allowed;
        if number == msr::EFER {
            let efer = control_of(&self.hardware).write_efer(value, allowed)?;
            self.hardware.block_mut().state.efer = efer | EFER_SVME;
            self.hardware.forget_translations();
            return Ok(());
        }
        let tsc = hardware::tsc();
        match self.msrs.write(Who::Guest, number, value, tsc, allowed)? {
            Effect::None | Effect::Tsc => {}
            Effect::TscAux => self.hardware.set_tsc_aux(self.msrs.tsc_aux),
            Effect::Forget(value) => hardware::forget_branches(value),
        }
        Ok(())
    }

    fn xsetbv(&mut self) -> Next {
        let state = &self.hardware.block().state;
        let (is_kernel, has_it) = (state.level == 0, state.cr4 & control::CR4_OSXSAVE != 0);
        let general = &self.hardware.registers.general;
        let value = general[RDX] << 32 | general[RAX] & 0xffff_ffff;
        let is_fine = is_kernel
            && general[RCX] as u32 == 0
            && control::check_xcr0(value, &self.told.allowed).is_ok();
        if !has_it {
            return self.raise(INVALID_OPCODE, None);
        }
        if !is_fine {
            return self.raise(PROTECTION, Some(0));
        }
        self.hardware.set_xcr0(value);
        self.skip(3)
    }

    fn port(&mut self, info: u64, next: u64) -> Next {
        let port = Port::new(info, self.hardware.registers.general[RAX]);
        if port.is_string {
            return Exit::Port(port).into();
        }
        *self.loads = port.is_load.then_some(port);
        // A step that this ends the guest gets with the next entry, and the
        // owner does its part first.
        match self.go_on_at(next) {
            Next::Enter => Exit::Port(port).into(),
            next => next,
        }
    }
}
