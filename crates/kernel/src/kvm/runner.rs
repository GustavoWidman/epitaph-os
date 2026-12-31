//! One CPU of a machine as its owner has it: a file to run it with and to read
//! and set its registers, and pages of both that say why it stopped.

use alloc::{format, sync::Arc, vec::Vec};
use core::mem::offset_of;

use ::kvm::{
    apic::{self, Activity, Effect},
    interface, msr,
    run::Registers,
    Refused,
};
use abi::{kvm::*, Pod};
use vfs::{Errno, FileOps, OpenFile, PollEvents, Result};

use super::{
    cpu::{Cpu, DebugRegisters, Exit},
    device,
    local::Local,
    machine::Machine,
    stand_in::{self, Around, Asked, Bytes, Outcome, Standing},
};
use crate::{
    arch::x86_64::svm,
    dev,
    mm::{asked, user::KernelPages, PAGE_SIZE},
    process::{
        self,
        signal::{self, Restart},
        Mm,
    },
    sched,
    sync::Mutex,
    time, uaccess,
};

/// `struct kvm_run`, and a page for what ports get and give.
const PAGES: usize = 2;
const PORT_PAGE: usize = 1;
/// What an owner has to map.
pub(super) const MAPPED: usize = PAGES * PAGE_SIZE;

/// Most registers that an owner reads or sets at once.
const MOST_MSRS: usize = 256;
/// The size of `struct kvm_xsave`.
const IMAGE: usize = 4096;
/// The TSC of a guest runs as that of the CPU. What an owner measured or
/// saved elsewhere may be off by one in as many.
const TSC_TOLERANCE: u64 = 4000;

pub(crate) struct Runner {
    machine: Arc<Machine>,
    id: u8,
    pages: Arc<KernelPages>,
    /// Its interrupt controller, if its owner does not have that.
    local: Option<Arc<Local>>,
    /// Held while the guest runs.
    held: Mutex<Held>,
}

struct Held {
    cpu: Cpu,
    standing: Option<Standing>,
    /// What the owner was asked last and has not answered.
    asked: Option<Asked>,
    /// Without a controller here, its owner knows which CPUs wait for another to
    /// start them, and all that it runs do.
    activity: Activity,
    /// An interrupt that the guest is through with, for its owner to know.
    ended: Option<u8>,
    /// The signals that wait while the guest runs, if not the usual ones.
    mask: Option<u64>,
}

/// Why the call that runs the guest ends.
enum Reason {
    /// Something came for the thread.
    Interrupted,
    Exit(Exit),
    Ask(Asked),
    Unknown(Bytes),
    /// The guest is through with an interrupt whose line may still be up.
    Ended(u8),
}

/// The pages of `file`, to be mapped; `None` if it is another kind of file.
pub(crate) fn map(file: &OpenFile, offset: u64) -> Result<Option<Arc<KernelPages>>> {
    match file.ops_as::<Runner>() {
        Some(runner) if offset == 0 => Ok(Some(runner.pages.clone())),
        Some(_) => Err(Errno::EINVAL),
        None => Ok(None),
    }
}

fn refused(_: Refused) -> Errno {
    Errno::EINVAL
}

impl Runner {
    pub fn new(machine: &Arc<Machine>, id: u8) -> Result<Runner> {
        let pages = KernelPages::new(PAGES).ok_or(Errno::ENOMEM)?;
        let is_first = id == 0;
        let local = machine.controllers.get();
        let local = local.map(|_| Local::new(id, is_first));
        let runner = Runner {
            machine: machine.clone(),
            id,
            pages: Arc::new(pages),
            held: Mutex::new(Held {
                cpu: Cpu::new(is_first, local.clone())?,
                activity: match &local {
                    Some(_) if !is_first => Activity::Off,
                    _ => Activity::Runs,
                },
                ended: None,
                standing: None,
                asked: None,
                mask: None,
            }),
            local,
        };
        runner.tell_state(&runner.held.lock().cpu);
        Ok(runner)
    }

    pub fn local(&self) -> Option<&Arc<Local>> {
        self.local.as_ref()
    }

    /// Runs the guest until its owner has something to do.
    fn run(&self, held: &mut Held, mm: &Mm) -> Result<u64> {
        let given: Run = self.pages.read(0, 0);
        if self.local.is_none() {
            held.cpu.set_cr8(match given.cr8 {
                cr8 @ 0..16 => cr8,
                _ => return Err(Errno::EINVAL),
            });
        }
        if let Some(asked) = held.asked.take() {
            let answer = self.answer_of(asked, &given);
            match &mut held.standing {
                Some(standing) => standing.answer(answer),
                None => held.cpu.answer_port(answer as u32),
            }
        }
        let current = process::current();
        let thread = current.thread();
        if let Some(mask) = held.mask {
            signal::replace_mask(thread, mask);
        }
        let reason = self.reason(held, mm, &given);
        let result = match &reason {
            Ok(Reason::Interrupted) if signal::pending() => {
                Err(signal::interrupted(Restart::Never))
            }
            Ok(Reason::Interrupted) => Err(Errno::EINTR),
            Ok(_) => Ok(0),
            Err(why) => Err(*why),
        };
        if held.mask.is_some() {
            signal::restore_mask(thread);
        }
        if let Ok(reason) = reason {
            self.tell(&reason);
            if let Reason::Ask(asked) = reason {
                held.asked = Some(asked);
            }
        }
        self.tell_state(&held.cpu);
        result
    }

    fn reason(&self, held: &mut Held, mm: &Mm, given: &Run) -> Result<Reason> {
        let around = Around {
            memory: &self.machine.memory,
            mm,
        };
        let asks_for_open = given.request_interrupt_window != 0;
        // What the owner was asked for comes first, also if it wants no more.
        let mut outcome = stand_in::go_on(&mut held.cpu, around, &mut held.standing);
        if given.immediate_exit != 0 && outcome == Ok(Outcome::Guest) {
            return Ok(Reason::Interrupted);
        }
        loop {
            let exit = match outcome {
                Ok(Outcome::Guest) => {
                    if let Some(reason) = self.settle(held, asks_for_open) {
                        return Ok(reason);
                    }
                    let exit = held.cpu.run(
                        around.memory,
                        mm,
                        asks_for_open,
                        signal::pending,
                        |at, access| mm.with_faults(|space| space.handle_fault(at, access)),
                    )?;
                    if exit == Exit::Wanted {
                        if signal::pending() {
                            return Ok(Reason::Interrupted);
                        }
                        // Nobody waits for this CPU of the guest but threads of
                        // its owner, which would wait for the guest as well.
                        sched::before_user_mode();
                        continue;
                    }
                    exit
                }
                Ok(Outcome::Exit(exit)) => exit,
                Ok(Outcome::Ask(asked)) => {
                    let Some(answer) = self.ask_local(held, asked) else {
                        return Ok(Reason::Ask(asked));
                    };
                    let standing = &mut held.standing;
                    standing.as_mut().expect("it asks").answer(answer);
                    outcome = stand_in::go_on(&mut held.cpu, around, standing);
                    continue;
                }
                Ok(Outcome::Unknown(bytes)) => return Ok(Reason::Unknown(bytes)),
                Err(Errno::EINTR) => return Ok(Reason::Interrupted),
                Err(why) => return Err(why),
            };
            let Held { cpu, standing, .. } = held;
            outcome = match exit {
                Exit::Device { .. } => stand_in::begin(cpu, around, standing),
                Exit::Port(port) if port.is_string => stand_in::begin(cpu, around, standing),
                Exit::Port(port) => {
                    return Ok(Reason::Ask(Asked::Port {
                        number: port.number,
                        size: port.size,
                        store: (!port.is_load).then_some(port.value),
                    }))
                }
                Exit::Instruction(code) => stand_in::control(cpu, around, code),
                Exit::Halted if self.local.is_some() => {
                    held.activity = Activity::Halted;
                    Ok(Outcome::Guest)
                }
                Exit::Tables => return Ok(Reason::Unknown(Bytes::default())),
                exit => return Ok(Reason::Exit(exit)),
            };
        }
    }

    /// Does what others sent the CPU, and waits as long as it runs nothing.
    /// Returns why the call ends if it does instead.
    fn settle(&self, held: &mut Held, asks_for_open: bool) -> Option<Reason> {
        let local = self.local.as_ref()?;
        if let Some(vector) = held.ended.take() {
            return Some(Reason::Ended(vector));
        }
        loop {
            self.follow(held);
            let is_halted = held.activity == Activity::Halted;
            if is_halted && asks_for_open && held.cpu.takes_interrupt() {
                return Some(Reason::Exit(Exit::Open));
            }
            if is_halted && held.cpu.wakes() {
                held.activity = Activity::Runs;
            }
            if held.activity == Activity::Runs {
                return None;
            }
            let is_over = || {
                // The lock is free again for what comes after.
                let has_signals = local.lock().has_signals();
                has_signals || is_halted && held.cpu.wakes()
            };
            if local.wait(is_over).is_err() {
                return Some(Reason::Interrupted);
            }
        }
    }

    /// Does what others sent the CPU beside interrupts.
    fn follow(&self, held: &mut Held) {
        let Some(local) = &self.local else {
            return;
        };
        let signals = local.lock().apic.take_signals();
        let is_first = self.id == 0;
        let start = held.activity.follow(&signals, is_first);
        if start.is_reset {
            (held.standing, held.asked) = (None, None);
            local.change(|apic| apic.reset(is_first));
            held.cpu.reset();
        }
        if let Some(page) = start.at {
            held.cpu.start(page);
        }
        // One that waits for its start does not hear them.
        if matches!(held.activity, Activity::Runs | Activity::Halted) {
            (0..signals.nmis).for_each(|_| held.cpu.events_mut().nmi());
        }
    }

    /// The answer of the CPU's own controller to what the guest wants of a
    /// device, if it is that.
    fn ask_local(&self, held: &mut Held, asked: Asked) -> Option<u64> {
        let local = self.local.as_ref()?;
        let Asked::Memory { guest, size, store } = asked else {
            return None;
        };
        let offset = guest.checked_sub(held.cpu.local_base()?)?;
        if offset >= apic::SIZE {
            return None;
        }
        let Some(value) = store else {
            let high = if size > 4 { local.load(offset + 4) } else { 0 };
            return Some(u64::from(high) << 32 | u64::from(local.load(offset)));
        };
        // A CPU leaves open what it does with others.
        if size != 4 {
            return Some(0);
        }
        let effect = local.store(offset, value as u32);
        held.cpu.follow_local();
        let controllers = self.machine.controllers.get()?;
        match effect {
            Effect::Send(message) => {
                controllers.send(&message, Some(local));
            }
            Effect::Ended(vector) if controllers.wants_end(vector) => held.ended = Some(vector),
            _ => {}
        }
        Some(0)
    }

    /// Reads all registers of the controller, as `struct kvm_lapic_state` has
    /// them: each at a multiple of 16 bytes.
    fn read_local(&self, at: u64) -> Result<()> {
        let local = self.local.as_ref().ok_or(Errno::EINVAL)?;
        let mut page = [0u32; 4 * apic::REGISTERS];
        for (at, register) in local.registers().into_iter().enumerate() {
            page[4 * at] = register;
        }
        uaccess::write(at, &page)
    }

    fn set_local(&self, held: &mut Held, at: u64) -> Result<()> {
        let local = self.local.as_ref().ok_or(Errno::EINVAL)?;
        let page: [u32; 4 * apic::REGISTERS] = uaccess::read(at)?;
        let registers = core::array::from_fn(|at| page[4 * at]);
        local.change(|apic| apic.set_registers(&registers, time::since_boot()));
        held.cpu.follow_local();
        Ok(())
    }

    fn set_activity(&self, held: &mut Held, number: u32) -> Result<()> {
        let activity = Activity::of(number).map_err(refused)?;
        if self.local.is_none() && activity != Activity::Runs {
            return Err(Errno::EINVAL);
        }
        held.activity = activity;
        Ok(())
    }

    /// What the owner gave for what it was asked, or 0 if that is nothing.
    fn answer_of(&self, asked: Asked, given: &Run) -> u64 {
        match asked {
            Asked::Memory { store: None, .. } => {
                let mmio = Mmio::read_from(given.exit.as_bytes()).expect("it is smaller");
                u64::from_le_bytes(mmio.data)
            }
            Asked::Port {
                size, store: None, ..
            } => {
                let value: u32 = self.pages.read(PORT_PAGE, 0);
                (value & u32::MAX >> (32 - 8 * u32::from(size))).into()
            }
            _ => 0,
        }
    }

    /// Has the owner know why the guest stopped.
    fn tell(&self, reason: &Reason) {
        let number = match reason {
            Reason::Interrupted => KVM_EXIT_INTR,
            Reason::Exit(exit) => match exit {
                Exit::Open => KVM_EXIT_IRQ_WINDOW_OPEN,
                Exit::Halted => KVM_EXIT_HLT,
                Exit::Shutdown => KVM_EXIT_SHUTDOWN,
                _ => {
                    // What the CPU says of a guest that it does not take.
                    self.tell_more(&[u64::MAX, 0]);
                    KVM_EXIT_FAIL_ENTRY
                }
            },
            &Reason::Ask(Asked::Memory { guest, size, store }) => {
                self.tell_more(&Mmio {
                    phys_addr: guest,
                    data: store.unwrap_or(0).to_le_bytes(),
                    len: size.into(),
                    is_write: store.is_some().into(),
                    pad: [0; 3],
                });
                KVM_EXIT_MMIO
            }
            &Reason::Ask(Asked::Port {
                number,
                size,
                store,
            }) => {
                if let Some(value) = store {
                    self.pages.write(PORT_PAGE, 0, value);
                }
                self.tell_more(&Io {
                    direction: store.is_some().into(),
                    size,
                    port: number,
                    count: 1,
                    data_offset: (PORT_PAGE * PAGE_SIZE) as u64,
                });
                KVM_EXIT_IO
            }
            Reason::Unknown(bytes) => {
                let is_known = bytes.len != 0;
                self.tell_more(&EmulationFailure {
                    suberror: KVM_INTERNAL_ERROR_EMULATION,
                    // In words of eight bytes from here on.
                    ndata: if is_known { 3 } else { 0 },
                    flags: match is_known {
                        true => KVM_INTERNAL_ERROR_EMULATION_FLAG_INSTRUCTION_BYTES,
                        false => 0,
                    },
                    insn_size: bytes.len as u8,
                    insn_bytes: bytes.bytes,
                });
                KVM_EXIT_INTERNAL_ERROR
            }
            &Reason::Ended(vector) => {
                self.tell_more(&vector);
                KVM_EXIT_IOAPIC_EOI
            }
        };
        self.pages.write(0, offset_of!(Run, exit_reason), number);
    }

    fn tell_more<T: Pod>(&self, value: &T) {
        self.pages.write(0, offset_of!(Run, exit), *value);
    }

    fn tell_state(&self, cpu: &Cpu) {
        const FLAGS_INTERRUPTS: u64 = 1 << 9;
        let page = &self.pages;
        let takes = u8::from(cpu.takes_interrupt());
        page.write(0, offset_of!(Run, ready_for_interrupt_injection), takes);
        let is_open = u8::from(cpu.registers().flags & FLAGS_INTERRUPTS != 0);
        page.write(0, offset_of!(Run, if_flag), is_open);
        page.write(0, offset_of!(Run, cr8), cpu.cr8());
        page.write(0, offset_of!(Run, apic_base), cpu.apic_base());
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        if let Some(local) = &self.local {
            local.stop();
        }
    }
}

impl Held {
    /// An instruction that asked the owner for something is over with the next
    /// run. Whoever reads the registers before that and sets them again does
    /// not change that. With another place the owner means another instruction.
    fn set_registers(&mut self, registers: &Registers) {
        if registers.rip != self.cpu.registers().rip {
            (self.standing, self.asked) = (None, None);
            self.cpu.forget_port();
        } else if let Some(standing) = &mut self.standing {
            standing.set_registers(registers);
        }
        *self.cpu.registers_mut() = *registers;
    }

    /// Sets all of them or none.
    fn set_special(&mut self, sregs: &Sregs) -> Result<()> {
        let special = interface::special_of(sregs);
        if !self.cpu.takes_special(&special) {
            return Err(Errno::EINVAL);
        }
        self.cpu
            .set_msr(msr::APIC_BASE, sregs.apic_base)
            .map_err(refused)?;
        self.cpu.set_special(&special)?;
        if let Some(vector) = interface::interrupt_of(sregs) {
            let events = self.cpu.events_mut();
            let mut waiting = events.waiting();
            waiting.interrupt = Some(vector);
            events.set_waiting(&waiting);
        }
        Ok(())
    }

    fn set_events(&mut self, events: &VcpuEvents) -> Result<()> {
        let old = self.cpu.events().waiting();
        let (waiting, shadow) = interface::waiting_of(events, &old).map_err(refused)?;
        self.cpu.events_mut().set_waiting(&waiting);
        if let Some(is_there) = shadow {
            self.cpu.set_shadow(is_there);
        }
        Ok(())
    }

    /// Reads or sets the registers of the `struct kvm_msrs` at `at`, until one
    /// is refused. Returns how many that were.
    fn msrs(&mut self, at: u64, is_store: bool) -> Result<u64> {
        let count: u32 = uaccess::read(at)?;
        if count as usize >= MOST_MSRS {
            return Err(Errno::E2BIG);
        }
        let mut entries = asked::filled(MsrEntry::zeroed(), count as usize)?;
        uaccess::read_all(at + 8, &mut entries)?;
        let mut done = 0;
        for entry in &mut entries {
            let result = match is_store {
                true => self.cpu.set_msr(entry.index, entry.data),
                false => self.cpu.msr(entry.index).map(|value| entry.data = value),
            };
            if result.is_err() {
                break;
            }
            done += 1;
        }
        if !is_store {
            uaccess::write_all(at + 8, &entries[..done])?;
        }
        Ok(done as u64)
    }

    fn tell(&mut self, at: u64) -> Result<()> {
        let count: u32 = uaccess::read(at)?;
        if count as usize > ::kvm::cpuid::MOST {
            return Err(Errno::E2BIG);
        }
        let mut given = asked::filled(CpuidEntry2::zeroed(), count as usize)?;
        uaccess::read_all(at + 8, &mut given)?;
        let entries = given.iter().map(interface::entry_of);
        self.cpu.tell(asked::list(given.len(), entries)?)
    }

    fn told(&self, at: u64) -> Result<u64> {
        let told = self.cpu.told().entries();
        let entries = asked::list(told.len(), told.iter().map(interface::cpuid_of))?;
        device::write_cpuid(at, &entries)
    }

    fn write_image(&self, at: u64) -> Result<()> {
        let mut image = self.cpu.image()?;
        let room = IMAGE.checked_sub(image.len()).ok_or(Errno::EINVAL)?;
        asked::grow(&mut image, room)?;
        image.resize(IMAGE, 0);
        uaccess::copy_to_user(at, &image)
    }

    fn set_extended(&mut self, given: &Xcrs) -> Result<()> {
        let count = given.nr_xcrs as usize;
        if given.flags != 0 || count > given.xcrs.len() {
            return Err(Errno::EINVAL);
        }
        // There is one.
        match given.xcrs[..count].iter().find(|given| given.xcr == 0) {
            Some(given) => self.cpu.set_xcr0(given.value).map_err(refused),
            None => Ok(()),
        }
    }

    fn set_mask(&mut self, at: u64) -> Result<()> {
        self.mask = match at {
            0 => None,
            at if uaccess::read::<u32>(at)? as usize == size_of::<u64>() => {
                let mut mask = [0; size_of::<u64>()];
                uaccess::copy_from_user(at + 4, &mut mask)?;
                Some(u64::from_le_bytes(mask))
            }
            _ => return Err(Errno::EINVAL),
        };
        Ok(())
    }
}

impl FileOps for Runner {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        dev::mem::ALWAYS_READY
    }

    fn name(&self) -> Vec<u8> {
        format!("anon_inode:kvm-vcpu:{}", self.id).into_bytes()
    }

    fn ioctl(&self, _: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        let mm = self.machine.owner()?;
        let held = &mut *self.held.lock();
        match cmd {
            KVM_RUN if arg == 0 => return self.run(held, &mm),
            KVM_GET_REGS => uaccess::write(arg, &interface::regs_of(held.cpu.registers()))?,
            KVM_SET_REGS => {
                held.set_registers(&interface::registers_of(&uaccess::read(arg)?));
            }
            KVM_GET_SREGS => {
                let (special, base) = (held.cpu.special(), held.cpu.apic_base());
                let interrupt = held.cpu.events().waiting().interrupt;
                uaccess::write(arg, &interface::sregs_of(&special, base, interrupt))?;
            }
            KVM_SET_SREGS => held.set_special(&uaccess::read(arg)?)?,
            KVM_INTERRUPT => {
                let vector: u32 = uaccess::read(arg)?;
                let vector = u8::try_from(vector).map_err(|_| Errno::EINVAL)?;
                held.cpu.events_mut().interrupt(vector)?;
            }
            KVM_NMI => held.cpu.events_mut().nmi(),
            KVM_GET_MSRS => return held.msrs(arg, false),
            KVM_SET_MSRS => return held.msrs(arg, true),
            KVM_SET_SIGNAL_MASK => held.set_mask(arg)?,
            KVM_SET_CPUID2 => held.tell(arg)?,
            KVM_GET_CPUID2 => return held.told(arg),
            KVM_GET_MP_STATE => {
                self.follow(held);
                uaccess::write(arg, &held.activity.number())?;
            }
            KVM_SET_MP_STATE => self.set_activity(held, uaccess::read(arg)?)?,
            KVM_GET_LAPIC => self.read_local(arg)?,
            KVM_SET_LAPIC => self.set_local(held, arg)?,
            KVM_X86_SETUP_MCE => {
                let banks = uaccess::read(arg)?;
                held.cpu.set_up_banks(banks).map_err(refused)?;
            }
            KVM_GET_VCPU_EVENTS => {
                self.follow(held);
                let waiting = held.cpu.events().waiting();
                let events = interface::events_of(&waiting, held.cpu.has_shadow());
                uaccess::write(arg, &events)?;
            }
            KVM_SET_VCPU_EVENTS => held.set_events(&uaccess::read(arg)?)?,
            KVM_GET_DEBUGREGS => {
                let registers = held.cpu.debug_registers();
                let given = Debugregs {
                    db: registers.addresses,
                    dr6: registers.dr6,
                    dr7: registers.dr7,
                    ..Debugregs::zeroed()
                };
                uaccess::write(arg, &given)?;
            }
            KVM_SET_DEBUGREGS => {
                let given: Debugregs = uaccess::read(arg)?;
                if given.flags != 0 {
                    return Err(Errno::EINVAL);
                }
                let registers = DebugRegisters {
                    addresses: given.db,
                    dr6: given.dr6,
                    dr7: given.dr7,
                };
                held.cpu.set_debug_registers(&registers).map_err(refused)?;
            }
            KVM_GET_TSC_KHZ => return Ok(svm::tsc_khz()),
            KVM_SET_TSC_KHZ => {
                let own = svm::tsc_khz();
                if arg != 0 && arg.abs_diff(own) > own / TSC_TOLERANCE {
                    return Err(Errno::EINVAL);
                }
            }
            KVM_GET_XSAVE => held.write_image(arg)?,
            KVM_SET_XSAVE => held.cpu.set_image(&uaccess::read_vec(arg, IMAGE)?)?,
            KVM_GET_XCRS => {
                let mut given = Xcrs::zeroed();
                given.nr_xcrs = 1;
                given.xcrs[0].value = held.cpu.xcr0();
                uaccess::write(arg, &given)?;
            }
            KVM_SET_XCRS => held.set_extended(&uaccess::read(arg)?)?,
            _ => return Err(Errno::EINVAL),
        }
        Ok(0)
    }
}
