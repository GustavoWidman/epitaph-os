//! Interrupts of devices, which raise them by writing a message or by a line
//! of their own, and the stack every interrupt is served on.
//!
//! The architecture turns each message into an interrupt number of its own,
//! a local APIC vector or a GIC LPI, and names it by a slot in one table of
//! handlers. A slot's handler is set once, before the device learns the
//! message, and is read without a lock when the interrupt arrives. Devices
//! that share a line each have a handler in the slot of the line.

pub mod count;
pub mod time;

use alloc::{boxed::Box, vec::Vec};
use core::{
    fmt, iter, ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

use spin::Once;

use crate::{
    arch::{Arch, Context, Cpu, CurrentArch, Platform},
    log, percpu,
    profile::{self, Interrupt, Interrupted},
    smp,
};

pub type Handler = Box<dyn Fn() + Send + Sync>;
/// One for a line, which quiets its device if the interrupt is of that and
/// returns whether it was.
pub type LineHandler = Box<dyn Fn() -> bool + Send + Sync>;

/// How many interrupts the kernel hands out by slot.
pub const SLOTS: usize = 256;

static HANDLERS: [Once<Served>; SLOTS] = [const { Once::new() }; SLOTS];

enum Served {
    Message(Handler),
    Line(Line),
}

struct Line {
    first: Sharer,
    claims: Claims,
}

/// One of the devices on a line.
struct Sharer {
    device: &'static str,
    handler: LineHandler,
    next: Once<Box<Sharer>>,
}

impl Line {
    fn sharers(&self) -> impl Iterator<Item = &Sharer> {
        iter::successors(Some(&self.first), |it| it.next.get().map(Box::as_ref))
    }
}

/// The devices on it. The interrupt that turns a line off names them, which
/// takes no memory.
impl fmt::Display for Line {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.first.device)?;
        for sharer in self.sharers().skip(1) {
            write!(out, ", {}", sharer.device)?;
        }
        Ok(())
    }
}

/// Counts the interrupts of a line that are of no device with a handler. A
/// level that stays up for another device would keep a CPU for ever.
struct Claims {
    all: AtomicU32,
    missing: AtomicU32,
}

impl Claims {
    /// The line is hopeless when of so many interrupts all but a few are of
    /// nobody. A device that spoke before its handler looked is no such case.
    const WINDOW: u32 = 10_000;
    const CLAIMED: u32 = 100;

    const fn new() -> Self {
        Self {
            all: AtomicU32::new(0),
            missing: AtomicU32::new(0),
        }
    }

    /// Counts an interrupt. Returns whether the line is hopeless.
    fn count(&self, is_claimed: bool) -> bool {
        // One CPU serves a line.
        let all = self.all.load(Relaxed) + 1;
        let missing = self.missing.load(Relaxed) + u32::from(!is_claimed);
        let is_over = all == Self::WINDOW;
        self.all.store(if is_over { 0 } else { all }, Relaxed);
        self.missing
            .store(if is_over { 0 } else { missing }, Relaxed);
        is_over && missing > Self::WINDOW - Self::CLAIMED
    }
}

/// What a device writes to raise one interrupt: `data` to `address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Msi {
    pub address: u64,
    pub data: u32,
}

/// Message-signalled interrupts for the PCI function `requester_id`, one
/// per entry of `targets`: each is delivered to the CPU it names, by its
/// kernel number, and runs its handler there.
pub fn allocate_msi(
    requester_id: u32,
    targets: Vec<(usize, Handler)>,
) -> Result<Vec<Msi>, &'static str> {
    let cpus: Vec<usize> = targets.iter().map(|&(cpu, _)| cpu).collect();
    let vectors = CurrentArch::allocate_msi(requester_id, &cpus)?;
    for (&(_, slot), (_, handler)) in vectors.iter().zip(targets) {
        HANDLERS[slot].call_once(|| Served::Message(handler));
    }
    Ok(vectors.into_iter().map(|(msi, _)| msi).collect())
}

/// Has `handler` run for the interrupt `slot`, which is a line of `device`,
/// after the handlers of those that share the line. Returns whether it is the
/// first.
pub fn serve(slot: usize, device: &'static str, handler: LineHandler) -> bool {
    let mut new = Some(Sharer {
        device,
        handler,
        next: Once::new(),
    });
    let served = HANDLERS[slot].call_once(|| {
        Served::Line(Line {
            first: new.take().expect("made once"),
            claims: Claims::new(),
        })
    });
    let Served::Line(line) = served else {
        panic!("interrupt {slot} is a message and a line");
    };
    if new.is_none() {
        return true;
    }
    let mut last = &line.first;
    while new.is_some() {
        last = last
            .next
            .call_once(|| Box::new(new.take().expect("made once")));
    }
    false
}

/// Runs the handlers of `slot`, from the architecture's interrupt entry.
/// Returns whether that is to turn the interrupt off: it is a line that keeps
/// coming, and no device with a handler has anything to say.
#[must_use]
pub fn dispatch(slot: usize) -> bool {
    let Some(served) = HANDLERS.get(slot).and_then(Once::get) else {
        return false;
    };
    count::of_device(slot);
    let line = match served {
        Served::Message(handler) => {
            handler();
            return false;
        }
        Served::Line(line) => line,
    };
    let mut is_claimed = false;
    for sharer in line.sharers() {
        is_claimed |= (sharer.handler)();
    }
    let is_hopeless = line.claims.count(is_claimed);
    if is_hopeless {
        log!(
            Error,
            "Epitaph interrupt {slot} is off, as none of {line} raises it"
        );
    }
    is_hopeless
}

/// Runs `handle`, which serves one interrupt that found the CPU where `from`
/// says, on the CPU's interrupt stack.
/// A received packet goes all the way to its socket there and what answers
/// it is sent, as are the segments of a TCP timer, which is more than a
/// task deep in a system call has room for on its own stack. When each
/// interrupt came goes to the random number generator.
pub(crate) fn on_interrupt_stack<F: FnMut()>(from: &Interrupted, mut handle: F) {
    let interrupt = profile::ON.then(|| Interrupt::enter(from));
    let cpu = percpu::this();
    cpu.found.note(from);
    let now = CurrentArch::timing();
    cpu.served.enter(now, cpu.is_idle());
    let mut serve = || {
        cpu.timing.stir(now);
        handle();
    };
    // SAFETY: an interrupt masks the others and none is served yet, so the
    // stack is free.
    unsafe { switch_stack(&mut serve) };
    cpu.served.leave();
    smp::send_waiting_kicks();
    if let Some(interrupt) = interrupt {
        interrupt.leave();
    }
}

/// Where the interrupt that a CPU serves found it: at an instruction of the
/// kernel, or 0 for a program. Of use to nobody but what the interrupt runs.
pub(crate) struct Found(AtomicU64);

impl Found {
    pub const fn new() -> Found {
        Found(AtomicU64::new(0))
    }

    #[inline]
    fn note(&self, from: &Interrupted) {
        let pc = match *from {
            Interrupted::User => 0,
            Interrupted::Kernel { pc, .. } => pc,
        };
        self.0.store(pc, Relaxed);
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

/// Whether what [`with_room`] runs finds `bytes` of the stack free.
pub(crate) fn has_room(bytes: usize) -> bool {
    let here = 0u8;
    let here = ptr::from_ref(&here).addr();
    let stack = &percpu::this().interrupt_stack;
    !stack.holds(here) || stack.holds(here - bytes)
}

/// Whether the caller is serving an interrupt or using its stack for
/// local packet delivery. Neither may wait for the interrupted task.
pub(crate) fn on_stack() -> bool {
    let here = 0u8;
    percpu::this()
        .interrupt_stack
        .holds(ptr::from_ref(&here).addr())
}

/// Runs `work` on the CPU's interrupt stack too, with interrupts masked
/// meanwhile: it needs more room than a task may have left on its own, and
/// is as short as what an interrupt does.
pub(crate) fn with_room(work: impl FnOnce()) {
    let mut work = Some(work);
    let mut work = || {
        if let Some(work) = work.take() {
            work();
        }
    };
    let enabled = CurrentArch::cpu().disable_interrupts();
    if on_stack() {
        work();
    } else {
        // SAFETY: interrupts are masked and none is being served, so the
        // stack is free.
        unsafe { switch_stack(&mut work) };
    }
    CurrentArch::cpu().restore_interrupts(enabled);
}

/// Calls `handle` on the calling CPU's interrupt stack.
///
/// # Safety
///
/// Interrupts are masked and nothing uses the stack. `handle` switches no
/// task: it sets `need_resched` at most.
unsafe fn switch_stack<F: FnMut()>(handle: &mut F) {
    extern "C" fn enter<F: FnMut()>(handle: usize) {
        // SAFETY: `switch_stack` holds it until this returns.
        let handle = unsafe { &mut *(handle as *mut F) };
        handle();
    }
    let handle = ptr::from_mut(handle).addr();
    let top = percpu::this().interrupt_stack.top();
    // SAFETY: the caller's.
    unsafe {
        // The last word leads to the interrupted stack, for whoever reads
        // the CPU's calls from outside. The stack stays 16-byte aligned.
        ptr::with_exposed_provenance_mut::<usize>(top - 8).write_volatile(handle);
        CurrentArch::call_on_stack(top - 16, enter::<F>, handle);
    }
}

#[cfg(feature = "ktest")]
pub(crate) mod test {
    use super::Claims;
    use crate::test::{check, Test, TestResult};

    pub(crate) const TESTS: &[Test] = &[("unclaimed_line", unclaimed_line)];

    /// A line goes off for interrupts of nobody, and not for a few of those
    /// among others or once in a while.
    fn unclaimed_line() -> TestResult {
        let nobody = Claims::new();
        let first = (1..=Claims::WINDOW).find(|_| nobody.count(false));
        check(first == Some(Claims::WINDOW), "a storm goes on")?;
        let shared = Claims::new();
        let mut each = 0..2 * Claims::WINDOW;
        check(
            !each.any(|number| shared.count(number % 50 == 0)),
            "a line in use went off",
        )
    }
}
