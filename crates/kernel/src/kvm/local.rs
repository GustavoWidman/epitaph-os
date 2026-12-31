//! The interrupt controller of one CPU of a guest, and how the thread that has
//! the CPU hears of what comes there: it may wait, or be in the guest.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use ::kvm::apic::{Apic, Due, Effect, Message, Signals, REGISTERS};
use abi::Errno;
use vfs::PollEvents;

use crate::{
    arch::x86_64::svm,
    percpu,
    poll::Head,
    process::signal::Restart,
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
    },
    smp,
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time::{self, Instant},
};

pub struct Local {
    state: IrqSpinLock<State>,
    /// Told when something comes that the CPU may wait for.
    head: Arc<Head>,
    /// The CPU of this machine that is in the guest or about to go there, from
    /// 1, or 0. Whoever says so looks at the state after that. Whoever changes
    /// the state looks here after that. So one of them sees the other.
    place: AtomicUsize,
}

pub struct State {
    pub apic: Apic,
    timer: Option<TimerKey>,
    /// What the guest's TSC is ahead of this machine's.
    tsc_offset: u64,
}

impl Local {
    pub fn new(id: u8, is_first: bool) -> Arc<Local> {
        Arc::new(Local {
            state: IrqSpinLock::new(State {
                apic: Apic::new(id, is_first),
                timer: None,
                tsc_offset: 0,
            }),
            head: Arc::new(Head::new()),
            place: AtomicUsize::new(0),
        })
    }

    pub fn lock(&self) -> IrqSpinLockGuard<'_, State> {
        self.state.lock()
    }

    /// Brings `message` to the CPU. Returns whether that is new to it.
    pub fn give(&self, message: &Message) -> bool {
        let is_new = self.lock().apic.accept(message);
        if is_new {
            self.wake();
        }
        is_new
    }

    fn wake(&self) {
        // Somebody may be telling others of an eventfd that this comes from.
        self.head.echo(PollEvents::IN);
        let place = self.place.load(Ordering::SeqCst).checked_sub(1);
        if let Some(cpu) = place.and_then(percpu::get) {
            smp::kick_now(cpu);
        }
    }

    /// The calling CPU is about to go to the guest, with interrupts masked.
    pub fn arrive(&self) {
        let place = percpu::this().id + 1;
        self.place.store(place, Ordering::SeqCst);
    }

    pub fn leave(&self) {
        self.place.store(0, Ordering::SeqCst);
    }

    /// Waits until `is_over`, which something that comes makes true, or until a
    /// signal comes for the thread.
    pub fn wait(&self, is_over: impl Fn() -> bool) -> Result<(), Errno> {
        let is_over = || is_over().then_some(());
        self.head
            .wait(PollEvents::IN, None, Restart::Never, is_over)
            .map(|_| ())
    }

    pub fn load(&self, offset: u64) -> u32 {
        self.lock().apic.load(offset, time::since_boot())
    }

    /// The CPU that has this stores `value`.
    pub fn store(self: &Arc<Self>, offset: u64, value: u32) -> Effect {
        let mut state = self.lock();
        let effect = state.apic.store(offset, value, time::since_boot());
        if effect == Effect::Timer {
            state.set_timer(self);
        }
        effect
    }

    /// Changes something that the time of the timer depends on. The CPU that has
    /// this sees what comes of it before it goes to the guest.
    pub fn change(self: &Arc<Self>, change: impl FnOnce(&mut Apic)) {
        let mut state = self.lock();
        change(&mut state.apic);
        state.set_timer(self);
    }

    /// The CPU has it or not from here on, by one of its registers, and by
    /// another its TSC is `tsc_offset` ahead of this machine's.
    pub fn follow(self: &Arc<Self>, is_there: bool, tsc_offset: u64) {
        let mut state = self.lock();
        state.apic.turn(is_there);
        state.tsc_offset = tsc_offset;
        state.set_timer(self);
    }

    pub fn registers(&self) -> [u32; REGISTERS] {
        self.lock().apic.registers(time::since_boot())
    }

    /// The CPU is gone.
    pub fn stop(&self) {
        let mut state = self.lock();
        let id = state.apic.id();
        state.apic = Apic::new(id, false);
        state.apic.turn(false);
        if let Some(timer) = state.timer.take() {
            timer::cancel(timer);
        }
    }
}

impl State {
    pub fn has_signals(&self) -> bool {
        self.apic.signals() != Signals::default()
    }

    /// Has the timer come when it is due. Returns whether it was already, and
    /// has brought its interrupt.
    fn set_timer(&mut self, local: &Arc<Local>) -> bool {
        if let Some(timer) = self.timer.take() {
            timer::cancel(timer);
        }
        let now = time::since_boot();
        let tsc = svm::tsc().wrapping_add(self.tsc_offset);
        let was_due = self.apic.expire(now, tsc);
        let end = match self.apic.due() {
            Some(Due::At(end)) => end,
            Some(Due::Tsc(deadline)) => {
                let left = u128::from(deadline - tsc) * 1_000_000 / u128::from(svm::tsc_khz());
                now.saturating_add(u64::try_from(left).unwrap_or(u64::MAX))
            }
            None => return was_due,
        };
        let timer = sched::timer::arm(Instant::from_nanos(end), local.clone());
        self.timer = Some(timer);
        was_due
    }
}

impl Expiry for Local {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let is_due = {
            let mut state = self.lock();
            // Somebody set another meanwhile.
            if state.timer != Some(key) {
                return;
            }
            state.timer = None;
            state.set_timer(&self)
        };
        if is_due {
            self.wake();
        }
    }
}
