//! Setting up a new device takes seconds if it does not answer. Each has a
//! thread for that, so neither the keyboards nor the other devices wait. The
//! USB thread starts it, one at most for a port, and takes what comes of it.
use super::{
    delay,
    topology::{Attached, Port},
    tree, Device, Error, Host, Peripheral,
};
use crate::{
    log, sched,
    sync::{IrqSpinLock, Mutex},
    time,
};
use ::usb::port;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    mem,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

const ATTEMPTS: usize = 4;
/// The contacts of a plug bounce for up to this long.
pub(super) const DEBOUNCE_MS: u64 = 100;
/// How long a device that gets a number waits for those found before it, which
/// have the lower ones.
const ORDER_LIMIT: Duration = Duration::from_secs(1);

/// The devices in their first try, by the order they were found in, each with
/// the address of its controller.
static FIRST_TRIES: IrqSpinLock<Vec<(u64, usize)>> = IrqSpinLock::new(Vec::new());
static FIRST_TRY_OVER: sched::WaitQueue = sched::WaitQueue::new();

/// Says that a device is in its first try until it is dropped.
struct FirstTry(u64);

impl FirstTry {
    /// `None` without memory.
    fn new(host: &Arc<Host>) -> Option<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        // The list does not grow under its lock, but moves to a larger one.
        let mut larger = Vec::new();
        loop {
            let needed = {
                let mut tries = FIRST_TRIES.lock();
                let needed = tries.len() + 1;
                if tries.capacity() < needed && larger.capacity() >= needed {
                    larger.append(&mut tries);
                    mem::swap(&mut *tries, &mut larger);
                }
                if tries.capacity() >= needed {
                    tries.push((number, Arc::as_ptr(host).addr()));
                    return Some(Self(number));
                }
                needed
            };
            larger.try_reserve_exact(2 * needed).ok()?;
        }
    }

    /// Waits until the devices that were found before are set up or have
    /// failed once, or `is_over`.
    fn wait_for_earlier(&self, is_over: impl Fn() -> bool) {
        FIRST_TRY_OVER.wait_until_deadline(Some(time::now() + ORDER_LIMIT), || {
            let has_earlier = FIRST_TRIES
                .lock()
                .iter()
                .any(|&(number, _)| number < self.0);
            (!has_earlier || is_over()).then_some(())
        });
    }
}

impl Drop for FirstTry {
    fn drop(&mut self) {
        FIRST_TRIES.lock().retain(|&(number, _)| number != self.0);
        FIRST_TRY_OVER.wake_all();
    }
}

/// What became of a device.
pub(super) enum Outcome {
    Ready(Box<Attached>),
    /// Its port is left alone until something is plugged in again.
    Failed,
    Gone,
}

/// A port with a new device, for the thread that sets it up.
pub(super) struct Site {
    pub(super) host: Arc<Host>,
    /// The controller, and the root hub that the port is behind.
    pub(super) on: Arc<Device>,
    pub(super) root: Arc<tree::Root>,
    /// The hub that the port is on, unless that is the root's.
    pub(super) hub: Option<Arc<Device>>,
    /// The address that programs know the device by.
    pub(super) number: u8,
    pub(super) port: Port,
    pub(super) port_number: u8,
    pub(super) status: u32,
    first_try: Option<FirstTry>,
    progress: Arc<Progress>,
}

/// What the two threads know of each other.
struct Progress {
    /// The device is gone, or the controller is.
    is_over: AtomicBool,
    /// The status of the port is the setup's doing.
    has_port: AtomicBool,
    device: Mutex<Option<Arc<Peripheral>>>,
    outcome: Mutex<Option<Outcome>>,
}

/// A device that is being set up, for the USB thread.
pub(super) struct Arrival {
    /// The slot of the hub, and the port of that.
    pub(super) place: (u8, u8),
    pub(super) bus: u32,
    pub(super) number: u8,
    /// Something happened at the port that has to wait.
    pub(super) has_missed: bool,
    progress: Arc<Progress>,
}

impl Arrival {
    /// Starts to set up the device at `site`, with `is_bouncing` once its plug
    /// rests. `None` without memory for its thread.
    pub(super) fn start(mut site: Site, is_bouncing: bool) -> Option<Self> {
        site.first_try = Some(FirstTry::new(&site.host)?);
        let arrival = Self {
            place: (site.port.slot(), site.port_number),
            bus: site.root.bus,
            number: site.number,
            has_missed: false,
            progress: site.progress.clone(),
        };
        site.progress.has_port.store(is_bouncing, Ordering::Release);
        #[cfg(feature = "ktest")]
        if super::host::simulated::NO_THREADS.load(Ordering::Relaxed) {
            return None;
        }
        let _thread = sched::spawn_large("usb-setup", move || site.run(is_bouncing)).ok()?;
        #[cfg(feature = "ktest")]
        beginning::watch(_thread);
        Some(arrival)
    }

    pub(super) fn has_port(&self) -> bool {
        self.progress.has_port.load(Ordering::Acquire)
    }

    pub(super) fn is_over(&self) -> bool {
        self.progress.is_over.load(Ordering::Acquire)
    }

    /// Has it end soon, as the device is gone. The controller may still be at
    /// a command for it, which its thread waits for.
    pub(super) fn end(&mut self) {
        self.has_missed = true;
        if self.progress.is_over.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(device) = &*self.progress.device.lock() {
            device.give_up();
        }
        FIRST_TRY_OVER.wake_all();
    }

    /// What became of the device, once its thread is done.
    pub(super) fn outcome(&self) -> Option<Outcome> {
        let outcome = self.progress.outcome.lock().take()?;
        Some(match outcome {
            Outcome::Failed if self.is_over() => Outcome::Gone,
            outcome => outcome,
        })
    }
}

impl Site {
    pub(super) fn new(
        host: &Arc<Host>,
        on: &Arc<Device>,
        root: Arc<tree::Root>,
        hub: Option<Arc<Device>>,
        number: u8,
        (port, port_number, status): (Port, u8, u32),
    ) -> Self {
        Self {
            host: host.clone(),
            on: on.clone(),
            root,
            hub,
            number,
            port,
            port_number,
            status,
            first_try: None,
            progress: Arc::new(Progress {
                is_over: AtomicBool::new(false),
                has_port: AtomicBool::new(false),
                device: Mutex::new(None),
                outcome: Mutex::new(None),
            }),
        }
    }

    fn run(mut self, is_bouncing: bool) {
        let outcome = self.set_up(is_bouncing);
        self.first_try = None;
        *self.progress.outcome.lock() = Some(outcome);
        super::changed();
    }

    pub(super) fn is_over(&self) -> bool {
        self.progress.is_over.load(Ordering::Acquire) || self.host.dead()
    }

    /// Has the setup end the transfers of `device` if that goes away.
    pub(super) fn watch(&self, device: &Arc<Peripheral>) {
        *self.progress.device.lock() = Some(device.clone());
        if self.is_over() {
            device.give_up();
        }
    }

    /// Gives the slot of a device that did not work back.
    pub(super) fn drop_device(&self, device: &Peripheral) {
        // The slot may be another device's a moment later.
        *self.progress.device.lock() = None;
        device.disconnect();
    }

    /// Lets the USB thread see to the port again.
    fn give_port_back(&self) {
        self.progress.has_port.store(false, Ordering::Release);
        super::changed();
    }

    /// Waits for the devices found before. One that failed itself has lost
    /// its place.
    pub(super) fn wait_in_order(&self) {
        if let Some(own) = &self.first_try {
            own.wait_for_earlier(|| self.is_over());
        }
    }

    /// Waits until no device of the controller is in its first try. The
    /// controller has one command after the other, and one for a device that
    /// does not answer takes seconds.
    fn let_others_go_first(&mut self) {
        self.first_try = None;
        let host = Arc::as_ptr(&self.host).addr();
        FIRST_TRY_OVER.wait_until(|| {
            let has_others = FIRST_TRIES.lock().iter().any(|&(_, other)| other == host);
            (!has_others || self.is_over()).then_some(())
        });
    }

    fn set_up(&mut self, is_bouncing: bool) -> Outcome {
        let host = self.host.clone();
        let number = self.port_number;
        let super_speed = self.port.is_super_speed();
        let mut status = self.status;
        if is_bouncing {
            delay(DEBOUNCE_MS);
            status = host.port(number);
            self.port.clear_changes(&host, number, status);
            self.give_port_back();
            let is_there = status & port::CONNECTED != 0;
            if !is_there && !(super_speed && port::needs_warm_reset(status)) {
                return Outcome::Gone;
            }
        }
        let mut error = Error::Invalid("port reset failed");
        for attempt in 0..ATTEMPTS {
            if attempt != 0 {
                self.let_others_go_first();
            }
            // From its reset to its new address a device answers to address 0,
            // as any other does.
            let address = host.default_address.lock();
            if self.is_over() {
                return Outcome::Gone;
            }
            let warm =
                super_speed && (port::needs_warm_reset(status) || status & port::CONNECTED == 0);
            // A SuperSpeed root port trains automatically on first contact.
            let is_trained = super_speed && port::ready(status) && self.port.slot() == 0;
            if attempt != 0 || warm || !is_trained {
                self.progress.has_port.store(true, Ordering::Release);
                status = match self.port.reset(&host, number, warm) {
                    Ok(value) => value,
                    Err(why) => {
                        error = why;
                        continue;
                    }
                };
                if !port::ready(status) || super_speed && port::needs_warm_reset(status) {
                    if !super_speed && status & port::CONNECTED == 0 {
                        return Outcome::Gone;
                    }
                    // Its link may be down until the next reset.
                    continue;
                }
                self.give_port_back();
            }
            // A device can enable its pull-up before its control pipe works.
            delay(20);
            match self.enumerate(self.port.location(number, status), address) {
                Ok(outcome) => return outcome,
                Err(why) => error = why,
            }
        }
        if self.is_over() {
            return Outcome::Gone;
        }
        // The USB thread waits for a fresh connection before it spends
        // another four attempts on this port.
        let slot = self.port.slot();
        log!(Warning, "Epitaph USB slot {slot} port {number}: {error}");
        Outcome::Failed
    }
}

#[cfg(feature = "ktest")]
pub(super) mod tests {
    use super::*;
    use crate::test::{check, TestResult};
    use core::sync::atomic::AtomicUsize;

    /// A device waits for those found before it until the last is done.
    pub(in super::super) fn order(host: &Arc<Host>) -> TestResult {
        let another = || FirstTry::new(host).ok_or("no memory");
        let earlier = [another()?, another()?];
        let own = another()?;
        let _later = another()?;
        let done = Arc::new(AtomicUsize::new(0));
        let count = done.clone();
        let start = time::now();
        sched::spawn("earlier", move || {
            for one in earlier {
                delay(40);
                count.fetch_add(1, Ordering::Relaxed);
                drop(one);
            }
        })
        .map_err(|_| "no thread")?;
        own.wait_for_earlier(|| false);
        let took = time::now().saturating_duration_since(start);
        check(done.load(Ordering::Relaxed) == 2, "it went before another")?;
        check(took < ORDER_LIMIT, "it waited for one that was done")
    }
}

/// The setups of the devices that the machine starts with, for tests that count
/// what is free.
#[cfg(feature = "ktest")]
pub(crate) mod beginning {
    use super::{mem, sched, Arc, AtomicBool, Mutex, Ordering, Vec};

    static IS_OVER: AtomicBool = AtomicBool::new(false);
    static OVER: sched::WaitQueue = sched::WaitQueue::new();
    static THREADS: Mutex<Vec<Arc<sched::Task>>> = Mutex::new(Vec::new());

    /// Has [`wait`] wait for `thread` too, unless the beginning is over.
    pub(super) fn watch(thread: Arc<sched::Task>) {
        let mut threads = THREADS.lock();
        if !IS_OVER.load(Ordering::Acquire) {
            threads.push(thread);
        }
    }

    /// Each device has been set up, or has failed.
    pub(in super::super) fn end() {
        if !IS_OVER.swap(true, Ordering::AcqRel) {
            OVER.wake_all();
        }
    }

    /// Waits until the devices are set up and the threads that did it have given
    /// their stacks back.
    pub(crate) fn wait() {
        OVER.wait_until(|| IS_OVER.load(Ordering::Acquire).then_some(()));
        for thread in mem::take(&mut *THREADS.lock()) {
            while Arc::strong_count(&thread) > 1 {
                sched::yield_now();
            }
        }
    }
}
