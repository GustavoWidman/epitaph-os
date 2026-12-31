//! Brings the devices to rest before the machine goes off, restarts or starts
//! another kernel. A device that no longer answers must not keep the machine
//! from that, so there is a limit for each of two steps: the disks empty their
//! caches, then the drivers stop their hardware.
//!
//! A disk that is silent in the first step is not shut down in the second, and
//! no device that a disk is on is reset then. A hypervisor may finish what a
//! disk has to do before it completes a reset, and QEMU waits for the disks of
//! the whole machine before it resets one of them.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::time::Duration;

use super::{
    probe::{function_of, DRIVERS},
    Device, What,
};
use crate::{
    block::{self, BlockDevice, Flushed, Shutdown},
    cmdline,
    kexec::steps,
    log,
    log::{say, Level},
    pci::Function,
    percpu,
    sched::{self, WaitQueue},
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// How long the disks have to empty their caches, unless the command line says
/// otherwise.
const FLUSH_LIMIT: Duration = Duration::from_secs(30);
/// How long the drivers have to stop their hardware, unless a disk needs more:
/// up to 61 seconds for an NVMe controller that says so, and at a power off 5
/// for each SATA disk of a controller, which has 32 ports at most. All of them
/// have it together, so with the flushes a restart takes 91 seconds at the
/// longest and a power off 190. For another kernel each has it alone: a reset
/// would end all programs, so devices that do stop may take longer together,
/// and the first that does not ends it.
const STOP_LIMIT: Duration = Duration::from_secs(5);
/// A step that takes longer is in the log, with what its disks had to do.
const LONG: Duration = Duration::from_millis(100);
/// One that takes longer is named where the log says what the time went to.
const SHORT: Duration = Duration::from_millis(10);

type Outcome = Result<(), &'static str>;

/// Empties the disks' caches and brings every device to rest for good. Fails
/// if one may still reach memory.
///
/// For another kernel the devices stop one by one, the last one found first,
/// and none after one that fails, as the machine is reset then. Every PCI
/// function is kept from memory, also one that has no driver or was left on by
/// the firmware. A bridge comes after those behind it, and may stay as it is:
/// it only passes on what they send. A disk that does not answer may still
/// write to memory, so then the devices stop as for a restart.
pub fn shut_down(how: Shutdown) -> Outcome {
    let Flushed { answered, silent } = block::flush_all(flush_limit());
    steps::end("disks flushed");
    let devices = super::all();
    if how == Shutdown::NextKernel && silent.is_empty() {
        let steps = disk_steps(&answered, how).chain(device_steps(&devices, false, how));
        let stopped = in_turn(steps).and(keep_from_memory(&devices));
        steps::end("functions off");
        return stopped;
    }
    let how = match how {
        Shutdown::NextKernel => Shutdown::Restart,
        how => how,
    };
    let deadline = time::now() + stop_limit(&answered, how);
    let steps = disk_steps(&answered, how).chain(device_steps(&devices, !silent.is_empty(), how));
    let stopped = at_once(steps, deadline);
    match silent.is_empty() {
        true => stopped,
        false => Err("a disk does not answer"),
    }
}

/// [`FLUSH_LIMIT`], or the seconds of `epitaph.disk-patience=`, by which PID 1
/// gives up a disk that no longer answers as well.
fn flush_limit() -> Duration {
    let limit = cmdline::seconds("epitaph.disk-patience");
    limit.filter(|it| !it.is_zero()).unwrap_or(FLUSH_LIMIT)
}

/// [`STOP_LIMIT`], or the longest that one of `disks` asks for.
fn stop_limit(disks: &[Arc<BlockDevice>], how: Shutdown) -> Duration {
    let limits = disks.iter().filter_map(|disk| disk.hardware());
    limits.fold(STOP_LIMIT, |most, driver| {
        most.max(driver.shutdown_limit(how))
    })
}

/// A part of the way to rest. Whose it is and which disks are on that is for
/// the log.
pub(crate) struct Step {
    pub(crate) who: String,
    pub(crate) disks: Vec<Arc<BlockDevice>>,
    /// How long it has if it is taken [alone](in_turn).
    pub(crate) limit: Duration,
    pub(crate) work: Box<dyn FnOnce() -> Outcome + Send>,
}

/// Shuts `disks` down.
pub(crate) fn disk_steps(
    disks: &[Arc<BlockDevice>],
    how: Shutdown,
) -> impl Iterator<Item = Step> + '_ {
    disks.iter().filter_map(move |disk| {
        let driver = disk.hardware()?.clone();
        let work = move || {
            driver.shut_down(how);
            Ok(())
        };
        let disks = alloc::vec![disk.clone()];
        Some(Step {
            who: format!("disk {}", disk.name),
            limit: stop_limit(&disks, how),
            disks,
            work: Box::new(work),
        })
    })
}

/// Stops those of `devices` that a driver has, without the ones that a disk is
/// on if `leaves_disks`.
fn device_steps(
    devices: &[Arc<Device>],
    leaves_disks: bool,
    how: Shutdown,
) -> impl Iterator<Item = Step> + '_ {
    let has_disk = |device: &&Arc<Device>| matches!(device.what, What::Block(_));
    let left_out: Vec<_> = devices
        .iter()
        .filter(|device| leaves_disks && has_disk(device))
        .filter_map(|device| Some(function_of(device)?.address))
        .collect();
    let of_drivers = DRIVERS.iter().rev().flat_map(move |driver| {
        let its = devices.iter().rev().filter(|device| driver.takes(device));
        its.map(move |device| (driver, device))
    });
    of_drivers.filter_map(move |(driver, device)| {
        let function = function_of(device)?;
        if !function.is_enabled() || left_out.contains(&function.address) {
            return None;
        }
        let (stop, function) = (driver.stop, function.clone());
        let disks = disks_on(&function, devices);
        Some(Step {
            who: format!("{} {}", driver.name, function.address),
            limit: stop_limit(&disks, how),
            disks,
            work: Box::new(move || stop_function(stop, &function, how)),
        })
    })
}

/// The whole disks of `devices` that `function` serves.
fn disks_on(function: &Function, devices: &[Arc<Device>]) -> Vec<Arc<BlockDevice>> {
    let on_it = |device: &&Arc<Device>| {
        function_of(device).is_some_and(|its| its.address == function.address)
    };
    let of_function = devices.iter().filter(on_it);
    let disks = of_function.filter_map(|device| match &device.what {
        What::Block(disk) if disk.partition.is_none() => Some(disk.clone()),
        _ => None,
    });
    disks.collect()
}

fn stop_function(
    stop: fn(&Function, Shutdown) -> Outcome,
    function: &Function,
    how: Shutdown,
) -> Outcome {
    let result = stop(function, how);
    if how == Shutdown::NextKernel {
        // A thread of the driver's may start the device again while others
        // stop.
        function.disable_bus_master();
    }
    result
}

/// Keeps the functions without a driver from memory, and the bridges, each of
/// which was found before those behind it.
fn keep_from_memory(devices: &[Arc<Device>]) -> Outcome {
    let mut result = Ok(());
    for device in devices.iter().rev() {
        let What::Pci(function) = &device.what else {
            continue;
        };
        function.disable_bus_master();
        if function.is_bus_master() && !function.is_passing_on() {
            log!(Error, "Epitaph {}: it stays bus master", function.address);
            result = Err("a device does not stop");
        }
    }
    result
}

/// Takes one of `steps` after the other, each within its own limit, and none
/// after one that fails. The log says what the time went to then, and also if
/// all together took longer than [`STOP_LIMIT`]: programs stand still meanwhile.
pub(crate) fn in_turn(steps: impl Iterator<Item = Step>) -> Outcome {
    let mut spent = Spent::new();
    for step in steps {
        let begun = time::now();
        let deadline = begun + step.limit;
        let step = start(step);
        let (who, end) = (step.who.clone(), step.end.clone());
        let stopped = step.wait_until(deadline);
        spent.add(&who, begun, &end);
        steps::end(&format!("{who} off"));
        if stopped.is_err() {
            spent.tell(Level::Error);
            return stopped;
        }
    }
    if spent.all() > STOP_LIMIT {
        spent.tell(Level::Info);
    }
    Ok(())
}

/// What the time went to in which devices stopped one by one.
struct Spent {
    begun: Instant,
    /// What the host had taken of the CPUs' time by then.
    stolen: Duration,
    /// The steps that held the others up for [`SHORT`] or longer.
    by: String,
    /// How long these did.
    known: Duration,
}

impl Spent {
    fn new() -> Self {
        Self {
            begun: time::now(),
            stolen: stolen(),
            by: String::new(),
            known: Duration::ZERO,
        }
    }

    /// Adds the step of `who`, which began at `begun`. It may have come to its
    /// `end` long before anybody heard of that.
    fn add(&mut self, who: &str, begun: Instant, end: &End) {
        let held = time::now().saturating_duration_since(begun);
        if held < SHORT {
            return;
        }
        self.known += held;
        let held = held.as_millis();
        let worked = match *end.outcome.lock() {
            Some((_, took)) => format!("done after {}", took.as_millis()),
            None => "not done".into(),
        };
        self.by += &format!("{who} {held} ms ({worked}), ");
    }

    fn all(&self) -> Duration {
        time::now().saturating_duration_since(self.begun)
    }

    fn tell(&self, level: Level) {
        let all = self.all();
        let rest = all.saturating_sub(self.known).as_millis();
        let stolen = stolen().saturating_sub(self.stolen).as_millis();
        let (all, by) = (all.as_millis(), &self.by);
        say(
            level,
            format_args!(
                "Epitaph devices took {all} ms: {by}all else {rest} ms; the host took {stolen} ms of the CPUs"
            ),
        );
    }
}

/// What the host has taken of the time of all CPUs, if it says so.
fn stolen() -> Duration {
    Duration::from_nanos(percpu::all().map(sched::stolen).sum())
}

/// Takes all of `steps` at once and waits for them until `deadline`.
pub(crate) fn at_once(steps: impl Iterator<Item = Step>, deadline: Instant) -> Outcome {
    let started: Vec<_> = steps.map(start).collect();
    let ends = started.into_iter().map(|step| step.wait_until(deadline));
    ends.fold(Ok(()), Result::and)
}

/// A step that a thread takes, which nobody can stop if the device holds it.
struct Started {
    who: String,
    /// What its disks had to do as it began.
    under_way: String,
    end: Arc<End>,
}

struct End {
    /// With how long it took.
    outcome: IrqSpinLock<Option<(Outcome, Duration)>>,
    waiter: WaitQueue,
}

fn start(step: Step) -> Started {
    let Step {
        who, disks, work, ..
    } = step;
    let requests = disks.iter().filter_map(|disk| {
        let count: u64 = disk.stats().inflight().iter().sum();
        (count > 0).then(|| format!(", requests of {} under way: {count}", disk.name))
    });
    let under_way = requests.collect();
    let end = Arc::new(End {
        outcome: IrqSpinLock::new(None),
        waiter: WaitQueue::new(),
    });
    let its_end = end.clone();
    let begun = time::now();
    let thread = sched::spawn("shutdown", move || {
        let outcome = work();
        let took = time::now().saturating_duration_since(begun);
        *its_end.outcome.lock() = Some((outcome, took));
        its_end.waiter.wake_all();
    });
    if thread.is_err() {
        let outcome = Err("no memory for a thread to stop it");
        *end.outcome.lock() = Some((outcome, Duration::ZERO));
    }
    Started {
        who,
        under_way,
        end,
    }
}

impl Started {
    fn wait_until(self, deadline: Instant) -> Outcome {
        let (who, under_way) = (&self.who, &self.under_way);
        let outcome = || *self.end.outcome.lock();
        let ended = self.end.waiter.wait_until_deadline(Some(deadline), outcome);
        let Some((outcome, took)) = ended else {
            log!(Error, "Epitaph {who}: it does not stop in time{under_way}");
            return Err("a device does not stop");
        };
        if took >= LONG {
            let took = took.as_millis();
            log!(Info, "Epitaph {who}: took {took} ms to stop{under_way}");
        }
        outcome.map_err(|why| {
            log!(Error, "Epitaph {who}: {why}");
            "a device does not stop"
        })
    }
}
