//! Brings the devices to rest before the machine goes off, restarts or starts
//! another kernel. A device that no longer answers must not keep the machine
//! from that, so all of them together have a limit for each of two steps: the
//! disks empty their caches, then the drivers stop their hardware.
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
    cmdline, log,
    pci::Function,
    sched::{self, WaitQueue},
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// How long the disks have to empty their caches, unless the command line says
/// otherwise.
const FLUSH_LIMIT: Duration = Duration::from_secs(30);
/// How long the drivers have to stop their hardware, unless a disk needs more:
/// up to 61 seconds for an NVMe controller that says so, and at a power off 5
/// for each SATA disk of a controller, which has 32 ports at most. With the
/// flushes a restart takes 91 seconds at the longest and a power off 190.
const STOP_LIMIT: Duration = Duration::from_secs(5);

type Outcome = Result<(), &'static str>;

/// Empties the disks' caches and brings every device to rest for good. Fails
/// if one may still reach memory.
///
/// For another kernel the devices stop one by one, the last one found first,
/// and every PCI function is kept from memory, also one that has no driver or
/// was left on by the firmware. A bridge comes after those behind it, and may
/// stay as it is: it only passes on what they send. A disk that does not
/// answer may still write to memory, so then the devices stop as for a restart.
pub fn shut_down(how: Shutdown) -> Outcome {
    let Flushed { answered, silent } = block::flush_all(flush_limit());
    let deadline = time::now() + stop_limit(&answered, how);
    let devices = super::all();
    if how == Shutdown::NextKernel && silent.is_empty() {
        let steps = disk_steps(&answered, how).chain(device_steps(&devices, false, how));
        let stopped = in_turn(steps, deadline);
        return stopped.and(keep_from_memory(&devices));
    }
    let how = match how {
        Shutdown::NextKernel => Shutdown::Restart,
        how => how,
    };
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

/// A part of the way to rest, and whose it is for the log.
pub(crate) struct Step {
    pub(crate) who: String,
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
        Some(Step {
            who: format!("disk {}", disk.name),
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
        Some(Step {
            who: format!("{} {}", driver.name, function.address),
            work: Box::new(move || stop_function(stop, &function, how)),
        })
    })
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

/// Takes one of `steps` after the other. None starts after `deadline`.
fn in_turn(steps: impl Iterator<Item = Step>, deadline: Instant) -> Outcome {
    let mut result = Ok(());
    for step in steps {
        result = result.and(start(step).wait_until(deadline));
        if time::now() >= deadline {
            return Err("the devices do not stop in time");
        }
    }
    result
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
    end: Arc<End>,
}

struct End {
    outcome: IrqSpinLock<Option<Outcome>>,
    waiter: WaitQueue,
}

fn start(step: Step) -> Started {
    let Step { who, work } = step;
    let end = Arc::new(End {
        outcome: IrqSpinLock::new(None),
        waiter: WaitQueue::new(),
    });
    let its_end = end.clone();
    let thread = sched::spawn("shutdown", move || {
        let outcome = work();
        *its_end.outcome.lock() = Some(outcome);
        its_end.waiter.wake_all();
    });
    if thread.is_err() {
        *end.outcome.lock() = Some(Err("no memory for a thread to stop it"));
    }
    Started { who, end }
}

impl Started {
    fn wait_until(self, deadline: Instant) -> Outcome {
        let outcome = || *self.end.outcome.lock();
        let ended = self.end.waiter.wait_until_deadline(Some(deadline), outcome);
        ended
            .unwrap_or(Err("it does not stop in time"))
            .map_err(|why| {
                log!(Error, "Epitaph {}: {why}", self.who);
                "a device does not stop"
            })
    }
}
