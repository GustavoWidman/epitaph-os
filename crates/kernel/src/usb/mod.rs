//! xHCI enumeration runs in process context. A bus owns its devices in
//! parent-first order, so unplug walks backwards without using the stack.
#![forbid(unsafe_code)]
mod configure;
mod host;
mod input;
mod network;
mod storage;
mod stream;
mod topology;
mod transfer;
pub(crate) mod tree;
use crate::{
    block::Shutdown, device::Device, dma::Shared, log, pci::Function, sched, sync::Mutex, time,
};
use ::usb::{
    descriptor::{Device as Identity, Endpoint, Interface},
    Setup,
};
use alloc::{sync::Arc, vec::Vec};
use configure::FunctionDriver;
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
#[cfg(feature = "ktest")]
pub(crate) use host::simulated::TESTS;
use host::{Host, Ring, Transfer};
use order::store_first;
use topology::{Bus, Location};
use transfer::{Peripheral, Pipe, Report};

type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Eq, PartialEq)]
enum Error {
    Invalid(&'static str),
    Command(u8),
    Stall,
    Removed,
    NoMedium,
    LostWrite,
    Unsupported,
}

impl From<&'static str> for Error {
    fn from(message: &'static str) -> Self {
        Self::Invalid(message)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str(match self {
            Self::Invalid(message) => message,
            Self::Command(code) => {
                return write!(out, "xHCI command failed with completion code {code}")
            }
            Self::Stall => "USB endpoint stalled",
            Self::Removed => "USB device removed",
            Self::NoMedium => "no medium",
            Self::LostWrite => "deferred USB write error",
            Self::Unsupported => "unsupported SCSI command",
        })
    }
}

// Probe collects the PCI functions first. One thread then owns the USB
// topology, including when a machine has more than one host controller.
static CONTROLLERS: Mutex<Vec<(Arc<Device>, Function)>> = Mutex::new(Vec::new());
static WAKE: sched::WaitQueue = sched::WaitQueue::new();
static WORK: AtomicBool = AtomicBool::new(false);

fn changed() {
    WORK.store(true, Ordering::Release);
    WAKE.wake_one();
}

pub fn probe(on: &Arc<Device>, function: Function) -> core::result::Result<(), &'static str> {
    CONTROLLERS.lock().push((on.clone(), function));
    Ok(())
}

/// Brings the controller to rest, whether or not one was started on it.
pub fn stop(function: &Function, _how: Shutdown) -> core::result::Result<(), &'static str> {
    host::halt(function)
}

pub fn start() {
    let controllers = core::mem::take(&mut *CONTROLLERS.lock());
    if controllers.is_empty() {
        return;
    }
    if sched::spawn_large("usb", move || enumerate(controllers)).is_err() {
        log!(Error, "Epitaph cannot start USB enumeration");
    }
}

fn enumerate(controllers: Vec<(Arc<Device>, Function)>) {
    let mut buses = Vec::new();
    for (on, function) in controllers {
        match Host::start(function) {
            Ok(host) => {
                for port in 1..=host.ports {
                    host.update(port, topology::PORT_POWER);
                }
                buses.push(Bus {
                    roots: tree::roots(&host, &on),
                    host,
                    on,
                    devices: Vec::new(),
                    failed: Vec::new(),
                    started: false,
                });
            }
            Err(why) => log!(Error, "Epitaph xHCI: {why}"),
        }
    }
    // Root ports on some boards report no connection until VBUS
    // has been stable for the power-good interval.
    delay(100);
    loop {
        // Whoever changes something after the looks below sets it again.
        store_first(&WORK, false);
        let mut deadline = time::Instant::NEVER;
        buses.retain_mut(|bus| {
            if bus.host.dead() {
                while let Some(device) = bus.devices.pop() {
                    Bus::remove(device);
                }
                for root in &bus.roots {
                    root.remove();
                }
                return false;
            }
            deadline = deadline.min(bus.service());
            true
        });
        if buses.is_empty() {
            return;
        }
        WAKE.wait_until_deadline(
            (deadline != time::Instant::NEVER).then_some(deadline),
            || WORK.load(Ordering::Acquire).then_some(()),
        );
    }
}

fn delay(ms: u64) {
    sched::sleep(Duration::from_millis(ms));
}
