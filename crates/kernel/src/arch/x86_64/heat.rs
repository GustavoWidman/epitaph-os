//! How hot the processor is. A Zen processor says so on its management
//! network, which a pair of registers of the host bridge leads to, and an
//! Intel one in registers of its own. In a virtual machine there is neither.

use alloc::{boxed::Box, string::String, sync::Arc, vec};
use core::arch::x86_64::__cpuid;

use abi::Errno;
use thermal::Target;

use super::{cpu, microcode::try_read_msr};
use crate::{
    device::{self, Device, What},
    hwmon::{self, Sensor},
    pci::{self, Function},
    sync::Mutex,
};

/// Adds the sensors of the processor.
pub fn start() {
    let devices = device::all();
    let zen = devices.iter().find(
        |device| matches!(&device.what, What::Pci(it) if thermal::is_zen(it.vendor, it.device)),
    );
    if let (Some(device), Some(bridge)) = (zen, pci::on_first_bus(0, 0)) {
        watch_zen(device, bridge);
    } else if let Some(target) = target() {
        watch_intel(target);
    }
}

fn sensor(label: &str, target: Option<Target>) -> Sensor {
    Sensor {
        number: 1,
        label: String::from(label),
        max: target.map(|target| target.fan),
        crit: target.map(|target| target.most),
    }
}

fn watch_zen(on: &Arc<Device>, bridge: Function) {
    let network = Network(Mutex::new(bridge));
    if network.temperature().is_err() {
        return;
    }
    on.bind("k10temp");
    let read = move |_| network.temperature();
    hwmon::add(on, "k10temp", vec![sensor("Tctl", None)], Box::new(read));
}

/// The management network, through the host bridge. Nobody else in the kernel
/// uses the two registers, of which one says what the other reads.
struct Network(Mutex<Function>);

impl Network {
    const ADDRESS: u16 = 0x60;
    const DATA: u16 = 0x64;

    fn temperature(&self) -> Result<i32, Errno> {
        let bridge = self.0.lock();
        bridge.write32(Self::ADDRESS, thermal::ZEN_TEMPERATURE);
        match bridge.read32(Self::DATA) {
            // What a register reads as that is not there.
            u32::MAX => Err(Errno::EIO),
            register => Ok(thermal::tctl(register)),
        }
    }
}

const PACKAGE_STATUS: u32 = 0x1b1;

/// What an Intel processor says of its limits, if it has a sensor for all of
/// its cores together.
fn target() -> Option<Target> {
    const TEMPERATURE_TARGET: u32 = 0x1a2;
    const HAS_PACKAGE_SENSOR: u32 = 1 << 6;
    let first = __cpuid(0);
    let is_intel = first.ebx == u32::from_le_bytes(*b"Genu");
    if !is_intel || first.eax < 6 || __cpuid(6).eax & HAS_PACKAGE_SENSOR == 0 {
        return None;
    }
    // A hypervisor may show the sensor and refuse its registers.
    Target::read(try_read_msr(TEMPERATURE_TARGET)).filter(|_| try_read_msr(PACKAGE_STATUS) != 0)
}

fn watch_intel(target: Target) {
    let modalias = "platform:coretemp";
    let on = device::add(None, "coretemp.0", What::Platform { modalias });
    on.bind("coretemp");
    let sensors = vec![sensor("Package id 0", Some(target))];
    // Every core has the register of the package.
    let read = move |_| Ok(target.package(cpu::read_msr(PACKAGE_STATUS)));
    hwmon::add(&on, "coretemp", sensors, Box::new(read));
}

/// The temperature comes from the register that was asked for, through a host
/// bridge that the test plays.
#[cfg(feature = "ktest")]
pub fn asks_the_bridge() -> Result<(), &'static str> {
    let config: &'static _ = Box::leak(Box::new(crate::dma::Shared::new(4096)?));
    let network = Network(Mutex::new(Function::simulated(config)));
    config.store(Network::DATA.into(), 691u32 << 21);
    if network.temperature() != Ok(86_375) {
        return Err("the temperature is another");
    }
    if config.load::<u32>(Network::ADDRESS.into()) != thermal::ZEN_TEMPERATURE {
        return Err("another register was asked for");
    }
    config.store(Network::DATA.into(), u32::MAX);
    match network.temperature() {
        Err(Errno::EIO) => Ok(()),
        _ => Err("a register that is not there has a temperature"),
    }
}
