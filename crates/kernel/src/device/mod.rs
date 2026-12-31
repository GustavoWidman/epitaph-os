//! The machine's devices as programs see them: the place each has in `/sys`,
//! what it is, the driver that has it and what udev hears of it. Those a
//! driver finds and those that are always there are added while the kernel
//! boots. A loop disk or a partition can also come and go at runtime.
//! Network interfaces keep a reference to their device separately.

mod probe;
mod shutdown;

use alloc::{borrow::ToOwned, format, string::String, sync::Arc, vec::Vec};
use core::{fmt::Write, time::Duration};

use ::uevent::{Action, Event};
use abi::Errno;
use places::{Placed, Places};
use spin::Once;
use vfs::Dev;

use crate::{
    block::BlockDevice, dev, dmi, hwmon::Monitor, kexec::memory::list_of, netdev::netlink::uevent,
    pci::Function, percpu, sched, sync::IrqSpinLock, terminal::console, time,
};

#[cfg(feature = "ktest")]
pub use probe::unstopped;
pub use probe::{found, probe};
pub use shutdown::shut_down;
#[cfg(feature = "ktest")]
pub(crate) use shutdown::{at_once, disk_steps, in_turn, Step};

/// Every device, each after the one it is on. Who reads them keeps them as
/// they were, and a change makes others.
static DEVICES: IrqSpinLock<Option<Arc<Places<Arc<Device>>>>> = IrqSpinLock::new(None);

/// Waits until `done` holds, which its result says, but no longer than `limit`.
/// Spins for the moment hardware usually takes, then sleeps between looks. The
/// last look comes after the limit, however long the CPU stood still before.
pub fn poll(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let start = time::now();
    loop {
        let waited = time::now().saturating_duration_since(start);
        if done() {
            return true;
        }
        if waited > limit {
            return false;
        }
        if waited > Duration::from_millis(1) {
            sched::sleep(Duration::from_millis(1));
        } else {
            core::hint::spin_loop();
        }
    }
}

/// A device, or a part of one that programs use as a whole.
pub struct Device {
    /// The one it is on.
    pub parent: Option<Arc<Device>>,
    pub name: String,
    pub what: What,
    /// Its directory, from the root of sysfs, without a slash before it.
    pub path: String,
    driver: Once<&'static str>,
}

/// What a device is.
pub enum What {
    /// The root of a PCI segment.
    PciRoot,
    Pci(Function),
    /// A virtio device of this type.
    Virtio(u32),
    /// One that the firmware tells of, or that is always there.
    Platform {
        modalias: &'static str,
    },
    AtaPort,
    AtaPortClass(u32),
    Optical(scsi::Identity),
    Usb(Arc<crate::usb::tree::Node>),
    UsbInterface(::usb::descriptor::Interface),
    Input(Arc<crate::input::Input>),
    /// Virtual terminal on the firmware display.
    Virtual(u32),
    /// Screen memory of a virtual console.
    Vcs(u32),
    ScsiHost,
    ScsiTarget,
    ScsiUnit(scsi::Identity),
    Nvme(nvme::Identity),
    /// A disk or a partition of one.
    Block(Arc<BlockDevice>),
    /// What a node in `/dev` opens that is no disk.
    Node(&'static dev::Node),
    /// The firmware's clock.
    Clock,
    Processor(usize),
    Memory,
    /// What `perf_event_open` has events of, by the type that asks for them.
    Counters(u32),
    /// The machine itself, as its firmware describes it.
    Machine,
    /// The sensors of the device that it is on.
    Monitor(Monitor),
}

/// What a device is found under besides its place: those that are reached
/// alike, or those that serve programs alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsystem {
    Bus(&'static str),
    Class(&'static str),
}

impl Subsystem {
    pub const BUSES: [&'static str; 8] = [
        "cpu",
        "event_source",
        "node",
        "pci",
        "platform",
        "scsi",
        "usb",
        "virtio",
    ];
    pub const CLASSES: [&'static str; 15] = [
        "ata_port",
        "block",
        "dmi",
        "hwmon",
        "input",
        "mem",
        "misc",
        "net",
        "nvme",
        "power_supply",
        "powercap",
        "rtc",
        "tty",
        "watchdog",
        "zram-control",
    ];

    pub fn name(self) -> &'static str {
        match self {
            Subsystem::Bus(name) | Subsystem::Class(name) => name,
        }
    }

    /// `bus` or `class`, where its directory is.
    pub fn kind(self) -> &'static str {
        match self {
            Subsystem::Bus(_) => "bus",
            Subsystem::Class(_) => "class",
        }
    }

    /// Its directory, as [`Device::path`] is.
    pub fn path(self) -> String {
        format!("{}/{}", self.kind(), self.name())
    }
}

impl What {
    fn subsystem(&self) -> Option<Subsystem> {
        use Subsystem::{Bus, Class};
        Some(match self {
            What::PciRoot | What::AtaPort => return None,
            What::Pci(_) => Bus("pci"),
            What::Virtio(_) => Bus("virtio"),
            What::Platform { .. } => Bus("platform"),
            What::ScsiHost | What::ScsiTarget | What::ScsiUnit(_) | What::Optical(_) => Bus("scsi"),
            What::AtaPortClass(_) => Class("ata_port"),
            What::Nvme(_) => Class("nvme"),
            What::Block(_) => Class("block"),
            What::Usb(_) | What::UsbInterface(_) => Bus("usb"),
            What::Input(_) => Class("input"),
            What::Virtual(_) => Class("tty"),
            What::Vcs(_) => Class("vc"),
            What::Node(node) => Class(node.class),
            What::Clock => Class("rtc"),
            What::Processor(_) => Bus("cpu"),
            What::Memory => Bus("node"),
            What::Counters(_) => Bus("event_source"),
            What::Machine => Class("dmi"),
            What::Monitor(_) => Class("hwmon"),
        })
    }
}

/// Where a device called `name` goes: under the one it is on, with a
/// directory for its class in between unless that one has a class itself.
pub fn place(on: Option<&Device>, subsystem: Option<Subsystem>, name: &str) -> String {
    use Subsystem::{Bus, Class};
    match (on, subsystem) {
        (Some(on), Some(Class(class))) if !matches!(on.subsystem(), Some(Class(_))) => {
            format!("{}/{class}/{name}", on.path)
        }
        (Some(on), _) => format!("{}/{name}", on.path),
        (None, Some(Class(class))) => format!("devices/virtual/{class}/{name}"),
        (None, Some(Bus(bus @ ("cpu" | "node")))) => format!("devices/system/{bus}/{name}"),
        (None, Some(Bus(bus @ "platform"))) => format!("devices/{bus}/{name}"),
        (None, _) => format!("devices/{name}"),
    }
}

impl Placed for Device {
    fn path(&self) -> &str {
        &self.path
    }
}

impl Device {
    pub fn subsystem(&self) -> Option<Subsystem> {
        self.what.subsystem()
    }

    /// Whether it is of the bus or class `name`, as `kind` says.
    pub fn is_of(&self, kind: &str, name: &str) -> bool {
        self.subsystem()
            .is_some_and(|subsystem| subsystem.kind() == kind && subsystem.name() == name)
    }

    pub fn driver(&self) -> Option<&'static str> {
        self.driver.get().copied()
    }

    /// `driver` has the device from here on.
    pub fn bind(&self, driver: &'static str) {
        self.driver.call_once(|| driver);
        self.tell(Action::Bind);
    }

    fn tell(&self, action: Action) {
        // Nobody can do anything about one that is too long.
        let _ = self.announce(action, &[]);
    }

    /// Tells who listens of what happened to the device, with the keys
    /// `first` before its own. Of one without a subsystem there is nothing
    /// to tell.
    pub fn announce(&self, action: Action, first: &[String]) -> Result<(), Errno> {
        let Some(subsystem) = self.subsystem() else {
            return Ok(());
        };
        let event = Event {
            action,
            path: &self.path,
            subsystem: subsystem.name(),
            first,
            keys: &self.keys(),
        };
        uevent::announce(&event, None)
    }

    /// The kind of device among those of its subsystem.
    fn kind(&self) -> Option<&'static str> {
        Some(match &self.what {
            What::Usb(_) => "usb_device",
            What::UsbInterface(_) => "usb_interface",
            What::ScsiHost => "scsi_host",
            What::ScsiTarget => "scsi_target",
            What::ScsiUnit(_) | What::Optical(_) => "scsi_device",
            What::Block(device) => match device.partition {
                Some(_) => "partition",
                None => "disk",
            },
            _ => return None,
        })
    }

    /// The number of its node, the name of that in `/dev` and, if it is not
    /// for root alone, its permissions.
    pub fn node(&self) -> Option<(Dev, &str, Option<u32>)> {
        match &self.what {
            What::Usb(node) => Some((node.dev, &node.path, Some(0o664))),
            What::Vcs(n) => Some((Dev::new(7, *n), &self.name, Some(0o620))),
            What::Virtual(n) => Some((Dev::new(4, *n), &self.name, Some(0o620))),
            What::Input(input) => Some((input.dev, &input.path, None)),
            What::Clock => Some((dev::rtc::DEV, &self.name, None)),
            What::Block(device) => Some((device.dev, &device.name, None)),
            What::Node(node) => {
                let name = str::from_utf8(node.name).ok()?;
                let for_all = node.perm != 0o600;
                Some((node.dev, name, for_all.then_some(node.perm)))
            }
            _ => None,
        }
    }

    /// Whether there is a [`Device::modalias`].
    pub fn has_modalias(&self) -> bool {
        match self.what {
            What::Pci(_)
            | What::UsbInterface(_)
            | What::Virtio(_)
            | What::Platform { .. }
            | What::Optical(_)
            | What::ScsiUnit(_) => true,
            What::Machine => dmi::is_there(),
            _ => false,
        }
    }

    /// What tells a program which module has a driver for the device.
    pub fn modalias(&self) -> Option<String> {
        Some(match &self.what {
            What::Pci(function) => {
                let (vendor, device) = function.subsystem;
                let class = function.class;
                format!(
                    "pci:v{:08X}d{:08X}sv{vendor:08X}sd{device:08X}bc{:02X}sc{:02X}i{:02X}",
                    function.vendor,
                    function.device,
                    class >> 16,
                    class >> 8 & 0xff,
                    class & 0xff,
                )
            }
            What::UsbInterface(i) => {
                let What::Usb(node) = &self.parent.as_ref()?.what else {
                    return None;
                };
                let d = node.id;
                format!("usb:v{:04X}p{:04X}d{:04X}dc{:02X}dsc{:02X}dp{:02X}ic{:02X}isc{:02X}ip{:02X}in{:02X}",d.vendor,d.product,d.revision,d.class,d.subclass,d.protocol,i.class,i.subclass,i.protocol,i.number)
            }
            What::Virtio(id) => format!("virtio:d{id:08X}v{:08X}", crate::virtio_pci::VENDOR),
            What::Platform { modalias } => (*modalias).to_owned(),
            What::Machine => return dmi::modalias(),
            What::Optical(_) => "scsi:t-0x05".to_owned(),
            What::ScsiUnit(_) => "scsi:t-0x00".to_owned(),
            _ => return None,
        })
    }

    /// What an event about it says besides what happened, a line for each
    /// key, which its `uevent` file shows too.
    pub fn keys(&self) -> String {
        let mut out = String::new();
        let mut add = |key: &str, value: &dyn core::fmt::Display| {
            let _ = writeln!(out, "{key}={value}");
        };
        if let Some((dev, name, perm)) = self.node() {
            add("MAJOR", &dev.major);
            add("MINOR", &dev.minor);
            add("DEVNAME", &name);
            if let Some(perm) = perm {
                add("DEVMODE", &format_args!("0{perm:o}"));
            }
        }
        if let Some(kind) = self.kind() {
            add("DEVTYPE", &kind);
        }
        if let Some(driver) = self.driver() {
            add("DRIVER", &driver);
        }
        if let What::Pci(function) = &self.what {
            let (vendor, device) = function.subsystem;
            add("PCI_CLASS", &format_args!("{:04X}", function.class));
            add(
                "PCI_ID",
                &format_args!("{:04X}:{:04X}", function.vendor, function.device),
            );
            add("PCI_SUBSYS_ID", &format_args!("{vendor:04X}:{device:04X}"));
            add("PCI_SLOT_NAME", &self.name);
        }
        let usb = match &self.what {
            What::Usb(node) => {
                add("BUSNUM", &format_args!("{:03}", node.bus));
                add("DEVNUM", &format_args!("{:03}", node.number));
                Some(node)
            }
            What::UsbInterface(i) => {
                add(
                    "INTERFACE",
                    &format_args!("{}/{}/{}", i.class, i.subclass, i.protocol),
                );
                self.parent.as_ref().and_then(|p| {
                    if let What::Usb(node) = &p.what {
                        Some(node)
                    } else {
                        None
                    }
                })
            }
            _ => None,
        };
        if let Some(node) = usb {
            let d = node.id;
            add(
                "PRODUCT",
                &format_args!("{:x}/{:x}/{:x}", d.vendor, d.product, d.revision),
            );
            add(
                "TYPE",
                &format_args!("{}/{}/{}", d.class, d.subclass, d.protocol),
            );
        }
        if let Some(modalias) = self.modalias() {
            add("MODALIAS", &modalias);
        }
        if let What::Block(device) = &self.what {
            add("DISKSEQ", &device.disk.diskseq());
            if let Some(partition) = &device.partition {
                add("PARTN", &partition.number);
                if !partition.label.is_empty() {
                    add("PARTNAME", &partition.label);
                }
                if !partition.uuid.is_empty() {
                    add("PARTUUID", &partition.uuid);
                }
            }
        }
        out
    }
}

/// Adds the device `name` on the device `on`, or on none.
pub fn add(on: Option<&Arc<Device>>, name: impl Into<String>, what: What) -> Arc<Device> {
    let name = name.into();
    let device = Arc::new(Device {
        parent: on.cloned(),
        path: place(on.map(|on| &**on), what.subsystem(), &name),
        name,
        what,
        driver: Once::new(),
    });
    change(|devices| devices.push(device.clone()));
    crate::fs::add_char(&device);
    device.tell(Action::Add);
    device
}

/// Withdraws a device and sends its last event with the same path and
/// numbers as its first one.
pub fn remove(device: &Arc<Device>) {
    // Nobody can do anything about an event that is too long.
    let _ = remove_with(device, &[]);
}

/// [`remove`] with the keys `first` before the device's own in the event.
/// Reports whether it was sent.
pub fn remove_with(device: &Arc<Device>, first: &[String]) -> Result<(), Errno> {
    change(|devices| devices.retain(|entry| !Arc::ptr_eq(entry, device)));
    crate::fs::remove_char(device);
    device.announce(Action::Remove, first)
}

/// Puts in place of the devices what `change` makes of them. It works on a
/// copy, with interrupts on, and once more if another was faster.
fn change(change: impl Fn(&mut Places<Arc<Device>>)) {
    loop {
        // Held until the lock is free again, so that nothing is freed under it.
        let old = DEVICES.lock().clone();
        let mut next = old.as_deref().cloned().unwrap_or_default();
        change(&mut next);
        let next = Arc::new(next);
        let mut devices = DEVICES.lock();
        if devices.as_ref().map(Arc::as_ptr) == old.as_ref().map(Arc::as_ptr) {
            *devices = Some(next);
            return;
        }
    }
}

/// The `path` of a device without the numbers that are given in the order in
/// which devices are found: those of virtio devices, of buses of USB, of hosts
/// of SCSI and of NVMe controllers. The next kernel may give others.
pub fn lasting_place(path: &str) -> Result<Vec<u8>, Errno> {
    // Without the numbers it is no longer than that.
    let mut place = list_of(path.len())?;
    let mut is_on_usb = false;
    for (at, name) in path.split('/').enumerate() {
        let is_digit = |at: char| at.is_ascii_digit();
        let kind = name.split(is_digit).next().unwrap_or_default();
        let rest = name[kind.len()..].trim_start_matches(is_digit);
        let is_numbered = match kind {
            "virtio" | "usb" | "host" | "nvme" => rest.is_empty(),
            // The host is followed by the channel, the target and the unit.
            "target" => rest.starts_with(':'),
            "" => is_on_usb || rest.split(':').count() == 4,
            _ => false,
        };
        is_on_usb |= is_numbered && kind == "usb";
        if at != 0 {
            place.push(b'/');
        }
        let shown = if is_numbered {
            [kind, rest]
        } else {
            [name, ""]
        };
        shown
            .iter()
            .for_each(|part| place.extend_from_slice(part.as_bytes()));
    }
    Ok(place)
}

/// Every device, each after the one it is on.
pub fn all() -> Arc<Places<Arc<Device>>> {
    DEVICES.lock().clone().unwrap_or_default()
}

/// Holds a character device across open even if it is unplugged meanwhile.
pub fn character(number: Dev) -> Option<Arc<Device>> {
    all()
        .iter()
        .find(|entry| {
            !matches!(entry.what, What::Block(_))
                && entry.node().is_some_and(|(dev, _, _)| dev == number)
        })
        .cloned()
}

/// Adds what there is in every machine: its processors and memory, the
/// serial port and what `/dev` has of no hardware.
fn add_fixed() {
    for cpu in percpu::online().iter() {
        add(None, format!("cpu{cpu}"), What::Processor(cpu)).bind("processor");
    }
    add(None, "node0", What::Memory);
    add(None, "software", What::Counters(::perf::SOFTWARE));
    if dmi::is_there() {
        add(None, "id", What::Machine);
    }
    let port = console::names().map(|names| {
        let modalias = names.modalias;
        let port = add(None, names.port, What::Platform { modalias });
        port.bind(names.driver);
        port
    });
    crate::terminal::vt::start();
    for node in dev::nodes() {
        let on = port
            .as_ref()
            .filter(|_| console::serial() == Some(node.dev));
        add(on, node.device(), What::Node(node));
    }
    dev::rtc::add();
}
