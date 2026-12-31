//! What each device of the machine has in its directory.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write;

use ::uevent::Request;
use abi::Errno;
use cred::Capability;

#[cfg(target_arch = "x86_64")]
use crate::arch::microcode;

use super::{
    block,
    file::{says, File, Files, Read, Table},
};
use crate::{
    dev::rtc,
    device::{Device, Subsystem, What},
    dmi, mm,
    pci::Function,
    percpu::{self, CpuSet},
    process::cred,
    terminal::{console, vt},
    virtio_pci,
};

/// What there is of every device.
const OWN: &[File<Device>] = &[File::setting(
    "uevent",
    |device| Ok(device.keys()),
    |device, text| {
        let request = Request::parse(text)?;
        device.announce(request.action, &request.keys)
    },
)];

/// Of one that a node in `/dev` opens.
const NUMBERED: &[File<Device>] = &[File::text("dev", |device| {
    let (dev, ..) = device.node().ok_or(Errno::ENODEV)?;
    Ok(format!("{}:{}\n", dev.major, dev.minor))
})];

/// `power`: devices stay on while the machine runs.
pub const POWER: &[File<()>] = &[
    File {
        name: "control",
        read: Read::Fixed("on\n"),
        write: Some(|_, text| match says(text, "on") || says(text, "auto") {
            true => Ok(()),
            false => Err(Errno::EINVAL),
        }),
    },
    File::fixed("runtime_status", "unsupported\n"),
];

/// How much of the configuration of a function everybody may read.
const PUBLIC_CONFIG: usize = 64;

const PCI: &[File<Function>] = &[
    File::text("class", |f| Ok(format!("{:#08x}\n", f.class))),
    File {
        name: "config",
        read: Read::Bytes(
            |f| {
                let len = match cred().capable(Capability::SysAdmin) {
                    true => f.config_len,
                    false => PUBLIC_CONFIG,
                };
                let words = (0..len as u16).step_by(4);
                Ok(words.flat_map(|at| f.read32(at).to_le_bytes()).collect())
            },
            |f| f.config_len as u64,
        ),
        write: None,
    },
    File::fixed("consistent_dma_mask_bits", "64\n"),
    File::text("device", |f| Ok(format!("{:#06x}\n", f.device))),
    File::fixed("dma_mask_bits", "64\n"),
    File::text("enable", |f| Ok(format!("{}\n", u8::from(f.is_enabled())))),
    File::text("irq", |f| Ok(format!("{}\n", f.interrupt_line()))),
    File::text("local_cpulist", |_| Ok(list(percpu::online()))),
    File::text("local_cpus", |_| Ok(mask(percpu::online()))),
    File::fixed("numa_node", "-1\n"),
    File::text("resource", |f| Ok(resources(f))),
    File::text("revision", |f| Ok(format!("{:#04x}\n", f.revision()))),
    File::text("subsystem_device", |f| {
        Ok(format!("{:#06x}\n", f.subsystem.1))
    }),
    File::text("subsystem_vendor", |f| {
        Ok(format!("{:#06x}\n", f.subsystem.0))
    }),
    File::text("vendor", |f| Ok(format!("{:#06x}\n", f.vendor))),
];

/// The addresses behind each BAR, with what kind they are as Linux has it in
/// `include/linux/ioport.h`, and the expansion ROM, of which nothing is read.
fn resources(function: &Function) -> String {
    const IO: u32 = 0x100;
    const MEMORY: u32 = 0x200;
    const PREFETCHED: u32 = 0x2000;
    /// Aligned to their length.
    const ALIGNED: u32 = 0x40000;
    const WIDE: u32 = 0x100000;
    let mut out = String::new();
    let mut line = |start: u64, end: u64, flags: u32| {
        let _ = writeln!(out, "{start:#018x} {end:#018x} {flags:#018x}");
    };
    for region in &function.regions {
        if region.len == 0 {
            line(0, 0, 0);
            continue;
        }
        let kind = match region.kind {
            kind if kind & 1 != 0 => IO,
            kind => {
                let wide = if kind & 0b110 == 0b100 { WIDE } else { 0 };
                let prefetched = if kind & 0b1000 != 0 { PREFETCHED } else { 0 };
                MEMORY | wide | prefetched
            }
        };
        let end = region.start + region.len - 1;
        line(region.start, end, region.kind | kind | ALIGNED);
    }
    line(0, 0, 0);
    out
}

const WITH_DRIVERS: &[File<Device>] = &[File::text("modalias", |device| {
    Ok(format!("{}\n", device.modalias().unwrap_or_default()))
})];

const VIRTIO: &[File<Device>] = &[
    File::text("device", |device| {
        let What::Virtio(kind) = device.what else {
            return Err(Errno::ENODEV);
        };
        Ok(format!("{kind:#06x}\n"))
    }),
    File::text("status", |device| {
        /// A driver found the device, knows it, agreed with it on what it can
        /// do and runs it.
        const RUNS: u8 = 0b1111;
        const FOUND: u8 = 0b0001;
        let status = device.driver().map_or(FOUND, |_| RUNS);
        Ok(format!("{status:#010x}\n"))
    }),
    File::text("vendor", |_| Ok(format!("{:#06x}\n", virtio_pci::VENDOR))),
];

const NVME: &[File<nvme::Identity>] = &[
    File::text("cntlid", |of| Ok(format!("{}\n", of.id))),
    File::text("firmware_rev", |of| Ok(format!("{}\n", of.revision))),
    File::text("model", |of| Ok(format!("{}\n", of.model))),
    File::fixed("numa_node", "-1\n"),
    File::text("serial", |of| Ok(format!("{}\n", of.serial))),
    File::fixed("state", "live\n"),
    File::fixed("transport", "pcie\n"),
];

/// Of a controller, where it is.
const ADDRESSED: &[File<Device>] = &[File::text("address", |device| {
    let on = device.parent.as_ref().ok_or(Errno::ENODEV)?;
    Ok(format!("{}\n", on.name))
})];

const SCSI: &[File<scsi::Identity>] = &[
    File::text("model", |of| Ok(format!("{}\n", of.model))),
    File::text("rev", |of| Ok(format!("{}\n", of.revision))),
    File::fixed("state", "running\n"),
    File::text("vendor", |of| Ok(format!("{}\n", of.vendor))),
];

const FOREGROUND: &[File<Device>] = &[File::text("active", |_| {
    Ok(format!("tty{}\n", vt::active()))
})];
const CONSOLE: &[File<Device>] = &[File::text("active", |_| Ok(console::active()))];

/// The firmware's clock set the wall clock at boot, or it is not here.
const CLOCK: &[File<Device>] = &[
    File::text("date", |_| rtc::date()),
    File::fixed("hctosys", "1\n"),
    File::fixed("max_user_freq", "64\n"),
    File::text("name", |_| {
        Ok(format!("{} {}\n", rtc::DRIVER, rtc::PLATFORM))
    }),
    File::text("since_epoch", |_| rtc::since_epoch()),
    File::text("time", |_| rtc::time_of_day()),
];

/// `topology`: every processor is a core of its own, all in one package.
const TOPOLOGY: &[File<usize>] = &[
    File::text("core_cpus", |&cpu| Ok(mask(CpuSet(1 << cpu)))),
    File::text("core_cpus_list", |cpu| Ok(format!("{cpu}\n"))),
    File::text("core_id", |cpu| Ok(format!("{cpu}\n"))),
    File::text("core_siblings", |_| Ok(mask(percpu::online()))),
    File::text("core_siblings_list", |_| Ok(list(percpu::online()))),
    File::text("package_cpus", |_| Ok(mask(percpu::online()))),
    File::text("package_cpus_list", |_| Ok(list(percpu::online()))),
    File::fixed("physical_package_id", "0\n"),
    File::text("thread_siblings", |&cpu| Ok(mask(CpuSet(1 << cpu)))),
    File::text("thread_siblings_list", |cpu| Ok(format!("{cpu}\n"))),
];

/// `microcode`, where Linux could load an update.
#[cfg(target_arch = "x86_64")]
const MICROCODE: &[File<usize>] = &[
    File::text("processor_flags", |_| {
        Ok(format!("{:#x}\n", microcode::platforms()))
    }),
    File::text("version", |&cpu| {
        Ok(format!("{:#x}\n", microcode::revision_of(cpu)))
    }),
];

const MEMORY: &[File<()>] = &[
    File::text("cpulist", |_| Ok(list(percpu::online()))),
    File::text("cpumap", |_| Ok(mask(percpu::online()))),
    File::fixed("distance", "10\n"),
    File::text("meminfo", |_| {
        use crate::{
            cgroup::memory,
            fs::caches,
            mm::tally::{self, Use},
        };
        use ::cgroup::memory::Kind;
        let stats = mm::stats();
        let size = mm::PAGE_SIZE as u64;
        let known = caches::Known::now();
        let (reclaimable, stays) = (known.reclaimable() * size, known.slabs_that_stay() * size);
        let shared = memory::in_use(Kind::Shared);
        let buffers: usize = crate::block::devices()
            .iter()
            .map(|disk| disk.cache.len())
            .sum();
        let used = stats.total_bytes - stats.free_bytes;
        let mut out = String::new();
        for (name, bytes) in [
            ("MemTotal", stats.total_bytes),
            ("MemFree", stats.free_bytes),
            ("MemUsed", used),
            ("Dirty", caches::dirty_pages() as u64 * size),
            ("Writeback", caches::writeback_pages() as u64 * size),
            (
                "FilePages",
                (memory::in_use(Kind::File) + shared + buffers as u64) * size,
            ),
            ("AnonPages", memory::in_use(Kind::Private) * size),
            ("Shmem", shared * size),
            ("Slab", stays + reclaimable),
            ("SReclaimable", reclaimable),
            ("SUnreclaim", stays),
            ("KernelStack", tally::pages(Use::Stacks) * size),
            ("PageTables", tally::pages(Use::Tables) * size),
        ] {
            let name = format!("{name}:");
            let _ = writeln!(out, "Node 0 {name:<15}{:>8} kB", bytes / 1024);
        }
        Ok(out)
    }),
];

/// Calls `then` with the files about `device`.
pub fn with_files<R>(device: &Device, then: impl FnOnce(&[&dyn Files]) -> R) -> R {
    let own = |files| Table {
        directory: "",
        files,
        of: device,
    };
    fn of<'a, T>(directory: &'static str, files: &'static [File<T>], of: &'a T) -> Table<'a, T> {
        Table {
            directory,
            files,
            of,
        }
    }
    let basic = own(OWN);
    let numbered = own(device.node().map_or(&[], |_| NUMBERED));
    let driven = own(if device.has_modalias() {
        WITH_DRIVERS
    } else {
        &[]
    });
    let power = of("power", POWER, &());
    if let What::Block(block) = &device.what {
        return block::with_files(block, |more| {
            let rest = [&basic, &numbered, &power as &dyn Files].into_iter();
            then(&rest.chain(more.iter().copied()).collect::<Vec<_>>())
        });
    }
    let none = own(&[]);
    #[cfg(target_arch = "x86_64")]
    let microcode = match &device.what {
        What::Processor(cpu) if microcode::has_files() => Some(of("microcode", MICROCODE, cpu)),
        _ => None,
    };
    #[cfg(not(target_arch = "x86_64"))]
    let microcode: Option<Table<()>> = None;
    let microcode: &dyn Files = microcode.as_ref().map_or(&none, |files| files);
    let with = |files: &dyn Files, more: &dyn Files| {
        then(&[&basic, &numbered, &driven, &power, microcode, files, more])
    };
    match &device.what {
        What::AtaPortClass(number) => {
            const PORT: &[File<u32>] = &[File::text("port_no", |number| Ok(format!("{number}\n")))];
            with(&of("", PORT, number), &none)
        }
        What::Usb(node) => with(&of("", super::usb::DEVICE, node.as_ref()), &none),
        What::UsbInterface(i) => with(&of("", super::usb::INTERFACE, i), &none),
        What::Pci(function) => with(&of("", PCI, function), &none),
        What::Virtio(_) => with(&own(VIRTIO), &none),
        What::ScsiUnit(identity) | What::Optical(identity) => {
            const DISK: &[File<()>] = &[File::fixed("type", "0\n")];
            const CD: &[File<()>] = &[File::fixed("type", "5\n")];
            let kind = if matches!(device.what, What::Optical(_)) {
                CD
            } else {
                DISK
            };
            with(&of("", SCSI, identity), &of("", kind, &()))
        }
        What::Nvme(identity) => with(&of("", NVME, identity), &own(ADDRESSED)),
        What::Virtual(0) => with(&own(FOREGROUND), &none),
        What::Node(node) if node.name == b"console" => with(&own(CONSOLE), &none),
        What::Clock => with(&own(CLOCK), &none),
        What::Processor(cpu) => {
            const ONLINE: &[File<()>] = &[File::fixed("online", "1\n")];
            // Only of a processor that Linux could turn off, and the first
            // one of x86 is none. Programs take a missing file for that.
            let stays_on = cfg!(target_arch = "x86_64") && *cpu == 0;
            let online = if stays_on { &[] } else { ONLINE };
            with(&of("topology", TOPOLOGY, cpu), &of("", online, &()))
        }
        What::Memory => with(&of("", MEMORY, &()), &none),
        What::Counters(kind) => {
            const COUNTERS: &[File<u32>] = &[File::text("type", |kind| Ok(format!("{kind}\n")))];
            with(&of("", COUNTERS, kind), &none)
        }
        What::Machine => with(&dmi::Identity, &none),
        What::Monitor(monitor) => with(monitor, &none),
        _ => with(&none, &none),
    }
}

/// The links in the directory `at` of `device`, each with the path from the
/// root of what it leads to.
pub fn links(device: &Device, at: &str) -> Vec<(String, String)> {
    let mut links = Vec::new();
    if let What::Block(block) = &device.what {
        let others = match (at, block.disk.mapped()) {
            ("holders", _) => crate::block::mapper::holders(block),
            ("slaves", Some(disk)) => disk.slaves(),
            _ => Vec::new(),
        };
        for other in others {
            let entries = crate::device::all();
            let of_other = |entry: &&alloc::sync::Arc<Device>| matches!(&entry.what, What::Block(b) if b.dev == other.dev);
            if let Some(entry) = entries.iter().find(of_other) {
                links.push((entry.name.clone(), entry.path.clone()));
            }
        }
    }
    if !at.is_empty() {
        return links;
    }
    let mut add = |name: &str, path: String| links.push((name.to_string(), path));
    let subsystem = device.subsystem();
    if let Some(subsystem) = subsystem {
        add("subsystem", subsystem.path());
        if let Some(driver) = device.driver() {
            add("driver", format!("{}/drivers/{driver}", subsystem.path()));
        }
    }
    let partition = matches!(&device.what, What::Block(block) if block.partition.is_some());
    if let (Some(Subsystem::Class(_)), Some(on), false) = (subsystem, &device.parent, partition) {
        add("device", on.path.clone());
    }
    match device.what {
        What::Processor(_) => add("node0", "devices/system/node/node0".to_string()),
        What::Memory => {
            for cpu in percpu::online().iter() {
                add(&format!("cpu{cpu}"), format!("devices/system/cpu/cpu{cpu}"));
            }
        }
        _ => {}
    }
    links
}

/// Processors as ranges: `0-3`.
pub fn list(cpus: CpuSet) -> String {
    ::cgroup::cpuset::list(cpus.0)
}

/// Processors as a number with a bit for each, as many digits as those that
/// run take, with a comma after every eight from the right.
pub fn mask(cpus: CpuSet) -> String {
    let count = percpu::online().iter().last().map_or(1, |last| last + 1);
    let [high, low] = [cpus.0 >> 32, cpus.0 & 0xffff_ffff];
    let digits = count.div_ceil(4);
    match digits > 8 {
        true => format!("{high:0width$x},{low:08x}\n", width = digits - 8),
        false => format!("{low:0digits$x}\n"),
    }
}
