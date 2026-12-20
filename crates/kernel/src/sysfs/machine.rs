//! What in the tree is of no one device: its buses and classes, where the
//! devices are found again as links, and what the kernel tells of itself.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use ::uevent::{Event, Request};
use vfs::Result;

use super::{
    device::list,
    file::{File, Files, Table, PAGE},
};
use crate::{
    device::{self, Subsystem, What},
    namespace::Net,
    netdev::netlink::uevent,
    percpu::{self, MAX_CPUS},
};

const PROCESSORS: &[File<()>] = &[
    File::fixed("isolated", "\n"),
    File::text("kernel_max", |_| Ok(format!("{}\n", MAX_CPUS - 1))),
    File::fixed("offline", "\n"),
    File::text("online", |_| Ok(list(percpu::online()))),
    File::text("possible", |_| Ok(list(percpu::online()))),
    File::text("present", |_| Ok(list(percpu::online()))),
];

/// `smt`: no two processors share a core, as far as the kernel knows.
const THREADS: &[File<()>] = &[
    File::fixed("active", "0\n"),
    File::fixed("control", "notimplemented\n"),
];

/// The memory is all in one node.
const NODES: &[File<()>] = &[
    File::fixed("has_cpu", "0\n"),
    File::fixed("has_memory", "0\n"),
    File::fixed("has_normal_memory", "0\n"),
    File::fixed("online", "0\n"),
    File::fixed("possible", "0\n"),
];

const KERNEL: &[File<()>] = &[
    File::fixed("address_bits", "64\n"),
    File::fixed("cpu_byteorder", "little\n"),
    // Programs may have capabilities of their own.
    File::fixed("fscaps", "1\n"),
    File::text("uevent_seqnum", |_| Ok(format!("{}\n", uevent::last()))),
];

/// The hardware counter that drives the monotonic clock on this machine.
#[cfg(target_arch = "aarch64")]
const COUNTER: &str = "arch_sys_counter\n";
#[cfg(target_arch = "x86_64")]
const COUNTER: &str = "tsc\n";

const CLOCKSOURCE: &[File<()>] = &[
    File::fixed("available_clocksource", COUNTER),
    File::fixed("current_clocksource", COUNTER),
];

/// There is no pool to grow or shrink. Mirror the zero counts in meminfo.
const HUGE: &[File<()>] = &[
    File::fixed("free_hugepages", "0\n"),
    File::fixed("resv_hugepages", "0\n"),
    File::fixed("surplus_hugepages", "0\n"),
    File::setting("nr_hugepages", |_| Ok("0\n".into()), set_huge),
    File::setting("nr_hugepages_mempolicy", |_| Ok("0\n".into()), set_huge),
    File::setting("nr_overcommit_hugepages", |_| Ok("0\n".into()), set_huge),
];

fn set_huge(_: &(), text: &[u8]) -> Result<()> {
    ::cgroup::number::integer(::cgroup::number::trimmed(text)?).map(drop)
}

const TABLES: &[Table<()>] = &[
    table("kernel/mm/hugepages/hugepages-2048kB", HUGE),
    table("devices/system/clocksource/clocksource0", CLOCKSOURCE),
    table("devices/system/cpu", PROCESSORS),
    table("devices/system/cpu/smt", THREADS),
    table("devices/system/node", NODES),
    table("kernel", KERNEL),
];

const fn table(directory: &'static str, files: &'static [File<()>]) -> Table<'static, ()> {
    Table {
        directory,
        files,
        of: &(),
    }
}

/// The `uevent` file of a bus or a driver, through which a program has the
/// kernel tell of it.
struct Uevent<'a> {
    directory: &'a str,
    subsystem: &'static str,
}

impl Files for Uevent<'_> {
    fn directory(&self) -> &str {
        self.directory
    }

    fn list(&self, emit: &mut dyn FnMut(&str, u32, u64)) {
        emit("uevent", 0o200, PAGE);
    }

    fn read(&self, _name: &str) -> Option<Result<Vec<u8>>> {
        None
    }

    fn write(&self, name: &str, text: &[u8]) -> Option<Result<()>> {
        let tell = || {
            let request = Request::parse(text)?;
            let event = Event {
                action: request.action,
                path: self.directory,
                subsystem: self.subsystem,
                first: &request.keys,
                keys: "",
            };
            uevent::announce(&event, None)
        };
        (name == "uevent").then(tell)
    }
}

/// Calls `then` with the files there are in the directory `at`, and in any
/// that has only those known beforehand.
pub fn with_files<R>(at: &str, then: impl FnOnce(&[&dyn Files]) -> R) -> R {
    let mut parts = at.split('/');
    let subsystem = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("bus"), Some(_), None, None) => "bus",
        (Some("bus"), Some(_), Some("drivers"), Some(_)) => "drivers",
        _ => {
            let tables: Vec<&dyn Files> = TABLES.iter().map(|table| table as _).collect();
            return then(&tables);
        }
    };
    then(&[&Uevent {
        directory: at,
        subsystem,
    }])
}

/// The directories in the directory `at` that are there whatever is in them.
pub fn directories(at: &str) -> Vec<String> {
    let fixed: &[&str] = match at {
        "" => &[
            "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel", "module",
            "power",
        ],
        "kernel" => &["config", "debug", "tracing"],
        "module" => &["br_netfilter", "nf_conntrack_bridge"],
        "bus" => &Subsystem::BUSES,
        "class" => &Subsystem::CLASSES,
        "dev" => &["block", "char"],
        // Where the control groups mount.
        "fs" => &["cgroup"],
        _ => match at.strip_prefix("bus/").and_then(|bus| bus.split_once('/')) {
            None if at.starts_with("bus/") => &["devices", "drivers"],
            Some((bus, "drivers")) => return drivers(bus),
            _ => &[],
        },
    };
    fixed.iter().map(|name| name.to_string()).collect()
}

/// The drivers that have a device of `bus`.
fn drivers(bus: &str) -> Vec<String> {
    let devices = device::all();
    let on = devices.iter().filter(|device| device.is_of("bus", bus));
    on.filter_map(|device| device.driver())
        .map(ToString::to_string)
        .collect()
}

/// The links in the directory `at`, each with the path of what it leads to.
pub fn links(at: &str, net: &Net) -> Vec<(String, String)> {
    let (first, rest) = at.split_once('/').unwrap_or((at, ""));
    if !matches!(first, "block" | "bus" | "class" | "dev") {
        return Vec::new();
    }
    let devices = device::all();
    let mut links = Vec::new();
    let mut add = |name: String, path: &str| links.push((name, path.to_string()));
    let (place, inner) = rest.split_once('/').unwrap_or((rest, ""));
    for device in &devices {
        let there = match first {
            "block" => matches!(&device.what, What::Block(block) if block.partition.is_none()),
            "dev" => {
                let Some((dev, ..)) = device.node() else {
                    continue;
                };
                if place == kind_of(&device.what) {
                    add(format!("{}:{}", dev.major, dev.minor), &device.path);
                }
                continue;
            }
            "class" => device.is_of("class", place),
            _ => {
                let driver = inner.strip_prefix("drivers/");
                let wanted = inner == "devices" || driver.is_some() && driver == device.driver();
                wanted && device.is_of("bus", place)
            }
        };
        if there {
            add(device.name.clone(), &device.path);
        }
    }
    if at == "class/net" {
        for link in &net.config().links {
            add(link.interface.name.to_string(), &link.interface.path());
        }
    }
    links
}

/// Where in `dev` the number of a device is.
fn kind_of(what: &What) -> &'static str {
    match what {
        What::Block(_) => "block",
        _ => "char",
    }
}
