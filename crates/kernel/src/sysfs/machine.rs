//! What in the tree is of no one device: its buses and classes, where the
//! devices are found again as links, and what the kernel tells of itself.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use ::cgroup::number::{int, trimmed};
use ::uevent::{Event, Request};
use abi::Errno;
use errata::leaks::Leak;
use vfs::{Dev, Result};

use super::{
    device::list,
    file::{count, File, Files, Read, Table, PAGE},
    split,
};
use crate::{
    arch,
    block::zram,
    device::{self, Subsystem, What},
    dmi, firmware,
    fs::ext4::faults,
    inet::netfilter,
    kexec,
    namespace::Net,
    netdev::netlink::uevent,
    percpu::{self, MAX_CPUS},
    process,
};

/// Linux names for facilities linked into the kernel. These have no load
/// address, sections, reference count or unload operation.
const BUILTINS: &[&str] = &[
    "8021q",
    "af_packet",
    "ahci",
    "arpt_mangle",
    "br_netfilter",
    "bridge",
    "cdc_ether",
    "cdrom",
    "configfs",
    "e1000e",
    "ebt_802_3",
    "ebt_among",
    "ebt_arp",
    "ebt_arpreply",
    "ebt_dnat",
    "ebt_ip",
    "ebt_ip6",
    "ebt_limit",
    "ebt_mark",
    "ebt_mark_m",
    "ebt_nflog",
    "ebt_pkttype",
    "ebt_redirect",
    "ebt_snat",
    "ebt_stp",
    "ebt_vlan",
    "evdev",
    "ext4",
    "fou",
    "fou6",
    "gre",
    "hid",
    "hid_generic",
    "igb",
    "inet_diag",
    "ip6_gre",
    "ip6_tables",
    "ip6_tunnel",
    "ip6t_REJECT",
    "ip6t_rpfilter",
    "ip6table_filter",
    "ip6table_mangle",
    "ip6table_nat",
    "ip6table_raw",
    "ip6table_security",
    "ip_gre",
    "ip_set",
    "ip_set_bitmap_ip",
    "ip_set_bitmap_ipmac",
    "ip_set_bitmap_port",
    "ip_set_hash_ip",
    "ip_set_hash_ipmark",
    "ip_set_hash_ipport",
    "ip_set_hash_ipportip",
    "ip_set_hash_ipportnet",
    "ip_set_hash_mac",
    "ip_set_hash_net",
    "ip_set_hash_netiface",
    "ip_set_hash_netnet",
    "ip_set_hash_netport",
    "ip_set_list_set",
    "ip_tables",
    "ip_tunnel",
    "ipip",
    "ipt_REJECT",
    "ipt_rpfilter",
    "iptable_filter",
    "iptable_mangle",
    "iptable_nat",
    "iptable_raw",
    "iptable_security",
    "ipv6",
    "jbd2",
    "libahci",
    "libata",
    "loop",
    "macvlan",
    "nf_conncount",
    "nf_conntrack",
    "nf_conntrack_bridge",
    "nf_conntrack_netlink",
    "nf_dup_netdev",
    "nf_log_syslog",
    "nf_nat",
    "nf_reject_ipv4",
    "nf_reject_ipv6",
    "nf_socket_ipv4",
    "nf_socket_ipv6",
    "nf_tables",
    "nfnetlink_log",
    "nfnetlink_queue",
    "nft_chain_nat",
    "nft_compat",
    "nft_connlimit",
    "nft_ct",
    "nft_dup_netdev",
    "nft_fib",
    "nft_fib_inet",
    "nft_fib_ipv4",
    "nft_fib_ipv6",
    "nft_fwd_netdev",
    "nft_hash",
    "nft_limit",
    "nft_log",
    "nft_masq",
    "nft_meta_bridge",
    "nft_nat",
    "nft_numgen",
    "nft_queue",
    "nft_quota",
    "nft_redir",
    "nft_reject",
    "nft_reject_bridge",
    "nft_reject_inet",
    "nft_socket",
    "nvme",
    "nvme_core",
    "overlay",
    "rndis_host",
    "sch_codel",
    "sch_fq",
    "sch_fq_codel",
    "sch_prio",
    "sch_tbf",
    "scsi_mod",
    "sd_mod",
    "sit",
    "sr_mod",
    "tcp_diag",
    "tun",
    "udp_diag",
    "usb_storage",
    "usbcore",
    "usbhid",
    "usbnet",
    "veth",
    "virtio_blk",
    "virtio_net",
    "virtio_pci",
    "virtio_pci_modern_dev",
    "virtio_scsi",
    "wireguard",
    "x_tables",
    "xhci_hcd",
    "xhci_pci",
    "xt_CT",
    "xt_DSCP",
    "xt_LOG",
    "xt_MASQUERADE",
    "xt_NETMAP",
    "xt_NFLOG",
    "xt_NFQUEUE",
    "xt_REDIRECT",
    "xt_TCPMSS",
    "xt_addrtype",
    "xt_comment",
    "xt_connlimit",
    "xt_connmark",
    "xt_conntrack",
    "xt_dscp",
    "xt_iprange",
    "xt_length",
    "xt_limit",
    "xt_mac",
    "xt_mark",
    "xt_multiport",
    "xt_nat",
    "xt_owner",
    "xt_physdev",
    "xt_pkttype",
    "xt_recent",
    "xt_set",
    "xt_state",
    "xt_statistic",
    "xt_tcpudp",
    "zram",
];

const CONNTRACK: &[File<()>] = &[File {
    name: "hashsize",
    read: Read::Private(|_| Ok(netfilter::proc_buckets(&Net::INITIAL))),
    write: Some(|_, text| netfilter::set_buckets(&Net::current(), count(text)?)),
}];

const PROCESSORS: &[File<()>] = &[
    File::fixed("isolated", "\n"),
    File::text("kernel_max", |_| Ok(format!("{}\n", MAX_CPUS - 1))),
    File::fixed("offline", "\n"),
    File::text("online", |_| Ok(list(percpu::online()))),
    File::text("possible", |_| Ok(list(percpu::online()))),
    File::text("present", |_| Ok(list(percpu::online()))),
];

/// What programs can find out through the CPU that they may not read. Linux has
/// `old_microcode` too, by a list of the latest that changes every few months.
const LEAKS: &[File<()>] = &[
    File::text("gather_data_sampling", |_| told(Leak::GatherDataSampling)),
    File::text("ghostwrite", |_| told(Leak::GhostWrite)),
    File::text("indirect_target_selection", |_| {
        told(Leak::IndirectTargetSelection)
    }),
    File::text("itlb_multihit", |_| told(Leak::ItlbMultihit)),
    File::text("l1tf", |_| told(Leak::L1tf)),
    File::text("mds", |_| told(Leak::Mds)),
    File::text("meltdown", |_| told(Leak::Meltdown)),
    File::text("mmio_stale_data", |_| told(Leak::MmioStaleData)),
    File::text("reg_file_data_sampling", |_| {
        told(Leak::RegisterFileDataSampling)
    }),
    File::text("retbleed", |_| told(Leak::Retbleed)),
    File::text("spec_rstack_overflow", |_| told(Leak::ReturnStackOverflow)),
    File::text("spec_store_bypass", |_| told(Leak::StoreBypass)),
    File::text("spectre_v1", |_| told(Leak::SpectreV1)),
    File::text("spectre_v2", |_| told(Leak::SpectreV2)),
    File::text("srbds", |_| told(Leak::Srbds)),
    File::text("tsa", |_| told(Leak::Tsa)),
    File::text("tsx_async_abort", |_| told(Leak::TsxAsyncAbort)),
    File::text("vmscape", |_| told(Leak::VmScape)),
];

fn told(leak: Leak) -> Result<String> {
    Ok(format!("{}\n", arch::leak(leak)))
}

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

/// The note that Linux has about its build under the name that `uname` gives
/// here as well: `LINUX_ELFNOTE_BUILD_SALT`, with an empty string.
#[repr(C, align(4))]
struct SaltNote {
    sizes: [u32; 2],
    kind: u32,
    name: [u8; 8],
    salt: [u8; 4],
}

#[used]
#[unsafe(link_section = ".note.Linux")]
static SALT: SaltNote = SaltNote {
    sizes: [6, 1],
    kind: 0x100,
    name: *b"Linux\0\0\0",
    salt: [0; 4],
};

/// The ELF notes of the kernel's own file, of which the linker makes the one
/// with the build ID.
fn notes() -> &'static [u8] {
    unsafe extern "C" {
        static __notes_start: u8;
        static __notes_end: u8;
    }
    let (start, end) = (&raw const __notes_start, &raw const __notes_end);
    // SAFETY: the linker script puts both around one section that nothing
    // writes to.
    unsafe { core::slice::from_raw_parts(start, end.offset_from_unsigned(start)) }
}

const KERNEL: &[File<()>] = &[
    File::fixed("address_bits", "64\n"),
    File::fixed("cpu_byteorder", "little\n"),
    // Programs may have capabilities of their own.
    File::fixed("fscaps", "1\n"),
    // No kernel can be kept ready for a crash.
    File::fixed("kexec_crash_loaded", "0\n"),
    File {
        name: "epitaph_handover",
        read: Read::Private(|_| process::survey::report()),
        write: None,
    },
    File::text("kexec_loaded", |_| {
        Ok(format!("{}\n", u8::from(kexec::is_loaded())))
    }),
    File {
        name: "notes",
        read: Read::Bytes(|_| Ok(notes().to_vec()), |_| notes().len() as u64),
        write: None,
    },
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

/// What the firmware left, on a machine that started through UEFI.
const FIRMWARE: &[File<()>] = &[
    File {
        name: "systab",
        read: Read::Private(|_| Ok(firmware::tables())),
        write: None,
    },
    File::fixed("fw_platform_size", "64\n"),
    #[cfg(target_arch = "x86_64")]
    File::text("fw_vendor", |_| Ok(address(|system| system.vendor))),
    #[cfg(target_arch = "x86_64")]
    File::text("runtime", |_| Ok(address(|system| system.runtime))),
    #[cfg(target_arch = "x86_64")]
    File::text("config_table", |_| {
        Ok(address(|system| system.configuration))
    }),
];

#[cfg(target_arch = "x86_64")]
fn address(of: fn(&efi::table::SystemTable) -> u64) -> String {
    format!("{:#x}\n", firmware::system().map_or(0, of))
}

/// What adds and removes disks in memory.
const ZRAM: &[File<()>] = &[
    File {
        name: "hot_add",
        read: Read::Private(|()| zram::hot_add()),
        write: None,
    },
    File {
        name: "hot_remove",
        read: Read::Never,
        write: Some(|(), text| {
            let number = int(trimmed(text)?)?;
            zram::remove(u32::try_from(number).map_err(|_| Errno::EINVAL)?)
        }),
    },
];

const TABLES: &[Table<()>] = &[
    table("kernel/mm/hugepages/hugepages-2048kB", HUGE),
    table("class/zram-control", ZRAM),
    table("devices/system/clocksource/clocksource0", CLOCKSOURCE),
    table("devices/system/cpu", PROCESSORS),
    table("devices/system/cpu/smt", THREADS),
    table("devices/system/cpu/vulnerabilities", LEAKS),
    table("devices/system/node", NODES),
    table("kernel", KERNEL),
    table("module/configfs", &[File::fixed("version", "0.0.2\n")]),
    table("module/nf_conntrack/parameters", CONNTRACK),
];

const fn table(directory: &'static str, files: &'static [File<()>]) -> Table<'static, ()> {
    Table {
        directory,
        files,
        of: &(),
    }
}

/// The `uevent` file of a built-in module, bus or driver, through which a program has the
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
    let mut files: Vec<&dyn Files> = TABLES.iter().map(|table| table as _).collect();
    const SMBIOS: &Table<()> = &table("firmware/dmi/tables", dmi::TABLES);
    if dmi::is_there() {
        files.push(SMBIOS);
    }
    const EFI: &Table<()> = &table("firmware/efi", FIRMWARE);
    if firmware::is_there() {
        files.push(EFI);
    }
    let ext4 = at.strip_prefix("fs/ext4/").and_then(faults::Watched::on);
    let ext4 = ext4.as_ref().map(|of| Table {
        directory: at,
        files: faults::FILES,
        of,
    });
    if let Some(ext4) = &ext4 {
        files.push(ext4);
    }
    let mut parts = at.split('/');
    let subsystem = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("module"), Some(_), None, None) => "module",
        (Some("bus"), Some(_), None, None) => "bus",
        (Some("bus"), Some(_), Some("drivers"), Some(_)) => "drivers",
        _ => return then(&files),
    };
    let event = Uevent {
        directory: at,
        subsystem,
    };
    files.push(&event);
    then(&files)
}

/// The directories in the directory `at` that are there whatever is in them.
pub fn directories(at: &str) -> Vec<String> {
    let fixed: &[&str] = match at {
        "" => &[
            "block", "bus", "class", "dev", "devices", "firmware", "fs", "kernel", "module",
            "power",
        ],
        "kernel" => &["config", "debug", "tracing"],
        "module" => BUILTINS,
        "bus" => &Subsystem::BUSES,
        "class" => &Subsystem::CLASSES,
        "dev" => &["block", "char"],
        // Where the firmware's variables mount.
        "firmware/efi" if firmware::is_there() => &["efivars"],
        // Where the control groups mount, what ext4 tells of damage, what
        // controls the servers of filesystems, and the last lines of a kernel
        // that failed.
        "fs" => &["cgroup", "ext4", "fuse", "pstore"],
        "fs/ext4" => return faults::Watched::names(),
        "fs/fuse" => &["connections"],
        _ => match at.strip_prefix("bus/").and_then(|bus| bus.split_once('/')) {
            None if at.starts_with("bus/") => &["devices", "drivers"],
            Some((bus, "drivers")) => return drivers(bus),
            _ => &[],
        },
    };
    let there = |name: &&&str| at != "class" || **name != "dmi" || dmi::is_there();
    let names = fixed.iter().filter(there);
    names.map(|name| name.to_string()).collect()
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
/// They are only the ones called `wanted`, if that is given.
pub fn links(at: &str, wanted: Option<&str>, net: &Net) -> Vec<(String, String)> {
    let (first, rest) = at.split_once('/').unwrap_or((at, ""));
    if !matches!(first, "block" | "bus" | "class" | "dev") {
        return Vec::new();
    }
    let devices = device::all();
    let mut links = Vec::new();
    let mut add = |name: String, path: &str| links.push((name, path.to_string()));
    let (place, inner) = rest.split_once('/').unwrap_or((rest, ""));
    let number = |wanted: &str| {
        let (major, minor) = wanted.split_once(':')?;
        Some(Dev::new(major.parse().ok()?, minor.parse().ok()?))
    };
    let number = wanted.map(number);
    for device in devices.iter() {
        // Few devices have the name, and it is quick to compare.
        if first != "dev" && wanted.is_some_and(|wanted| wanted != device.name) {
            continue;
        }
        let there = match first {
            "block" => matches!(&device.what, What::Block(block) if block.partition.is_none()),
            "dev" => {
                let Some((dev, ..)) = device.node() else {
                    continue;
                };
                let is_wanted = number.is_none_or(|number| number == Some(dev));
                if is_wanted && place == kind_of(&device.what) {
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
        for link in net.config().links.iter() {
            let path = link.interface.path();
            let (_, name) = split(path);
            if wanted.is_none_or(|wanted| wanted == name) {
                add(name.into(), path);
            }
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
