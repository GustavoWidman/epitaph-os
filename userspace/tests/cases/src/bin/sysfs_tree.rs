//! The tree of `/sys`: every device found by a link in `class`, `bus`,
//! `block` and `dev` is there, with the files that udev reads, and nothing
//! but its own files takes changes.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces::with_sys;
use cases::net::if_index;
use cases::netlink::{
    self, link_of, IFLA_CARRIER_CHANGES, IFLA_CARRIER_DOWN_COUNT, IFLA_CARRIER_UP_COUNT,
};
use cases::raw::{at, call, text, Sys, CWD, EACCES, EINVAL, EPERM};

fn path(path: impl AsRef<Path>) -> PathBuf {
    Path::new("/sys").join(path)
}

fn read(file: &Path) -> String {
    must(fs::read_to_string(file), &file.display().to_string())
}

fn names(directory: &Path) -> Vec<String> {
    let what = directory.display().to_string();
    let entries = must(fs::read_dir(directory), &what);
    let name = |entry: std::io::Result<fs::DirEntry>| must(entry, &what).file_name();
    let mut names: Vec<String> = entries
        .map(|entry| name(entry).into_string().unwrap_or_default())
        .collect();
    names.sort();
    names
}

/// What a link leads to, which it says from where it is.
fn followed(link: &Path) -> PathBuf {
    let what = link.display().to_string();
    let said = must(fs::read_link(link), &what);
    expect(said.starts_with(".."), true, &what);
    must(fs::canonicalize(link), &what)
}

/// The keys of the `uevent` file of a device.
fn keys(device: &Path) -> BTreeMap<String, String> {
    let file = device.join("uevent");
    let lines = read(&file);
    let lines = lines.lines().filter(|line| !line.is_empty());
    let pairs = lines.map(|line| match line.split_once('=') {
        Some((key, value)) => (key.to_string(), value.to_string()),
        None => fail(format!("{}: {line:?}", file.display())),
    });
    pairs.collect()
}

/// A device that `link` in the directory `of` of a bus or a class leads to.
fn device(of: &Path, link: &Path) {
    let what = link.display().to_string();
    let device = followed(link);
    expect(device.starts_with("/sys/devices"), true, &what);
    expect(device.file_name(), link.file_name(), &what);
    expect(followed(&device.join("subsystem")), of.into(), &what);
    let keys = keys(&device);
    if let Some(major) = keys.get("MAJOR") {
        let number = format!("{major}:{}", keys["MINOR"]);
        expect(read(&device.join("dev")), number.clone() + "\n", &what);
        let kind = match of.ends_with("block") {
            true => "block",
            false => "char",
        };
        let by_number = path("dev").join(kind).join(number);
        expect(followed(&by_number), device.clone(), &what);
        expect(keys.contains_key("DEVNAME"), true, &what);
    }
    if let Some(driver) = keys.get("DRIVER") {
        let directory = of.join("drivers").join(driver);
        expect(followed(&device.join("driver")), directory.clone(), &what);
        let name = link.file_name().unwrap_or_default();
        expect(followed(&directory.join(name)), device.clone(), &what);
    }
    // What is no part of the machine may still say which device it is about.
    let on = device.join("device");
    let part = !device.starts_with("/sys/devices/virtual");
    if of.starts_with("/sys/class") && part && on.exists() {
        expect(device.starts_with(followed(&on)), true, &what);
    }
}

fn devices() {
    let classes = names(&path("class"));
    for class in ["hwmon", "power_supply", "powercap", "watchdog"] {
        // The x86_64 Linux guest builds watchdog as a module outside the initramfs.
        if class == "watchdog" && cfg!(target_arch = "x86_64") && !cases::turns::is_epitaph() {
            assert!(!path("class/watchdog").exists());
            continue;
        }
        assert!(classes.iter().any(|name| name == class), "missing {class}");
        expect(names(&path("class").join(class)), Vec::new(), class);
    }
    let mut found = 0;
    for class in classes {
        let of = path("class").join(class);
        for name in names(&of) {
            let link = of.join(&name);
            // A class may have files of its own.
            if must(fs::symlink_metadata(&link), &name).is_symlink() {
                device(&of, &link);
                found += 1;
            }
        }
    }
    for bus in names(&path("bus")) {
        let of = path("bus").join(bus);
        for name in names(&of.join("devices")) {
            device(&of, &of.join("devices").join(name));
            found += 1;
        }
    }
    expect(found > 10, true, "that there are devices");
    for name in names(&path("block")) {
        let found = followed(&path("block").join(&name));
        expect(found, followed(&path("class/block").join(&name)), &name);
    }
    for (number, name) in [("1:3", "mem/null"), ("5:0", "tty/tty")] {
        let found = followed(&path("dev/char").join(number));
        expect(found, path("devices/virtual").join(name), number);
    }
    let null = path("class/mem/null");
    let perm = keys(&null).remove("DEVMODE");
    expect(perm, Some("0666".into()), "the permissions of null");
    let console = read(&path("class/tty/console/active"));
    let last = console.split_whitespace().last().unwrap_or_default();
    expect(path("class/tty").join(last).exists(), true, "the console");
}

/// A listing says of each entry what `stat` does, and says the same again.
fn listed() {
    for directory in ["", "class", "class/mem", "class/mem/null", "bus/pci"] {
        let directory = path(directory);
        let what = directory.display().to_string();
        for entry in must(fs::read_dir(&directory), &what) {
            let entry = must(entry, &what);
            let name = entry.path().display().to_string();
            let seen = must(fs::symlink_metadata(entry.path()), &name);
            expect(must(entry.file_type(), &name), seen.file_type(), &name);
            let mounted = seen.dev() != must(fs::metadata(&directory), &what).dev();
            expect(
                mounted || entry.path().ends_with("..") || seen.ino() != 0,
                true,
                &name,
            );
        }
        expect(names(&directory), names(&directory), &what);
    }
}

fn clocksource() {
    let clock = path("devices/system/clocksource/clocksource0");
    let current = read(&clock.join("current_clocksource"));
    let available = read(&clock.join("available_clocksource"));
    assert!(available
        .split_whitespace()
        .any(|name| name == current.trim()));
    #[cfg(target_arch = "aarch64")]
    expect(current.trim(), "arch_sys_counter", "the counter");
}

fn processors() {
    let cpus = path("devices/system/cpu");
    let online = read(&cpus.join("online"));
    expect(read(&cpus.join("present")), online, "the processors");
    for cpu in names(&cpus).into_iter().filter(|name| {
        name.strip_prefix("cpu")
            .is_some_and(|id| id.parse::<usize>().is_ok())
    }) {
        let online = cpus.join(&cpu).join("online");
        // Nothing turns the first processor of x86 off.
        if cpu == "cpu0" && cfg!(target_arch = "x86_64") {
            expect(online.exists(), false, "cpu0/online");
        } else {
            expect(read(&online), "1\n".into(), &cpu);
        }
    }
    let first = cpus.join("cpu0");
    for (file, wanted) in [("core_id", "0\n"), ("thread_siblings_list", "0\n")] {
        let file = first.join("topology").join(file);
        expect(read(&file), wanted.into(), &file.display().to_string());
    }
    let node = path("devices/system/node/node0");
    expect(followed_to(&node.join("cpu0")), first, "node 0");
    let memory = read(&node.join("meminfo"));
    expect(memory.starts_with("Node 0 MemTotal:"), true, "its memory");
}

fn followed_to(link: &Path) -> PathBuf {
    must(fs::canonicalize(link), &link.display().to_string())
}

/// Whether the configuration space `config` lists a capability of PCI
/// Express.
fn is_express(config: &[u8]) -> bool {
    const LISTED: u8 = 1 << 4;
    const EXPRESS: u8 = 0x10;
    let mut at = match config[6] & LISTED {
        0 => 0,
        _ => usize::from(config[0x34] & 0xfc),
    };
    // As many as fit, should the list lead back into itself.
    for _ in 0..48 {
        if at < 0x40 || config[at] == EXPRESS {
            break;
        }
        at = usize::from(config[at + 1] & 0xfc);
    }
    at >= 0x40 && config[at] == EXPRESS
}

/// A function of the bus, whose configuration starts with what its files
/// say.
fn function(name: &str) {
    let function = path("bus/pci/devices").join(name);
    let config = must(fs::read(function.join("config")), "its configuration");
    let number = |file: &str| {
        let text = read(&function.join(file));
        let digits = text.trim().strip_prefix("0x").unwrap_or_default();
        must(u32::from_str_radix(digits, 16), file)
    };
    let half = |at: usize| u32::from(u16::from_le_bytes([config[at], config[at + 1]]));
    expect(number("vendor"), half(0), "its vendor");
    expect(number("device"), half(2), "its device number");
    let class = number("class");
    expect(class >> 8, half(10), "its class");
    expect(class & 0xff, u32::from(config[9]), "its interface");
    expect(number("revision"), u32::from(config[8]), "its revision");
    let size = must(fs::metadata(function.join("config")), "its length").len();
    expect(config.len() as u64, size, "its length");
    // Linux tries the longer one of a host bridge, whatever that lists.
    const HOST_BRIDGE: u32 = 0x0600;
    if class >> 8 != HOST_BRIDGE {
        let length = if is_express(&config) { 4096 } else { 256 };
        expect(size, length, "the length of its kind");
    }
    let card = (number("subsystem_vendor"), number("subsystem_device"));
    if config[14] & 0x7f == 0 {
        expect(card, (half(0x2c), half(0x2e)), "its card");
    }
    let keys = keys(&function);
    expect(&keys["PCI_SLOT_NAME"][..], name, "where it is");
    let id = format!("{:04X}:{:04X}", half(0), half(2));
    expect(&keys["PCI_ID"], &id, "what it is");
    let modalias = format!(
        "pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{:02X}sc{:02X}i{:02X}",
        half(0),
        half(2),
        card.0,
        card.1,
        class >> 16,
        class >> 8 & 0xff,
        class & 0xff,
    );
    expect(&keys["MODALIAS"], &modalias, "what it matches");
    let file = read(&function.join("modalias"));
    expect(file.trim(), &modalias[..], "modalias");
    let resource = read(&function.join("resource"));
    expect(resource.lines().count() >= 7, true, "its addresses");
    for line in resource.lines() {
        expect(line.split(' ').count(), 3, line);
        expect(line.len(), 3 * 18 + 2, line);
    }
}

fn functions() {
    let names = names(&path("bus/pci/devices"));
    expect(names.is_empty(), false, "that there are functions");
    names.iter().for_each(|name| function(name));
}

fn code<T>(result: std::io::Result<T>) -> i32 {
    result.err().and_then(|err| err.raw_os_error()).unwrap_or(0)
}

/// A multi-queue TUN device shows one directory in each direction for each
/// attached file. A detached file still open on the device has none.
fn queues() {
    use cases::tunnel::{Tunnel, IFF_ATTACH_QUEUE, IFF_DETACH_QUEUE, IFF_MULTI_QUEUE, IFF_TUN};

    let open = || Tunnel::new("queues0", IFF_TUN | IFF_MULTI_QUEUE);
    let directory = path("class/net/queues0/queues");
    let check = |wanted: &[&str]| {
        let listed = names(&directory);
        assert_eq!(listed, wanted);
        for name in listed {
            assert!(directory.join(name).is_dir());
        }
    };
    let one = &["rx-0", "tx-0"];
    let two = &["rx-0", "rx-1", "tx-0", "tx-1"];
    let first = open();
    check(one);
    let changes = || {
        ["carrier_changes", "carrier_up_count", "carrier_down_count"].map(|name| {
            let file = path("class/net/queues0").join(name);
            must(read(&file).trim().parse::<u32>(), name)
        })
    };
    let told = || {
        let link = link_of(&netlink::open(0), if_index("queues0"), 1);
        let kinds = [
            IFLA_CARRIER_CHANGES,
            IFLA_CARRIER_UP_COUNT,
            IFLA_CARRIER_DOWN_COUNT,
        ];
        kinds.map(|kind| {
            let count = link.attr(16, kind).and_then(|count| count.try_into().ok());
            u32::from_ne_bytes(count.unwrap_or_else(|| fail(format!("no attribute {kind}"))))
        })
    };
    let [total, up, down] = changes();
    expect(told(), [total, up, down], "carrier changes by netlink");
    for value in [0, 0, 1] {
        must(first.set(cases::tunnel::TUNSETCARRIER, value), "carrier");
    }
    expect(changes(), [total + 2, up + 1, down + 1], "carrier changes");
    expect(told(), changes(), "carrier changes by netlink");
    let second = open();
    check(two);
    must(second.queue(IFF_DETACH_QUEUE), "detach");
    check(one);
    must(second.queue(IFF_ATTACH_QUEUE), "attach");
    check(two);
    drop(first);
    check(one);
}

fn changes() {
    let open = |file: &str, write: bool| {
        let mut options = OpenOptions::new();
        code(options.read(!write).write(write).open(path(file)))
    };
    expect(
        open("bus/pci/uevent", false),
        EACCES,
        "what only takes writes",
    );
    expect(open("bus/pci/uevent", true), 0, "what takes writes");
    expect(open("class/mem/null/dev", true), EACCES, "what only tells");
    expect(open("class/mem/null/uevent", true), 0, "what does both");
    let here = path("kernel");
    let new = here.join("new");
    let made = OpenOptions::new().write(true).create_new(true).open(&new);
    expect(code(made), EACCES, "a new file");
    expect(code(fs::create_dir(&new)), EPERM, "a new directory");
    expect(code(symlink("x", &new)), EPERM, "a new link");
    let file = here.join("uevent_seqnum");
    expect(code(fs::remove_file(&file)), EPERM, "the end of a file");
    expect(
        code(fs::remove_dir(path("fs"))),
        EPERM,
        "that of a directory",
    );
    let renamed = fs::rename(&file, here.join("another"));
    expect(code(renamed), EPERM, "another name");
    // `test -w` and what systemd asks before it starts udevd.
    const W_OK: u64 = 2;
    let root: CString = text("/sys");
    let writable = call(Sys::faccessat2, [CWD, at(&root), W_OK, 0]);
    expect(writable, Ok(0), "that /sys takes changes");
    // To truncate is nothing, which a shell does before it writes.
    let uevent = path("class/mem/null/uevent");
    let mut options = OpenOptions::new();
    let truncated = options
        .write(true)
        .truncate(true)
        .custom_flags(0)
        .open(uevent);
    expect(code(truncated), 0, "a file cut to nothing");
    let wrong = fs::write(path("class/mem/null/uevent"), "nothing");
    expect(code(wrong), EINVAL, "what it does not take");
}

fn main() {
    with_sys(|| {
        devices();
        listed();
        clocksource();
        processors();
        functions();
        queues();
        changes();
    });
}
