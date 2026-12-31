//! What has to be there before the first unit: the kernel's filesystems, the
//! host's identity, and the units that are made rather than read.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use unit::command_line;
use unit::config::exec::COREDUMP_FILTER;
use unit::defaults::Barriers;
use unit::generate::{self, Found, Generated};
use unit::journal::{Id, Identity};
use unit::load::snapshot::{Snapshot, Tree};
use unit::load::Files;
use unit::specifier::Host;
use unit::system_conf::{self, SystemConf};
use unit::value::SEC;
use unit::virtualization::Signs;
use unit::words::{self, Environment};
use unit::zone::{self, Zones};

use super::directories::make_directories;
use super::paths::is_mount_point;
use crate::sys;

pub const LOCAL_ZONE: &str = "/etc/localtime";

/// Has the clock show UTC, which the kernel read from a hardware clock that
/// may show local time. The first time zone that the kernel hears of moves the
/// clock, so a clock that is right gets that of UTC before anybody else sets
/// one.
pub fn settle_clock() -> io::Result<()> {
    let adjtime = fs::read_to_string("/etc/adjtime").unwrap_or_default();
    if !zone::is_hardware_clock_local(&adjtime) {
        // A container may not do that, and need not.
        let _ = sys::set_kernel_zone(0);
        return Ok(());
    }
    let zones = Zones::new(zone_file);
    let now = (sys::clock().realtime / SEC) as i64;
    sys::set_kernel_zone(zones.local().minutes_west(now))
}

/// Linux takes the datagram queue length at socket creation. The byte
/// buffer alone does not let a burst of small notifications or journal
/// records through. Leave larger limits and read-only systems alone.
pub fn datagram_queues() {
    const PATH: &str = "/proc/sys/net/unix/max_dgram_qlen";
    if read_line(PATH).parse::<u32>().is_ok_and(|n| n < 512) {
        let _ = fs::write(PATH, "512\n");
    }
}

/// Where a kernel that started through UEFI has the firmware's variables.
const VARIABLES: &str = "/sys/firmware/efi/efivars";
/// Where the last lines of a kernel that failed are.
const CRASHES: &str = "/sys/fs/pstore";

/// Mounts what the kernel offers, unless it is there already.
pub fn mount_kernel_filesystems() -> Vec<String> {
    use libc::{MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_STRICTATIME};
    let safe = MS_NOSUID | MS_NOEXEC | MS_NODEV;
    let mounts = [
        ("proc", "/proc", safe, ""),
        ("sysfs", "/sys", safe, ""),
        ("devtmpfs", "/dev", MS_NOSUID | MS_STRICTATIME, "mode=0755"),
        (
            "tmpfs",
            "/run",
            MS_NOSUID | MS_NODEV | MS_STRICTATIME,
            "mode=0755,size=20%,nr_inodes=800k",
        ),
        (
            "tmpfs",
            "/dev/shm",
            MS_NOSUID | MS_NODEV | MS_STRICTATIME,
            "mode=01777",
        ),
        (
            "devpts",
            "/dev/pts",
            MS_NOSUID | MS_NOEXEC,
            "mode=0620,gid=5,ptmxmode=0666",
        ),
        (
            "cgroup2",
            super::cgroups::ROOT,
            safe,
            "nsdelegate,memory_recursiveprot",
        ),
    ];
    let mut problems = Vec::new();
    for (kind, place, flags, options) in mounts {
        if is_mount_point(place) {
            continue;
        }
        let _ = make_directories(place);
        let mounted = sys::mount(kind, place, kind, flags, options)
            // An older kernel may not know every option.
            .or_else(|_| sys::mount(kind, place, kind, flags, ""));
        if let Err(error) = mounted {
            problems.push(format!("cannot mount {kind} on {place}: {error}"));
        }
    }
    // The firmware may have no variables that a system can read.
    if Path::new(VARIABLES).is_dir() && !is_mount_point(VARIABLES) {
        let _ = sys::mount("efivarfs", VARIABLES, "efivarfs", safe, "");
    }
    // Linux has it only with a module, which may come later.
    if Path::new(CRASHES).is_dir() && !is_mount_point(CRASHES) {
        let _ = sys::mount("pstore", CRASHES, "pstore", safe, "");
    }
    problems
}

/// The same disk boots on Linux, which has no translator call.
pub fn install_translator(host: &Host) -> io::Result<()> {
    if !host.kernel_release.contains("epitaph") {
        return Ok(());
    }
    let file = match fs::File::open("/usr/lib/epitaph/translator") {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    epitaph::translation::install(Some(file.as_raw_fd()))
        .map_err(|error| io::Error::from_raw_os_error(error.0))
}

/// Brings the loopback device up, which nothing else does.
pub fn start_loopback() -> io::Result<()> {
    // SAFETY: zeroes are a valid request, which outlives the calls.
    unsafe {
        let socket = sys::owned(libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
        ))?;
        let mut request: libc::ifreq = std::mem::zeroed();
        for (to, from) in request.ifr_name.iter_mut().zip(b"lo") {
            *to = *from as libc::c_char;
        }
        sys::check(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as _,
            &mut request,
        ))?;
        request.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
        sys::check(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &request,
        ))
        .map(drop)
    }
}

fn read_line(path: &str) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.trim().to_string()
}

/// `KEY=value` lines, with a shell's quotes.
fn variables(path: &str) -> Vec<(String, String)> {
    words::environment_file(&fs::read_to_string(path).unwrap_or_default())
}

/// A random ID must be available even before the random pool is seeded.
fn random_id() -> Option<Id> {
    Id::random(&read_line("/proc/sys/kernel/random/uuid"), || {
        let mut bytes = [0; 16];
        // SAFETY: bytes is writable for the size passed to getrandom.
        let count =
            unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_INSECURE) };
        if count != bytes.len() as isize {
            fs::File::open("/dev/urandom")
                .ok()?
                .read_exact(&mut bytes)
                .ok()?;
        }
        Some(bytes)
    })
}

/// The host and journal share the same checked IDs, including on first boot.
pub fn host(problems: &mut Vec<String>) -> (Host, bool, Identity) {
    let name = read_line("/etc/hostname");
    if !name.is_empty() {
        // SAFETY: the pointer and length are those of `name`.
        unsafe { libc::sethostname(name.as_ptr().cast(), name.len() as _) };
    }
    let existing = Id::parse(&read_line("/etc/machine-id"));
    let identity = Identity::resolve(
        sys::hostname(),
        &read_line("/proc/sys/kernel/random/boot_id"),
        existing,
        random_id,
        |id| {
            fs::write("/etc/machine-id", format!("{id}\n")).is_ok()
                && Id::parse(&read_line("/etc/machine-id")) == Some(id)
        },
        problems,
    );
    let machine = variables("/etc/machine-info");
    let pretty = machine.iter().find(|(key, _)| key == "PRETTY_HOSTNAME");
    let hostname = identity.hostname.clone();
    let host = Host {
        architecture: match std::env::consts::ARCH {
            "x86_64" => "x86-64",
            "aarch64" => "arm64",
            other => other,
        }
        .to_string(),
        boot_id: identity.boot.to_string(),
        machine_id: identity.machine.to_string(),
        pretty_hostname: pretty.map_or(hostname.clone(), |(_, name)| name.clone()),
        hostname,
        kernel_release: kernel_release(),
        memory: memory(),
        tasks: ["pid_max", "threads-max"]
            .into_iter()
            .filter_map(|most| read_line(&format!("/proc/sys/kernel/{most}")).parse().ok())
            .min()
            .unwrap_or(0),
        os_release: variables("/etc/os-release"),
        zones: Zones::new(zone_file),
        virtualization: virtualization(),
        coredump_filter: u64::from_str_radix(&read_line("/proc/self/coredump_filter"), 16)
            .unwrap_or(COREDUMP_FILTER),
    };
    (host, existing.is_none(), identity)
}

pub fn kernel_release() -> String {
    read_line("/proc/sys/kernel/osrelease")
}

fn virtualization() -> &'static str {
    let firmware = [
        "product_name",
        "sys_vendor",
        "board_vendor",
        "bios_vendor",
        "product_version",
    ];
    // A property of the device tree ends with a zero byte.
    let property = |name: &str| {
        let text = read_line(&format!("/proc/device-tree/{name}"));
        text.split('\0').next().unwrap_or_default().to_string()
    };
    let nodes = fs::read_dir("/proc/device-tree").into_iter().flatten();
    let signs = Signs {
        firmware: firmware.map(|name| read_line(&format!("/sys/class/dmi/id/{name}"))),
        processor: hypervisor_letters(),
        hypervisor: property("hypervisor/compatible"),
        machine: property("compatible"),
        fw_cfg: nodes
            .flatten()
            .any(|node| node.file_name().to_string_lossy().contains("fw-cfg")),
        container: std::env::var("container").unwrap_or_default(),
    };
    signs.name()
}

#[cfg(target_arch = "x86_64")]
fn hypervisor_letters() -> Option<[u8; 12]> {
    use std::arch::x86_64::__cpuid;
    const HYPERVISOR: u32 = 1 << 31;
    let (basic, named) = (__cpuid(1), __cpuid(0x4000_0000));
    let mut letters = [0; 12];
    let parts = [named.ebx, named.ecx, named.edx].map(u32::to_le_bytes);
    letters.copy_from_slice(parts.as_flattened());
    (basic.ecx & HYPERVISOR != 0).then_some(letters)
}

#[cfg(not(target_arch = "x86_64"))]
fn hypervisor_letters() -> Option<[u8; 12]> {
    None
}

/// What a zone's clocks do, from the files that the C library reads too.
fn zone_file(name: Option<&str>) -> Option<Vec<u8>> {
    let Some(name) = name else {
        return fs::read(LOCAL_ZONE).ok();
    };
    ["/etc/zoneinfo", "/usr/share/zoneinfo"]
        .iter()
        .find_map(|directory| fs::read(format!("{directory}/{name}")).ok())
}

/// The memory of the machine, in bytes.
fn memory() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kilobytes = text.lines().find_map(|line| {
        let total = line.strip_prefix("MemTotal:")?;
        total.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()
    });
    kilobytes.unwrap_or(0) * 1024
}

/// `system.conf` and its drop-ins, each at its path with its text.
fn system_conf_files() -> Vec<(String, String)> {
    let names = |dir: &str| -> Vec<String> {
        let entries = fs::read_dir(dir).into_iter().flatten().flatten();
        entries
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect()
    };
    system_conf::files(|path| Path::new(path).exists(), names)
        .into_iter()
        .filter_map(|path| {
            let text = fs::read_to_string(&path).ok()?;
            Some((path, text))
        })
        .collect()
}

/// What `system.conf` and its drop-ins say of the manager.
pub fn system_settings() -> SystemConf {
    let files = system_conf_files();
    SystemConf::parse(files.iter().map(|(path, text)| (&**path, &**text)))
}

/// `fs.nr_open`, the most descriptors a process can be given.
pub fn nr_open() -> u64 {
    read_line("/proc/sys/fs/nr_open").parse().unwrap_or(1 << 20)
}

/// Turns core dumps off until `sysctl.d` says where they go, as services may
/// make them of any size.
pub fn hold_core_dumps() {
    let _ = fs::write("/proc/sys/kernel/core_pattern", "|/bin/false");
}

/// The environments of `system.conf`: the manager's own, and what every
/// service starts from.
pub struct Environments {
    pub manager: Environment,
    pub services: Environment,
}

pub fn environments(settings: &SystemConf) -> Environments {
    let mut services: Environment = BTreeMap::new();
    services.insert("PATH".to_string(), PROGRAMS.to_string());
    services.extend(
        variables("/etc/locale.conf")
            .into_iter()
            .filter(|(name, _)| name == "LANG" || name.starts_with("LC_")),
    );
    services.extend(settings.environment("DefaultEnvironment"));
    Environments {
        manager: settings.environment("ManagerEnvironment"),
        services,
    }
}

/// The directories of the unit files, by the manager's environment.
pub fn unit_paths(manager: &Environment) -> Vec<String> {
    unit::load::search_path(manager.get("SYSTEMD_UNIT_PATH").map(String::as_str))
}

/// Where programs are if nobody says otherwise.
const PROGRAMS: &str = "/run/current-system/sw/bin:/usr/bin:/usr/sbin:/bin:/sbin";
const EARLY: &str = "/run/systemd/generator.early";
const GENERATED: &str = "/run/systemd/generator";
const LATE: &str = "/run/systemd/generator.late";

/// The three directories that generators write into.
pub struct Directories {
    pub normal: &'static str,
    pub early: &'static str,
    pub late: &'static str,
}

impl Directories {
    /// Where units are read from.
    pub const LIVE: Directories = Directories {
        normal: GENERATED,
        early: EARLY,
        late: LATE,
    };

    /// In the order generators are told of them.
    pub fn all(&self) -> [&'static str; 3] {
        [self.normal, self.early, self.late]
    }
}

/// Where they write while the units of the last run are still read.
pub const STAGING: &str = "/run/systemd/generator.new";
pub const STAGED: Directories = Directories {
    normal: "/run/systemd/generator.new/normal",
    early: "/run/systemd/generator.new/early",
    late: "/run/systemd/generator.new/late",
};

/// The journal and its sockets belong to PID 1 for the whole boot.
const JOURNAL: &[&str] = &[
    "systemd-journald.service",
    "systemd-journald@.service",
    "systemd-journald@.socket",
    "systemd-journald-sync@.service",
    "systemd-journald.socket",
    "systemd-journald-dev-log.socket",
    "systemd-journald-audit.socket",
    "systemd-journalctl.socket",
    "systemd-journal-catalog-update.service",
    "systemd-journald-varlink@.socket",
    FLUSH,
];

/// The file of a unit that the system has, which may be a mask.
fn installed(unit_paths: &[String], name: &str) -> Option<PathBuf> {
    unit_paths
        .iter()
        .map(|directory| Path::new(directory).join(name))
        .find(|path| path.symlink_metadata().is_ok())
}

const FLUSH: &str = "systemd-journal-flush.service";

pub fn provided(writer: bool) -> &'static [&'static str] {
    if writer {
        &JOURNAL[..JOURNAL.len() - 1]
    } else {
        JOURNAL
    }
}

const FLUSH_UNIT: &str = "[Unit]
Description=Flush Journal to Persistent Storage
DefaultDependencies=no
ConditionPathExists=!/etc/initrd-release
After=systemd-remount-fs.service systemd-quotacheck-root.service systemd-journald.service
Wants=systemd-journald.service
RequiresMountsFor=/var/log/journal
Before=systemd-tmpfiles-setup.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=journalctl --flush
ExecStop=journalctl --smart-relinquish-var
TimeoutSec=90s
";

pub fn names_in(directory: &str) -> Vec<String> {
    let entries = fs::read_dir(directory).into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
}

pub fn generator_at(path: &str) -> Found {
    let Ok(metadata) = fs::metadata(path) else {
        return Found::Neither;
    };
    let null = metadata.file_type().is_char_device() && metadata.rdev() == libc::makedev(1, 3);
    if null || metadata.is_file() && metadata.len() == 0 {
        Found::Mask
    } else if metadata.is_file() && metadata.mode() & 0o111 != 0 {
        Found::Program
    } else {
        Found::Neither
    }
}

/// Writes the units that come from `/etc/fstab`, from the consoles, from the
/// kernel's command line and from the manager itself into `directories`,
/// which are emptied first. Returns what was wrong in them.
pub fn generate(writer: bool, environment: &Environment, directories: &Directories) -> Vec<String> {
    for directory in directories.all() {
        let _ = fs::remove_dir_all(directory);
    }
    // A mask of a built-in generator, or a program of its name, stands in its
    // place.
    let own = generate::programs(&generate::DIRECTORIES, &names_in, &generator_at);
    let built_in = |name| !own.contains_key(name);
    let fstab = match built_in(generate::FSTAB_GENERATOR) {
        true => fs::read_to_string("/etc/fstab").unwrap_or_default(),
        false => String::new(),
    };
    let command_line = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let (fstab, switches) = command_line::fstab(&command_line, &fstab);
    let consoles = fs::read_to_string("/sys/class/tty/console/active").unwrap_or_default();
    // The programs that check filesystems are in the manager's own path.
    let unit_paths = unit_paths(environment);
    let path = environment.get("PATH").map_or(PROGRAMS, String::as_str);
    let has_program = |name: &str| {
        path.split(':')
            .any(|directory| Path::new(directory).join(name).is_file())
    };
    let link = |path: &str| {
        let target = fs::read_link(path).ok()?;
        Some(target.to_string_lossy().into_owned())
    };
    let (mut units, problems) = generate::fstab(&fstab, &has_program, &link);
    let absent = units.iter().filter_map(|unit| {
        let Generated::Link { path, target } = unit else {
            return None;
        };
        let file = target.strip_prefix("/etc/systemd/system/")?;
        let is_there = installed(&unit_paths, file).is_some();
        (!is_there).then(|| format!("cannot start {path}: there is no {file}"))
    });
    let mut problems: Vec<String> = problems
        .into_iter()
        .chain(absent)
        .map(|problem| format!("/etc/fstab: {problem}"))
        .chain(switches)
        .collect();
    let getty = built_in(generate::GETTY_GENERATOR);
    if getty {
        units.extend(generate::getty(&consoles));
    }
    if writer {
        // Prefer the installed unit, respecting administrative masks.
        let target = if let Some(path) = installed(&unit_paths, FLUSH) {
            path.display().to_string()
        } else {
            units.push(Generated::File {
                path: FLUSH.into(),
                text: FLUSH_UNIT.into(),
            });
            format!("{GENERATED}/{FLUSH}")
        };
        units.push(Generated::Link {
            path: format!("sysinit.target.wants/{FLUSH}"),
            target,
        });
    }
    let template = "/etc/systemd/system/getty@.service";
    if getty && Path::new("/dev/tty0").exists() && Path::new(template).exists() {
        let logind = installed(&unit_paths, "systemd-logind.service")
            .and_then(|path| path.canonicalize().ok());
        units.extend(generate::local_getty(logind.as_deref(), template));
    }
    let mut early = Vec::new();
    if built_in(generate::DEBUG_GENERATOR) {
        let asked = command_line::debug(&command_line);
        early = asked.early;
        problems.extend(asked.problems);
    }
    if built_in(generate::RUN_GENERATOR) {
        units.extend(command_line::run(&command_line).normal);
    }
    let write = |directory: &str, name: &str, text: &str| -> io::Result<()> {
        let path = format!("{directory}/{name}");
        if let Some(parent) = Path::new(&path).parent().and_then(Path::to_str) {
            make_directories(parent)?;
        }
        fs::File::create(path)?.write_all(text.as_bytes())
    };
    let early = early.into_iter().map(|unit| (directories.early, unit));
    let normal = units.into_iter().map(|unit| (directories.normal, unit));
    for (directory, unit) in early.chain(normal) {
        let result = match &unit {
            Generated::File { path, text } => write(directory, path, text),
            Generated::Link { path, target } => {
                let path = format!("{directory}/{path}");
                let parent = Path::new(&path).parent().and_then(Path::to_str);
                parent
                    .map_or(Ok(()), make_directories)
                    .and_then(|()| std::os::unix::fs::symlink(target, &path))
            }
        };
        if let Err(error) = result {
            problems.push(format!("cannot write {unit:?}: {error}"));
        }
    }
    problems
}

/// Read only the settings this manager understands so a running manager
/// can reload a generation built by a newer version.
pub fn barriers() -> Result<Barriers, String> {
    let path = "/run/current-system/epitaph-manager";
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    match text.lines().find_map(|line| line.strip_prefix("barriers=")) {
        Some("narrow") => Ok(Barriers::Narrow),
        Some("systemd") => Ok(Barriers::Systemd),
        _ => Err(format!("{path}: missing or invalid barriers setting")),
    }
}

pub fn units() -> Snapshot<Disk> {
    Snapshot::new(Disk, "/etc/systemd/system".into(), |directory| {
        let path = "/run/current-system/epitaph-units";
        let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let root = fs::canonicalize(directory).map_err(|e| format!("{directory}: {e}"))?;
        if !root.starts_with("/nix/store") {
            return Err(format!("{directory} is outside the Nix store"));
        }
        Tree::parse(&text, &root.to_string_lossy())
    })
}

/// The unit files where they are.
pub struct Disk;

impl Files for Disk {
    fn read(&self, path: &str) -> Option<String> {
        let bytes = fs::read(path).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_program(&self, path: &str) -> Option<String> {
        let mut text = String::new();
        fs::File::open(path)
            .ok()?
            .take(unit::config::program::MAX_BYTES as u64 + 1)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }

    fn list(&self, path: &str) -> Vec<String> {
        let entries = fs::read_dir(path).into_iter().flatten().flatten();
        entries
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn link(&self, path: &str) -> Option<String> {
        let target = fs::read_link(path).ok()?;
        Some(target.to_string_lossy().into_owned())
    }

    fn stamp(&self, path: &str) -> u128 {
        let changed = fs::metadata(path).and_then(|metadata| metadata.modified());
        changed
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |at| at.as_nanos())
    }
}
