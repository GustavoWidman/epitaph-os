//! Has the kernel start another in its place, again and again, on a machine
//! with every disk and network driver there is. The initramfs starts it as
//! the first process, with `kexec=<n>` on the kernel's command line for the
//! `n`th start. It leaves a record of what the machine is like, puts load on
//! every device, and has the next kernel start in the midst of it. The third
//! start hands over to the service manager, whose `systemctl kexec` starts
//! the next kernel after stopping everything. That one and the one after it
//! are started as if programs went on under them. The last start runs `/init`,
//! the test runner, whose tests are this program again, with the name of what
//! to look at: the records must agree, and nothing may have been lost or
//! written where it does not belong.
//!
//! There is no firmware between the kernels. Linux does not run this boot: its
//! machine of aarch64 has no UEFI, without which Linux cannot keep the tables of
//! the GIC's message interrupts out of the next kernel's memory. Beside the root
//! the machine has a blank disk on virtio-scsi, NVMe, SATA and USB, each of
//! another size, and a card for each network driver. Where Apple's hypervisor
//! runs the other machines this one is emulated, as QEMU 11.1 does not give a CPU
//! that was turned off and on again its new registers there.
//!
//! The other tests called `kexec::<name>` have a machine of their own. The first
//! process there is the program `<name>` beside this one, or one whose name says
//! that it stays: it starts programs that use one part of the kernel, has six
//! kernels of two builds in turn take over, and looks after each whether the
//! programs went on. The second build has the feature `handover` and its functions
//! at other addresses. The head of each program says what it checks.

use std::ffi::{c_char, c_int, c_long, c_ulong, c_void, CStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::RangeInclusive;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{symlink, FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::cpu::{affinity, cpus_in, mask_of, set_affinity};
use cases::fail;
use cases::kernel_log::KernelLog;
use cases::memory::{Region, MADV_DONTNEED, MAP_PRIVATE};
use disk::device::{Aligned, O_DIRECT};
use disk::fnv64;
use disk::kexec::{self, CMD_KEXEC, KEEP_PROGRAMS};
use disk::written::{must, Rng, PAGE};

/// The start that runs the tests.
const LAST: u32 = 6;
/// The starts of a kernel with its functions at other addresses, which says
/// that it takes programs.
const OTHER: RangeInclusive<u32> = 3..=5;
/// Those that the last kernel leaves a record without a program.
const KEPT: RangeInclusive<u32> = 4..=5;
/// Has the kernel that takes programs damage the bitmap that it leaves.
const DAMAGED: &str = "epitaph.handover=damaged";
/// What a kernel logs that has read one.
const GOES_ON: &str = "goes on from the last kernel, with 0 programs";
/// What a kernel logs that finds a disk which was not at rest.
const REPLAYS: &str = ": replaying the journal";
/// What one logs that goes on with the filesystem of the last kernel. The number
/// of files comes next that were open and have no name.
const RESUMES: &str = ": going on, with ";
/// The start that loads the next kernel while no free memory is in one piece.
const SCATTERED: u32 = 2;
/// The length of the initramfs that it loads.
const LARGE_INITRAMFS: u64 = 30 << 20;
const KERNEL: &str = "/etc/kexec-kernel";
const OTHER_KERNEL: &str = "/etc/kexec-other-kernel";
/// The start whose first process becomes the service manager.
const MANAGED: u32 = 3;
const MANAGER: &str = "/etc/kexec-manager";
/// The units of the manager: a line `== <name>` before the text of each.
const UNITS: &str = "/etc/kexec-units";
const INITRAMFS: &str = "/etc/kexec-initramfs";
/// `<size in MiB>` of each disk to write to, a line each.
const DISKS: &str = "/etc/kexec-disks";
/// The MAC address of each card, a line each.
const CARDS: &str = "/etc/kexec-cards";
/// Where each start leaves its record and its files.
const DIR: &str = "/kexec";
/// How long the load runs before the next kernel starts.
const LOAD: Duration = Duration::from_millis(500);
const MIB: usize = 1 << 20;
/// The length of a file that nobody syncs.
const LOOSE_MIB: usize = 32;

const UNLOAD: c_ulong = 1;
const EOPNOTSUPP: i32 = 95;
/// What the kernel's log has before the reason that they cannot.
const NOT_KEPT: &str = "cannot keep programs under the next kernel: ";
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: c_long = 320;
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: c_long = 294;
/// What a file that is no kernel gives: `ENOEXEC`.
const NO_KERNEL: i32 = 8;

const AF_PACKET: c_int = 17;
const SOCK_RAW: c_int = 3;
const SOCK_CLOEXEC: c_int = 0o2000000;
const MSG_DONTWAIT: c_int = 0x40;
const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCSIFFLAGS: c_ulong = 0x8914;
const IFF_UP: i16 = 1;
const ETH_P_ARP: u16 = 0x0806;
/// The gateway of QEMU's user network, and an address in it.
const GATEWAY: [u8; 4] = [10, 0, 2, 2];
const ADDRESS: [u8; 4] = [10, 0, 2, 15];

/// The head of `struct ifreq`: the interface name and `ifr_flags`.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    _rest: [u8; 22],
}

/// `struct sockaddr_ll`.
#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: c_int,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn reboot(command: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const SockaddrLl, len: u32) -> c_int;
    fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        None => start(),
        Some("leave") => note_leaving(number()),
        Some("starts") => check_starts(),
        Some("memory") => check_memory(),
        Some("devices") => check_devices(),
        Some("cpus") => check_cpus(),
        Some("disks") => check_disks(),
        Some("cards") => check_cards(),
        Some("firmware") => check_firmware(),
        Some("files") => check_files(),
        Some(other) => fail(format!("there is no check {other}")),
    }
}

fn say(line: &str) {
    if let Ok(mut console) = OpenOptions::new().write(true).open("/dev/console") {
        let _ = console.write_all(format!("kexec: {line}\n").as_bytes());
    }
}

/// Whether the next kernel is about to start.
static LEAVES: AtomicBool = AtomicBool::new(false);

/// What a start does before the next.
fn start() {
    let entered = ticks();
    for (name, target) in [
        (c"devtmpfs", c"/dev"),
        (c"proc", c"/proc"),
        (c"sysfs", c"/sys"),
        (c"efivarfs", c"/sys/firmware/efi/efivars"),
    ] {
        mount_at(name, target);
    }
    let number = number();
    if command_line().split_whitespace().any(|it| it == DAMAGED) {
        start_damaged(number);
    }
    if number == 1 {
        must(fs::create_dir(DIR), "making the directory of the records");
        fill_disks();
    } else {
        say_how_long(number, entered);
    }
    let up = must(fs::read_to_string("/proc/uptime"), "reading the uptime");
    say(&format!("start {number}, up for {}", up.trim()));
    record(number);
    leave_file(number);
    if number == LAST {
        let why = Command::new("/init").exec();
        fail(format!("the runner does not start: {why}"));
    }
    if number == 1 {
        refuse_damaged();
    }
    match number {
        SCATTERED => load_scattered(number + 1),
        _ => load(number + 1, INITRAMFS),
    }
    if number == MANAGED {
        become_manager();
    }
    put_load();
    if KEPT.contains(&(number + 1)) {
        let (path, bytes) = loose_file_of(number);
        must(fs::write(path, bytes), "writing a file");
        hold_deleted_file();
    }
    LEAVES.store(true, Ordering::Relaxed);
    note_leaving(number);
    // SAFETY: it takes no pointer.
    unsafe { reboot(CMD_KEXEC as c_int) };
    let why = io::Error::last_os_error();
    say(&format!("start {} failed: {why}", number + 1));
    std::process::exit(1);
}

/// Has the second kernel leave a damaged bitmap to the third, which must stop.
fn start_damaged(number: u32) -> ! {
    let flags = match number {
        1 => 0,
        2 => KEEP_PROGRAMS,
        _ => fail("a kernel goes on from a damaged bitmap"),
    };
    let kernel = open(OTHER_KERNEL);
    must(
        load_with(&kernel, INITRAMFS, number + 1, flags),
        "loading a kernel",
    );
    // SAFETY: it takes no pointer.
    unsafe { reboot(CMD_KEXEC as c_int) };
    let why = io::Error::last_os_error();
    fail(format!("start {} failed: {why}", number + 1));
}

/// Goes on as the service manager, which has one service: it asks for the
/// next kernel.
fn become_manager() -> ! {
    let units = Path::new("/etc/systemd/system");
    must(fs::create_dir_all(units), "making the directory of units");
    let text = must(fs::read_to_string(UNITS), "reading the units");
    for unit in text.split("== ").skip(1) {
        let (name, unit) = unit.split_once('\n').expect("a unit has a name");
        must(fs::write(units.join(name), unit), "writing a unit");
    }
    let tool = format!("{DIR}/systemctl");
    must(symlink(MANAGER, &tool), "linking systemctl");
    let service = format!(
        "[Service]\nType=oneshot\nExecStart=/libexec/kexec leave\nExecStart={tool} kexec\n"
    );
    must(fs::write(units.join("next.service"), service), "a unit");
    let target = "[Unit]\nRequires=basic.target\nAfter=basic.target\nWants=next.service\n";
    must(fs::write(units.join("default.target"), target), "a unit");
    let mode = fs::Permissions::from_mode(0o755);
    must(fs::set_permissions(MANAGER, mode), "making it executable");
    let why = Command::new(MANAGER).arg0("/init").exec();
    fail(format!("the manager does not start: {why}"));
}

fn mount_at(name: &CStr, target: &CStr) {
    // SAFETY: every pointer is to a string or null.
    unsafe {
        mount(
            name.as_ptr(),
            target.as_ptr(),
            name.as_ptr(),
            0,
            std::ptr::null(),
        )
    };
}

fn command_line() -> String {
    must(
        fs::read_to_string("/proc/cmdline"),
        "reading the command line",
    )
}

fn number() -> u32 {
    let line = command_line();
    let number = line
        .split_whitespace()
        .find_map(|option| option.strip_prefix("kexec="));
    number.and_then(|number| number.parse().ok()).unwrap_or(1)
}

/// The machine's counter, which goes on while one kernel follows another.
fn ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the instruction only reads the counter.
    unsafe {
        std::arch::x86_64::_rdtsc()
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ticks: u64;
        // SAFETY: the same.
        unsafe { std::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) ticks) };
        ticks
    }
}

fn note_leaving(number: u32) {
    let path = format!("{DIR}/left-{number}");
    must(durable(&path, b""), "making a note");
    let file = must(OpenOptions::new().write(true).open(&path), "opening it");
    must(file.write_all_at(&ticks().to_le_bytes(), 0), "writing it");
    must(file.sync_data(), "syncing it");
}

/// The time from the note the last start left to this one's first process.
fn say_how_long(number: u32, entered: u64) {
    let left = must(
        fs::read(format!("{DIR}/left-{}", number - 1)),
        "reading when the last start ended",
    );
    let left = u64::from_le_bytes(left.try_into().expect("eight bytes"));
    let (start, from) = (Instant::now(), ticks());
    thread::sleep(Duration::from_millis(50));
    let per_ms = (ticks() - from) as f64 / start.elapsed().as_secs_f64() / 1000.0;
    let ms = entered.wrapping_sub(left) as f64 / per_ms;
    say(&format!(
        "start {number} took {ms:.0} ms to its first process"
    ));
}

/// Writes `data` to a new file at `path` and waits until it is on the disk.
fn durable(path: &str, data: &[u8]) -> io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    File::open(DIR)?.sync_all()
}

/// Leaves what the machine is like, as `name value` lines.
fn record(number: u32) {
    let mut disks: Vec<String> = disks().into_iter().map(|disk| disk.sectors).collect();
    disks.sort();
    let mut cards: Vec<String> = cards().into_iter().map(|card| card.mac).collect();
    cards.sort();
    let log: Vec<String> = KernelLog::whole().collect();
    let unnamed = log.iter().find_map(|record| {
        let (_, files) = record.split_once(RESUMES)?;
        files.split_whitespace().next()
    });
    let text = format!(
        "memory {}\ncpus {}\nentry {}\ngoes-on {}\nreplays {}\nunnamed {}\nunstopped {}\ndisks {}\ncards {}\n\
         machine {:x}\nvariables {:x}\n",
        total_memory(),
        must(
            fs::read_to_string("/sys/devices/system/cpu/online"),
            "reading the CPUs"
        )
        .trim(),
        entry(&log),
        log.iter().any(|record| record.contains(GOES_ON)),
        log.iter().any(|record| record.contains(REPLAYS)),
        unnamed.unwrap_or("-"),
        unstopped(&log).join(" "),
        disks.join(" "),
        cards.join(" "),
        fnv64(&machine()),
        fnv64(&variables()),
    );
    must(
        durable(&format!("{DIR}/record-{number}"), text.as_bytes()),
        "leaving a record",
    );
}

/// The firmware's table of what the machine is.
fn machine() -> Vec<u8> {
    let table = must(
        fs::read("/sys/firmware/dmi/tables/DMI"),
        "reading the SMBIOS table",
    );
    match table.is_empty() {
        true => fail("the SMBIOS table is empty"),
        false => table,
    }
}

/// The firmware's variables, each with its name, which its runtime services
/// read.
fn variables() -> Vec<u8> {
    let list = fs::read_dir("/sys/firmware/efi/efivars");
    let mut paths: Vec<_> = must(list, "listing the firmware's variables")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    if paths.is_empty() {
        fail("the firmware has no variables");
    }
    paths.sort();
    let mut all = Vec::new();
    for path in paths {
        all.extend(path.as_os_str().as_encoded_bytes());
        all.extend(must(fs::read(&path), "reading a variable"));
    }
    all
}

/// Where the first function of the kernel is.
fn entry(log: &[String]) -> &str {
    log.iter()
        .find_map(|record| {
            record
                .split_once("kernel entered ")?
                .1
                .split_whitespace()
                .find_map(|field| field.strip_prefix("entry="))
        })
        .unwrap_or_else(|| fail("the kernel does not say where it starts"))
}

/// The devices that the kernel before this one should have stopped. This one
/// found them able to write to memory, or its drivers found them at work.
fn unstopped(log: &[String]) -> Vec<&str> {
    let marks = [": may still write to memory", ": was not reset"];
    log.iter()
        .filter_map(|record| marks.iter().find_map(|mark| record.split_once(mark)))
        .filter_map(|(before, _)| before.split_whitespace().last())
        .collect()
}

fn recorded(number: u32, name: &str) -> String {
    let path = format!("{DIR}/record-{number}");
    let text = must(fs::read_to_string(&path), "reading a record");
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| fail(format!("{path} has no {name}")))
        .to_string()
}

fn memory_field(name: &str) -> u64 {
    let text = must(fs::read_to_string("/proc/meminfo"), "reading the memory");
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| fail(format!("no {name} in /proc/meminfo")))
}

fn total_memory() -> u64 {
    memory_field("MemTotal")
}

struct Disk {
    path: String,
    sectors: String,
}

/// The disks that `/etc/kexec-disks` lists, which their sizes tell apart.
fn disks() -> Vec<Disk> {
    let wanted = listed(DISKS);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let found: Vec<Disk> = must(fs::read_dir("/sys/block"), "listing the disks")
            .flatten()
            .filter_map(|entry| {
                let sectors = fs::read_to_string(entry.path().join("size")).ok()?;
                let sectors = sectors.trim().to_string();
                wanted.contains(&sectors).then(|| Disk {
                    path: format!("/dev/{}", entry.file_name().to_string_lossy()),
                    sectors,
                })
            })
            .collect();
        // USB finds its disks after the kernel has started.
        if found.len() == wanted.len() || Instant::now() > deadline {
            return found;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn listed(path: &str) -> Vec<String> {
    must(fs::read_to_string(path), "reading a list of devices")
        .lines()
        .map(str::to_string)
        .collect()
}

fn open_disk(disk: &Disk) -> File {
    must(
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_DIRECT)
            .open(&disk.path),
        "opening a disk",
    )
}

/// What `disk` holds at `offset`, a MiB of it.
fn contents(disk: &Disk, offset: usize) -> Vec<u8> {
    Rng(fnv64(disk.sectors.as_bytes()) ^ offset as u64).bytes(MIB)
}

fn mibs(disk: &Disk) -> usize {
    disk.sectors.parse::<usize>().expect("a number") * 512 / MIB
}

fn fill_disks() {
    for disk in disks() {
        let file = open_disk(&disk);
        let mut buffer = Aligned::new(MIB);
        for mib in 0..mibs(&disk) {
            buffer.copy_from_slice(&contents(&disk, mib * MIB));
            must(
                file.write_all_at(&buffer, (mib * MIB) as u64),
                "filling a disk",
            );
        }
        must(file.sync_all(), "flushing a disk");
    }
}

struct Card {
    name: String,
    mac: String,
}

/// The cards that `/etc/kexec-cards` lists.
fn cards() -> Vec<Card> {
    let wanted = listed(CARDS);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let found: Vec<Card> = must(fs::read_dir("/sys/class/net"), "listing the cards")
            .flatten()
            .filter_map(|entry| {
                let mac = fs::read_to_string(entry.path().join("address")).ok()?;
                let mac = mac.trim().to_string();
                let name = entry.file_name().to_string_lossy().into_owned();
                wanted.contains(&mac).then_some(Card { name, mac })
            })
            .collect();
        if found.len() == wanted.len() || Instant::now() > deadline {
            return found;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// A packet socket on `card`, which it brings up.
fn open_card(card: &Card) -> OwnedFd {
    let what = |what: &str| format!("{what} {}", card.name);
    // SAFETY: a plain call, and nobody else has the descriptor.
    let fd = unsafe {
        let fd = socket(
            AF_PACKET,
            SOCK_RAW | SOCK_CLOEXEC,
            c_int::from(ETH_P_ARP.to_be()),
        );
        must(done(fd), "opening a packet socket");
        OwnedFd::from_raw_fd(fd)
    };
    let mut request = IfReq {
        name: [0; 16],
        flags: 0,
        _rest: [0; 22],
    };
    request.name[..card.name.len()].copy_from_slice(card.name.as_bytes());
    // SAFETY: `request` is a `struct ifreq` the kernel reads and writes.
    unsafe {
        must(
            done(ioctl(fd.as_raw_fd(), SIOCGIFFLAGS, &mut request)),
            &what("asking for the flags of"),
        );
        request.flags |= IFF_UP;
        must(
            done(ioctl(fd.as_raw_fd(), SIOCSIFFLAGS, &request)),
            &what("bringing up"),
        );
    }
    let index = must(
        fs::read_to_string(format!("/sys/class/net/{}/ifindex", card.name)),
        &what("reading the index of"),
    );
    let address = SockaddrLl {
        family: AF_PACKET as u16,
        protocol: ETH_P_ARP.to_be(),
        ifindex: index.trim().parse().expect("a number"),
        hatype: 0,
        pkttype: 0,
        halen: 0,
        addr: [0; 8],
    };
    // SAFETY: `address` is a `struct sockaddr_ll` of the length given.
    let bound = unsafe { bind(fd.as_raw_fd(), &address, size_of::<SockaddrLl>() as u32) };
    must(done(bound), &what("binding to"));
    fd
}

fn done(result: c_int) -> io::Result<()> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// The question who has the gateway's address, from `card`.
fn question(card: &Card) -> [u8; 60] {
    let mac: Vec<u8> = card
        .mac
        .split(':')
        .map(|byte| u8::from_str_radix(byte, 16).expect("a MAC address"))
        .collect();
    let mut frame = [0; 60];
    frame[..6].fill(0xff);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    // Ethernet, IPv4, their address lengths, and a request.
    frame[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&ADDRESS);
    frame[38..42].copy_from_slice(&GATEWAY);
    frame
}

/// Sends `frame`; a full queue is no failure.
fn ask(fd: &OwnedFd, frame: &[u8; 60]) {
    // SAFETY: the pointer and the length are the frame's.
    unsafe { send(fd.as_raw_fd(), frame.as_ptr().cast(), 60, MSG_DONTWAIT) };
}

/// Whether the gateway's answer has come.
fn is_answered(fd: &OwnedFd) -> bool {
    let mut frame = [0u8; 128];
    // SAFETY: the pointer and the length are the frame's.
    let len = unsafe { recv(fd.as_raw_fd(), frame.as_mut_ptr().cast(), 128, MSG_DONTWAIT) };
    len >= 42 && frame[20..22] == [0, 2] && frame[28..32] == GATEWAY
}

fn open(path: &str) -> File {
    must(File::open(path), "opening a file to load")
}

fn load_file(kernel: &File, initramfs: &str, number: u32) -> io::Result<()> {
    load_with(kernel, initramfs, number, 0)
}

fn load_with(kernel: &File, initramfs: &str, number: u32, flags: c_ulong) -> io::Result<()> {
    let line = command_line();
    let mut options: Vec<&str> = line
        .split_whitespace()
        .filter(|option| !option.starts_with("kexec="))
        .collect();
    let own = format!("kexec={number}");
    // Before the arguments of the first process, if there are any.
    let at = options.iter().position(|&option| option == "--");
    options.insert(at.unwrap_or(options.len()), &own);
    kexec::load(kernel, &open(initramfs), &options.join(" "), flags)
}

fn unload() {
    // SAFETY: nothing is read when a kernel is unloaded.
    let result = unsafe {
        let none = std::ptr::null::<c_char>();
        syscall(SYS_KEXEC_FILE_LOAD, -1, -1, 0 as c_ulong, none, UNLOAD)
    };
    must(done(result as c_int), "unloading a kernel");
}

fn is_loaded() -> bool {
    let text = must(
        fs::read_to_string("/sys/kernel/kexec_loaded"),
        "asking whether a kernel is loaded",
    );
    text == "1\n"
}

fn load(number: u32, initramfs: &str) {
    let kernel = match OTHER.contains(&number) {
        true => OTHER_KERNEL,
        false => KERNEL,
    };
    let flags = match KEPT.contains(&number) {
        true => KEEP_PROGRAMS,
        false => 0,
    };
    let start = Instant::now();
    must(
        load_with(&open(kernel), initramfs, number, flags),
        "loading a kernel",
    );
    if !is_loaded() {
        fail("a loaded kernel does not show");
    }
    let ms = start.elapsed().as_millis();
    say(&format!("start {number} loaded in {ms} ms"));
}

/// Loads the kernel for the start `number` with a large initramfs while the
/// free memory is single pages from all over the machine's. The first load
/// takes the larger pieces that are left, and the second, for which the first
/// stays until it is done, has none.
fn load_scattered(number: u32) {
    // The archive ends before the zeroes that make it longer.
    let large = format!("{DIR}/initramfs");
    must(fs::copy(INITRAMFS, &large), "copying the initramfs");
    let file = must(OpenOptions::new().write(true).open(&large), "opening it");
    must(file.set_len(LARGE_INITRAMFS), "making it longer");
    // Nobody may write to a file that is loaded.
    drop(file);
    let _others = scatter_free_memory();
    load(number, &large);
    load(number, &large);
}

/// Takes the free memory but for less than two loads need, and gives back
/// every second page of it in a random order. For as long as the others are
/// kept, the rest of the free memory is single pages. The ones that came back
/// last are used first, wherever they are. On a busy host this may take a
/// minute, so it says how far it is: whoever runs the test ends a machine that
/// says nothing.
fn scatter_free_memory() -> Vec<Region> {
    const PAGES: usize = MIB / PAGE;
    // With less than a 64th free the machine is short of memory.
    let rest_kib = total_memory() / 64 + (4 << 10);
    let start = Instant::now();
    let say_when = |what: &str| say(&format!("{what} after {} ms", start.elapsed().as_millis()));
    let mut regions = Vec::new();
    while memory_field("MemFree") > rest_kib {
        let region = Region::anonymous(PAGES, MAP_PRIVATE);
        region.number();
        regions.push(region);
        if regions.len().is_multiple_of(512) {
            say_when(&format!("{} MiB taken", regions.len()));
        }
    }
    let mut pages: Vec<usize> = (0..regions.len() * PAGES).step_by(2).collect();
    let mut rng = Rng(1);
    for at in (1..pages.len()).rev() {
        pages.swap(at, rng.below(at + 1));
    }
    for (count, page) in pages.into_iter().enumerate() {
        if count.is_multiple_of(1 << 16) {
            say_when(&format!("{count} single pages given back"));
        }
        let at = page % PAGES;
        let result = regions[page / PAGES].advise(at..at + 1, MADV_DONTNEED);
        must(
            result.map_err(io::Error::from_raw_os_error),
            "giving a page back",
        );
    }
    let free = memory_field("MemFree") >> 10;
    say(&format!("{free} MiB are free in single pages"));
    regions
}

/// Tries damaged copies of the kernel: none may load, nor take the place of
/// one that did. Only the damage any ELF loader must see is tried with a
/// kernel that is an ELF file.
fn refuse_damaged() {
    let kernel = must(fs::read(KERNEL), "reading the kernel");
    let mut copies: Vec<(&str, Vec<u8>)> = vec![("no kernel", vec![0x55; 1 << 16])];
    if kernel.starts_with(b"\x7fELF") {
        // Without most of what its headers list.
        copies.push(("a piece of a kernel", kernel[..MIB].to_vec()));
        copies.push(("a header", kernel[..64].to_vec()));
        let mut other = kernel.clone();
        // `e_machine`.
        other[18] ^= 0x40;
        copies.push(("another machine's", other));
        let mut other = kernel.clone();
        // `e_entry`.
        other[24..32].fill(0x11);
        copies.push(("one that starts nowhere", other));
    }
    for is_ready in [false, true] {
        for (what, copy) in &copies {
            let path = "/tmp/kernel";
            must(fs::write(path, copy), "writing a damaged kernel");
            let result = load_file(&open(path), INITRAMFS, 2);
            if result.as_ref().map_err(io::Error::raw_os_error) != Err(Some(NO_KERNEL)) {
                fail(format!("loading {what} gave {result:?}"));
            }
            if is_loaded() != is_ready {
                fail(format!("{what} changed what is loaded"));
            }
        }
        if !is_ready {
            load(2, INITRAMFS);
        }
    }
    refuse_programs(kernel);
    unload();
    if is_loaded() {
        fail("an unloaded kernel still shows");
    }
    must(fs::remove_file("/tmp/kernel"), "removing the last copy");
}

/// Tries to keep programs under `kernel` without its note on them, which must
/// leave what is loaded alone. With the note it loads.
fn refuse_programs(mut kernel: Vec<u8>) {
    // The type and the name.
    let note = b"\x02\0\0\0Epitaph\0";
    let at = kernel.windows(note.len()).position(|bytes| bytes == note);
    kernel[at.unwrap_or_else(|| fail("the kernel has no note on programs"))] = 0x55;
    let path = "/tmp/kernel";
    must(fs::write(path, kernel), "writing a kernel without a note");
    let result = load_with(&open(path), INITRAMFS, 2, KEEP_PROGRAMS);
    if result.as_ref().map_err(io::Error::raw_os_error) != Err(Some(EOPNOTSUPP)) || !is_loaded() {
        fail(format!("a load that keeps programs gave {result:?}"));
    }
    let log: Vec<String> = KernelLog::whole().collect();
    let why = log.iter().rfind(|record| record.contains(NOT_KEPT));
    if !why.is_some_and(|record| record.contains("it does not take programs")) {
        fail(format!("the log on a load that keeps programs has {why:?}"));
    }
    let result = load_with(&open(KERNEL), INITRAMFS, 2, KEEP_PROGRAMS);
    must(result, "loading a kernel that takes programs");
}

/// Has every device work until the machine is another kernel's.
fn put_load() {
    static WORKS: AtomicBool = AtomicBool::new(false);
    for disk in disks() {
        for reads in [true, false] {
            let file = open_disk(&disk);
            let disk = Disk {
                path: disk.path.clone(),
                sectors: disk.sectors.clone(),
            };
            thread::spawn(move || {
                let mut buffer = Aligned::new(MIB);
                for turn in 0.. {
                    let offset = turn % mibs(&disk) * MIB;
                    let done = if reads {
                        file.read_exact_at(&mut buffer, offset as u64)
                    } else {
                        buffer.copy_from_slice(&contents(&disk, offset));
                        file.write_all_at(&buffer, offset as u64)
                    };
                    if !LEAVES.load(Ordering::Relaxed) {
                        must(done, "a direct read or write");
                    } else if done.is_err() {
                        // The kernel has stopped the disk.
                        return;
                    }
                }
            });
        }
    }
    for card in cards() {
        let fd = open_card(&card);
        let frame = question(&card);
        thread::spawn(move || loop {
            for _ in 0..16 {
                ask(&fd, &frame);
            }
            while is_answered(&fd) {}
            thread::yield_now();
        });
    }
    // The root has much that is not on the disk yet, and is never unmounted.
    thread::spawn(|| {
        let mut rng = Rng(1);
        for file in (0..64).cycle() {
            let path = format!("{DIR}/loose-{file}");
            let _ = fs::remove_file(&path);
            let _ = fs::write(&path, rng.bytes(16 * PAGE));
            WORKS.store(true, Ordering::Relaxed);
        }
    });
    thread::sleep(LOAD);
    // On a busy host a virtual machine may wait for seconds until an access
    // to a device ends. Whoever runs the test ends one that says nothing.
    while !WORKS.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(10));
    }
}

/// What start `number` leaves for all that follow, on the disk before the
/// next kernel starts.
fn file_of(number: u32) -> (String, Vec<u8>) {
    let bytes = Rng(u64::from(number)).bytes(3 * MIB);
    (format!("{DIR}/file-{number}"), bytes)
}

/// What start `number` leaves without a word on when it has to be on the disk.
fn loose_file_of(number: u32) -> (String, Vec<u8>) {
    let bytes = Rng(!u64::from(number)).bytes(LOOSE_MIB * MIB);
    (format!("{DIR}/unsynced-{number}"), bytes)
}

/// Keeps a deleted file open until the next kernel starts.
fn hold_deleted_file() {
    let path = format!("{DIR}/deleted");
    let mut file = must(File::create_new(&path), "making a file");
    must(file.write_all(&[7; MIB]), "writing a file");
    must(fs::remove_file(&path), "deleting a file");
    std::mem::forget(file);
}

fn leave_file(number: u32) {
    let (path, bytes) = file_of(number);
    must(durable(&path, &bytes), "leaving a file");
}

fn check_files() {
    for number in 1..=LAST {
        let (path, bytes) = file_of(number);
        if must(fs::read(&path), "reading a file") != bytes {
            fail(format!("{path} has changed"));
        }
    }
    // The fourth start puts load on the root and leaves a record. The first
    // and the fifth put it there and leave none.
    let (path, bytes) = loose_file_of(*KEPT.start());
    if must(fs::read(&path), "reading a file") != bytes {
        fail(format!("{path} is not what was written before the record"));
    }
    for (number, replays, unnamed) in [
        (2, "true", "-"),
        (*KEPT.start(), "false", "0"),
        (*KEPT.end(), "false", "1"),
        (LAST, "true", "-"),
    ] {
        let found = [recorded(number, "replays"), recorded(number, "unnamed")];
        if found != [replays, unnamed] {
            fail(format!(
                "start {number} found the root with replays and open files {found:?}, \
                 not {replays} and {unnamed}"
            ));
        }
    }
}

/// Every start gets from the firmware what the first one did.
fn check_firmware() {
    for name in ["machine", "variables"] {
        let first = recorded(1, name);
        for number in 2..=LAST {
            if recorded(number, name) != first {
                fail(format!("start {number} has another {name} than the first"));
            }
        }
    }
}

fn check_starts() {
    let first = recorded(1, "entry");
    for number in 1..=LAST {
        let is_other = recorded(number, "entry") != first;
        if is_other != OTHER.contains(&number) {
            fail(format!("start {number} is not of the kernel it should be"));
        }
        let goes_on = recorded(number, "goes-on") == "true";
        if goes_on != KEPT.contains(&number) {
            fail(format!(
                "start {number} says {goes_on} on whether it got a record"
            ));
        }
    }
}

/// Every start has the memory of the others, but for what a kernel of
/// another layout takes and what the firmware's kernel leaves to the next;
/// and nothing from before writes to it.
fn check_memory() {
    let totals: Vec<u64> = (1..=LAST)
        .map(|number| recorded(number, "memory").parse().expect("a number"))
        .collect();
    // The next kernel gives the pages back that the record was in.
    if totals[1] != totals[5] || totals[3] != totals[4] {
        fail(format!("the starts have {totals:?} KiB of memory"));
    }
    let (least, most) = (totals.iter().min(), totals.iter().max());
    if most.unwrap() - least.unwrap() > 4096 {
        fail(format!("the starts have {totals:?} KiB of memory"));
    }

    let words = memory_field("MemAvailable") as usize * 1024 / 4 / 8;
    let word = |index: usize| (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let memory: Vec<u64> = (0..words).map(word).collect();
    thread::sleep(Duration::from_secs(1));
    if let Some(at) = (0..words).find(|&at| memory[at] != word(at)) {
        fail(format!("something wrote {:#x} to memory", memory[at]));
    }
}

/// No start finds a device that the last one left at work. The first, after
/// the firmware, does not look.
fn check_devices() {
    for number in 1..=LAST {
        let unstopped = recorded(number, "unstopped");
        if !unstopped.is_empty() {
            fail(format!("start {number} found these at work: {unstopped}"));
        }
    }
}

fn check_cpus() {
    let first = recorded(1, "cpus");
    for number in 2..=LAST {
        let cpus = recorded(number, "cpus");
        if cpus != first {
            fail(format!("start {number} has CPUs {cpus}, not {first}"));
        }
    }
    for cpu in cpus_in(&must(affinity(), "asking for the CPUs")) {
        must(set_affinity(&mask_of(&[cpu])), "moving to a CPU");
        thread::sleep(Duration::from_millis(2));
    }
    if cfg!(target_arch = "x86_64") {
        check_nmi();
    }
}

/// The NMIs of the board come in, though the kernel before turned the local
/// APIC off.
fn check_nmi() {
    let count = || {
        let table = must(fs::read_to_string("/proc/interrupts"), "/proc/interrupts");
        let row = table
            .lines()
            .find_map(|line| line.trim_start().strip_prefix("NMI:"));
        let row = row.unwrap_or_else(|| fail("/proc/interrupts has no row for NMIs"));
        row.split_whitespace()
            .map_while(|word| word.parse::<u64>().ok())
            .sum::<u64>()
    };
    let before = count();
    // A message of the kernel may come in the middle of the line that asks the
    // host for one.
    for _ in 0..3 {
        say("\nnmi-test");
        let asked = Instant::now();
        while asked.elapsed() < Duration::from_secs(2) {
            if count() > before {
                return;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
    fail("no NMI of the board comes in");
}

fn check_disks() {
    let expected = {
        let mut list = listed(DISKS);
        list.sort();
        list.join(" ")
    };
    for number in 1..=LAST {
        let disks = recorded(number, "disks");
        if disks != expected {
            fail(format!("start {number} has disks {disks}, not {expected}"));
        }
    }
    for disk in disks() {
        let mut file = open_disk(&disk);
        let mut buffer = Aligned::new(MIB);
        for mib in 0..mibs(&disk) {
            must(file.read_exact(&mut buffer), "reading a disk");
            if buffer[..] != contents(&disk, mib * MIB)[..] {
                fail(format!("{} has changed in MiB {mib}", disk.path));
            }
        }
    }
}

fn check_cards() {
    let expected = {
        let mut list = listed(CARDS);
        list.sort();
        list.join(" ")
    };
    for number in 1..=LAST {
        let cards = recorded(number, "cards");
        if cards != expected {
            fail(format!("start {number} has cards {cards}, not {expected}"));
        }
    }
    for card in cards() {
        let fd = open_card(&card);
        let frame = question(&card);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !is_answered(&fd) {
            if Instant::now() > deadline {
                fail(format!("the gateway does not answer {}", card.name));
            }
            ask(&fd, &frame);
            thread::sleep(Duration::from_millis(10));
        }
    }
}
