//! The disk under the root through its device node: its logical and
//! physical blocks, writes that cover neither a whole block nor one alone,
//! and `BLKDISCARD`, which fails with `EOPNOTSUPP` on bulk-only USB.
//! On the other disks it fails with `EINVAL` off the logical block and
//! otherwise leaves zeros in its range and everything around it alone. The
//! room between the partition and the backup GPT is what it discards. A
//! descriptor open for reading alone discards and zeroes nothing, and
//! `BLKFLSBUF` takes a superuser. What the disk and its partition say of
//! themselves is what sysfs says of them. An NVMe disk also passes on the
//! commands with which `smartctl` reads what its controller says of itself,
//! and its temperature is in sysfs as well.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use abi::nvme::{NvmePassthruCmd, NVME_IOCTL_ADMIN_CMD, NVME_IOCTL_ID};
use abi::Pod;
use cases::{fail, namespaces::with_sys};
use disk::device;
use disk::written::{must, Rng};

const BLKROGET: c_ulong = 0x125e;
const BLKGETSIZE: c_ulong = 0x1260;
const BLKFLSBUF: c_ulong = 0x1261;
const BLKRAGET: c_ulong = 0x1263;
const BLKFRAGET: c_ulong = 0x1265;
const BLKSECTGET: c_ulong = 0x1267;
const BLKSSZGET: c_ulong = 0x1268;
const BLKDISCARD: c_ulong = 0x1277;
const BLKIOMIN: c_ulong = 0x1278;
const BLKIOOPT: c_ulong = 0x1279;
const BLKALIGNOFF: c_ulong = 0x127a;
const BLKPBSZGET: c_ulong = 0x127b;
const BLKDISCARDZEROES: c_ulong = 0x127c;
const BLKROTATIONAL: c_ulong = 0x127e;
const BLKZEROOUT: c_ulong = 0x127f;
const BLKGETZONESZ: c_ulong = 0x8004_1284;
const BLKGETNRZONES: c_ulong = 0x8004_1285;
const BLKBSZGET: c_ulong = 0x8008_1270;
const BLKGETSIZE64: c_ulong = 0x8008_1272;
const BLKGETDISKSEQ: c_ulong = 0x8008_1280;
const EBADF: i32 = 9;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// The room after the partition, in which the backup GPT comes last.
const TAIL: u64 = 1024 * 1024;
/// What the test writes at the start of that room, and discards of it.
const WRITTEN: usize = 256 * 1024;
const DISCARDED: std::ops::Range<usize> = 64 * 1024..192 * 1024;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
}

fn call<T>(disk: &File, request: c_ulong, argument: &mut T) -> io::Result<()> {
    // SAFETY: every request here takes a `T` at most this large, or none.
    match unsafe { ioctl(disk.as_raw_fd(), request, argument as *mut T) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn get<T: Default>(disk: &File, request: c_ulong, what: &str) -> T {
    let mut value = T::default();
    must(call(disk, request, &mut value), what);
    value
}

fn refused(result: io::Result<()>, errno: i32, what: &str) {
    match result {
        Err(err) if err.raw_os_error() == Some(errno) => {}
        other => fail(format!("{what}: {other:?}, errno {errno} expected")),
    }
}

/// What the descriptor and the caller must have for the calls that change
/// the disk or flush it.
fn permissions(path: &str, range: [u64; 2], usb: bool) {
    let disk = must(File::open(path), "opening the disk for reading");
    for request in [BLKDISCARD, BLKZEROOUT] {
        let what = format!("ioctl {request:#x} of a disk open for reading");
        let errno = if usb && request == BLKDISCARD {
            EOPNOTSUPP
        } else {
            EBADF
        };
        refused(call(&disk, request, &mut range.clone()), errno, &what);
    }
    // SAFETY: the program has one thread, and takes its user back.
    unsafe { seteuid(1000) };
    let flushed = call(&disk, BLKFLSBUF, &mut 0u64);
    // SAFETY: as above.
    unsafe { seteuid(0) };
    refused(flushed, EACCES, "BLKFLSBUF as a user");
}

/// Compares what the device's ioctls give with its files in sysfs, which
/// has those about the disk as a whole in the disk's directory alone.
fn described(number: (u64, u64), whole: (u64, u64)) {
    let node = format!("/dev/{}", device::name(number));
    let open = must(File::open(&node), &format!("opening {node}"));
    let at = |(major, minor): (u64, u64)| format!("/sys/dev/block/{major}:{minor}");
    let (own, disk) = (at(number), at(whole));
    let said = |path: String| {
        let text = must(fs::read_to_string(&path), &format!("reading {path}"));
        let value = text.trim().parse::<u64>();
        value.unwrap_or_else(|_| fail(format!("{path} holds {text:?}")))
    };
    let of_disk = |name: &str| said(format!("{disk}/{name}"));
    let of_own = |name: &str| said(format!("{own}/{name}"));
    let size = of_own("size") * 512;
    let buffer = 4096.min(1 << size.trailing_zeros().min(63));
    let ahead = of_disk("queue/read_ahead_kb") * 2;
    let sectors = of_disk("queue/max_sectors_kb") * 2;
    let is_rotational = of_disk("queue/rotational");
    let bytes = |request, size| {
        // Bytes past what the ioctl writes stay as they are.
        let mut value = [0xaa; 8];
        let what = format!("ioctl {request:#x} of {node}");
        must(call(&open, request, &mut value), &what);
        if value[size..].iter().any(|&byte| byte != 0xaa) {
            fail(format!("{what} writes more than {size} bytes: {value:x?}"));
        }
        value[size..].fill(0);
        u64::from_le_bytes(value)
    };
    for (request, size, want) in [
        (BLKROGET, 4, of_own("ro")),
        (BLKGETSIZE, 8, size / 512),
        (BLKGETSIZE64, 8, size),
        (BLKRAGET, 8, ahead),
        (BLKFRAGET, 8, ahead),
        (BLKSECTGET, 2, sectors.min(0xffff)),
        (BLKSSZGET, 4, of_disk("queue/logical_block_size")),
        (BLKPBSZGET, 4, of_disk("queue/physical_block_size")),
        (BLKIOMIN, 4, of_disk("queue/minimum_io_size")),
        (BLKIOOPT, 4, of_disk("queue/optimal_io_size")),
        (BLKALIGNOFF, 4, of_own("alignment_offset")),
        (BLKDISCARDZEROES, 4, 0),
        (BLKROTATIONAL, 2, is_rotational),
        (BLKGETZONESZ, 4, 0),
        (BLKGETNRZONES, 4, of_disk("queue/nr_zones")),
        (BLKBSZGET, 4, buffer),
        (BLKGETDISKSEQ, 8, of_disk("diskseq")),
    ] {
        let got = bytes(request, size);
        if got != want {
            fail(format!(
                "ioctl {request:#x} of {node} gives {got}, not {want}"
            ));
        }
    }
}

/// Has the controller of `disk` fill `data`, and gives the status that it
/// ends with.
fn ask(disk: &File, opcode: u8, nsid: u32, cdw10: u32, data: &mut [u8]) -> io::Result<i32> {
    let mut command = NvmePassthruCmd {
        opcode,
        nsid,
        cdw10,
        addr: data.as_mut_ptr() as u64,
        data_len: data.len() as u32,
        ..NvmePassthruCmd::zeroed()
    };
    let request = c_ulong::from(NVME_IOCTL_ADMIN_CMD);
    // SAFETY: the command names `data` as its memory, as long as it is.
    match unsafe { ioctl(disk.as_raw_fd(), request, &raw mut command) } {
        -1 => Err(io::Error::last_os_error()),
        status => Ok(status),
    }
}

/// Asks an NVMe disk for what `smartctl` shows of one: its controller, its
/// namespace and its health.
fn nvme(partition: &str, disk: &str) {
    const IDENTIFY: u8 = 0x06;
    const LOG: u8 = 0x02;
    const NAMESPACE: u32 = 0;
    const CONTROLLER: u32 = 1;
    /// The first 512 bytes of the page of health.
    const HEALTH: u32 = 127 << 16 | 2;
    const EVERY: u32 = u32::MAX;
    /// "Invalid Namespace or Format", which stays so.
    const NO_NAMESPACE: i32 = 0x400b;

    let node = format!("/dev/{disk}");
    let whole = must(File::open(&node), &node);
    // SAFETY: the request takes no memory.
    let id = unsafe { ioctl(whole.as_raw_fd(), c_ulong::from(NVME_IOCTL_ID)) };
    if id != 1 {
        fail(format!("{node} is namespace {id}, not 1"));
    }
    let read = |opcode, nsid, cdw10, data: &mut [u8], what: &str| {
        let status = must(ask(&whole, opcode, nsid, cdw10, data), what);
        if status != 0 {
            fail(format!("{what} of {node} ends with {status:#x}"));
        }
    };

    let mut page = [0; 4096];
    read(IDENTIFY, 0, CONTROLLER, &mut page, "identify controller");
    let serial = String::from_utf8_lossy(&page[4..24]).trim().to_string();
    with_sys(|| {
        let path = format!("/sys/block/{disk}/device/serial");
        let want = must(fs::read_to_string(&path), &path);
        if serial.is_empty() || serial != want.trim() {
            fail(format!("the serial number is {serial:?}, not {want:?}"));
        }
    });

    read(IDENTIFY, 1, NAMESPACE, &mut page, "identify namespace");
    let blocks = u64::from_le_bytes(page[..8].try_into().unwrap());
    let size: u64 = get(&whole, BLKGETSIZE64, "BLKGETSIZE64");
    if blocks * device::logical_block() as u64 != size {
        fail(format!("{node} has {blocks} blocks and {size} bytes"));
    }

    let mut health = [0; 512];
    read(LOG, EVERY, HEALTH, &mut health, "the health log");
    let kelvin = u16::from_le_bytes([health[1], health[2]]);
    let units = u64::from_le_bytes(health[32..40].try_into().unwrap());
    if !(250..400).contains(&kelvin) || units == 0 {
        fail(format!("{node} has {kelvin} K and read {units} units"));
    }
    println!("{node}: serial {serial}, {kelvin} K, {units} units read");
    with_sys(|| temperature(disk, i32::from(kelvin)));

    let status = ask(&whole, IDENTIFY, 0xffff_fff0, NAMESPACE, &mut page);
    if !matches!(status, Ok(NO_NAMESPACE)) {
        fail(format!("a namespace that is not there: {status:x?}"));
    }

    let part = must(File::open(partition), partition);
    // SAFETY: the program has one thread, and takes its user back.
    unsafe { seteuid(1000) };
    let identity = ask(&whole, IDENTIFY, 0, CONTROLLER, &mut page);
    let of_part = ask(&part, IDENTIFY, 0, CONTROLLER, &mut page);
    let log = ask(&whole, LOG, EVERY, HEALTH, &mut health);
    // SAFETY: as above.
    unsafe { seteuid(0) };
    if !matches!((&identity, &of_part), (Ok(0), Ok(0))) {
        fail(format!(
            "identify controller as a user: {identity:x?}, {of_part:x?}"
        ));
    }
    refused(log.map(drop), EACCES, "the health log as a user");
}

/// Compares the files of the sensor of the controller that `disk` is on with
/// `kelvin`, the temperature that its health log has, and with where QEMU's
/// controller gets too hot.
fn temperature(disk: &str, kelvin: i32) {
    let controller = format!("/sys/block/{disk}/device");
    let controller = must(fs::canonicalize(&controller), &controller);
    let class = "/sys/class/hwmon";
    let monitors = must(fs::read_dir(class), class).map(|entry| must(entry, class).path());
    let is_its_own = |at: &std::path::PathBuf| {
        fs::canonicalize(at.join("device")).is_ok_and(|device| device == controller)
    };
    let Some(monitor) = monitors.into_iter().find(is_its_own) else {
        fail(format!("no sensors of {}", controller.display()));
    };
    let celsius = |kelvin: i32| (kelvin * 1000 - 273_150).to_string();
    for (name, want) in [
        ("name", "nvme".to_string()),
        ("temp1_label", "Composite".to_string()),
        ("temp1_input", celsius(kelvin)),
        ("temp1_max", celsius(343)),
        ("temp1_crit", celsius(373)),
    ] {
        let got = must(fs::read_to_string(monitor.join(name)), name);
        if got != format!("{want}\n") {
            fail(format!("{name} says {got:?}, not {want}"));
        }
    }
}

fn main() {
    let partition = device::of("/");
    let number = device::whole(partition);
    with_sys(|| {
        described(partition, number);
        described(number, number);
    });
    let name = device::name(number);
    let path = format!("/dev/{name}");
    if name.starts_with("nvme") {
        nvme(&format!("/dev/{}", device::name(partition)), &name);
    }
    let disk = must(
        OpenOptions::new().read(true).write(true).open(&path),
        &format!("opening {path}"),
    );
    let logical: c_int = get(&disk, BLKSSZGET, "BLKSSZGET");
    let physical: u32 = get(&disk, BLKPBSZGET, "BLKPBSZGET");
    let want = device::logical_block();
    if logical as usize != want || physical as usize != want {
        fail(format!(
            "{path} has logical blocks of {logical} and physical ones of {physical} bytes, not {want}"
        ));
    }

    let size: u64 = get(&disk, BLKGETSIZE64, "BLKGETSIZE64");
    let at = size - TAIL;
    let mut rng = Rng(0x6469_7363_6172_6473);
    let mut bytes = rng.bytes(WRITTEN);
    must(disk.write_all_at(&bytes, at), "writing after the partition");
    must(disk.sync_all(), "fsync of the disk");
    for (offset, len) in [(700, 100), (4000, 700), (20_000, 10_000)] {
        let piece = rng.bytes(len);
        must(
            disk.write_all_at(&piece, at + offset as u64),
            "writing part of a block",
        );
        bytes[offset..offset + len].copy_from_slice(&piece);
    }
    must(disk.sync_all(), "fsync of the disk");

    let start = at + DISCARDED.start as u64;
    let len = DISCARDED.len() as u64;
    let usb = fs::read_to_string("/etc/test-suite").is_ok_and(|suite| suite.trim() == "usb");
    permissions(&path, [start, len], usb);
    refused(
        call(&disk, BLKDISCARD, &mut [start + 256, len]),
        if usb { EOPNOTSUPP } else { EINVAL },
        "a discard off the block",
    );
    let before = device::counters(number).discard_sectors;
    let result = call(&disk, BLKDISCARD, &mut [start, len]);
    let expected = if usb {
        refused(result, EOPNOTSUPP, "BLKDISCARD on bulk-only storage");
        0
    } else {
        must(result, "BLKDISCARD");
        bytes[DISCARDED].fill(0);
        len / 512
    };
    let discarded = device::counters(number).discard_sectors - before;
    if discarded != expected {
        fail(format!(
            "BLKDISCARD of {len} bytes discarded {discarded} sectors"
        ));
    }
    must(call(&disk, BLKFLSBUF, &mut 0u64), "BLKFLSBUF");
    let mut back = vec![0; WRITTEN];
    must(disk.read_exact_at(&mut back, at), "reading back");
    if let Some(at) = back.iter().zip(&bytes).position(|(got, want)| got != want) {
        fail(format!(
            "byte {at} is {:#x} after the discard, not {:#x}",
            back[at], bytes[at]
        ));
    }
}
