//! Gives the kernel secrets, and has it start another one. The host looks for
//! them in all of the machine's memory: before the start, when they must be
//! there, and under the next kernel, where nobody has them any more.
//!
//! The program must not have them either by then. It gives no memory back that
//! it has not wiped, and tells the host the secrets with every bit turned.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{compiler_fence, Ordering};
use std::thread;
use std::time::Duration;

use abi::device_mapper::*;
use abi::Pod;
use cases::identity::{expect, must};
use cases::keys::{ctl, one, two, JOIN_SESSION, LINK, REVOKE, SESSION, USER};
use cases::raw::{at, call, text, Sys};
use disk::next::{self, say, Next, INIT};

/// The disk that is encrypted.
const DISK: &str = "/dev/nvme0n1";
/// How many secrets of a kind there are, as some may lie where the next kernel
/// happens to put something.
const COUNT: usize = 16;
/// The sectors of the disk that have a key of their own.
const SECTORS: u64 = 64;
const SECTOR: usize = 512;
/// What is written to the encrypted disk, as often as it has room.
const PLAIN: [u8; SECTOR] = [b'P'; SECTOR];

struct Wiping;

// SAFETY: every block comes from the system's allocator and goes back there.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the block is the caller's until it goes back.
        unsafe {
            wipe(std::slice::from_raw_parts_mut(block, layout.size()));
            System.dealloc(block, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Wiping = Wiping;

fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: the byte is the caller's.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => without_them(),
        _ => with_them(),
    }
}

/// The first kernel, which has all of them when the next one starts.
fn with_them() -> ! {
    has_keys();
    has_crypt();
    wait_for_look("kernel 1 has secrets");
    next::start_again()
}

/// The second kernel, which has none until it gets a new one. It leaves that to
/// the third with this program.
fn without_them() -> ! {
    wait_for_look("kernel 2 has none");
    is_encrypted();
    let next = Next::found();
    next.load(1);
    let keys = has_keys();
    wait_for_look("kernel 2 has secrets");
    expect(next::reboot(), Ok(0), "going on under another kernel");
    for key in keys {
        must(one(REVOKE, key), "revoking a key that went on");
    }
    wait_for_look("kernel 3 has none");
    loop {
        thread::park();
    }
}

/// Has the host look for what it was told of, and waits until it has.
fn wait_for_look(what: &str) {
    say(what);
    must(io::stdin().read_line(&mut String::new()), "the host's word");
}

/// `len` bytes that nobody knows, of which the host is told as the secret
/// `name`.
fn secret(name: &str, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let args = [bytes.as_mut_ptr() as u64, len as u64, 0];
    expect(call(Sys::getrandom, args), Ok(len as u64), "getrandom");
    let turned: String = bytes.iter().map(|byte| format!("{:02x}", !byte)).collect();
    say(&format!("secret {name} {turned}"));
    bytes
}

/// Keys in the user's keyring.
fn has_keys() -> [i32; COUNT] {
    must(ctl(JOIN_SESSION, [0; 4]), "a session");
    must(two(LINK, USER, SESSION), "the user's keyring in it");
    std::array::from_fn(|number| {
        let (kind, name) = (text("user"), text(&format!("token-{number}")));
        let payload = secret("key", 96);
        let args = [
            at(&kind),
            at(&name),
            payload.as_ptr() as u64,
            payload.len() as u64,
            USER as u64,
        ];
        must(call(Sys::add_key, args), "add_key") as i32
    })
}

/// Waits until the disk is there.
fn has_devices() {
    if !Path::new("/dev/null").exists() {
        let (kind, place) = (text("devtmpfs"), text("/dev"));
        let args = [at(&kind), at(&place), at(&kind), 0, 0];
        must(call(Sys::mount, args), "mounting /dev");
    }
    while !Path::new(DISK).exists() {
        thread::sleep(Duration::from_millis(10));
    }
}

/// A disk that is encrypted with several keys, and that a thread writes to for
/// as long as this kernel is there.
fn has_crypt() {
    has_devices();
    let control = must(File::open("/dev/mapper/control"), "the device mapper");
    let ask = |command: u32, flags: u32, targets: u32, data: &[u8]| {
        const HEADER: usize = size_of::<DmIoctl>();
        let mut header = DmIoctl::zeroed();
        header.version = [4, 0, 0];
        header.data_size = (HEADER + data.len()) as u32;
        header.data_start = HEADER as u32;
        header.flags = flags | DM_SECURE_DATA_FLAG;
        header.target_count = targets;
        header.name[..6].copy_from_slice(b"secret");
        let mut request = Vec::with_capacity(HEADER + data.len());
        request.extend_from_slice(header.as_bytes());
        request.extend_from_slice(data);
        let args = [
            control.as_raw_fd() as u64,
            command.into(),
            request.as_mut_ptr() as u64,
        ];
        must(call(Sys::ioctl, args), "the device mapper");
    };
    let mut table = Vec::new();
    for number in 0..COUNT as u64 {
        let start = number * SECTORS;
        let mut line = b"aes-xts-plain64 ".to_vec();
        for byte in &secret("crypt", 64) {
            line.extend([byte >> 4, byte & 15].map(|digit| b"0123456789abcdef"[digit as usize]));
        }
        line.extend(format!(" 0 {DISK} {start}\0").bytes());
        let mut target = DmTargetSpec::zeroed();
        line.resize(line.len().next_multiple_of(8), 0);
        target.sector_start = start;
        target.length = SECTORS;
        target.next = (size_of::<DmTargetSpec>() + line.len()) as u32;
        target.target_type[..5].copy_from_slice(b"crypt");
        table.extend_from_slice(target.as_bytes());
        table.extend(line);
    }
    ask(DM_DEV_CREATE, 0, 0, &[]);
    ask(DM_TABLE_LOAD, 0, COUNT as u32, &table);
    // Without the flag, this has the disk go on with its new table.
    ask(DM_DEV_SUSPEND, 0, 0, &[]);
    let disk = must(
        File::options().write(true).open("/dev/dm-0"),
        "the encrypted disk",
    );
    let write = move || {
        disk.write_all_at(&PLAIN.repeat(COUNT * SECTORS as usize), 0)?;
        disk.sync_data()
    };
    must(write(), "writing to the encrypted disk");
    thread::spawn(move || loop {
        // This fails once the keys are gone.
        let _ = write();
    });
}

/// Nothing went to the disk but by the keys that it was encrypted with.
fn is_encrypted() {
    has_devices();
    let mut bytes = vec![0; COUNT * SECTORS as usize * SECTOR];
    let disk = must(File::open(DISK), "the disk below");
    must(disk.read_exact_at(&mut bytes, 0), "reading the disk below");
    for (number, sector) in bytes.chunks(SECTOR).enumerate() {
        let is_plain = sector == PLAIN || sector == [0; SECTOR];
        expect(is_plain, false, &format!("sector {number} not encrypted"));
    }
}
