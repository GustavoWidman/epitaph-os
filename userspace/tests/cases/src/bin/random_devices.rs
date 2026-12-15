//! `/dev/random` and `/dev/urandom`: reads of any length, writes, readiness,
//! the ioctls and who may make them, and `/proc/sys/kernel/random`.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use cases::ev::{EpollEvent, EPOLLIN};
use cases::identity::{expect, isolated, must, takes_capability, CAP_SYS_ADMIN};
use cases::raw::{call, Sys, EFAULT, EINVAL, EPERM};
use cases::{ev, fail};

const RNDGETENTCNT: u64 = 0x8004_5200;
const RNDADDTOENTCNT: u64 = 0x4004_5201;
const RNDGETPOOL: u64 = 0x8008_5202;
const RNDADDENTROPY: u64 = 0x4008_5203;
const RNDZAPENTCNT: u64 = 0x5204;
const RNDCLEARPOOL: u64 = 0x5206;
const RNDRESEEDCRNG: u64 = 0x5207;
const TCGETS: u64 = 0x5401;

const POLLIN: i16 = 0x1;
const POLLOUT: i16 = 0x4;
const POLLRDNORM: i16 = 0x40;
const POLLWRNORM: i16 = 0x100;

fn open(path: &str) -> File {
    let opened = OpenOptions::new().read(true).write(true).open(path);
    opened.unwrap_or_else(|err| fail(format!("opening {path}: {err}")))
}

fn ioctl(file: &File, request: u64, argument: u64) -> Result<u64, i32> {
    call(Sys::ioctl, [file.as_raw_fd() as u64, request, argument])
}

fn main() {
    for path in ["/dev/random", "/dev/urandom"] {
        let mut file = open(path);
        long_reads(path, &mut file);
        writes(path, &mut file);
        ioctls(path, &file);
    }
    long_reads("/dev/zero", &mut open("/dev/zero"));
    readiness();
    settings();
}

/// One call reads all it asks for, past a mebibyte too.
fn long_reads(path: &str, file: &mut File) {
    for len in [0, 1, 4097, (3 << 20) + 5] {
        let mut bytes = vec![1; len];
        expect(file.read(&mut bytes).ok(), Some(len), path);
        let distinct: HashSet<u8> = bytes.into_iter().collect();
        if len > 1 << 20 && (distinct.len() == 256) == (path == "/dev/zero") {
            fail(format!("{path} gave {} different bytes", distinct.len()));
        }
    }
}

/// Anyone may write, and it takes everything it can read.
fn writes(path: &str, file: &mut File) {
    let bytes = vec![7; (1 << 20) + 5];
    expect(file.write(&bytes).ok(), Some(bytes.len()), path);
    let fd = file.as_raw_fd() as u64;
    expect(call(Sys::write, [fd, 8, 64]), Err(EFAULT), path);
    expect(call(Sys::read, [fd, 8, 64]), Err(EFAULT), path);
    expect(call(Sys::write, [fd, 8, 0]), Ok(0), path);
}

fn ioctls(path: &str, file: &File) {
    let count = || {
        let mut bits = -1i32;
        must(ioctl(file, RNDGETENTCNT, &raw mut bits as u64), path);
        bits
    };
    expect(count(), 256, "the bits of a seeded pool");
    expect(ioctl(file, RNDGETENTCNT, 8), Err(EFAULT), path);
    for request in [RNDGETPOOL, TCGETS, 0x5208] {
        expect(ioctl(file, request, 0), Err(EINVAL), path);
    }

    let bits = |bits: i32| ioctl(file, RNDADDTOENTCNT, &raw const bits as u64);
    let add = |bits: i32, size: i32| {
        let entropy = [bits, size, 1, 2, 3, 4];
        ioctl(file, RNDADDENTROPY, entropy.as_ptr() as u64)
    };
    for (what, action) in [
        ("RNDADDTOENTCNT", &(|| bits(8)) as &dyn Fn() -> _),
        ("RNDADDENTROPY", &|| add(8, 16)),
        ("RNDZAPENTCNT", &|| ioctl(file, RNDZAPENTCNT, 0)),
        ("RNDCLEARPOOL", &|| ioctl(file, RNDCLEARPOOL, 0)),
        ("RNDRESEEDCRNG", &|| ioctl(file, RNDRESEEDCRNG, 0)),
    ] {
        expect(action(), Ok(0), what);
        takes_capability((what, &[CAP_SYS_ADMIN], EPERM, action), || {});
        // Neither what is added nor what is cleared changes the count.
        expect(count(), 256, what);
    }
    expect(bits(-1), Err(EINVAL), "fewer bits");
    expect(add(-1, 16), Err(EINVAL), "fewer bits with bytes");
    expect(add(0, 0), Ok(0), "no bytes");
    expect(ioctl(file, RNDADDTOENTCNT, 8), Err(EFAULT), path);
    expect(ioctl(file, RNDADDENTROPY, 8), Err(EFAULT), path);
    // Permission comes before the argument.
    isolated(|| {
        cases::identity::become_user(1000, 1000, &[]);
        expect(ioctl(file, RNDADDENTROPY, 8), Err(EPERM), path);
    });
}

/// Only `/dev/random` can be waited for, so `epoll` takes no other.
fn readiness() {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        got: i16,
    }
    let both = POLLIN | POLLRDNORM;
    for (path, ready, epoll) in [
        ("/dev/random", both, Ok(0)),
        ("/dev/urandom", both | POLLOUT | POLLWRNORM, Err(EPERM)),
    ] {
        let file = open(path);
        let mut poll = PollFd {
            fd: file.as_raw_fd(),
            events: both | POLLOUT | POLLWRNORM,
            got: 0,
        };
        let no_time = [0u64; 2];
        let args = [&raw mut poll as u64, 1, no_time.as_ptr() as u64, 0, 8];
        expect(call(Sys::ppoll, args), Ok(1), path);
        expect(poll.got, ready, &format!("what {path} is ready for"));

        // SAFETY: a plain call, then one with a valid event.
        let added = unsafe {
            let mut event = EpollEvent {
                events: EPOLLIN,
                data: 0,
            };
            let set = ev::epoll_create1(0);
            ev::epoll_ctl(set, 1, file.as_raw_fd(), &mut event)
        };
        let added = match added {
            0 => Ok(0),
            _ => Err(cases::sys::errno()),
        };
        expect(added, epoll, &format!("adding {path} to an epoll set"));
    }
}

fn settings() {
    let at = |name: &str| format!("/proc/sys/kernel/random/{name}");
    let read = |name: &str| {
        let text = fs::read_to_string(at(name));
        text.unwrap_or_else(|err| fail(format!("{name}: {err}")))
    };
    let mut names: Vec<_> = fs::read_dir(at(""))
        .unwrap_or_else(|err| fail(format!("the settings: {err}")))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    let values = [
        ("boot_id", 0o444, None),
        ("entropy_avail", 0o444, Some("256\n")),
        ("poolsize", 0o444, Some("256\n")),
        ("urandom_min_reseed_secs", 0o644, Some("60\n")),
        ("uuid", 0o444, None),
        ("write_wakeup_threshold", 0o644, Some("256\n")),
    ];
    expect(
        names,
        values.map(|(name, ..)| name.into()).into(),
        "the settings",
    );
    for (name, mode, value) in values {
        let metadata = fs::metadata(at(name));
        let has = metadata.map(|metadata| metadata.mode() & 0o7777);
        expect(has.ok(), Some(mode), name);
        if let Some(value) = value {
            expect(read(name), value.into(), name);
        }
        // What can be written takes a value and keeps its own.
        if mode & 0o200 != 0 {
            expect(fs::write(at(name), "7\n").is_ok(), true, name);
            expect(Some(&*read(name)), value, name);
        }
    }
    expect(read("boot_id"), read("boot_id"), "the boot's UUID");
    let uuid = read("uuid");
    expect(uuid == read("uuid"), false, "two UUIDs are the same");
    let shape: String = uuid
        .chars()
        .map(|c| if c.is_ascii_hexdigit() { 'x' } else { c })
        .collect();
    let want = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\n";
    expect(shape, want.into(), "a UUID");
    expect(&uuid[14..15], "4", "a UUID's version");
    expect("89ab".contains(&uuid[19..20]), true, "a UUID's variant");
}
