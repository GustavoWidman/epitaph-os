//! Landlock: the requests that the filesystem layer answers for any file are
//! no requests to the device, so a device answers them as it does to a
//! program without limits.

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, IOCTL_DEV};
use cases::pty::{self, control};
use cases::raw::EACCES;

const FREE: [(&str, u64); 8] = [
    ("FIOQSIZE", 0x5460),
    ("FIGETBSZ", 2),
    ("FS_IOC_FIEMAP", 0xc020_660b),
    ("FICLONE", 0x4004_9409),
    ("FICLONERANGE", 0x4020_940d),
    ("FIDEDUPERANGE", 0xc018_9436),
    ("FS_IOC_GETFSUUID", 0x8011_1500),
    ("FS_IOC_GETFSSYSFSPATH", 0x8081_1501),
];
const HELD: [(&str, u64); 6] = [
    ("FIONREAD", 0x541b),
    ("FIBMAP", 1),
    ("FS_IOC_GETFLAGS", 0x8008_6601),
    ("FS_IOC_FSGETXATTR", 0x801c_581f),
    ("RNDGETENTCNT", 0x8004_5200),
    ("a request nobody knows", 0x1234),
];

fn ask(device: &str, request: u64) -> Result<u64, i32> {
    let fd = must(pty::open(device, 0), device);
    let mut room = [0u64; 32];
    let answer = control(fd, request, room.as_mut_ptr() as u64);
    pty::close(fd);
    answer
}

fn main() {
    for device in ["/dev/null", "/dev/urandom"] {
        let free = FREE.map(|(_, request)| ask(device, request));
        limited(device, || {
            Rules::files(IOCTL_DEV).enforce();
            for (name, request) in HELD {
                expect(ask(device, request), Err(EACCES), name);
            }
            for ((name, request), free) in FREE.into_iter().zip(free) {
                expect(ask(device, request), free, name);
            }
        });
    }
}
