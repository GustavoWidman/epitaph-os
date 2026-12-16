//! A pathname filling sun_path gets a terminator beyond the input address.

use std::fs;
use std::os::fd::AsRawFd;

use cases::net::{bind_raw, raw, socket, SOCK_DGRAM};

const AF_UNIX: u16 = 1;

fn main() {
    let path = format!("/tmp/{}", "s".repeat(103));
    let mut name = [0u8; 110];
    name[..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
    name[2..].copy_from_slice(path.as_bytes());
    let _ = fs::remove_file(&path);
    for _ in 0..10 {
        let socket = socket(i32::from(AF_UNIX), SOCK_DGRAM).unwrap();
        bind_raw(&socket, &name).unwrap();
        fs::remove_file(&path).unwrap();
        for room in [110, 111] {
            let mut result = [0xffu8; 111];
            let mut length = room;
            // SAFETY: result has room for both lengths.
            let status = unsafe {
                raw::getsockname(socket.as_raw_fd(), result.as_mut_ptr().cast(), &mut length)
            };
            assert_eq!(status, 0);
            assert_eq!(length, 111);
            assert_eq!(result[..110], name);
            assert_eq!(result[110], if room == 110 { 0xff } else { 0 });
        }
    }
}
