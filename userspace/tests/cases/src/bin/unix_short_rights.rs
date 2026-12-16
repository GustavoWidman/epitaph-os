//! A short control buffer installs only the files the caller can see.

use cases::net::*;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        for room in [20, 24, 28] {
            let [sender, receiver] = pair(SOCK_STREAM);
            let [first, reader] = pair(SOCK_STREAM);
            let [second, third] = pair(SOCK_DGRAM);
            send_files(&sender, b"x", &[&first, &second, &third]);
            drop(first);
            drop(second);
            drop(third);
            let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
            let (count, flags, files) = receive_files(&receiver, &mut [0; 1], room, 0);
            assert_eq!(count, 1);
            assert_eq!(flags & MSG_CTRUNC != 0, room < 28);
            assert_eq!(files.len(), (room - 16) / 4);
            send(&files[0], b"y", 0).unwrap();
            assert_eq!(recv(&reader, &mut [0], MSG_DONTWAIT).unwrap(), 1);
            drop(files);
            assert_eq!(std::fs::read_dir("/proc/self/fd").unwrap().count(), before);
        }
    }
}
