//! Peeking copies the files each time and leaves the originals for a read.

use cases::net::*;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [sender, receiver] = pair(kind);
            let [file, other] = pair(SOCK_STREAM);
            if kind == SOCK_STREAM {
                send(&sender, b"a", 0).unwrap();
            }
            send_files(&sender, b"bc", &[&file]);
            drop(file);
            send(&sender, b"d", 0).unwrap();

            for flags in [MSG_PEEK, MSG_PEEK | MSG_CMSG_CLOEXEC, MSG_WAITALL] {
                let mut data = [0; 8];
                let (count, output, files) = receive_files(&receiver, &mut data, 24, flags);
                let expected: &[u8] = if kind == SOCK_STREAM { b"abc" } else { b"bc" };
                assert_eq!(&data[..count], expected);
                assert_eq!(output & MSG_CTRUNC, 0);
                assert_eq!(files.len(), 1, "type {kind}, flags {flags:#x}");
                let close = i32::from(flags & MSG_CMSG_CLOEXEC != 0);
                assert_eq!(fcntl_get(&files[0], F_GETFD).unwrap(), close);
                assert_eq!(send(&files[0], b"x", 0).unwrap(), 1);
            }
            assert_eq!(recv(&other, &mut [0; 4], MSG_DONTWAIT).unwrap(), 3);
            let mut tail = [0; 2];
            assert_eq!(recv(&receiver, &mut tail, MSG_DONTWAIT).unwrap(), 1);
            assert_eq!(tail[0], b'd');
        }
    }
}
