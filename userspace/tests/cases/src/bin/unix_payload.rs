//! A queued packet survives reuse of all its source buffers. A peek and a
//! short receive report the whole packet but only touch the supplied room.

use cases::net::*;
use cases::unix::*;
use std::os::fd::AsRawFd;

fn main() {
    for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
        let [tx, rx] = pair(kind);
        for size in [1, 100, 4097, 65537] {
            let mut first = vec![1u8; size];
            let mut last = [2u8; 4];
            let mut vectors = [
                Iovec {
                    base: first.as_mut_ptr().cast(),
                    len: size,
                },
                Iovec {
                    base: std::ptr::null_mut(),
                    len: 0,
                },
                Iovec {
                    base: last.as_mut_ptr().cast(),
                    len: last.len(),
                },
            ];
            let mut header = MsgHdr::new(vectors.as_mut_ptr(), None);
            header.iovlen = vectors.len() as _;
            // SAFETY: the nonempty vectors point into first and last.
            let n = unsafe { raw::sendmsg(tx.as_raw_fd(), &header, MSG_DONTWAIT) };
            assert_eq!(n, (size + last.len()) as isize);
            first.fill(3);
            last.fill(4);
            let mut result = vec![0u8; size + 3];
            for flags in [MSG_PEEK, 0] {
                result.fill(0);
                let n = recv(
                    &rx,
                    &mut result[..size + 2],
                    MSG_DONTWAIT | MSG_TRUNC | flags,
                )
                .unwrap();
                assert_eq!(n, size + 4);
                assert!(result[..size].iter().all(|&b| b == 1));
                assert_eq!(&result[size..], &[2, 2, 0]);
            }
            must_fail(
                recv(&rx, &mut result, MSG_DONTWAIT),
                EAGAIN,
                "packet consumed",
            );
        }
    }

    // A whole small write can transfer its buffer. A large write takes
    // multiple stream messages and must keep the tail until it is sent.
    let [tx, rx] = pair(SOCK_STREAM);
    for size in [100, 65537] {
        let mut bytes = vec![0xab; size];
        bytes[size - 1] = 0xcd;
        assert_eq!(
            cases::ev::write_bytes(tx.as_raw_fd(), &bytes),
            size as isize
        );
        bytes.fill(0);
        assert_eq!(recv(&rx, &mut bytes, MSG_WAITALL).unwrap(), size);
        assert!(bytes[..size - 1].iter().all(|&b| b == 0xab));
        assert_eq!(bytes[size - 1], 0xcd);
    }
}
