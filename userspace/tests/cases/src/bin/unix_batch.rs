//! sendmmsg and recvmmsg keep packet lengths and flags separate for each entry.

use cases::net::*;
use cases::unix::*;
use std::os::fd::AsRawFd;

fn main() {
    for _ in 0..10 {
        for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
            let [a, b] = pair(kind);
            let mut data = [*b"abc", *b"def", *b"ghi"];
            let mut vectors = data.each_mut().map(|item| Iovec {
                base: item.as_mut_ptr().cast(),
                len: item.len(),
            });
            vectors[1].len = 0;
            let mut messages = vectors.each_mut().map(|vector| MMsgHdr {
                hdr: MsgHdr::new(vector, None),
                len: 0,
            });
            // SAFETY: the three vectors point into data through the call.
            let sent =
                unsafe { raw::sendmmsg(a.as_raw_fd(), messages.as_mut_ptr(), 3, MSG_DONTWAIT) };
            assert_eq!(sent, 3);
            assert_eq!(messages.map(|message| message.len), [3, 0, 3]);
            let mut received_data = [[0u8; 3]; 3];
            let mut vectors = received_data.each_mut().map(|item| Iovec {
                base: item.as_mut_ptr().cast(),
                len: item.len(),
            });
            vectors[0].len = 2;
            let mut messages = vectors.each_mut().map(|vector| MMsgHdr {
                hdr: MsgHdr::new(vector, None),
                len: 0,
            });
            // SAFETY: each vector has room for the indicated number of bytes.
            let received = unsafe {
                raw::recvmmsg(
                    b.as_raw_fd(),
                    messages.as_mut_ptr(),
                    3,
                    MSG_DONTWAIT | MSG_TRUNC,
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(received, 3);
            assert_eq!(messages.map(|message| message.len), [3, 0, 3]);
            assert_eq!(
                messages.map(|message| message.hdr.flags & MSG_TRUNC),
                [MSG_TRUNC, 0, 0]
            );
            assert_eq!(received_data, [*b"ab\0", [0; 3], *b"ghi"]);
        }
    }
}
