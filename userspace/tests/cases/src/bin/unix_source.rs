//! recvmsg returns no address for an unnamed sender and the full name of a bound one.

use cases::net::*;
use cases::unix::*;
use std::os::fd::AsRawFd;

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [sender, receiver] = pair(kind);
            let name = [1u8, 0, 0, b'a', 0, b'b', 0];
            for bound in [false, true] {
                if bound {
                    bind_raw(&sender, &name).unwrap();
                }
                send(&sender, b"x", 0).unwrap();
                let mut byte = 0u8;
                let mut vector = Iovec {
                    base: (&raw mut byte).cast(),
                    len: 1,
                };
                let mut header = MsgHdr::new(&mut vector, None);
                let mut source = [0xffu8; 8];
                header.name = source.as_mut_ptr().cast();
                header.namelen = source.len() as u32;
                // SAFETY: the byte and name buffer have the lengths in the header.
                let length =
                    unsafe { raw::recvmsg(receiver.as_raw_fd(), &mut header, MSG_DONTWAIT) };
                assert_eq!(length, 1);
                assert_eq!(header.namelen, if bound { 7 } else { 0 }, "type {kind}");
                if bound {
                    assert_eq!(source[..7], name);
                } else {
                    assert_eq!(source, [0xff; 8]);
                }
            }
        }
    }
}
