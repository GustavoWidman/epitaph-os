//! An empty SCM_RIGHTS array sends the data without attaching any files.

use cases::net::*;
use cases::unix::*;
use std::os::fd::AsRawFd;

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            let mut byte = b'x';
            let mut data = Iovec {
                base: (&raw mut byte).cast(),
                len: 1,
            };
            let mut header = MsgHdr::new(&mut data, None);
            let mut control = [16i32, 0, SOL_SOCKET, 1];
            header.control = control.as_mut_ptr().cast();
            header.controllen = 16;
            // SAFETY: the header points to the byte and one empty control message.
            let count = unsafe { raw::sendmsg(a.as_raw_fd(), &header, 0) };
            assert_eq!(count, 1);
            let (length, flags, files) = receive_files(&b, &mut [0], 24, 0);
            assert_eq!(length, 1);
            assert_eq!(flags & MSG_CTRUNC, 0);
            assert!(files.is_empty());
        }
    }
}
