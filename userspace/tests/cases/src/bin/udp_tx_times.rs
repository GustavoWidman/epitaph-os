//! UDP software transmit timestamps arrive on the error queue.
use cases::net::{poll_one, raw, set_int, Iovec, MsgHdr, SOL_SOCKET};
use std::{net::UdpSocket, os::fd::AsRawFd};
fn main() {
    for (address, level, kind) in [("127.0.0.1:0", 0, 11), ("[::1]:0", 41, 25)] {
        let rx = UdpSocket::bind(address).unwrap();
        let tx = UdpSocket::bind(address).unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        for only in [0, 2048] {
            set_int(&tx, SOL_SOCKET, 45, i32::from(only != 0)).unwrap();
            // TX_SOFTWARE, SOFTWARE, OPT_ID and optionally OPT_TSONLY.
            set_int(&tx, SOL_SOCKET, 37, 2 | 16 | 128 | only).unwrap();
            tx.send(b"ping").unwrap();
            assert_eq!(poll_one(&tx, 8, 2000).unwrap(), 8);
            assert_eq!(poll_one(&tx, 2, 0).unwrap(), if only == 0 { 8 } else { 10 });
            let mut data = [0u8; 256];
            let mut control = [0u64; 32];
            let mut vec = Iovec {
                base: data.as_mut_ptr().cast(),
                len: data.len(),
            };
            let mut hdr = MsgHdr::new(&mut vec, None);
            hdr.control = control.as_mut_ptr().cast();
            hdr.controllen = 256;
            // SAFETY: the iovec and control arrays are live and writable.
            let count = unsafe { raw::recvmsg(tx.as_raw_fd(), &mut hdr, 0x2000) };
            if only != 0 {
                assert_eq!(count, 0);
            } else {
                assert!(count >= 4);
                assert!(data[..count as usize].ends_with(b"ping"));
            }
            assert_eq!(control[0], 64);
            assert_eq!(control[1], 37 << 32 | 1);
            assert!(control[2] > 0 && control[3] < 1_000_000_000);
            assert_eq!(control[9], kind << 32 | level);
            assert_eq!(control[10], 4 << 32 | 42);
            assert_eq!(control[11] >> 32, u64::from(only != 0));
            assert_eq!(poll_one(&tx, 8, 0).unwrap(), 0);
        }
    }
}
