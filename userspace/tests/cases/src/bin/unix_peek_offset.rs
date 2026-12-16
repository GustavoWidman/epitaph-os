//! A peek advances SO_PEEK_OFF by bytes copied. A read backs it up by bytes consumed.

use cases::net::*;
use cases::unix::*;

const SO_PEEK_OFF: i32 = 42;

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            let offset = || get_int(&b, SOL_SOCKET, SO_PEEK_OFF).unwrap();
            assert_eq!(offset(), -1);
            send(&a, b"abc", 0).unwrap();
            send(&a, b"defgh", 0).unwrap();
            set_int(&b, SOL_SOCKET, SO_PEEK_OFF, 2).unwrap();
            let mut data = [0; 3];
            let flags = MSG_PEEK | MSG_DONTWAIT;
            let count = recv(&b, &mut data, flags).unwrap();
            let expected: &[u8] = if kind == SOCK_STREAM { b"cde" } else { b"c" };
            assert_eq!(&data[..count], expected);
            assert_eq!(offset(), 2 + count as i32);
            let length = recv(&b, &mut data[..1], flags | MSG_TRUNC).unwrap();
            assert_eq!(length, if kind == SOCK_STREAM { 1 } else { 5 });
            assert_eq!(data[0], if kind == SOCK_STREAM { b'f' } else { b'd' });
            recv(&b, &mut data, MSG_DONTWAIT).unwrap();
            assert_eq!(offset(), count as i32);
            set_int(&b, SOL_SOCKET, SO_PEEK_OFF, 5).unwrap();
            must_fail(recv(&b, &mut data, flags), EAGAIN, "peek past end");
            set_int(&b, SOL_SOCKET, SO_PEEK_OFF, -1).unwrap();
            for _ in 0..2 {
                assert_eq!(recv(&b, &mut data, flags).unwrap(), 3);
                assert_eq!(&data, b"def");
            }
        }
    }
}
