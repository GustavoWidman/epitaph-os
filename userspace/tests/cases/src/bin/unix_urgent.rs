//! A stream's urgent byte is visible to POLLPRI and MSG_OOB.

use cases::net::*;
use cases::unix::*;

const MSG_OOB: i32 = 1;
const POLLPRI: i16 = 2;

fn main() {
    for _ in 0..10 {
        let [a, b] = pair(SOCK_STREAM);
        assert_eq!(send(&a, b"abc", MSG_OOB).unwrap(), 3);
        assert_eq!(poll_one(&b, POLLPRI, 0).unwrap(), POLLPRI);
        let mut data = [0; 4];
        for flags in [MSG_PEEK, 0] {
            assert_eq!(
                recv(&b, &mut data, MSG_OOB | MSG_DONTWAIT | flags).unwrap(),
                1
            );
            assert_eq!(data[0], b'c');
        }
        assert_eq!(poll_one(&b, POLLPRI, 0).unwrap(), 0);
        assert_eq!(recv(&b, &mut data, MSG_DONTWAIT).unwrap(), 2);
        assert_eq!(&data[..2], b"ab");
    }
}
