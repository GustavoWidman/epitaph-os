//! A stream joins writes by different processes unless the receiver requests credentials.

use cases::net::*;
use cases::sys;
use cases::unix::*;

fn main() {
    for _ in 0..10 {
        for credentials in [0, 1] {
            let [a, b] = pair(SOCK_STREAM);
            set_int(&b, SOL_SOCKET, 16, credentials).unwrap();
            send(&a, b"a", 0).unwrap();
            let child = sys::spawn(|| {
                send(&a, b"b", 0).unwrap();
                0
            });
            assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
            let mut bytes = [0; 2];
            let length = recv(&b, &mut bytes, MSG_DONTWAIT).unwrap();
            assert_eq!(length, if credentials == 0 { 2 } else { 1 });
            if credentials != 0 {
                assert_eq!(recv(&b, &mut bytes[1..], MSG_DONTWAIT).unwrap(), 1);
            }
            assert_eq!(&bytes, b"ab");
        }
    }
}
