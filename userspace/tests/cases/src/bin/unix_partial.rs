//! A blocked stream write returns the prefix delivered before the reader closes.

use cases::net::*;
use cases::unix::*;

fn main() {
    let data = vec![7; 128 * 1024];
    for _ in 0..10 {
        let [a, b] = pair(SOCK_STREAM);
        set_int(&a, SOL_SOCKET, SO_SNDBUF, 4096).unwrap();
        let initial = send(&a, &data, MSG_DONTWAIT).unwrap();
        assert!(initial > 0 && initial < data.len());
        must_fail(send(&a, b"x", MSG_DONTWAIT), EAGAIN, "full buffer");
        let mut read = vec![0; initial];
        assert_eq!(recv(&b, &mut read, MSG_WAITALL).unwrap(), initial);
        assert_eq!(read, data[..initial]);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| send(&a, &data, MSG_NOSIGNAL));
            assert_eq!(recv(&b, &mut [0], 0).unwrap(), 1);
            drop(b);
            let sent = writer.join().unwrap().unwrap();
            assert!(sent > 0 && sent < data.len());
            must_fail(send(&a, b"x", MSG_NOSIGNAL), EPIPE, "reader gone");
        });
    }
}
