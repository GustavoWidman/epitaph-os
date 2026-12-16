//! Packet socket header versions, statistics and virtio framing on loopback.
use cases::{
    net::{get_int, if_index, raw, send, set_int, SOCK_DGRAM, SOCK_RAW},
    packet::{bound, frame, receive, ETH_P_TEST, SOL_PACKET, WAIT_MS},
};
use std::os::fd::AsRawFd;
fn main() {
    let lo = if_index("lo");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let tx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let dgram = bound(SOCK_DGRAM, ETH_P_TEST, lo);
    assert_eq!(
        set_int(&dgram, SOL_PACKET, 15, 1)
            .unwrap_err()
            .raw_os_error(),
        Some(22)
    );
    for (version, size) in [(0, 32), (1, 32), (2, 48)] {
        set_int(&rx, SOL_PACKET, 10, version).unwrap();
        assert_eq!(get_int(&rx, SOL_PACKET, 10).unwrap(), version);
        let mut data = [version, 0, 0];
        for name in [11, 6] {
            let mut len = 12u32;
            // SAFETY: the input and output share a three-integer buffer.
            assert_eq!(
                unsafe {
                    raw::getsockopt(
                        rx.as_raw_fd(),
                        SOL_PACKET,
                        name,
                        data.as_mut_ptr().cast(),
                        &mut len,
                    )
                },
                0
            );
            if name == 11 {
                assert_eq!(len, 4);
                assert_eq!(data[0], size);
            } else {
                assert_eq!(len, if version == 2 { 12 } else { 8 });
            }
        }
    }
    for size in [10, 12] {
        set_int(&rx, SOL_PACKET, 24, size).unwrap();
        assert_eq!(get_int(&rx, SOL_PACKET, 15).unwrap(), 1);
        set_int(&tx, SOL_PACKET, 15, 1).unwrap();
        assert_eq!(get_int(&tx, SOL_PACKET, 24).unwrap(), 10);
        let data = frame(ETH_P_TEST, b"payload");
        let mut input = vec![0; 10];
        input.extend(&data);
        assert_eq!(send(&tx, &input, 0).unwrap(), input.len());
        let (output, _) = receive(&rx, WAIT_MS, |bytes| bytes.ends_with(b"payload")).unwrap();
        assert_eq!(&output[size as usize..], data);
        assert_eq!(&output[1..size as usize], vec![0; size as usize - 1]);
    }
}
