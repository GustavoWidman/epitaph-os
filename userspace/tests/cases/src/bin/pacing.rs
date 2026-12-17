//! Monotonic departure times and per-socket pacing through fq.
use cases::{
    bench,
    net::{get_opt, set_opt},
    netlink::NLM_F_CREATE,
    networks::{send_with, Machine},
    raw::{call, Sys},
};
use std::{
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, Instant},
};
const SOL_SOCKET: i32 = 1;
const SO_MAX_PACING_RATE: i32 = 47;
const SO_TXTIME: i32 = 61;
const RATE: u64 = 50_000;

fn monotonic() -> u64 {
    let mut ts = [0u64; 2];
    call(Sys::clock_gettime, [1, ts.as_mut_ptr() as u64]).unwrap();
    ts[0] * 1_000_000_000 + ts[1]
}

fn main() {
    let machine = Machine::new();
    let mut tc = [0u8; 20];
    tc[4..8].copy_from_slice(&machine.index("lo").to_ne_bytes());
    tc[12..16].copy_from_slice(&u32::MAX.to_ne_bytes());
    assert_eq!(
        machine.ask(36, NLM_F_CREATE | 0x100, &tc, &[(1, b"fq\0")]),
        0
    );
    machine.on(|| {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let to = receiver.local_addr().unwrap();
        let clocked = UdpSocket::bind("127.0.0.1:0").unwrap();
        let clock = [1i32, 0];
        set_opt(&clocked, SOL_SOCKET, SO_TXTIME, &clock).unwrap();
        assert_eq!(
            get_opt::<[i32; 2]>(&clocked, SOL_SOCKET, SO_TXTIME).unwrap(),
            clock
        );
        let at = monotonic() + 50_000_000;
        send_with(
            &clocked,
            to,
            (SOL_SOCKET, SO_TXTIME),
            &at.to_ne_bytes(),
            b"later",
        )
        .unwrap();
        let mut data = [0; 958];
        assert_eq!(receiver.recv(&mut data).unwrap(), 5);
        assert!(monotonic() >= at);

        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_opt(&sender, SOL_SOCKET, SO_MAX_PACING_RATE, &RATE).unwrap();
        assert_eq!(
            get_opt::<u64>(&sender, SOL_SOCKET, SO_MAX_PACING_RATE).unwrap(),
            RATE
        );
        // With 14 bytes of link, 20 of IP and 8 of UDP, fifty intervals
        // of 1000 bytes each should take one second.
        let start = Instant::now();
        for i in 0..51 {
            data[0] = i;
            sender.send_to(&data, to).unwrap();
        }
        for i in 0..51 {
            assert_eq!(receiver.recv(&mut data).unwrap(), data.len());
            assert_eq!(data[0], i);
        }
        let rate = 50_000.0 / start.elapsed().as_secs_f64();
        bench::report()("fq_rate", rate, "B/s");
        assert!((49_000.0..=51_000.0).contains(&rate), "pacing {rate}");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_opt(&stream, SOL_SOCKET, SO_MAX_PACING_RATE, &RATE).unwrap();
        let info = get_opt::<[u64; 15]>(&stream, 6, 11).unwrap();
        assert_eq!(info[14], RATE);
        assert!(info[13] > 0 && info[13] <= RATE);
    });
}
