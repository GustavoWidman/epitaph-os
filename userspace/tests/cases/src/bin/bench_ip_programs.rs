//! Loopback transfers with both ends in the same control group.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
};

use cases::{bench, groups::Group, ip_bpf::*, supervise::close};

const UDP: u32 = 8000;
const TCP: u32 = 2048;
const SAMPLES: usize = 9;
const MODES: [&str; 3] = ["bare", "count", "filter"];

fn main() {
    let mut report = bench::report();
    let mut times = [[[0.0; SAMPLES]; 3]; 3];
    // Rotate the starting mode so that a change of clock speed favors
    // each of the three equally.
    for round in 0..SAMPLES {
        for step in 0..MODES.len() {
            let at = (round + step) % MODES.len();
            let mode = MODES[at];
            let (udp, tcp, send_to, jit) = measure(mode);
            times[at][0][round] = udp;
            times[at][1][round] = tcp;
            times[at][2][round] = send_to;
            if round == 0 && at != 0 {
                report(&format!("jit_{mode}"), jit as f64, "bytes");
            }
        }
    }
    for (at, mode) in MODES.iter().enumerate() {
        for (protocol, name) in ["udp", "tcp", "send_to"].iter().enumerate() {
            let mut ns = times[at][protocol];
            let mut extra = std::array::from_fn::<_, SAMPLES, _>(|i| ns[i] - times[0][protocol][i]);
            ns.sort_by(f64::total_cmp);
            extra.sort_by(f64::total_cmp);
            let rate = 1e9 / ns[SAMPLES / 2];
            let (rate, unit) = if protocol != 1 {
                (rate, "packets/s")
            } else {
                (rate / 64.0, "MiB/s")
            };
            report(&format!("{name}_{mode}"), rate, unit);
            report(&format!("{name}_{mode}_time"), ns[SAMPLES / 2], "ns");
            if at != 0 {
                report(&format!("{name}_{mode}_extra"), extra[SAMPLES / 2], "ns");
            }
        }
    }
    accounting(&mut report);
}

/// Measure the two hooks outside the timed runs. Keep the TCP handshakes
/// and FINs outside the deltas and allow a delayed ACK to arrive.
fn accounting(report: &mut impl FnMut(&str, f64, &str)) {
    let root = Group::root();
    let group = Group::new("accounting", "");
    let dir = group.open();
    group.set("cgroup.procs", 0);
    let maps = [IN, OUT].map(|hook| {
        let counts = map(ARRAY, 4, 2).unwrap();
        let fd = load(&firewall(hook == IN, None, counts)).unwrap();
        change(8, &dir, fd, hook, MULTI).unwrap();
        close(fd);
        counts
    });
    let mut delta = |name: &str, before: [[u64; 2]; 2]| {
        for ((hook, fd), [packets, bytes]) in ["in", "out"].into_iter().zip(maps).zip(before) {
            let [n, b] = counters(fd);
            report(
                &format!("{name}_{hook}_packets"),
                (n - packets) as f64,
                "packets",
            );
            report(&format!("{name}_{hook}_bytes"), (b - bytes) as f64, "bytes");
        }
    };

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(udp.local_addr().unwrap()).unwrap();
    let before = maps.map(counters);
    let mut small = [0; 32];
    for _ in 0..UDP {
        udp.send(&small).unwrap();
        assert_eq!(udp.recv(&mut small).unwrap(), small.len());
    }
    delta("udp", before);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.set_nodelay(true).unwrap();
    server.set_nodelay(true).unwrap();
    let before = maps.map(counters);
    let mut chunk = [0; 16384];
    for _ in 0..TCP {
        client.write_all(&chunk).unwrap();
        server.read_exact(&mut chunk).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(60));
    delta("bulk", before);
    let before = maps.map(counters);
    for _ in 0..TCP / 2 {
        client.write_all(&small).unwrap();
        server.read_exact(&mut small).unwrap();
        server.write_all(&small).unwrap();
        client.read_exact(&mut small).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(60));
    delta("exchange", before);
    root.set("cgroup.procs", 0);
    for fd in maps {
        close(fd);
    }
}

fn measure(mode: &str) -> (f64, f64, f64, u32) {
    let root = Group::root();
    let group = Group::new(mode, "");
    let dir = group.open();
    group.set("cgroup.procs", 0);
    let allow = (mode == "filter").then(localhost);
    let mut maps = Vec::new();
    let mut jit = 0;
    if mode != "bare" {
        for hook in [IN, OUT] {
            let counts = map(ARRAY, 4, 2).unwrap();
            let fd = load(&firewall(hook == IN, allow, counts)).unwrap();
            jit = info(fd)[4];
            change(8, &dir, fd, hook, MULTI).unwrap();
            close(fd);
            maps.push(counts);
        }
    }
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(udp.local_addr().unwrap()).unwrap();
    let mut small = [0; 32];
    let datagram = bench::micros_per(UDP, || {
        udp.send(&small).unwrap();
        assert_eq!(udp.recv(&mut small).unwrap(), small.len());
    });
    for &map in &maps {
        assert_eq!(counters(map)[0], u64::from(UDP));
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut receiver, _) = listener.accept().unwrap();
    sender.set_nodelay(true).unwrap();
    let mut chunk = [0; 16384];
    let transfer = bench::micros_per(TCP, || {
        sender.write_all(&chunk).unwrap();
        receiver.read_exact(&mut chunk).unwrap();
    });
    for &map in &maps {
        assert!(counters(map)[1] >= u64::from(TCP) * chunk.len() as u64);
    }
    // An unconnected sender and receiver take the packet interpreter.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let send_to = bench::micros_per(UDP, || {
        socket.send_to(&small, address).unwrap();
        assert_eq!(socket.recv(&mut small).unwrap(), small.len());
    });
    root.set("cgroup.procs", 0);
    for fd in maps.into_iter().chain(allow.into_iter().flatten()) {
        close(fd);
    }
    (datagram * 1e3, transfer * 1e3, send_to * 1e3, jit)
}
