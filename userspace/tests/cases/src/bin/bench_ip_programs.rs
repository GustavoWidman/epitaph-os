//! Loopback transfers with both ends in the same control group.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
};

use cases::{bench, groups::Group, ip_bpf::*, supervise::close};

fn main() {
    let mut report = bench::report();
    let root = Group::root();
    for mode in ["bare", "count", "filter"] {
        let group = Group::new(mode, "");
        let dir = group.open();
        group.set("cgroup.procs", 0);
        let allow = (mode == "filter").then(localhost);
        let mut maps = Vec::new();
        if mode != "bare" {
            for hook in [IN, OUT] {
                let counts = map(ARRAY, 4, 2).unwrap();
                let fd = load(&firewall(hook == IN, allow, counts)).unwrap();
                if hook == OUT {
                    report(&format!("jit_{mode}"), info(fd)[4] as f64, "bytes");
                }
                change(8, &dir, fd, hook, MULTI).unwrap();
                close(fd);
                maps.push(counts);
            }
        }
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.connect(udp.local_addr().unwrap()).unwrap();
        let mut small = [0; 32];
        let us = bench::micros_per(20000, || {
            udp.send(&small).unwrap();
            assert_eq!(udp.recv(&mut small).unwrap(), small.len());
        });
        report(&format!("udp_{mode}"), 1e6 / us, "packets/s");
        report(&format!("udp_{mode}_time"), us * 1e3, "ns");
        for &map in &maps {
            assert_eq!(counters(map)[0], 20000);
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receiver, _) = listener.accept().unwrap();
        sender.set_nodelay(true).unwrap();
        let mut chunk = [0; 16384];
        let us = bench::micros_per(8192, || {
            sender.write_all(&chunk).unwrap();
            receiver.read_exact(&mut chunk).unwrap();
        });
        report(&format!("tcp_{mode}"), 1e6 / us / 64.0, "MiB/s");
        report(&format!("tcp_{mode}_time"), us * 1e3, "ns");
        root.set("cgroup.procs", 0);
        for fd in maps.into_iter().chain(allow.into_iter().flatten()) {
            close(fd);
        }
    }
}
