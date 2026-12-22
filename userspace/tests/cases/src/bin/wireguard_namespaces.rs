//! A WireGuard interface in another network namespace than the one it was made
//! in: its sockets stay behind, so a machine can have the tunnel and nothing
//! else.

use cases::{fail, identity::expect, networks::*, wireguard::*};

/// The machine with the wire makes the interface, and gives it away.
fn give(from: &Machine, to: &Machine) {
    expect(from.add("wireguard", "wg0", &[], &[]), 0, "an interface");
    let there = to.fd().to_ne_bytes();
    let code = from.change("wg0", &[(IFLA_NET_NS_FD, &there)]);
    expect(code, 0, "the interface elsewhere");
}

fn main() {
    let (host, guest, far) = (Machine::new(), Machine::new(), Machine::new());
    host.join("wire", &far, "wire");
    host.address("wire", "10.7.0.1/24");
    far.address("wire", "10.7.0.2/24");
    give(&host, &guest);
    expect(
        guest.names(),
        ["lo", "wg0"].map(String::from).into(),
        "all it has",
    );
    let control = Control::new(&guest);
    let port = PORT.to_ne_bytes();
    let settings = [
        (device::PRIVATE_KEY, &[1; 32][..]),
        (device::LISTEN_PORT, &port),
    ];
    control.set("wg0", &settings);
    guest.address("wg0", "10.8.0.1/24");
    guest.raise("wg0");
    let key = control.get("wg0").public.unwrap();
    let guest = End {
        machine: guest,
        control,
        key,
    };
    let far = End::new(far, [2; 32], &["10.8.0.2/24"]);
    guest.befriend(&far.key, Some("10.7.0.2:51820"), &["10.8.0.2/32"]);
    far.befriend(&guest.key, Some("10.7.0.1:51820"), &["10.8.0.1/32"]);
    far.reaches(&guest, "10.8.0.1");
    guest.machine.streams(&far.machine, "10.8.0.2", 2_000_000);

    // The port is one of the host's.
    let taken = host.on(|| std::net::UdpSocket::bind(("10.7.0.1", PORT)).is_err());
    expect(taken, true, "the port at the host");
    let free = guest
        .machine
        .on(|| std::net::UdpSocket::bind(("0.0.0.0", PORT)));
    if let Err(error) = free {
        fail(format!("the port in the guest: {error}"));
    }
    let other = 4000u16.to_ne_bytes();
    guest.control.set("wg0", &[(device::LISTEN_PORT, &other)]);
    guest.reaches(&far, "10.8.0.2");

    // It outlives the host, but has no way out any more.
    drop(host);
    eventually("the end of the host", || !guest.machine.runs("wg0"));
    let mark = 1u32.to_ne_bytes();
    let code = guest.control.try_set("wg0", &[(device::FWMARK, &mark)]);
    expect(code, -EPERM, "a mark for sockets that are gone");
    let port = [(device::LISTEN_PORT, &other[..])];
    let code = guest.control.try_set("wg0", &port);
    expect(code, -EPERM, "a port for them");
    guest.control.set("wg0", &[(device::PRIVATE_KEY, &[3; 32])]);
    let _ = guest.machine.on(|| {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.send_to(b"lost", "10.8.0.2:9")
    });
    expect(guest.machine.remove("wg0"), 0, "the interface removed");
}
