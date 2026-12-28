//! A connection out of a network namespace as a container has one: by a `veth`
//! to a bridge in another namespace, which passes it on by a second `veth`
//! under an address of its own. No end may lose its link during a start.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::netlink::IFLA_CARRIER_CHANGES;
use cases::networks::Machine;
use cases::nftables::{masquerade, out_by, Batch, ACCEPT, POSTROUTING};

/// Of the container, of the bridge, of the host toward the outside, and there.
const INSIDE: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 2);
const BRIDGE: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 1);
const HOST: Ipv4Addr = Ipv4Addr::new(10, 21, 0, 1);
const OUTSIDE: Ipv4Addr = Ipv4Addr::new(10, 21, 0, 2);
const PORT: u16 = 4000;

pub struct Masqueraded {
    pub host: Machine,
    pub container: Machine,
    outside: Machine,
    listener: TcpListener,
    ends: (TcpStream, TcpStream),
    /// How often each end has found or lost its link.
    links: Vec<u32>,
}

impl Masqueraded {
    pub fn new() -> Self {
        let [host, container, outside] = [(); 3].map(|()| Machine::new());
        expect(host.add("bridge", "br0", &[], &[]), 0, "a bridge");
        host.raise("br0");
        host.address("br0", &format!("{BRIDGE}/24"));
        host.join("inside0", &container, "eth0");
        expect(host.enslave("inside0", "br0"), 0, "a port");
        host.join("up0", &outside, "eth0");
        host.address("up0", &format!("{HOST}/24"));
        container.address("eth0", &format!("{INSIDE}/24"));
        container.route("default", &BRIDGE.to_string());
        outside.address("eth0", &format!("{OUTSIDE}/24"));
        host.set("ipv4/ip_forward", 1);
        let rules = Batch::new().table();
        let rules = rules.base("out", ("nat", POSTROUTING, 100), ACCEPT);
        rules
            .rule("out", &[out_by("up0"), masquerade()])
            .load(&host);

        let listener = outside.on(|| TcpListener::bind((OUTSIDE, PORT)));
        let listener = must(listener, "a listener outside");
        let ends = connected(&container, &listener);
        let mut made = Self {
            host,
            container,
            outside,
            listener,
            ends,
            links: Vec::new(),
        };
        made.links = made.links();
        made.look();
        made
    }

    pub fn look(&mut self) {
        speak(&mut self.ends);
        speak(&mut connected(&self.container, &self.listener));
        expect(self.links(), self.links.clone(), "the changes of the links");
    }

    fn links(&self) -> Vec<u32> {
        let ends = [
            (&self.host, "inside0"),
            (&self.host, "up0"),
            (&self.container, "eth0"),
            (&self.outside, "eth0"),
        ];
        let changes = |(machine, name): (&Machine, &str)| {
            let changes = machine.link(name).attr(16, IFLA_CARRIER_CHANGES);
            let changes = changes.expect("the changes of a link");
            u32::from_ne_bytes(changes.try_into().expect("a number"))
        };
        ends.into_iter().map(changes).collect()
    }
}

/// Both ends of a new connection out of `container`.
fn connected(container: &Machine, listener: &TcpListener) -> (TcpStream, TcpStream) {
    let client = container.on(|| TcpStream::connect((OUTSIDE, PORT)));
    let client = must(client, "a connection out of a container");
    let (server, from) = must(listener.accept(), "accept");
    expect(from.ip(), HOST.into(), "who seems to connect");
    for end in [&client, &server] {
        let patience = Some(Duration::from_secs(10));
        must(end.set_read_timeout(patience), "SO_RCVTIMEO");
    }
    (client, server)
}

/// What each end sends comes to the other.
fn speak((client, server): &mut (TcpStream, TcpStream)) {
    for (from, to, text) in [(&*client, &*server, b"out"), (&*server, &*client, b"and")] {
        must({ from }.write_all(text), "write");
        let mut came = [0; 3];
        must({ to }.read_exact(&mut came), "read by a bridge and a veth");
        expect(&came, text, "what came by a bridge and a veth");
    }
}
