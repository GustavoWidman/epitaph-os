//! The IPv4 address installed by NETDEV_UP has no broadcast or protocol
//! attribute. An explicitly supplied broadcast survives a link cycle.
use cases::{net::AF_INET, netlink::*, networks::*};

const IFA_BROADCAST: u16 = 4;
const IFA_PROTO: u16 = 11;

fn main() {
    let machine = Machine::new();
    let index = machine.index("lo");
    let body = ifaddrmsg(AF_INET as u8, 8, 254, index);
    let addr = [127, 0, 0, 1];
    let record = || {
        let request = Request::new(
            RTM_GETADDR,
            NLM_F_DUMP,
            1,
            &ifaddrmsg(AF_INET as u8, 0, 0, 0),
        );
        let mut addresses = dump(&machine.netlink, request, RTM_NEWADDR, 1)
            .into_iter()
            .filter(|a| a.attr(8, IFA_LOCAL) == Some(addr.to_vec()));
        let address = addresses.next().unwrap();
        assert!(addresses.next().is_none());
        assert_eq!(address.body[1], 8);
        assert_eq!(address.body[3], 254);
        (address.attr(8, IFA_BROADCAST), address.attr(8, IFA_PROTO))
    };
    assert_eq!(record(), (None, None));
    assert_eq!(machine.ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &addr)]), 0);
    let broadcast = [127, 255, 255, 255];
    let attrs = [
        (IFA_LOCAL, &addr[..]),
        (IFA_BROADCAST, &broadcast),
        (IFA_PROTO, &[9]),
    ];
    assert_eq!(machine.ask(RTM_NEWADDR, CREATE, &body, &attrs), 0);
    machine.lower("lo");
    machine.raise("lo");
    assert_eq!(record(), (Some(broadcast.to_vec()), Some(vec![9])));
}
