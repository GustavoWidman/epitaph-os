//! What a queue says of the two ends of a connection or a datagram.

use std::net::{SocketAddr, SocketAddrV6};

use abi::native::{Event, Label, Names, DATA, RUN};

fn address(name: &str) -> SocketAddr {
    name.parse().unwrap()
}

#[test]
fn names_have_both_ends() {
    let link = SocketAddrV6::new("fe80::1".parse().unwrap(), 9, 0, 3).into();
    for (peer, local) in [
        (address("192.0.2.1:5"), address("198.51.100.2:443")),
        (address("[2001:db8::1]:5"), address("[2001:db8::2]:443")),
        (link, link),
    ] {
        assert_eq!(Names::new(peer, local).ends(), Some((peer, local)));
    }
    assert_eq!(Names::default().ends(), None);
}

#[test]
fn a_label_leaves_the_source_open() {
    let to = Label::to(address("[2001:db8::1]:5"));
    let ends = (address("[2001:db8::1]:5"), address("[::]:0"));
    assert_eq!(to.names.ends(), Some(ends));
    let ends = (address("192.0.2.1:5"), address("0.0.0.0:0"));
    assert_eq!(Label::to(ends.0).names.ends(), Some(ends));
}

#[test]
fn an_answer_goes_back_as_one_datagram() {
    let came = Label {
        names: Names::new(address("192.0.2.1:5"), address("198.51.100.2:443")),
        each: 1400,
        ecn: 3,
        ..Label::default()
    };
    let answer = came.answer();
    assert_eq!(answer.names, came.names);
    assert_eq!((answer.each, answer.ecn), (0, 0));
}

#[test]
fn a_label_counts_as_lent() {
    let of = |kind| Event {
        kind,
        len: 100,
        ..Event::default()
    };
    assert_eq!(of(RUN).credit(), 164);
    assert_eq!(of(DATA).credit(), 100);
}
