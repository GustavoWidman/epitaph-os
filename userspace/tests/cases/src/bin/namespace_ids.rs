//! The numbers by which the messages of one network namespace name others,
//! as `ip netns set`, `ip netns list-id` and systemd-networkd ask for them.
//! A namespace has none until one is given to it or a link to it is told of,
//! keeps the one it has, and frees it when it goes.

use std::fs::File;
use std::os::fd::AsRawFd;

use cases::identity::expect;
use cases::namespaces::must;
use cases::netlink::{self, Request, NLM_F_ACK, NLM_F_DUMP};
use cases::networks::{eventually, with, Machine};
use cases::raw::{EBADF, EEXIST, EINVAL, ENOENT, ESRCH};

const RTM_NEWNSID: u16 = 88;
const RTM_GETNSID: u16 = 90;

const NETNSA_NSID: u16 = 1;
const NETNSA_PID: u16 = 2;
const NETNSA_FD: u16 = 3;
const NETNSA_TARGET_NSID: u16 = 4;
const NETNSA_CURRENT_NSID: u16 = 5;

const IFLA_LINK_NETNSID: u16 = 37;
const SOL_NETLINK: i32 = 270;
const NETLINK_GET_STRICT_CHK: i32 = 12;

/// `struct rtgenmsg`, with the padding before the attributes.
const BODY: [u8; 4] = [0; 4];
/// Of a namespace without a number.
const NONE: i32 = -1;

/// The type, flags and attributes of a request, and the errno and the words
/// that it is refused with.
type Refused<'a> = (u16, u16, &'a [(u16, &'a [u8])], i32, &'a str);

/// The number in an answer, and what it is in the namespace that asked if
/// the question was about another.
fn numbers(answer: &netlink::Message) -> (i32, Option<i32>) {
    let number = |kind| {
        let value = answer.attr(BODY.len(), kind)?;
        Some(i32::from_ne_bytes(value.try_into().unwrap()))
    };
    let own = number(NETNSA_NSID).expect("NETNSA_NSID");
    (own, number(NETNSA_CURRENT_NSID))
}

fn get(machine: &Machine, attributes: &[(u16, &[u8])]) -> (i32, Option<i32>) {
    with(Request::new(RTM_GETNSID, 0, 3, &BODY), attributes).send(&machine.netlink);
    let answers = netlink::receive(&machine.netlink);
    expect(answers.len(), 1, "the answers to a question");
    expect(answers[0].kind, RTM_NEWNSID, "the type of the answer");
    numbers(&answers[0])
}

fn list(machine: &Machine, attributes: &[(u16, &[u8])]) -> Vec<(i32, Option<i32>)> {
    let request = with(Request::new(RTM_GETNSID, NLM_F_DUMP, 5, &BODY), attributes);
    let answers = netlink::dump(&machine.netlink, request, RTM_NEWNSID, 5);
    let mut found: Vec<_> = answers.iter().map(numbers).collect();
    found.sort();
    found
}

/// Gives `other` a number in `machine`.
fn give(machine: &Machine, other: &Machine, number: i32) {
    let fd = other.fd().to_ne_bytes();
    let attributes = [(NETNSA_NSID, &number.to_ne_bytes()[..]), (NETNSA_FD, &fd)];
    expect(
        machine.ask(RTM_NEWNSID, 0, &BODY, &attributes),
        0,
        "a new number",
    );
}

fn main() {
    let [a, b, c, d] = std::array::from_fn(|_| Machine::new());
    let [to_b, to_c, to_d] = [&b, &c, &d].map(|machine| machine.fd().to_ne_bytes());
    a.explain();

    expect(list(&a, &[]), vec![], "the numbers in a new namespace");
    let of_b = get(&a, &[(NETNSA_FD, &to_b)]);
    expect(of_b, (NONE, None), "the number of an unknown namespace");

    a.join("b0", &b, "a0");
    let known = a.link("b0").attr(16, IFLA_LINK_NETNSID);
    let known = known.expect("IFLA_LINK_NETNSID");
    let number = i32::from_ne_bytes(known[..].try_into().unwrap());
    expect(number, 0, "the first number");
    let of_b = get(&a, &[(NETNSA_FD, &to_b)]);
    expect(of_b, (number, None), "the number that a link tells");
    let same = get(&a, &[(NETNSA_NSID, &known)]);
    expect(same, (number, None), "the number of a number");

    give(&a, &c, 40);
    give(&a, &d, NONE);
    let all = vec![(0, None), (1, None), (40, None)];
    expect(list(&a, &[]), all, "the numbers of three namespaces");

    // What `b` knows them by, for who has rights over it.
    give(&b, &c, 7);
    let there = (NETNSA_TARGET_NSID, &known[..]);
    let of_c = get(&a, &[(NETNSA_FD, &to_c), there]);
    expect(of_c, (7, Some(40)), "a number in another namespace");
    let of_d = get(&a, &[(NETNSA_FD, &to_d), there]);
    expect(of_d, (NONE, Some(1)), "no number in another namespace");
    let set = cases::net::set_int(&a.netlink, SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1);
    must(set, "NETLINK_GET_STRICT_CHK");
    let listed = list(&a, &[there]);
    let has_c = listed.contains(&(7, Some(40)));
    expect(has_c, true, "a list of the numbers in another namespace");

    let zero = must(File::open("/dev/zero"), "/dev/zero");
    let file = zero.as_raw_fd().to_ne_bytes();
    let far = i32::MAX.to_ne_bytes();
    let nine = 9i32.to_ne_bytes();
    let forty = 40i32.to_ne_bytes();
    let fresh = Machine::new();
    let to_fresh = fresh.fd().to_ne_bytes();
    let missing = "Peer netns reference is missing";
    let invalid = "Peer netns reference is invalid";
    let refused: [Refused; 14] = [
        (RTM_GETNSID, 0, &[], EINVAL, missing),
        (RTM_GETNSID, 0, &[(NETNSA_FD, &far)], EBADF, invalid),
        (RTM_GETNSID, 0, &[(NETNSA_FD, &file)], EINVAL, invalid),
        (RTM_GETNSID, 0, &[(NETNSA_PID, &far)], ESRCH, invalid),
        (RTM_GETNSID, 0, &[(NETNSA_NSID, &nine)], ENOENT, invalid),
        (
            RTM_GETNSID,
            0,
            &[(NETNSA_FD, &to_b), (NETNSA_TARGET_NSID, &nine)],
            EINVAL,
            "Target netns reference is invalid",
        ),
        (
            RTM_GETNSID,
            0,
            &[(NETNSA_FD, &to_b), (NETNSA_CURRENT_NSID, &nine)],
            EINVAL,
            "Unsupported attribute in peer netns getid request",
        ),
        (
            RTM_GETNSID,
            NLM_F_DUMP,
            &[(NETNSA_FD, &to_b)],
            EINVAL,
            "Unsupported attribute in dump request",
        ),
        (
            RTM_GETNSID,
            NLM_F_DUMP,
            &[(NETNSA_TARGET_NSID, &nine)],
            EINVAL,
            "Invalid target network namespace id",
        ),
        (
            RTM_NEWNSID,
            NLM_F_ACK,
            &[(NETNSA_FD, &to_b)],
            EINVAL,
            "nsid is missing",
        ),
        (
            RTM_NEWNSID,
            NLM_F_ACK,
            &[(NETNSA_NSID, &nine)],
            EINVAL,
            missing,
        ),
        (
            RTM_NEWNSID,
            NLM_F_ACK,
            &[(NETNSA_NSID, &nine), (NETNSA_FD, &far)],
            EBADF,
            invalid,
        ),
        (
            RTM_NEWNSID,
            NLM_F_ACK,
            &[(NETNSA_NSID, &nine), (NETNSA_FD, &to_b)],
            EEXIST,
            "Peer netns already has a nsid assigned",
        ),
        (
            RTM_NEWNSID,
            NLM_F_ACK,
            &[(NETNSA_NSID, &forty), (NETNSA_FD, &to_fresh)],
            EEXIST,
            "The specified nsid is already used",
        ),
    ];
    for (kind, flags, attributes, errno, why) in refused {
        let got = a.refusal(kind, flags, &BODY, attributes);
        let what = format!("type {kind} with {attributes:?}");
        expect(got, (errno, why.to_string()), &what);
    }

    drop(d);
    eventually("the number of a namespace that is gone", || {
        list(&a, &[]) == [(0, None), (40, None)]
    });
    give(&a, &fresh, NONE);
    let of_fresh = get(&a, &[(NETNSA_FD, &to_fresh)]);
    expect(of_fresh, (1, None), "a number that is free again");
}
