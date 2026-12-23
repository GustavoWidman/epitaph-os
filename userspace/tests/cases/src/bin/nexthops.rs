//! Requests about nexthop objects in a network that has none, as
//! systemd-networkd and `ip nexthop` make them. A dump is empty and ends as
//! one, whatever it filters by; one that says what no dump may is refused;
//! and a request for a nexthop or a bucket has to name one, which is not
//! there. A dump without `NETLINK_GET_STRICT_CHK` is checked as
//! one with it.

use cases::identity::expect;
use cases::net::{AF_INET, AF_INET6, AF_UNSPEC};
use cases::netlink::{self, Request, NLM_F_ACK, NLM_F_DUMP};
use cases::networks::{nest, with, Machine};
use cases::raw::{EINVAL, ENOENT};

const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;
const RTM_NEWNEXTHOPBUCKET: u16 = 116;
const RTM_GETNEXTHOPBUCKET: u16 = 118;

const NHA_ID: u16 = 1;
const NHA_GATEWAY: u16 = 6;
const NHA_OIF: u16 = 5;
const NHA_GROUPS: u16 = 9;
const NHA_MASTER: u16 = 10;
const NHA_FDB: u16 = 11;
/// With `NLA_F_NESTED`, without which Linux refuses it.
const NHA_RES_BUCKET: u16 = 13 | 0x8000;
const NHA_OP_FLAGS: u16 = 14;
const BUCKET_INDEX: u16 = 1;
const BUCKET_NEXTHOP: u16 = 3;

fn main() {
    let machine = Machine::new();
    machine.explain();
    let lo = machine.index("lo").to_ne_bytes();
    let id = 7u32.to_ne_bytes();
    let none = 0u32.to_ne_bytes();
    let far = u32::MAX.to_ne_bytes();

    let filters: [&[(u16, &[u8])]; 5] = [
        &[],
        &[(NHA_OIF, &lo)],
        &[(NHA_MASTER, &lo)],
        &[(NHA_GROUPS, &[])],
        &[(NHA_FDB, &[]), (NHA_OP_FLAGS, &3u32.to_ne_bytes())],
    ];
    for family in [AF_UNSPEC, AF_INET, AF_INET6] {
        let mut body = [0; 8];
        body[0] = family as u8;
        for filter in filters {
            let request = with(Request::new(RTM_GETNEXTHOP, NLM_F_DUMP, 5, &body), filter);
            let found = netlink::dump(&machine.netlink, request, RTM_NEWNEXTHOP, 5);
            expect(found.len(), 0, "the nexthops of a new network");
        }
        let request = Request::new(RTM_GETNEXTHOPBUCKET, NLM_F_DUMP, 6, &body);
        let found = netlink::dump(&machine.netlink, request, RTM_NEWNEXTHOPBUCKET, 6);
        expect(found.len(), 0, "the buckets of a new network");
    }

    let plain = [0; 8];
    let index = nest(&[(BUCKET_INDEX, &0u16.to_ne_bytes())]);
    let nothing = nest(&[(BUCKET_NEXTHOP, &none)]);
    let mut wrong = Vec::new();
    let mut check = |kind, flags, body: &[u8], attributes: &[(u16, &[u8])], errno, why: &str| {
        let got = machine.refusal(kind, flags, body, attributes);
        if got != (errno, why.to_string()) {
            wrong.push(format!(
                "type {kind}, flags {flags:#x}, {body:?}, {attributes:?}: {got:?}, not {errno} {why:?}"
            ));
        }
    };
    let dump = "Invalid values in header for nexthop dump request";
    for at in [1, 2, 3, 4] {
        let mut body = plain;
        body[at] = 1;
        check(RTM_GETNEXTHOP, NLM_F_DUMP, &body, &[], EINVAL, dump);
        check(RTM_GETNEXTHOPBUCKET, NLM_F_DUMP, &body, &[], EINVAL, dump);
        let single = "Invalid values in header";
        check(RTM_GETNEXTHOP, 0, &body, &[(NHA_ID, &id)], EINVAL, single);
    }
    let why = "Invalid device index";
    check(
        RTM_GETNEXTHOP,
        NLM_F_DUMP,
        &plain,
        &[(NHA_OIF, &far)],
        EINVAL,
        why,
    );
    let why = "Invalid master device index";
    check(
        RTM_GETNEXTHOP,
        NLM_F_DUMP,
        &plain,
        &[(NHA_MASTER, &far)],
        EINVAL,
        why,
    );
    let why = "Invalid nexthop id";
    let bucket = [(NHA_RES_BUCKET, &nothing[..])];
    check(
        RTM_GETNEXTHOPBUCKET,
        NLM_F_DUMP,
        &plain,
        &[(NHA_ID, &none)],
        EINVAL,
        why,
    );
    check(
        RTM_GETNEXTHOPBUCKET,
        NLM_F_DUMP,
        &plain,
        &bucket,
        EINVAL,
        why,
    );
    check(
        RTM_GETNEXTHOPBUCKET,
        NLM_F_DUMP,
        &plain,
        &[(NHA_ID, &id)],
        ENOENT,
        "",
    );

    for kind in [RTM_GETNEXTHOP, RTM_DELNEXTHOP] {
        check(
            kind,
            NLM_F_ACK,
            &plain,
            &[],
            EINVAL,
            "Nexthop id is missing",
        );
        check(kind, NLM_F_ACK, &plain, &[(NHA_ID, &none)], EINVAL, why);
        check(kind, NLM_F_ACK, &plain, &[(NHA_ID, &id)], ENOENT, "");
    }
    let kind = RTM_GETNEXTHOPBUCKET;
    let missing = "Bucket information is missing";
    check(kind, 0, &plain, &[(NHA_ID, &id)], EINVAL, missing);
    let bucket = [(NHA_ID, &id[..]), (NHA_RES_BUCKET, &[])];
    check(kind, 0, &plain, &bucket, EINVAL, "Bucket index is missing");
    let bucket = [(NHA_ID, &id[..]), (NHA_RES_BUCKET, &index)];
    check(kind, 0, &plain, &bucket, ENOENT, "");
    let unknown = [(NHA_ID, &id[..]), (NHA_GATEWAY, &id)];
    for (kind, flags) in [(RTM_GETNEXTHOP, 0), (RTM_GETNEXTHOP, NLM_F_DUMP)] {
        let (errno, _) = machine.refusal(kind, flags, &plain, &unknown);
        expect(errno, EINVAL, "an attribute of no such request");
    }
    expect(wrong.join("\n"), String::new(), "the refusals");
}
