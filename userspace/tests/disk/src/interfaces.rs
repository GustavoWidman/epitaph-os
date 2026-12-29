//! Has the interfaces of a machine go on under one kernel after another, with
//! their addresses and the routes by them. The first process sets something of
//! each card, and looks under each kernel whether the kernel says the same of
//! all of them. It changes something under each as well, so that what goes on
//! is not only what the first one had. A bridge and others that are made of
//! interfaces carry frames as well, also after a start that is given up.

mod bridges;

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::net::{IFF_RUNNING, IFF_UP};
use cases::netlink::{IFLA_ADDRESS, IFLA_IFNAME, IFLA_MTU, RTM_NEWLINK};
use cases::networks::{eventually, link_body, Machine, IFLA_LINK, IFLA_LINKINFO};
use cases::raw::{EBUSY, ECANCELED};
use disk::disciplines;
use disk::next::{self, say, with_proc, Next, INIT};
use disk::paths::{self, Said};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The kernel that gives up its first start, once it has written down all. Only
/// the builds of the odd numbers do that.
const REFUSING: u32 = 3;
/// How many cards the machine has.
const CARDS: usize = 4;

/// The most seconds that go by from one look to the next.
const BETWEEN_LOOKS: u32 = 900;

const IFF_NOARP: u32 = 0x80;
const IFF_PROMISC: u32 = 0x100;
const IFF_LOWER_UP: u32 = 0x10000;

const IFLA_TXQLEN: u16 = 13;
const IFLA_IFALIAS: u16 = 20;
const IFLA_GROUP: u16 = 27;
const BR_PRIORITY: u16 = 6;
const VLAN_ID: u16 = 1;
const MACVLAN_MODE: u16 = 1;
const MODE_BRIDGE: u32 = 4;
/// What of an interface is another time by time: its counters, whether it has
/// found its link, and what each family says, which is under `/proc` too.
const CHANGES: [u16; 8] = [7, 16, 23, 26, 33, 35, 47, 48];

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

/// The network of the machine, which is asked while `/proc` is there. Nothing
/// of the asking is open after it.
fn on_machine<T>(ask: impl FnOnce(&Machine) -> T) -> T {
    with_proc(|| ask(&Machine::of(1)))
}

/// All that the kernel says of the interfaces, of what they send by, of their
/// settings and of where packets go.
fn look() -> Said {
    let mut all = on_machine(|machine| {
        let mut all = paths::look(machine);
        let said = &mut all.same;
        for name in machine.names() {
            let link = machine.link(&name);
            let word = |at: usize| u32::from_ne_bytes(link.body[at..at + 4].try_into().unwrap());
            let flags = word(8) & !(IFF_RUNNING | IFF_LOWER_UP);
            said.insert(format!("{name}: queues"), disciplines::look(machine, &name));
            said.insert(format!("{name}: number"), word(4).to_string());
            said.insert(format!("{name}: flags"), format!("{flags:#x}"));
            for (kind, value) in link.attrs(16) {
                if CHANGES.contains(&kind) {
                    continue;
                }
                let value = match kind {
                    IFLA_LINKINFO => bridges::without_timers(value),
                    _ => format!("{value:?}"),
                };
                said.insert(format!("{name}: {kind}"), value);
            }
        }
        for family in ["ipv4", "ipv6"] {
            let of_all = format!("/proc/sys/net/{family}/conf");
            for whose in must(fs::read_dir(&of_all), &of_all) {
                for setting in must(fs::read_dir(must(whose, &of_all).path()), &of_all) {
                    let path = must(setting, &of_all).path();
                    let text = match fs::read_to_string(&path) {
                        Ok(text) => text.trim().into(),
                        Err(error) => error.to_string(),
                    };
                    said.insert(path.to_string_lossy().into(), text);
                }
            }
        }
        for path in ["/proc/net/dev_mcast", "/proc/sys/net/ipv4/ip_forward"] {
            said.insert(path.into(), must(fs::read_to_string(path), path));
        }
        all
    });
    all.same.extend(disciplines::look_at_limits());
    all
}

/// Names what is another in `after` than in `before`, and returns whether
/// nothing is.
fn is_same<T: Debug>(
    before: &BTreeMap<String, T>,
    after: &BTreeMap<String, T>,
    fits: impl Fn(&T, &T) -> bool,
) -> bool {
    let mut is_same = true;
    for name in before.keys().chain(after.keys()) {
        let (before, after) = (before.get(name), after.get(name));
        if !before
            .zip(after)
            .is_some_and(|(before, after)| fits(before, after))
        {
            say(&format!("{name} is {after:?} and not {before:?}"));
            is_same = false;
        }
    }
    is_same
}

fn compare(before: &Said, after: &Said) {
    let same = is_same(&before.same, &after.same, |before, after| before == after);
    // What lasts for ever, or is over, stays so.
    let runs_on = |before: &u32, after: &u32| match *before {
        0 | u32::MAX => before == after,
        before => (before.saturating_sub(BETWEEN_LOOKS)..=before).contains(after),
    };
    let on_time = is_same(&before.seconds, &after.seconds, runs_on);
    if !(same && on_time) {
        fail("the network is not as it was");
    }
}

/// Sets each thing that an administrator may set of an interface, of one card
/// or another. `cards` are their names as the kernel found them.
fn set_up(machine: &Machine, cards: &[String]) {
    let [first, second, third, fourth] = cards else {
        fail(format!("other cards than there should be: {cards:?}"));
    };
    let change = |name: &str, kind: u16, value: &[u8]| {
        let error = machine.change(name, &[(kind, value)]);
        expect(error, 0, &format!("attribute {kind} of {name}"));
    };
    let rename = |name: &str, other: &str| change(name, IFLA_IFNAME, other.as_bytes());
    let set_flags = |name: &str, flags: u32| {
        let body = link_body(machine.index(name), flags, flags);
        expect(machine.ask(RTM_NEWLINK, 0, &body, &[]), 0, "flags");
    };

    change(first, IFLA_ADDRESS, &[2, 0, 0, 0, 0x10, 1]);
    change(first, IFLA_MTU, &1400u32.to_ne_bytes());
    change(first, IFLA_IFALIAS, b"to the router");
    change(first, IFLA_GROUP, &7u32.to_ne_bytes());
    change(first, IFLA_TXQLEN, &321u32.to_ne_bytes());
    rename(first, "lan0");
    machine.set(&format!("ipv6/conf/{second}/disable_ipv6"), 1);
    // A router may say something at any time.
    for name in ["lan0", third] {
        machine.set(&format!("ipv6/conf/{name}/accept_ra"), 0);
    }
    set_flags(second, IFF_NOARP | IFF_PROMISC);
    machine.raise(second);
    machine.raise(third);
    machine.set(&format!("ipv4/conf/{third}/rp_filter"), 2);
    machine.set(&format!("ipv6/conf/{third}/hop_limit"), 7);
    let secret = "ipv6/conf/lan0/stable_secret";
    machine.set(secret, "2001:db8::1:2:3:4");
    machine.set("ipv6/conf/lan0/use_tempaddr", 2);
    machine.raise("lan0");
    // They trade their names.
    rename(third, "other");
    rename(fourth, third);
    rename("other", fourth);
    paths::set_up(machine, "lan0", fourth);
    make(machine, second, fourth);
    disciplines::set_up(machine, ["lan0", second], ["br0", "inner"]);

    change("lo", IFLA_MTU, &60000u32.to_ne_bytes());
    change("lo", IFLA_IFALIAS, b"home");
    machine.set("ipv4/ip_forward", 1);
    machine.set("ipv4/conf/default/log_martians", 1);
    machine.set("ipv6/conf/default/accept_ra", 0);
    machine.set("ipv6/conf/all/use_tempaddr", 2);
}

/// Changes something under the `number`th kernel. `nexthop` is the last one
/// that a kernel gave a number, and the new one is returned.
fn change(machine: &Machine, number: u32, third: &str, nexthop: Option<u32>) -> u32 {
    let mtu = 1400 + number;
    let error = machine.change("lan0", &[(IFLA_MTU, &mtu.to_ne_bytes())]);
    expect(error, 0, "another MTU");
    let is_lowered = number.is_multiple_of(2);
    if is_lowered {
        machine.lower(third);
    } else {
        machine.raise(third);
        paths::settle(machine, third);
    }
    let flags = machine.flags(third) & IFF_UP;
    expect(flags == 0, is_lowered, "whether a card is down");
    // It keeps its queues while it is down, unless somebody takes them away.
    let has_queues = || !machine.kinds_of_queues(third).is_empty();
    expect(has_queues(), true, "a card that was up has queues");
    if number.is_multiple_of(4) {
        machine.drop_queue(third);
        expect(has_queues(), false, "queues that were taken away");
    }
    machine.set("ipv4/conf/all/rp_filter", number % 3);
    // What nobody set of an interface follows this.
    machine.set("ipv4/conf/default/arp_ignore", number % 3);
    paths::change(machine, number, "lan0", nexthop)
}

/// With an interface of a kind that does not go on they cannot.
fn refuse() {
    let of_machine = |ask: fn(&Machine) -> i32| on_machine(ask);
    let made = of_machine(|machine| machine.add("ipip", "ipip0", &[], &[]));
    expect(made, 0, "a tunnel of IP in IP");
    expect(next::reboot(), Err(EBUSY), "leaving with such a tunnel");
    let gone = of_machine(|machine| machine.remove("ipip0"));
    expect(gone, 0, "it goes");
}

/// Makes interfaces of others: a bridge with the card `port` and a dummy, and
/// on the card `lower` a macvlan and a VLAN, which has another VLAN on it.
fn make(machine: &Machine, port: &str, lower: &str) {
    let add = |kind: &str, name: &str, data: &[(u16, &[u8])], on: Option<&str>| {
        let on = on.map(|on| machine.index(on).to_ne_bytes());
        let on = on.as_ref().map(|on| (IFLA_LINK, &on[..]));
        let more: Vec<_> = on.into_iter().collect();
        expect(machine.add(kind, name, data, &more), 0, name);
        machine.set(&format!("ipv6/conf/{name}/disable_ipv6"), 1);
    };
    add("bridge", "br0", &[(BR_PRIORITY, &7u16.to_ne_bytes())], None);
    add("dummy", "dummy0", &[], None);
    let id = |id: u16| id.to_ne_bytes();
    add("vlan", "vlan30", &[(VLAN_ID, &id(30))], Some(lower));
    add("vlan", "inner", &[(VLAN_ID, &id(31))], Some("vlan30"));
    let mode = [(MACVLAN_MODE, &MODE_BRIDGE.to_ne_bytes()[..])];
    add("macvlan", "macvlan0", &mode, Some(lower));
    for (name, address) in [
        ("br0", "10.31.0.1/24"),
        ("dummy0", "10.32.0.1/32"),
        ("inner", "10.33.0.1/24"),
    ] {
        machine.address(name, address);
    }
    let alias = machine.change("dummy0", &[(IFLA_IFALIAS, b"of nobody")]);
    expect(alias, 0, "an alias");
    expect(machine.enslave(port, "br0"), 0, "a port");
    expect(machine.enslave("dummy0", "br0"), 0, "another port");
    // The macvlan stays down.
    for name in ["br0", "dummy0", "vlan30", "inner"] {
        machine.raise(name);
    }
}

fn go_on() -> ! {
    let next = Next::found();
    let mut cards = Vec::new();
    // One at the USB takes a moment to show up.
    eventually("the cards", || {
        cards = on_machine(|machine| machine.names());
        cards.retain(|name| name != "lo");
        cards.len() >= CARDS
    });
    let mut nexthop = None;
    let made = with_proc(bridges::Made::new);
    for number in 1..=KERNELS {
        match number {
            REFUSING => next.load_with(number, "epitaph.handover=refuses:1"),
            _ => next.load(number),
        }
        if number == 1 {
            refuse();
            on_machine(|machine| set_up(machine, &cards));
            disciplines::limit();
        }
        // By now it has the name of the fourth.
        nexthop = Some(on_machine(|machine| {
            change(machine, number, &cards[3], nexthop)
        }));
        if number == REFUSING + 1 {
            let given_up = next::reboot();
            expect(given_up, Err(ECANCELED), "a start that is given up");
            with_proc(|| made.look());
        }
        let before = look();
        let counted = on_machine(disciplines::counts);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        // First, as it has to pass at once.
        with_proc(|| made.look());
        compare(&before, &look());
        disciplines::compare_counts(&counted, &on_machine(disciplines::counts));
        next::look_at_count(number);
        say(&format!("the interfaces go on under kernel {number}"));
    }
    with_proc(|| made.end());
    say(&format!("the interfaces went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}
