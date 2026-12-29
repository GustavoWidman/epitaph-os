//! What the interfaces of a machine send by, for a test in which they go on
//! under other kernels: queueing disciplines, as `tc` sets them, and the limits
//! of the bytes that a card has on their way.

use std::collections::BTreeMap;
use std::fs;
use std::net::UdpSocket;

use cases::fail;
use cases::identity::{expect, must};
use cases::netlink::Message;
use cases::networks::{bucket, nest, Machine, QueueCounts, TCA_KIND, TCA_OPTIONS, TC_H_ROOT};

use crate::next::with_mounted;

/// Those of `tc`, by the number before the colon.
const fn handle(major: u32) -> u32 {
    major << 16
}

/// The limits that somebody may set of a queue of a card.
const LIMITS: [(&str, &str); 3] = [
    ("limit_min", "3000"),
    ("limit_max", "90000"),
    ("hold_time", "2000"),
];

/// The options of a `prio` of four bands, the last of which takes what has no
/// priority.
fn bands() -> Vec<u8> {
    let mut options = 4u32.to_ne_bytes().to_vec();
    options.extend([3, 2, 1, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0]);
    options
}

/// Sets disciplines of `lo`, of the cards `first` and `second`, which are up
/// and keep them, and of two interfaces that somebody made, and has something
/// go through those of `lo`.
pub fn set_up(machine: &Machine, [first, second]: [&str; 2], [one, other]: [&str; 2]) {
    const FLOW_PACKETS: u16 = 2;
    const FLOWS: u16 = 5;
    const RATE: u32 = 100_000_000;
    machine.raise("lo");
    let shaped = bucket(RATE, 2_000_000, 1_000_000);
    machine.queue_at("lo", (TC_H_ROOT, handle(1)), "tbf", &shaped);
    machine.queue_at("lo", (handle(1) | 1, handle(2)), "prio", &bands());
    let few_packets = nest(&[(FLOW_PACKETS, &50u32.to_ne_bytes())]);
    let few_flows = nest(&[(FLOWS, &64u32.to_ne_bytes())]);
    for (name, kind, options) in [
        (first, "fq", &few_packets),
        // The kernel gives this one a handle.
        (second, "fq_codel", &few_flows),
    ] {
        let given = if kind == "fq" { handle(4) } else { 0 };
        let mut class = TC_H_ROOT;
        // One with several rings has a discipline for each of them.
        if machine.kinds_of_queues(name)[0] == "mq" {
            machine.queue_at(name, (TC_H_ROOT, handle(3)), "mq", &[]);
            class = handle(3) | 1;
        }
        machine.queue_at(name, (class, given), kind, options);
    }
    machine.queue_at(one, (TC_H_ROOT, handle(5)), "prio", &bands());
    machine.queue_at(other, (TC_H_ROOT, handle(6)), "tbf", &shaped);
    // The queues that a card has stay as they are.
    machine.set("core/default_qdisc", "fq");
    machine.on(|| {
        let socket = must(UdpSocket::bind("127.0.0.1:0"), "a datagram socket");
        let own = must(socket.local_addr(), "its address");
        must(socket.send_to(b"over lo", own), "sending over lo");
        must(socket.recv(&mut [0; 16]), "receiving over lo");
    });
}

/// Sets the limits of the bytes in a queue of a card.
pub fn limit() {
    with_mounted("sysfs", || {
        let mut queues = byte_limits();
        let Some(queue) = queues.pop() else {
            fail("no card limits the bytes on their way");
        };
        for (name, value) in LIMITS {
            let path = format!("{queue}/{name}");
            must(fs::write(&path, value), &path);
        }
    });
}

/// The directories with the limits of each queue of a card.
fn byte_limits() -> Vec<String> {
    let entries = |path: &str| {
        let names = must(fs::read_dir(path), path).map(|entry| must(entry, path).path());
        let mut names: Vec<_> = names.map(|path| path.display().to_string()).collect();
        names.sort();
        names
    };
    let interfaces = entries("/proc/class/net");
    let queues = interfaces.iter().map(|path| format!("{path}/queues"));
    let queues = queues.flat_map(|path| entries(&path));
    let mut limits: Vec<_> = queues
        .map(|path| format!("{path}/byte_queue_limits"))
        .collect();
    limits.retain(|path| fs::metadata(path).is_ok());
    limits
}

/// What the kernel says of the limits.
pub fn look_at_limits() -> BTreeMap<String, String> {
    with_mounted("sysfs", || {
        let queues = byte_limits();
        let all = queues.iter().flat_map(|queue| {
            LIMITS.map(|(name, _)| {
                let path = format!("{queue}/{name}");
                let text = must(fs::read_to_string(&path), &path);
                (path, text.trim().into())
            })
        });
        all.collect()
    })
}

/// What the kernel says of the disciplines of interface `name`, without what
/// they count, in the order that it has them in.
pub fn look(machine: &Machine, name: &str) -> String {
    let say = |queue: &Message| {
        let [handle, class] = [8, 12].map(|at| word(queue, at));
        let kind = queue.attr(20, TCA_KIND);
        let kind = String::from_utf8(kind.expect("a kind")).expect("a name");
        let options = queue.attr(20, TCA_OPTIONS);
        format!("{kind:?} {handle:x} in {class:x} {options:?}")
    };
    let queues = machine.queues(name);
    let all: Vec<_> = queues.iter().map(say).collect();
    all.join(", ")
}

fn word(queue: &Message, at: usize) -> u32 {
    u32::from_ne_bytes(queue.body[at..at + 4].try_into().unwrap())
}

/// What each discipline that somebody set counted, by its interface and its
/// handle.
pub fn counts(machine: &Machine) -> BTreeMap<(String, u32), QueueCounts> {
    let mut all = BTreeMap::new();
    for name in machine.names() {
        for queue in machine.queues(&name) {
            let handle = word(&queue, 8);
            if handle != 0 {
                all.insert((name.clone(), handle), QueueCounts::of(&queue));
            }
        }
    }
    all
}

/// Fails unless each discipline of `before` went on counting from there.
pub fn compare_counts(
    before: &BTreeMap<(String, u32), QueueCounts>,
    after: &BTreeMap<(String, u32), QueueCounts>,
) {
    let of_lo = &before[&("lo".into(), handle(1))];
    expect(of_lo.packets != 0, true, "whether something went over lo");
    for (which, before) in before {
        let Some(after) = after.get(which) else {
            fail(format!("{which:x?} is no more"));
        };
        let goes_on = after.bytes >= before.bytes
            && after.packets >= before.packets
            && after.drops >= before.drops;
        if !goes_on {
            fail(format!(
                "{which:x?} counted {} packets and counts {}",
                before.packets, after.packets
            ));
        }
    }
}
