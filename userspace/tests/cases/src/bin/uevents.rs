//! The events about devices that `NETLINK_KOBJECT_UEVENT` tells: those a
//! program asks for through the `uevent` file of a device, a bus or a
//! driver, those of interfaces, and those that a program writes itself.

use std::fs;
use std::os::fd::OwnedFd;

use cases::fail;
use cases::identity::{become_user, expect, must};
use cases::namespaces::{inside, map_to_root, turns, with_sys, CLONE_NEWNET, CLONE_NEWUSER};
use cases::net::{poll_one, POLLIN};
use cases::netlink::*;
use cases::networks::Machine;
use cases::raw::{EINVAL, EPERM};
use cases::sys;
use cases::ucred::Ucred;

const KERNEL: u32 = 1;
const NULL: &str = "/sys/class/mem/null/uevent";
const NULL_PATH: &str = "/devices/virtual/mem/null";
const UUID: &str = "01234567-89ab-cdef-0123-456789ABCDEF";

fn listener() -> OwnedFd {
    let socket = open_of(NETLINK_KOBJECT_UEVENT, KERNEL);
    ask_for_senders(&socket);
    socket
}

/// The keys of the next event about the device `path`, which the kernel tells
/// of, without its number, which comes last, and that number. Other devices
/// may have some too.
fn about(socket: &OwnedFd, path: &str) -> (Vec<String>, u64) {
    let (keys, number, sender) = any_about(socket, path);
    expect(sender, Ucred::default(), "who sends events");
    (keys, number)
}

/// [`about`] for who the event comes from as well.
fn any_about(socket: &OwnedFd, path: &str) -> (Vec<String>, u64, Ucred) {
    loop {
        let told = must(hear(socket, 0), "an event");
        let Some(sender) = told.sender else {
            fail("an event without credentials");
        };
        expect((told.from.pid, told.from.groups), (0, KERNEL), "from where");
        let text = must(String::from_utf8(told.data), "text");
        let Some(text) = text.strip_suffix('\0') else {
            fail(format!("{text:?} does not end with a zero"));
        };
        let mut keys: Vec<String> = text.split('\0').map(String::from).collect();
        if keys[0].split_once('@').is_none_or(|(_, at)| at != path) {
            continue;
        }
        let last = keys.pop().unwrap_or_default();
        let number = last.strip_prefix("SEQNUM=").and_then(|n| n.parse().ok());
        let number = number.unwrap_or_else(|| fail(format!("{last:?}")));
        return (keys, number, sender);
    }
}

fn keys(keys: &[&str]) -> Vec<String> {
    keys.iter().map(|key| key.to_string()).collect()
}

/// Nothing is told there. Linux tells everybody of its NFS client in each new
/// network, `/fs/nfs/net`, which does not count.
fn quiet(socket: &OwnedFd, what: &str) {
    while must(poll_one(socket, POLLIN, 50), what) != 0 {
        let data = must(hear(socket, 0), what).data;
        let text = String::from_utf8_lossy(&data);
        if !text.contains("@/fs/nfs/") {
            fail(format!("{what}: {text:?}"));
        }
    }
}

/// A program asks for an event of a device, with keys of its own.
fn asked() {
    let socket = listener();
    must(fs::write(NULL, "change"), NULL);
    let device = ["MAJOR=1", "MINOR=3", "DEVNAME=null", "DEVMODE=0666"];
    let change = [
        &format!("change@{NULL_PATH}")[..],
        "ACTION=change",
        &format!("DEVPATH={NULL_PATH}"),
        "SUBSYSTEM=mem",
    ];
    let (got, first) = about(&socket, NULL_PATH);
    let plain = [&change[..], &["SYNTH_UUID=0"], &device].concat();
    expect(got, keys(&plain), "a change");
    must(fs::write(NULL, format!("change {UUID} A=1 b2=Cd\n")), NULL);
    let (got, second) = about(&socket, NULL_PATH);
    let uuid = format!("SYNTH_UUID={UUID}");
    let synthetic = [&uuid[..], "SYNTH_ARG_A=1", "SYNTH_ARG_b2=Cd"];
    let given = [&change[..], &synthetic, &device].concat();
    expect(got, keys(&given), "a change with keys");
    expect(second > first, true, "a later number");
    let last = must(fs::read_to_string("/sys/kernel/uevent_seqnum"), "the last");
    let last: u64 = must(last.trim().parse(), "a number");
    expect(last >= second, true, "the number of the last event");
    for action in [
        "add", "remove", "move", "online", "offline", "bind", "unbind",
    ] {
        must(fs::write(NULL, action), action);
        let (got, _) = about(&socket, NULL_PATH);
        expect(&got[1], &format!("ACTION={action}"), "what happened");
    }
}

fn refused() {
    let uuid = format!("change {UUID}");
    for text in [
        "",
        "chang",
        "changed",
        "change ",
        "change 1234",
        "change A=1",
        &format!("change {UUID}0"),
        &format!("{uuid} "),
        &format!("{uuid} A"),
        &format!("{uuid} A="),
        &format!("{uuid} =1"),
        &format!("{uuid} A-B=1"),
        &format!("{uuid} A=1  B=2"),
    ] {
        let got = fs::write(NULL, text).map_err(|err| err.raw_os_error().unwrap_or(0));
        // Nothing is written then, so nothing is asked for.
        let want = if text.is_empty() { Ok(()) } else { Err(EINVAL) };
        expect(got, want, &format!("{text:?}"));
    }
}

/// A bus and a driver have events too, though nothing happens to them.
fn buses() {
    let socket = listener();
    let pci = "/bus/pci";
    must(fs::write(format!("/sys{pci}/uevent"), "add"), pci);
    let wanted = [
        "add@/bus/pci",
        "ACTION=add",
        "DEVPATH=/bus/pci",
        "SUBSYSTEM=bus",
        "SYNTH_UUID=0",
    ];
    expect(about(&socket, pci).0, keys(&wanted), "a bus");
    let drivers = must(fs::read_dir("/sys/bus/pci/drivers"), "the drivers");
    for driver in drivers {
        let name = must(driver, "a driver").file_name();
        let path = format!("/bus/pci/drivers/{}", name.display());
        must(fs::write(format!("/sys{path}/uevent"), "change"), &path);
        let (got, _) = about(&socket, &path);
        expect(&got[3], &"SUBSYSTEM=drivers".to_string(), &path);
        expect(got.len(), 5, &path);
    }
}

/// Only listeners in its network hear of an interface.
fn interfaces() {
    let outside = listener();
    let machine = Machine::new();
    let inside = machine.on(listener);
    let event = |action: &str, name: &str, kind: &[&str], index: i32| {
        let path = format!("/devices/virtual/net/{name}");
        let (got, _) = about(&inside, &path);
        let mut wanted = vec![
            format!("{action}@{path}"),
            format!("ACTION={action}"),
            format!("DEVPATH={path}"),
            "SUBSYSTEM=net".into(),
        ];
        wanted.extend(keys(kind));
        wanted.push(format!("INTERFACE={name}"));
        wanted.push(format!("IFINDEX={index}"));
        expect(got, wanted, name);
    };
    expect(machine.add("dummy", "one", &[], &[]), 0, "an interface");
    let one = machine.index("one");
    event("add", "one", &[], one);
    expect(machine.add("bridge", "two", &[], &[]), 0, "a bridge");
    event("add", "two", &["DEVTYPE=bridge"], machine.index("two"));
    let renamed = machine.change("one", &[(IFLA_IFNAME, b"three\0")]);
    expect(renamed, 0, "another name");
    event(
        "move",
        "three",
        &["DEVPATH_OLD=/devices/virtual/net/one"],
        one,
    );
    expect(machine.remove("three"), 0, "its end");
    event("remove", "three", &[], one);
    must(fs::write(NULL, "change"), NULL);
    let (null, _) = about(&inside, NULL_PATH);
    expect(null.len(), 9, "a device of all networks");
    let mut heard = 0;
    while must(poll_one(&outside, POLLIN, 0), "poll") != 0 {
        let data = must(hear(&outside, 0), "an event").data;
        let path = String::from_utf8_lossy(&data);
        if path.contains("/virtual/net/") {
            fail(format!("an interface elsewhere: {path:?}"));
        }
        heard += usize::from(path.contains(NULL_PATH));
    }
    expect(heard, 1, "what the first network hears");
}

/// The body of a request to tell of `event`.
fn told(event: &str) -> Request {
    Request::new(0x10, NLM_F_REQUEST | NLM_F_ACK, 7, event.as_bytes())
}

/// Who administers a network has the kernel tell there what it likes.
fn written() {
    const EVENT: &str = "add@/x\0ACTION=add\0DEVPATH=/x\0";
    let hears = |socket: &OwnedFd| {
        let (got, number, sender) = any_about(socket, "/x");
        let own = Ucred {
            pid: std::process::id() as i32,
            uid: 0,
            gid: 0,
        };
        expect(sender, own, "who wrote the event");
        let wanted = ["add@/x", "ACTION=add", "DEVPATH=/x"];
        expect(got, keys(&wanted), "an event of a program");
        number
    };
    let socket = listener();
    let asks = open_of(NETLINK_KOBJECT_UEVENT, 0);
    expect(ask(&asks, told(EVENT), 0x10, 7), 0, "an event");
    let first = hears(&socket);
    expect(ask(&asks, told(EVENT), 0x10, 7), 0, "an event");
    expect(hears(&socket) > first, true, "a later number");
    let long = format!("{EVENT}{}\0", "A".repeat(2048));
    expect(ask(&asks, told(&long), 0x10, 7), -EINVAL, "too long a one");
    let (parent, child) = turns();
    let (uid, gid) = (0, 0);
    let pid = sys::spawn(|| {
        inside(CLONE_NEWUSER | CLONE_NEWNET, || {
            map_to_root(uid, gid);
            let own = listener();
            child.pass();
            quiet(&own, "a device in a network of another user namespace");
            let asks = open_of(NETLINK_KOBJECT_UEVENT, 0);
            expect(ask(&asks, told(EVENT), 0x10, 7), 0, "an event there");
            hears(&own);
            child.give();
        });
        0
    });
    parent.take();
    must(fs::write(NULL, "change"), NULL);
    parent.pass();
    expect(sys::wait(pid), 0, "a network of another user namespace");
    about(&socket, NULL_PATH);
    quiet(&socket, "an event of another network");
    cases::identity::isolated(|| {
        let opened = open_of(NETLINK_KOBJECT_UEVENT, 0);
        become_user(1000, 100, &[]);
        let own = open_of(NETLINK_KOBJECT_UEVENT, KERNEL);
        expect(ask(&own, told(EVENT), 0x10, 7), -EPERM, "a user");
        expect(ask(&opened, told(EVENT), 0x10, 7), -EPERM, "by another");
        expect(
            fs::write(NULL, "change").map_err(|err| err.raw_os_error()),
            Err(Some(cases::raw::EACCES)),
            "the file of a device",
        );
    });
    quiet(&socket, "the events of a user");
}

fn main() {
    with_sys(|| {
        asked();
        refused();
        buses();
        interfaces();
        written();
    });
}
