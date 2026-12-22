//! The settings of a bridge and its ports in `/sys` are for who has
//! `CAP_NET_ADMIN`, and not for every root.

use std::fs;

use cases::identity::{all_caps, cap, capset, expect, isolated, must, CAP_NET_ADMIN};
use cases::namespaces::{mount, umount};
use cases::networks::Machine;
use cases::raw::EPERM;

const ROOT: &str = "/tmp/bridge_privileges";

fn write(name: &str, text: &str) -> Option<i32> {
    let written = fs::write(format!("{ROOT}/class/net/{name}"), text);
    written.err().and_then(|err| err.raw_os_error())
}

fn main() {
    let (machine, other) = (Machine::new(), Machine::new());
    expect(machine.add("bridge", "br", &[], &[]), 0, "a bridge");
    machine.raise("br");
    machine.join("port", &other, "up");
    expect(machine.enslave("port", "br"), 0, "a port");
    must(fs::create_dir_all(ROOT), ROOT);
    must(machine.on(|| mount("sysfs", ROOT, "sysfs", 0)), "a mount");

    let settings = [
        ("br/bridge/ageing_time", "20000"),
        ("br/bridge/vlan_filtering", "1"),
        ("br/bridge/flush", "1"),
        ("port/brport/hairpin_mode", "1"),
        ("port/brport/priority", "8"),
        ("port/brport/flush", "1"),
    ];
    let read = |name: &str| fs::read_to_string(format!("{ROOT}/class/net/{name}")).ok();
    let before = settings.map(|(name, _)| read(name));
    isolated(|| {
        let kept = all_caps() & !cap(CAP_NET_ADMIN);
        must(capset(kept, kept, 0), "capset");
        for (name, text) in settings {
            expect(write(name, text), Some(EPERM), name);
        }
    });
    expect(settings.map(|(name, _)| read(name)), before, "the settings");
    isolated(|| {
        let kept = cap(CAP_NET_ADMIN);
        must(capset(kept, kept, 0), "capset");
        for (name, text) in settings {
            expect(write(name, text), None, name);
        }
    });
    must(umount(ROOT, 0), "umount");
}
