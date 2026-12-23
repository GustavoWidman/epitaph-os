//! `DevicePolicy=` and `DeviceAllow=`: unit-file parsing, sandbox interactions,
//! `/proc/devices` resolution, and exact eBPF program generation.

use crate::common::world::World;
use crate::common::Tree;
use bpf::device::{Instruction, Program, Request};
use unit::config::resources::{DeviceAccess, DevicePolicy, DeviceRule, DeviceTarget};
use unit::config::{Load, NoticeKind, Unit};
use unit::devices::{
    build, fnmatch, parse_proc_devices, parse_synthetic_path, DeviceNode, SyntheticPath,
};
use unit::manager::Event;

fn parse(settings: &str) -> Unit {
    let text = format!("[Service]\nExecStart=/daemon\n{settings}\n");
    Tree::units(&[("a.service", &text)]).load("a.service")
}

fn insn(code: u8, to: u8, from: u8, offset: i16, value: i32) -> Instruction {
    Instruction {
        code,
        to,
        from,
        offset,
        value,
    }
}

fn check_program(instructions: Vec<Instruction>) -> Program {
    Program::check(instructions).expect("valid BPF_PROG_TYPE_CGROUP_DEVICE program")
}

const SAMPLE_PROC_DEVICES: &str = "\
Character devices:
  1 mem
  4 tty
  5 /dev/tty
  5 /dev/console
  5 /dev/ptmx
 10 misc
136 pts
202 cpu/msr
203 cpu/cpuid

Block devices:
  7 loop
  8 sd
 65 sd
253 virtblk
259 blkext
";

fn sample_stat(path: &str) -> Option<DeviceNode> {
    let (block, major, minor) = match path {
        "/dev/null" => (false, 1, 3),
        "/dev/zero" => (false, 1, 5),
        "/dev/full" => (false, 1, 7),
        "/dev/random" => (false, 1, 8),
        "/dev/urandom" => (false, 1, 9),
        "/dev/tty" => (false, 5, 0),
        "/dev/ptmx" => (false, 5, 2),
        "/dev/loop-control" => (false, 10, 237),
        "/dev/vda" => (true, 253, 0),
        _ => return None,
    };
    Some(DeviceNode {
        block,
        major,
        minor,
    })
}

fn req(block: bool, major: u32, minor: u32, r: bool, w: bool, m: bool) -> Request {
    Request {
        block,
        make: m,
        read: r,
        write: w,
        major,
        minor,
    }
}

#[test]
fn device_policy_and_allow_parse_every_supported_form() {
    let default = parse("");
    assert_eq!(default.resources.devices.policy, DevicePolicy::Auto);
    assert!(default.resources.devices.allow.is_empty());
    assert!(!default.resources.devices.is_active());
    assert!(default.not_applied().is_empty());

    let unit = parse(
        "\
DevicePolicy=closed
DeviceAllow=/dev/null rw
DeviceAllow=/dev/loop-control
DeviceAllow=\"/dev//zero/\" r
DeviceAllow=/run/systemd/inaccessible/chr r
DeviceAllow=/run/systemd/inaccessible/blk wm
DeviceAllow=char-pts rw
DeviceAllow=block-loop rwm
DeviceAllow=char-* r
DeviceAllow=block-7 w
DeviceAllow=char-/dev/console rw
DeviceAllow=char-cpu/* r",
    );
    assert_eq!(unit.load, Load::Loaded);
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    assert_eq!(unit.resources.devices.policy, DevicePolicy::Closed);
    let r = DeviceAccess::from_bits(DeviceAccess::READ);
    let w = DeviceAccess::from_bits(DeviceAccess::WRITE);
    let rw = DeviceAccess::from_bits(DeviceAccess::READ | DeviceAccess::WRITE);
    let wm = DeviceAccess::from_bits(DeviceAccess::WRITE | DeviceAccess::MKNOD);
    let rwm = DeviceAccess::ALL;
    assert_eq!(
        unit.resources.devices.allow,
        vec![
            DeviceRule {
                target: DeviceTarget::Path("/dev/null".to_string()),
                access: rw,
            },
            DeviceRule {
                target: DeviceTarget::Path("/dev/loop-control".to_string()),
                access: rwm,
            },
            DeviceRule {
                target: DeviceTarget::Path("/dev/zero".to_string()),
                access: r,
            },
            DeviceRule {
                target: DeviceTarget::Path("/run/systemd/inaccessible/chr".to_string()),
                access: r,
            },
            DeviceRule {
                target: DeviceTarget::Path("/run/systemd/inaccessible/blk".to_string()),
                access: wm,
            },
            DeviceRule {
                target: DeviceTarget::Char("pts".to_string()),
                access: rw,
            },
            DeviceRule {
                target: DeviceTarget::Block("loop".to_string()),
                access: rwm,
            },
            DeviceRule {
                target: DeviceTarget::Char("*".to_string()),
                access: r,
            },
            DeviceRule {
                target: DeviceTarget::Block("7".to_string()),
                access: w,
            },
            DeviceRule {
                target: DeviceTarget::Char("/dev/console".to_string()),
                access: rw,
            },
            DeviceRule {
                target: DeviceTarget::Char("cpu/*".to_string()),
                access: r,
            },
        ]
    );

    // Empty assignment resets the allow list.
    let reset = parse("DeviceAllow=/dev/null rw\nDeviceAllow=\nDeviceAllow=/dev/zero r");
    assert!(reset.notices.is_empty());
    assert_eq!(
        reset.resources.devices.allow,
        vec![DeviceRule {
            target: DeviceTarget::Path("/dev/zero".to_string()),
            access: r,
        }]
    );

    // Specifiers expand in the device path.
    let instance = Tree::units(&[(
        "dev@.service",
        "[Service]\nExecStart=/daemon\nDeviceAllow=/dev/%i rw\n",
    )])
    .load("dev@null.service");
    assert!(instance.notices.is_empty());
    assert_eq!(
        instance.resources.devices.allow,
        vec![DeviceRule {
            target: DeviceTarget::Path("/dev/null".to_string()),
            access: rw,
        }]
    );
}

#[test]
fn invalid_device_settings_are_rejected_without_mutating_state() {
    for setting in [
        "DevicePolicy=",
        "DevicePolicy=open",
        "DeviceAllow=/etc/passwd rw",
        "DeviceAllow=/dev rw",
        "DeviceAllow=/dev/../etc/passwd r",
        "DeviceAllow=dev/null rw",
        "DeviceAllow=/dev/null x",
        "DeviceAllow=/dev/null rw extra",
        "DeviceAllow=\"/dev/null",
    ] {
        let unit = parse(setting);
        let kinds: Vec<NoticeKind> = unit.notices.iter().map(|n| n.kind).collect();
        assert_eq!(kinds, [NoticeKind::Invalid], "{setting}");
        assert_eq!(
            unit.resources.devices,
            parse("").resources.devices,
            "{setting}"
        );
    }
}

#[test]
fn private_devices_and_protect_clock_interact_as_in_systemd() {
    let private = parse("PrivateDevices=yes");
    assert_eq!(private.resources.devices.policy, DevicePolicy::Closed);
    assert!(private.resources.devices.allow.is_empty());

    let strict_private = parse("PrivateDevices=yes\nDevicePolicy=strict");
    assert_eq!(
        strict_private.resources.devices.policy,
        DevicePolicy::Strict
    );

    // ProtectClock= alone does not activate device filtering.
    let clock_only = parse("ProtectClock=yes");
    assert_eq!(clock_only.resources.devices.policy, DevicePolicy::Auto);
    assert!(clock_only.resources.devices.allow.is_empty());

    // With an active policy, ProtectClock= adds char-rtc r.
    let clock_private = parse("PrivateDevices=yes\nProtectClock=yes");
    assert_eq!(clock_private.resources.devices.policy, DevicePolicy::Closed);
    assert_eq!(
        clock_private.resources.devices.allow,
        vec![DeviceRule {
            target: DeviceTarget::Char("rtc".to_string()),
            access: DeviceAccess::from_bits(DeviceAccess::READ),
        }]
    );
}

#[test]
fn synthetic_paths_and_proc_devices_and_fnmatch() {
    assert_eq!(
        parse_synthetic_path("/run/systemd/inaccessible/chr"),
        SyntheticPath::Node(DeviceNode {
            block: false,
            major: 0,
            minor: 0
        })
    );
    assert_eq!(
        parse_synthetic_path("/run/systemd/inaccessible/blk"),
        SyntheticPath::Node(DeviceNode {
            block: true,
            major: 0,
            minor: 0
        })
    );
    assert_eq!(
        parse_synthetic_path("/dev/char/1:3"),
        SyntheticPath::Node(DeviceNode {
            block: false,
            major: 1,
            minor: 3
        })
    );
    assert_eq!(
        parse_synthetic_path("/dev/block/253:0"),
        SyntheticPath::Node(DeviceNode {
            block: true,
            major: 253,
            minor: 0
        })
    );
    assert_eq!(
        parse_synthetic_path("/dev/char/4096:0"),
        SyntheticPath::Invalid
    );
    assert_eq!(
        parse_synthetic_path("/dev/char/not-a-num"),
        SyntheticPath::Invalid
    );
    assert_eq!(parse_synthetic_path("/dev/null"), SyntheticPath::Lookup);

    let entries = parse_proc_devices(SAMPLE_PROC_DEVICES);
    assert!(entries
        .iter()
        .any(|e| !e.block && e.major == 136 && e.name == "pts"));
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.block && e.name == "sd")
            .map(|e| e.major)
            .collect::<Vec<_>>(),
        vec![8, 65]
    );

    assert!(fnmatch("pts", "pts"));
    assert!(!fnmatch("pts", "ptmx"));
    assert!(fnmatch("cpu/*", "cpu/msr"));
    assert!(fnmatch("cpu/*", "cpu/cpuid"));
    assert!(fnmatch("t?y", "tty"));
    assert!(fnmatch("[a-z]d", "sd"));
    assert!(!fnmatch("[!s]d", "sd"));
}

#[test]
fn strict_and_auto_programs_match_systemd_instructions() {
    let proc_devices = parse_proc_devices(SAMPLE_PROC_DEVICES);

    // DevicePolicy=auto with no DeviceAllow= builds no program.
    let auto = build(&parse("").resources.devices, &proc_devices, sample_stat).unwrap();
    assert_eq!(auto, None);

    // DevicePolicy=strict with no DeviceAllow= builds the 2-instruction deny-all program.
    let strict = build(
        &parse("DevicePolicy=strict").resources.devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    let expected_strict = vec![insn(0xb7, 0, 0, 0, 0), insn(0x95, 0, 0, 0, 0)];
    assert_eq!(strict, Some(expected_strict.clone()));
    let prog = check_program(expected_strict);
    assert!(!prog.allows(req(false, 1, 3, true, false, false)));

    // DevicePolicy=strict with a missing node emits preamble + deny-all (8 instructions),
    // matching systemd's cgroup.c fallback when !any.
    let missing = build(
        &parse("DevicePolicy=strict\nDeviceAllow=/dev/no-such-device rw")
            .resources
            .devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    let expected_missing = vec![
        insn(0x61, 2, 1, 0, 0),
        insn(0x54, 2, 0, 0, 0xffff),
        insn(0x61, 3, 1, 0, 0),
        insn(0x74, 3, 0, 0, 16),
        insn(0x61, 4, 1, 4, 0),
        insn(0x61, 5, 1, 8, 0),
        insn(0xb7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    ];
    assert_eq!(missing, Some(expected_missing.clone()));
    let prog = check_program(expected_missing);
    assert!(!prog.allows(req(false, 1, 3, true, false, false)));

    // DevicePolicy=strict + DeviceAllow=/dev/null rw: exact 17 instructions of bpf-devices.c.
    let null_rw = build(
        &parse("DevicePolicy=strict\nDeviceAllow=/dev/null rw")
            .resources
            .devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    let expected_null_rw = vec![
        // pre_insn
        insn(0x61, 2, 1, 0, 0),
        insn(0x54, 2, 0, 0, 0xffff),
        insn(0x61, 3, 1, 0, 0),
        insn(0x74, 3, 0, 0, 16),
        insn(0x61, 4, 1, 4, 0),
        insn(0x61, 5, 1, 8, 0),
        // c 1:3 rw (perms = READ|WRITE = 6)
        insn(0xbc, 1, 3, 0, 0),
        insn(0x54, 1, 0, 0, 6),
        insn(0x5d, 1, 3, 4, 0),
        insn(0x55, 2, 0, 3, 2),
        insn(0x55, 4, 0, 2, 1),
        insn(0x55, 5, 0, 1, 3),
        insn(0x05, 0, 0, 2, 0),
        // post_insn + exit_insn
        insn(0xb7, 0, 0, 0, 0),
        insn(0x05, 0, 0, 1, 0),
        insn(0xb7, 0, 0, 0, 1),
        insn(0x95, 0, 0, 0, 0),
    ];
    assert_eq!(null_rw, Some(expected_null_rw.clone()));
    let prog = check_program(expected_null_rw);
    assert!(prog.allows(req(false, 1, 3, true, false, false)));
    assert!(prog.allows(req(false, 1, 3, false, true, false)));
    assert!(prog.allows(req(false, 1, 3, true, true, false)));
    assert!(!prog.allows(req(false, 1, 3, false, false, true)));
    assert!(!prog.allows(req(false, 1, 5, true, false, false)));
    assert!(!prog.allows(req(true, 1, 3, true, false, false)));

    // DevicePolicy=strict + DeviceAllow=/dev/null rwm omits the 3 access-check instructions.
    let null_all = build(
        &parse("DevicePolicy=strict\nDeviceAllow=/dev/null")
            .resources
            .devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    let expected_null_all = vec![
        insn(0x61, 2, 1, 0, 0),
        insn(0x54, 2, 0, 0, 0xffff),
        insn(0x61, 3, 1, 0, 0),
        insn(0x74, 3, 0, 0, 16),
        insn(0x61, 4, 1, 4, 0),
        insn(0x61, 5, 1, 8, 0),
        insn(0x55, 2, 0, 3, 2),
        insn(0x55, 4, 0, 2, 1),
        insn(0x55, 5, 0, 1, 3),
        insn(0x05, 0, 0, 2, 0),
        insn(0xb7, 0, 0, 0, 0),
        insn(0x05, 0, 0, 1, 0),
        insn(0xb7, 0, 0, 0, 1),
        insn(0x95, 0, 0, 0, 0),
    ];
    assert_eq!(null_all, Some(expected_null_all.clone()));
    let prog = check_program(expected_null_all);
    assert!(prog.allows(req(false, 1, 3, false, false, true)));
}

#[test]
fn repeated_device_allow_replaces_earlier_access_in_place() {
    let proc_devices = parse_proc_devices(SAMPLE_PROC_DEVICES);
    let tree = Tree::units(&[(
        "a.service",
        "[Service]\nExecStart=/daemon\nDevicePolicy=strict\nDeviceAllow=/dev/vda rw\nDeviceAllow=/dev/null r\nDeviceAllow=char-pts rw\n",
    )]);
    tree.unit(
        "a.service.d/narrow.conf",
        "[Service]\nDeviceAllow=/dev//vda/ r\nDeviceAllow=char-pts r\n",
    );
    let unit = tree.load("a.service");
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    let r = DeviceAccess::from_bits(DeviceAccess::READ);
    // Repeated entries replace permissions in place without adding duplicates.
    assert_eq!(
        unit.resources.devices.allow,
        vec![
            DeviceRule {
                target: DeviceTarget::Path("/dev/vda".to_string()),
                access: r,
            },
            DeviceRule {
                target: DeviceTarget::Path("/dev/null".to_string()),
                access: r,
            },
            DeviceRule {
                target: DeviceTarget::Char("pts".to_string()),
                access: r,
            },
        ]
    );

    let insns = build(&unit.resources.devices, &proc_devices, sample_stat)
        .unwrap()
        .expect("narrowed program");
    // 6 preamble + char-pts r (6) + /dev/null r (7) + /dev/vda r (7) + 4 epilogue
    assert_eq!(insns.len(), 6 + 6 + 7 + 7 + 4);
    let prog = check_program(insns);
    assert!(prog.allows(req(true, 253, 0, true, false, false)));
    assert!(!prog.allows(req(true, 253, 0, false, true, false)));
    assert!(prog.allows(req(false, 136, 0, true, false, false)));
    assert!(!prog.allows(req(false, 136, 0, false, true, false)));
    assert!(prog.allows(req(false, 1, 3, true, false, false)));
}

#[test]
fn group_and_class_and_closed_programs_enforce_exact_rules() {
    let proc_devices = parse_proc_devices(SAMPLE_PROC_DEVICES);

    // DevicePolicy=closed + DeviceAllow=/dev/loop-control rw
    let closed = build(
        &parse("DevicePolicy=closed\nDeviceAllow=/dev/loop-control rw")
            .resources
            .devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    let insns = closed.clone().expect("closed program");
    // 6 preamble + 9 static nodes * 4 (rwm) + 1 char-pts * 6 (rw) + 1 loop-control * 7 (rw) + 4 epilogue
    assert_eq!(insns.len(), 6 + 9 * 4 + 6 + 7 + 4);
    let prog = check_program(insns);
    // Implicit static devices allow r/w/m.
    for (block, major, minor) in [
        (false, 1, 3), // /dev/null
        (false, 1, 5), // /dev/zero
        (false, 1, 7), // /dev/full
        (false, 1, 8), // /dev/random
        (false, 1, 9), // /dev/urandom
        (false, 5, 0), // /dev/tty
        (false, 5, 2), // /dev/ptmx
        (false, 0, 0), // /run/systemd/inaccessible/chr
        (true, 0, 0),  // /run/systemd/inaccessible/blk
    ] {
        assert!(prog.allows(req(block, major, minor, true, true, false)));
        assert!(prog.allows(req(block, major, minor, false, false, true)));
    }
    // char-pts allows rw but not mknod.
    assert!(prog.allows(req(false, 136, 0, true, true, false)));
    assert!(!prog.allows(req(false, 136, 0, false, false, true)));
    // /dev/loop-control allows rw, not mknod.
    assert!(prog.allows(req(false, 10, 237, true, true, false)));
    assert!(!prog.allows(req(false, 10, 237, false, false, true)));
    // Disks and other devices are denied.
    assert!(!prog.allows(req(true, 253, 0, true, false, false)));
    assert!(!prog.allows(req(false, 1, 11, true, false, false)));

    // DevicePolicy=auto with DeviceAllow= also includes the static allow list.
    let auto_with_allow = build(
        &parse("DeviceAllow=/dev/loop-control rw").resources.devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    assert_eq!(auto_with_allow, closed);

    // Explicit rules follow systemd's LIST_PREPEND (reverse) order, and class/major rules match.
    let groups = build(
        &parse(
            "\
DevicePolicy=strict
DeviceAllow=block-sd r
DeviceAllow=char-pts rw
DeviceAllow=char-1 m
DeviceAllow=block-* w",
        )
        .resources
        .devices,
        &proc_devices,
        sample_stat,
    )
    .unwrap();
    let insns = groups.expect("groups program");
    // Reverse order: block-* w (5), char-1 m (6), char-pts rw (6), block-sd r (2 majors * 6 = 12).
    assert_eq!(insns.len(), 6 + 5 + 6 + 6 + 12 + 4);
    // First rule after preamble is block-* w (skip=2, type=BLOCK=1).
    assert_eq!(insns[6], insn(0xbc, 1, 3, 0, 0));
    assert_eq!(insns[7], insn(0x54, 1, 0, 0, 4));
    assert_eq!(insns[8], insn(0x5d, 1, 3, 2, 0));
    assert_eq!(insns[9], insn(0x55, 2, 0, 1, 1));
    let prog = check_program(insns);
    assert!(prog.allows(req(true, 8, 1, true, false, false)));
    assert!(prog.allows(req(true, 65, 2, true, false, false)));
    assert!(prog.allows(req(true, 253, 0, false, true, false)));
    assert!(!prog.allows(req(true, 253, 0, true, false, false)));
    assert!(prog.allows(req(false, 136, 4, true, true, false)));
    assert!(prog.allows(req(false, 1, 3, false, false, true)));
    assert!(!prog.allows(req(false, 1, 3, true, false, false)));

    // Unmatched /proc/devices group under strict allows nothing, with no error.
    let no_pts_proc = parse_proc_devices("Character devices:\n  1 mem\n\nBlock devices:\n");
    let built = build(
        &parse("DevicePolicy=strict\nDeviceAllow=char-nonexistent rw")
            .resources
            .devices,
        &no_pts_proc,
        sample_stat,
    )
    .unwrap();
    let prog = check_program(built.expect("unmatched strict denies all"));
    assert!(!prog.allows(req(false, 1, 3, true, false, false)));
}

#[test]
fn reloading_device_policy_pushes_new_cgroup_limits() {
    let mut world = World::new(&[(
        "a.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nDevicePolicy=closed\n",
    )]);
    world.start("a.service");
    world.limited.clear();
    world.tree.unit(
        "a.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nDevicePolicy=strict\nDeviceAllow=/dev/null r\n",
    );
    world.event(Event::DaemonReload);
    let (name, resources) = world.limited.pop().expect("reloaded device limits");
    assert_eq!(name.as_str(), "a.service");
    assert_eq!(resources.devices.policy, DevicePolicy::Strict);
    assert_eq!(resources.devices.allow.len(), 1);
}
