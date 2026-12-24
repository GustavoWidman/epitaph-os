//! System call filters, run as the kernel would run them.

use crate::common::Tree;
use abi::native::{ATTACH, DESCRIPTOR, QUEUE, TURN};
use abi::Personality;
use bpf::Program;
use unit::config::Body;

const KILL: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 0x0005_0001;
const ENOSYS: u32 = 0x0005_0000 | 38;
const EAFNOSUPPORT: u32 = 0x0005_0000 | 97;

const I386: u32 = 0x4000_0003;
const ARM: u32 = 0x4000_0028;

struct Filter(Personality, Program);

impl Filter {
    fn new(personality: Personality, settings: &str) -> Filter {
        let text = format!("[Service]\nExecStart=/x\n{settings}\n");
        let unit = Tree::units(&[("a.service", &text)]).load("a.service");
        let Body::Service(service) = &unit.body else {
            panic!("no service");
        };
        let program =
            unit::seccomp::compile(&service.exec, personality, false).expect("it has a filter");
        assert!(program.len() < bpf::MAX_INSTRUCTIONS);
        Filter(
            personality,
            Program::for_seccomp(&program).expect("the kernel takes it"),
        )
    }

    fn run(&self, number: u32, machine: u32, arguments: &[u32]) -> u32 {
        let mut data = [0; 16];
        data[..2].copy_from_slice(&[number, machine]);
        for (place, argument) in data[4..].chunks_mut(2).zip(arguments) {
            // The kernel does not look at the upper half.
            place.copy_from_slice(&[*argument, 0xdead]);
        }
        self.1.run(&data)
    }

    fn number(&self, number: u32) -> u32 {
        self.run(number, self.machine(), &[])
    }

    fn machine(&self) -> u32 {
        0xc000_0000 | u32::from(self.0.elf_machine())
    }

    /// The verdict on a call with arguments. The architectures number them
    /// differently.
    fn with(&self, name: &str, arguments: &[u32]) -> u32 {
        let named = |number: &u32| {
            self.0
                .sysno(*number)
                .is_some_and(|call| call.name() == name)
        };
        let number = (0..1024).find(named);
        let number = number.unwrap_or_else(|| panic!("no call {name}"));
        self.run(number, self.machine(), arguments)
    }

    fn call(&self, name: &str) -> u32 {
        self.with(name, &[])
    }

    /// The verdict on a call of a 32-bit x86 program.
    fn i386(&self, name: &str, arguments: &[u32]) -> u32 {
        let number = abi::i386_number(name).unwrap_or_else(|| panic!("no call {name}"));
        self.run(number, I386, arguments)
    }
}

#[test]
fn deny_lists_allow_the_rest() {
    for personality in Personality::ALL {
        let filter = Filter::new(
            personality,
            "SystemCallFilter=~@mount reboot:ENOSYS\nSystemCallFilter=umount2\n\
             SystemCallErrorNumber=EPERM",
        );
        assert_eq!(filter.call("mount"), EPERM);
        assert_eq!(filter.call("pivot_root"), EPERM);
        assert_eq!(filter.call("umount2"), ALLOW, "taken off the list again");
        assert_eq!(filter.call("reboot"), 0x0005_0000 | 38);
        assert_eq!(filter.call("read"), ALLOW);
        assert_eq!(filter.number(1000), ALLOW);
        assert_eq!(filter.number(5000), ALLOW);
        assert_eq!(filter.number(0x4000_0000), KILL, "the x32 table");
    }
}

#[test]
fn allow_lists_deny_the_rest() {
    for personality in Personality::ALL {
        let filter = Filter::new(
            personality,
            "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged @resources\n\
             SystemCallFilter=~socket:EPERM",
        );
        assert_eq!(filter.call("openat"), ALLOW);
        assert_eq!(
            filter.call("epoll_pwait"),
            ALLOW,
            "through a group in the group"
        );
        assert_eq!(filter.call("execve"), ALLOW, "always on the list");
        assert_eq!(filter.call("chroot"), KILL);
        assert_eq!(filter.call("setpriority"), KILL);
        assert_eq!(filter.call("mount"), KILL);
        assert_eq!(filter.call("socket"), EPERM);
        assert_eq!(filter.number(5000), KILL);
    }
}

/// `SystemCallFilter=` has no names for them.
#[test]
fn queues_go_by_the_calls_that_they_stand_for() {
    let verdicts = |settings: &str| {
        Personality::ALL.map(|personality| {
            let filter = Filter::new(personality, settings);
            let next = filter.number(DESCRIPTOR as u32 + 1);
            assert_eq!(next, filter.number(5000), "one that is no queue's");
            let all = [QUEUE, ATTACH, TURN, DESCRIPTOR].map(|number| filter.number(number as u32));
            assert!(all.iter().all(|verdict| *verdict == all[0]), "{all:x?}");
            all[0]
        })
    };
    for allows in [
        "SystemCallFilter=@system-service\nSystemCallFilter=~@privileged",
        "SystemCallFilter=~@mount",
        "LockPersonality=yes\nMemoryDenyWriteExecute=yes",
    ] {
        assert_eq!(verdicts(allows), [ALLOW; 2], "{allows}");
    }
    for refuses in [
        "SystemCallFilter=@system-service\nSystemCallFilter=~accept4",
        "SystemCallFilter=@basic-io @io-event",
        "SystemCallFilter=~sendto:EPERM",
        "SystemCallFilter=~@network-io",
    ] {
        assert_eq!(verdicts(refuses), [ENOSYS; 2], "{refuses}");
    }
}

#[test]
fn every_number_has_the_verdict_its_name_has() {
    for personality in Personality::ALL {
        let filter = Filter::new(personality, "SystemCallFilter=@file-system @signal");
        let one = |name: &str| {
            let alone = Filter::new(personality, &format!("SystemCallFilter=~{name}"));
            alone.call(name) == KILL && alone.call("read") == ALLOW
        };
        assert!(one("write") && one("getrandom"));
        let allowed = (0..1024)
            .filter(|number| filter.number(*number) == ALLOW)
            .count();
        assert!((60..140).contains(&allowed), "{allowed}");
    }
}

#[test]
fn other_architectures_end_the_process() {
    let filter = Filter::new(Personality::LinuxX86_64, "SystemCallArchitectures=native");
    assert_eq!(filter.call("mount"), ALLOW);
    assert_eq!(filter.i386("read", &[]), KILL);
    let filter = Filter::new(Personality::LinuxX86_64, "LockPersonality=yes");
    assert_eq!(filter.run(0, ARM, &[]), KILL);
    let filter = Filter::new(Personality::LinuxAarch64, "LockPersonality=yes");
    assert_eq!(filter.run(0, ARM, &[]), KILL);
    assert_eq!(filter.run(0, I386, &[]), KILL);
}

#[test]
fn x86_filters_32_bit_calls_by_their_own_numbers() {
    let x86 = Personality::LinuxX86_64;
    let filter = Filter::new(x86, "SystemCallFilter=~@mount\nSystemCallErrorNumber=EPERM");
    assert_eq!(filter.i386("mount", &[]), EPERM);
    assert_eq!(filter.i386("umount", &[]), EPERM, "only 32-bit x86 has it");
    // 21 is `mount` there and `access` here.
    assert_eq!(filter.number(21), ALLOW);

    let filter = Filter::new(x86, "SystemCallFilter=@system-service");
    assert_eq!(filter.i386("mmap2", &[]), ALLOW);
    assert_eq!(filter.i386("socketcall", &[]), ALLOW);
    assert_eq!(filter.i386("vm86", &[]), KILL);

    let filter = Filter::new(
        x86,
        "MemoryDenyWriteExecute=yes\nRestrictNamespaces=yes\nRestrictSUIDSGID=yes",
    );
    assert_eq!(filter.i386("mmap", &[]), EPERM, "its arguments are hidden");
    assert_eq!(filter.i386("mmap2", &[0, 0, 7]), EPERM);
    assert_eq!(filter.i386("mmap2", &[0, 0, 5]), ALLOW);
    assert_eq!(filter.i386("unshare", &[0x1000_0000]), EPERM);
    assert_eq!(filter.i386("open", &[0, 0o101, 0o4755]), EPERM);
    assert_eq!(filter.i386("read", &[]), ALLOW);
}

#[test]
fn namespaces_are_refused_by_kind() {
    const NEWNS: u32 = 0x0002_0000;
    const NEWUSER: u32 = 0x1000_0000;
    const NEWNET: u32 = 0x4000_0000;
    const SIGCHLD: u32 = 17;
    for personality in Personality::ALL {
        let all = Filter::new(personality, "RestrictNamespaces=yes");
        assert_eq!(all.with("unshare", &[NEWUSER]), EPERM);
        assert_eq!(all.with("unshare", &[0x400]), ALLOW, "CLONE_FILES");
        assert_eq!(all.with("clone", &[NEWNET | SIGCHLD]), EPERM);
        assert_eq!(all.with("clone", &[SIGCHLD]), ALLOW);
        assert_eq!(all.with("setns", &[3, NEWNS]), EPERM);
        assert_eq!(all.with("setns", &[3, 0]), EPERM);
        assert_eq!(all.call("clone3"), ENOSYS);

        for settings in [
            "RestrictNamespaces=mnt net",
            "RestrictNamespaces=mnt\nRestrictNamespaces=net",
            "RestrictNamespaces=~cgroup ipc pid user uts time",
            "RestrictNamespaces=mnt net user\nRestrictNamespaces=~user",
        ] {
            let some = Filter::new(personality, settings);
            assert_eq!(some.with("unshare", &[NEWNS]), ALLOW);
            assert_eq!(some.with("unshare", &[NEWNS | NEWUSER]), EPERM);
            assert_eq!(some.with("setns", &[3, NEWNET]), ALLOW);
            assert_eq!(some.with("setns", &[3, NEWUSER]), EPERM);
            assert_eq!(some.with("setns", &[3, 0]), EPERM);
        }
    }
}

#[test]
fn address_families_are_allowed_or_denied() {
    let (unix, inet, inet6, netlink, packet) = (1, 2, 10, 16, 17);
    for personality in Personality::ALL {
        let socket = |settings: &str, family: u32| {
            let settings = settings.replace("R=", "RestrictAddressFamilies=");
            Filter::new(personality, &settings).with("socket", &[family, 1, 0])
        };
        for (settings, allowed) in [
            ("R=AF_UNIX AF_INET AF_INET6", vec![unix, inet, inet6]),
            ("R=AF_UNIX\nR=AF_INET\nR=~AF_UNIX", vec![inet]),
            ("R=~AF_PACKET AF_NETLINK", vec![unix, inet, inet6]),
            ("R=none", vec![]),
            ("R=AF_UNIX\nR=none", vec![]),
        ] {
            for family in [unix, inet, inet6, netlink, packet] {
                let expected = match allowed.contains(&family) {
                    true => ALLOW,
                    false => EAFNOSUPPORT,
                };
                assert_eq!(socket(settings, family), expected, "{settings} {family}");
            }
        }
        assert_eq!(socket("R=AF_UNIX", 200), EAFNOSUPPORT);
    }
}

#[test]
fn memory_is_writable_or_executable() {
    for personality in Personality::ALL {
        let filter = Filter::new(personality, "MemoryDenyWriteExecute=yes");
        assert_eq!(filter.with("mmap", &[0, 4096, 6]), EPERM);
        assert_eq!(filter.with("mmap", &[0, 4096, 5]), ALLOW);
        assert_eq!(filter.with("mmap", &[0, 4096, 3]), ALLOW);
        assert_eq!(filter.with("mprotect", &[0, 4096, 4]), EPERM);
        assert_eq!(filter.with("mprotect", &[0, 4096, 3]), ALLOW);
        assert_eq!(filter.with("shmat", &[0, 0, 0o100_000]), EPERM);
    }
}

#[test]
fn set_id_files_cannot_be_made() {
    const O_CREAT: u32 = 0o100;
    for personality in Personality::ALL {
        let filter = Filter::new(personality, "RestrictSUIDSGID=yes");
        assert_eq!(filter.with("fchmodat", &[0, 0, 0o4755]), EPERM);
        assert_eq!(filter.with("fchmodat", &[0, 0, 0o2755]), EPERM);
        assert_eq!(filter.with("fchmodat", &[0, 0, 0o1777]), ALLOW);
        assert_eq!(filter.with("openat", &[0, 0, O_CREAT, 0o4755]), EPERM);
        assert_eq!(filter.with("openat", &[0, 0, O_CREAT, 0o755]), ALLOW);
        assert_eq!(filter.with("openat", &[0, 0, 0, 0o4755]), ALLOW);
        assert_eq!(filter.call("openat2"), ENOSYS);
    }
    let filter = Filter::new(Personality::LinuxX86_64, "RestrictSUIDSGID=yes");
    assert_eq!(filter.with("chmod", &[0, 0o4755]), EPERM);
    assert_eq!(filter.with("open", &[0, O_CREAT, 0o4755]), EPERM);
}

#[test]
fn kernel_interfaces_are_refused() {
    for personality in Personality::ALL {
        for (setting, call, arguments) in [
            ("ProtectClock=yes", "clock_settime", &[][..]),
            ("ProtectClock=yes", "adjtimex", &[]),
            ("ProtectKernelModules=yes", "finit_module", &[]),
            ("ProtectKernelLogs=yes", "syslog", &[]),
            ("ProtectHostname=yes", "sethostname", &[]),
            ("LockPersonality=yes", "personality", &[0x0004_0000]),
            ("RestrictRealtime=yes", "sched_setscheduler", &[0, 1]),
            (
                "RestrictRealtime=yes",
                "sched_setscheduler",
                &[0, 0x4000_0000],
            ),
        ] {
            let filter = Filter::new(personality, setting);
            assert_eq!(filter.with(call, arguments), EPERM, "{setting} {call}");
            assert_eq!(filter.call("read"), ALLOW);
        }
        let filter = Filter::new(personality, "LockPersonality=yes\nRestrictRealtime=yes");
        assert_eq!(filter.with("personality", &[0]), ALLOW);
        assert_eq!(filter.with("sched_setscheduler", &[0, 3]), ALLOW);
    }
    let x86 = Filter::new(Personality::LinuxX86_64, "PrivateDevices=yes");
    assert_eq!(x86.call("ioperm"), EPERM);
}

#[test]
fn the_stricter_of_a_filter_and_a_setting_holds() {
    for personality in Personality::ALL {
        let filter = Filter::new(
            personality,
            "SystemCallFilter=@system-service\nSystemCallFilter=~fchmod\nRestrictSUIDSGID=yes\n\
             RestrictNamespaces=yes\nRestrictAddressFamilies=AF_UNIX",
        );
        assert_eq!(filter.with("fchmod", &[0, 0o755]), KILL);
        assert_eq!(filter.with("fchmodat", &[0, 0, 0o755]), ALLOW);
        assert_eq!(filter.with("fchmodat", &[0, 0, 0o4755]), EPERM);
        assert_eq!(filter.with("unshare", &[0x1000_0000]), EPERM);
        assert_eq!(filter.call("pivot_root"), KILL, "not on the list");
        assert_eq!(filter.with("socket", &[2]), EAFNOSUPPORT);
    }
}
