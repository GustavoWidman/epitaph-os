//! System call filters, run as the kernel would run them.

mod common;

use abi::Personality;
use bpf::Program;
use common::Tree;
use unit::config::Body;

const KILL: u32 = 0x8000_0000;
const ALLOW: u32 = 0x7fff_0000;
const EPERM: u32 = 0x0005_0001;

struct Filter(Personality, Program);

impl Filter {
    fn new(personality: Personality, settings: &str) -> Filter {
        let text = format!("[Service]\nExecStart=/x\n{settings}\n");
        let unit = Tree::units(&[("a.service", &text)]).load("a.service");
        let Body::Service(service) = &unit.body else {
            panic!("no service");
        };
        let program = unit::seccomp::compile(&service.exec, personality).expect("it has a filter");
        assert!(program.len() < bpf::MAX_INSTRUCTIONS);
        Filter(
            personality,
            Program::for_seccomp(&program).expect("the kernel takes it"),
        )
    }

    fn number(&self, number: u32) -> u32 {
        let machine = 0xc000_0000 | u32::from(self.0.elf_machine());
        let mut data = [0; 16];
        data[..2].copy_from_slice(&[number, machine]);
        self.1.run(&data)
    }

    /// The verdict on a call. The architectures number them differently.
    fn call(&self, name: &str) -> u32 {
        let numbers = 0..1024;
        let named = |number: &u32| {
            self.0
                .sysno(*number)
                .is_some_and(|call| format!("{call:?}") == name)
        };
        let number = numbers.into_iter().find(named);
        self.number(number.unwrap_or_else(|| panic!("no call {name}")))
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
    let mut data = [0; 16];
    data[1] = 0x4000_0003;
    assert_eq!(filter.1.run(&data), KILL, "i386");
}
