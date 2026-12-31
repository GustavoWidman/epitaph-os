//! The limits of a unit: how its settings read, what the files of its cgroup
//! say, and what follows when its memory runs out.

use crate::common::world::World;
use crate::common::Tree;
use unit::config::resources::{Controller, ManagedOomMode, ManagedOomPreference, OomPolicy};
use unit::config::{Dep, Load, NoticeKind, Unit};
use unit::defaults::Barriers;
use unit::manager::{Active, Event};
use unit::value::{
    format_size, permyriad, scale_from_permyriad, scale_to_permyriad, share, INFINITY, MSEC, SEC,
};

fn parse(settings: &str) -> Unit {
    let text = format!("[Service]\nExecStart=/daemon\n{settings}\n");
    Tree::units(&[("a.service", &text)]).load("a.service")
}

fn file(unit: &Unit, name: &str) -> String {
    let files = unit.resources.files();
    let (_, value) = files.iter().find(|(file, _)| *file == name).expect(name);
    value.clone()
}

/// A world with `a.service` running.
fn started(settings: &str) -> World {
    let text = format!("[Unit]\nDefaultDependencies=no\n[Service]\n{settings}\n");
    let mut world = World::new(&[("a.service", &text)]);
    world.start("a.service");
    world
}

#[test]
fn a_quota_beyond_what_fits_is_none() {
    // A hundred times the first is 0 again, and of the second a little more.
    for quota in ["46116860184273879.04%", "46116860184273879.05%"] {
        let unit = parse(&format!("CPUQuota={quota}"));
        assert_eq!(unit.notices.len(), 1, "{quota}");
        assert_eq!(file(&unit, "cpu.max"), "max 100000", "{quota}");
    }
}

#[test]
fn settings_become_the_files_of_the_group() {
    for (setting, file_name, value) in [
        ("", "cpu.weight", "100"),
        ("CPUWeight=250", "cpu.weight", "250"),
        ("CPUWeight=250\nCPUWeight=", "cpu.weight", "100"),
        ("", "cpu.max", "max 100000"),
        ("CPUQuota=20%", "cpu.max", "20000 100000"),
        ("CPUQuota=250%", "cpu.max", "250000 100000"),
        ("CPUQuota=12.5%", "cpu.max", "12500 100000"),
        (
            "CPUQuota=50%\nCPUQuotaPeriodSec=10ms",
            "cpu.max",
            "5000 10000",
        ),
        ("CPUQuota=50%\nCPUQuota=", "cpu.max", "max 100000"),
        // No quota is below a millisecond, so the period grows.
        ("CPUQuota=0.5%", "cpu.max", "1000 200000"),
        ("", "cpuset.cpus", ""),
        ("AllowedCPUs=2", "cpuset.cpus", "2"),
        ("AllowedCPUs=5,0-2 3", "cpuset.cpus", "0-3 5"),
        ("AllowedCPUs=7\nAllowedCPUs=6", "cpuset.cpus", "6-7"),
        ("AllowedCPUs=7\nAllowedCPUs=", "cpuset.cpus", ""),
        ("", "cpuset.mems", ""),
        ("AllowedMemoryNodes=0", "cpuset.mems", "0"),
        ("", "memory.max", "max"),
        ("MemoryMax=64M", "memory.max", "67108864"),
        ("MemoryMax=10000", "memory.max", "8192"),
        ("MemoryMax=1", "memory.max", "0"),
        ("MemoryHigh=4095", "memory.high", "0"),
        ("MemoryMax=50%", "memory.max", "4294967296"),
        ("MemoryMax=1G\nMemoryMax=infinity", "memory.max", "max"),
        ("MemoryHigh=1G", "memory.high", "1073741824"),
        ("", "memory.min", "0"),
        ("MemoryMin=1M", "memory.min", "1048576"),
        ("MemoryMin=infinity", "memory.min", "max"),
        ("MemoryMin=1M\nMemoryMin=", "memory.min", "0"),
        ("", "memory.low", "0"),
        ("MemoryLow=25%", "memory.low", "2147483648"),
        ("MemoryLow=0", "memory.low", "0"),
        // This applies only while the system starts and stops.
        ("MemoryLow=1M\nStartupMemoryLow=2M", "memory.low", "1048576"),
        ("", "memory.swap.max", "max"),
        ("MemorySwapMax=0", "memory.swap.max", "0"),
        ("MemorySwapMax=64M", "memory.swap.max", "67108864"),
        ("MemorySwapMax=0\nMemorySwapMax=", "memory.swap.max", "max"),
        ("", "memory.oom.group", "0"),
        ("OOMPolicy=kill", "memory.oom.group", "1"),
        // 15% of what the machine can have.
        ("", "pids.max", "4915"),
        ("TasksMax=12", "pids.max", "12"),
        ("TasksMax=50%", "pids.max", "16384"),
        ("TasksMax=infinity", "pids.max", "max"),
        ("TasksMax=12\nTasksMax=", "pids.max", "4915"),
    ] {
        let unit = parse(setting);
        assert_eq!(unit.load, Load::Loaded, "{setting}");
        assert!(unit.notices.is_empty(), "{setting}: {:?}", unit.notices);
        assert_eq!(file(&unit, file_name), value, "{setting}");
    }
}

#[test]
fn what_makes_no_sense_changes_nothing() {
    for setting in [
        "CPUWeight=0",
        "CPUWeight=10001",
        "CPUQuota=0%",
        "CPUQuota=20",
        "AllowedCPUs=1-",
        "AllowedCPUs=0 2-1",
        "AllowedCPUs=8192",
        "AllowedMemoryNodes=all",
        "StartupAllowedCPUs=x",
        "MemoryMax=0",
        "MemoryMax=lots",
        "MemoryMax=%",
        "MemorySwapMax=some",
        "MemoryLow=some",
        "StartupCPUWeight=0",
        "StartupMemoryHigh=0",
        "StartupMemorySwapMax=some",
        "TasksMax=0",
        "TasksMax=5M",
        "OOMPolicy=panic",
        "DelegateSubgroup=a/b",
        "DelegateSubgroup=cgroup.procs",
        "DelegateSubgroup=cpuset.cpus",
        "DelegateSubgroup=.control",
    ] {
        let unit = parse(setting);
        let kinds: Vec<NoticeKind> = unit.notices.iter().map(|it| it.kind).collect();
        assert_eq!(kinds, [NoticeKind::Invalid], "{setting}");
        assert_eq!(unit.resources, parse("").resources, "{setting}");
    }
    assert_eq!(parse("CPUWeight=idle").not_applied(), ["CPUWeight"]);
}

#[test]
fn a_group_gets_the_controllers_its_limits_need() {
    use Controller::{Cpu, Cpuset, Io, Memory, Pids};
    for (settings, controllers) in [
        ("", vec![Memory, Pids]),
        ("CPUWeight=100", vec![Cpu, Memory, Pids]),
        ("CPUQuota=10%", vec![Cpu, Memory, Pids]),
        ("AllowedCPUs=0", vec![Cpuset, Memory, Pids]),
        ("AllowedCPUs=0\nAllowedCPUs=", vec![Memory, Pids]),
        ("AllowedMemoryNodes=0", vec![Cpuset, Memory, Pids]),
        ("StartupAllowedCPUs=0", vec![Cpuset, Memory, Pids]),
        ("StartupAllowedMemoryNodes=0", vec![Cpuset, Memory, Pids]),
        ("IOAccounting=yes", vec![Io, Memory, Pids]),
        ("IOAccounting=yes\nIOAccounting=no", vec![Memory, Pids]),
        ("MemoryAccounting=no", vec![Pids]),
        ("MemoryAccounting=no\nMemoryMax=1M", vec![Memory, Pids]),
        ("MemoryAccounting=no\nMemorySwapMax=0", vec![Memory, Pids]),
        ("MemoryAccounting=no\nMemoryLow=1M", vec![Memory, Pids]),
        // What applies only while the system starts needs them after that too.
        ("StartupCPUWeight=100", vec![Cpu, Memory, Pids]),
        (
            "MemoryAccounting=no\nStartupMemoryMax=1M",
            vec![Memory, Pids],
        ),
        (
            "MemoryAccounting=no\nStartupMemoryLow=1M",
            vec![Memory, Pids],
        ),
        ("MemoryAccounting=no\nOOMPolicy=kill", vec![Memory, Pids]),
        // The default limit of tasks needs its controller.
        ("MemoryAccounting=no\nTasksAccounting=no", vec![Pids]),
        (
            "MemoryAccounting=no\nTasksAccounting=no\nTasksMax=infinity",
            vec![],
        ),
        ("Delegate=yes", vec![Cpu, Cpuset, Io, Memory, Pids]),
        ("MemoryAccounting=no\nDelegate=cpu", vec![Cpu, Pids]),
    ] {
        assert_eq!(
            parse(settings).resources.controllers(),
            controllers,
            "{settings}"
        );
    }
}

#[test]
fn a_unit_may_divide_its_group() {
    let delegate = |settings: &str| parse(settings).resources;
    let plain = delegate("DelegateSubgroup=supervisor");
    assert_eq!(plain.delegate, None);
    assert_eq!((plain.subgroup(true), plain.subgroup(false)), (None, None));
    let divided = delegate("Delegate=yes\nDelegateSubgroup=supervisor");
    assert_eq!(divided.delegate, Some(Controller::ALL.to_vec()));
    assert_eq!(divided.subgroup(true), Some("supervisor"));
    assert_eq!(divided.subgroup(false), Some(".control"));
    assert_eq!(delegate("Delegate=yes").subgroup(true), None);
    assert_eq!(delegate("Delegate=pids\nDelegate=no").delegate, None);
    // Empty leaves the group to the unit, with no controllers.
    let empty = delegate("Delegate=yes\nDelegate=");
    assert_eq!(empty.delegate, Some(Vec::new()));
    let partly = parse("Delegate=pids misc");
    assert_eq!(partly.resources.delegate, Some(vec![Controller::Pids]));
    assert_eq!(
        partly.notices[0].text,
        "Delegate=: no such controllers: misc"
    );

    assert_eq!(delegate("").oom_policy(), OomPolicy::Stop);
    assert_eq!(delegate("Delegate=yes").oom_policy(), OomPolicy::Continue);
    let chosen = delegate("Delegate=yes\nOOMPolicy=stop");
    assert_eq!(chosen.oom_policy(), OomPolicy::Stop);
}

#[test]
fn slices_have_limits_and_mounts_do_not() {
    let tree = Tree::units(&[
        ("a-b.slice", "[Slice]\nMemoryMax=1G\nDelegate=yes\nNice=3"),
        ("mnt.mount", "[Mount]\nWhat=x\nWhere=/mnt\nTasksMax=3"),
        ("a.timer", "[Timer]\nOnBootSec=1\nTasksMax=3"),
    ]);
    let slice = tree.load("a-b.slice");
    assert_eq!(slice.resources.memory_max, 1 << 30);
    assert_eq!(slice.resources.tasks_max, None);
    assert_eq!(slice.group_path(), "/a.slice/a-b.slice");
    let unknown: Vec<&str> = slice.notices.iter().map(|it| it.key.as_str()).collect();
    assert_eq!(unknown, ["Delegate", "Nice"]);
    assert_eq!(tree.load("mnt.mount").not_applied(), ["TasksMax"]);
    assert_eq!(tree.load("a.timer").notices[0].kind, NoticeKind::Unknown);
    assert_eq!(tree.load("-.slice").group_path(), "/");
    assert_eq!(parse("").group_path(), "/system.slice/a.service");
    let own = parse("Slice=a-b.slice").group_path();
    assert_eq!(own, "/a.slice/a-b.slice/a.service");
}

#[test]
fn a_slice_has_its_limits_before_anything_is_in_it() {
    let service = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nSlice=a-b.slice";
    let mut world = World::new(&[
        ("a.service", service),
        ("a.slice", "[Slice]\nMemoryMax=1G"),
        ("a-b.slice", "[Slice]\nTasksMax=7"),
    ]);
    world.start("a.service");
    let limited: Vec<&str> = world
        .limited
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    let at = |name| limited.iter().position(|it| *it == name).expect(name);
    assert!(at("a.slice") < at("a-b.slice"), "{limited:?}");
    let (_, resources) = &world.limited[at("a-b.slice")];
    assert_eq!(resources.tasks_max, Some(7));
    world.stop("a-b.slice");
    assert_eq!(world.active("a.service"), Active::Inactive);
    let released: Vec<&str> = world.released.iter().map(String::as_str).collect();
    assert_eq!(released, ["a.service", "a-b.slice"]);
}

#[test]
fn limits_follow_the_files_of_a_unit_that_runs() {
    let mut world = started("ExecStart=/daemon\nTasksMax=5");
    let unit = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nTasksMax=";
    world.limited.clear();
    world.event(Event::DaemonReload);
    assert!(world.limited.is_empty(), "nothing changed");
    world.tree.unit("a.service", &format!("{unit}9"));
    world.event(Event::DaemonReload);
    let (name, resources) = world.limited.pop().expect("its limits changed");
    assert_eq!((name.as_str(), resources.tasks_max), ("a.service", Some(9)));
    world.stop("a.service");
    world.tree.unit("a.service", &format!("{unit}11"));
    world.event(Event::DaemonReload);
    assert!(world.limited.is_empty(), "it does not run");
}

#[test]
fn some_limits_are_others_while_the_system_starts_and_stops() {
    let limits = "CPUWeight=200\nStartupCPUWeight=300\nAllowedCPUs=0\n\
        StartupAllowedCPUs=1-3\nStartupAllowedMemoryNodes=0\n\
        MemoryLow=8M\nStartupMemoryLow=32M\nMemoryHigh=64M\nStartupMemoryHigh=48M\n\
        MemoryMax=96M\nStartupMemoryMax=infinity\nMemorySwapMax=16M\nStartupMemorySwapMax=0";
    let service = |settings: &str| format!("[Unit]\nDefaultDependencies=no\n[Service]\n{settings}");
    let mut world = World::new(&[
        (
            "a.service",
            &service(&format!("ExecStart=/daemon\n{limits}\nSlice=a.slice")),
        ),
        (
            "a.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\nStartupMemoryMax=1G",
        ),
        (
            "down.service",
            &service("ExecStart=/daemon\nStartupCPUWeight=300"),
        ),
        (
            "plain.service",
            &service("ExecStart=/daemon\nCPUWeight=200"),
        ),
        ("slow.service", &service("Type=oneshot\nExecStart=/slow")),
        ("shutdown.target", "[Unit]\nDefaultDependencies=no"),
    ]);
    let names = [
        "cpu.weight",
        "memory.low",
        "memory.high",
        "memory.max",
        "memory.swap.max",
    ];
    let values = |resources: &unit::config::resources::Resources| {
        let files = resources.files().into_iter();
        let files = files.filter(|(name, _)| names.contains(name));
        files.map(|(_, value)| value).collect::<Vec<_>>().join(" ")
    };
    let group = |world: &World, name: &str| values(&world.manager.group(world.id(name)).resources);
    let cpus = |world: &World| {
        let files = world.manager.group(world.id("a.service")).resources.files();
        let sets = files
            .into_iter()
            .filter(|(name, _)| name.starts_with("cpuset."));
        sets.map(|(_, value)| value).collect::<Vec<_>>()
    };
    let (startup, normal) = (
        "300 33554432 50331648 max 0",
        "200 8388608 67108864 100663296 16777216",
    );

    // The boot lasts as long as there are jobs.
    world.start("slow.service");
    world.start("plain.service");
    world.start("a.service");
    assert_eq!(group(&world, "a.service"), startup);
    assert_eq!(cpus(&world), ["1-3", "0"]);
    assert_eq!(group(&world, "plain.service"), "200 0 max max max");
    let (_, slice) = world.limited.iter().find(|it| it.0 == "a.slice").unwrap();
    assert_eq!(values(slice), "100 0 max 1073741824 max");

    let written = |world: &mut World| {
        let mut limited: Vec<String> = std::mem::take(&mut world.limited)
            .into_iter()
            .map(|(name, resources)| format!("{name} {}", values(&resources)))
            .collect();
        limited.sort();
        limited
    };
    let startup_files = [
        format!("a.service {startup}"),
        "a.slice 100 0 max 1073741824 max".to_string(),
    ];
    let normal_files = [
        format!("a.service {normal}"),
        "a.slice 100 0 max max max".to_string(),
    ];
    world.limited.clear();
    world.exit("slow.service", unit::value::Exit::SUCCESS);
    assert_eq!(written(&mut world), normal_files);
    assert_eq!(group(&world, "a.service"), normal);
    assert_eq!(cpus(&world), ["0", ""]);

    // Later jobs do not start the system again.
    world.start("slow.service");
    assert_eq!(group(&world, "a.service"), normal);
    assert!(world.limited.is_empty());
    assert_eq!(world.property("a.service", "StartupCPUWeight"), "300");
    assert_eq!(world.property("a.service", "StartupMemoryLow"), "33554432");
    assert_eq!(world.property("a.service", "AllowedCPUs"), "0");
    assert_eq!(
        world.property("a.service", "StartupAllowedCPUs"),
        "0e00000000000000"
    );
    assert_eq!(world.property("a.service", "StartupMemoryHigh"), "50331648");
    assert_eq!(world.property("a.service", "StartupMemoryMax"), "infinity");
    assert_eq!(world.property("a.service", "StartupMemorySwapMax"), "0");
    assert_eq!(
        world.property("plain.service", "StartupCPUWeight"),
        "[not set]"
    );

    // What runs when the system goes down gets them again, until that is
    // called off.
    world.start("shutdown.target");
    assert_eq!(group(&world, "a.service"), startup);
    assert_eq!(written(&mut world), startup_files);
    world.stop("shutdown.target");
    assert_eq!(written(&mut world), normal_files);
}

#[test]
fn a_service_ends_with_a_process_that_ran_out_of_memory() {
    let out_of_memory = |settings: &str, worker: bool| {
        let mut world = started(settings);
        match worker {
            true => {
                let unit = world.id("a.service");
                world.event(Event::Starved { unit });
                world.settle();
            }
            false => world.starve(world.main_pid("a.service")),
        }
        (world.state("a.service"), world.result("a.service"))
    };
    let failed = ("failed (failed)".to_string(), "oom-kill".to_string());
    let running = ("active (running)".to_string(), "success".to_string());
    for policy in ["", "OOMPolicy=stop", "OOMPolicy=kill"] {
        let settings = format!("ExecStart=/daemon\n{policy}");
        assert_eq!(out_of_memory(&settings, false), failed, "{policy}");
        assert_eq!(out_of_memory(&settings, true), failed, "{policy}");
    }
    // `-` forgives what a program does, not what is done to it.
    assert_eq!(out_of_memory("ExecStart=-/daemon", false), failed);
    let goes_on = "ExecStart=/daemon\nOOMPolicy=continue";
    assert_eq!(out_of_memory(goes_on, true), running);
    let (state, result) = out_of_memory(goes_on, false);
    assert_eq!((&*state, &*result), ("failed (failed)", "signal"));
}

#[test]
fn a_kill_by_oomd_ends_a_service_as_one_by_the_kernel_does() {
    for (settings, state, result) in [
        ("", "failed (failed)", "oom-kill"),
        ("OOMPolicy=kill", "failed (failed)", "oom-kill"),
        ("OOMPolicy=continue", "failed (failed)", "signal"),
        ("Type=notify", "failed (failed)", "oom-kill"),
        (
            "Restart=on-failure\nRestartSec=9",
            "activating (auto-restart)",
            "oom-kill",
        ),
    ] {
        let mut world = started(&format!("ExecStart=/daemon\n{settings}"));
        let unit = world.id("a.service");
        let main = world.main_pid("a.service");
        world.event(Event::KilledByOomd {
            unit,
            processes: Some(2),
        });
        if world.running("a.service").iter().any(|it| it.pid == main) {
            let exit = unit::value::Exit::Signal {
                signal: 9,
                core: false,
            };
            world.exit_pid(main, exit);
        }
        assert_eq!(world.state("a.service"), state, "{settings}");
        assert_eq!(world.result("a.service"), result, "{settings}");
        let said = "systemd-oomd killed 2 process(es) in this unit.";
        assert!(world.logged(said), "{settings}");
    }
}

#[test]
fn a_service_that_ran_out_of_memory_restarts_as_a_failure_does() {
    for (restart, again) in [
        ("no", false),
        ("on-success", false),
        ("on-failure", true),
        ("on-abnormal", true),
        ("on-abort", false),
        ("always", true),
    ] {
        let settings = format!("ExecStart=/daemon\nRestart={restart}\nRestartSec=1");
        let mut world = started(&settings);
        world.starve(world.main_pid("a.service"));
        world.pass(2.0);
        assert_eq!(
            world.active("a.service") == Active::Active,
            again,
            "{restart}"
        );
    }
}

#[test]
fn every_step_of_a_service_may_run_out_of_memory() {
    for (settings, command) in [
        ("ExecStartPre=/daemon\nExecStart=/daemon", "/daemon"),
        ("ExecStartPre=-/daemon\nExecStart=/daemon", "/daemon"),
        ("Type=oneshot\nExecStart=/daemon", "/daemon"),
        ("Type=notify\nExecStart=/daemon", "/daemon"),
    ] {
        let mut world = started(settings);
        let process = &world.running("a.service")[0];
        assert_eq!(process.command, command);
        world.starve(process.pid);
        assert_eq!(world.state("a.service"), "failed (failed)", "{settings}");
        assert_eq!(world.result("a.service"), "oom-kill", "{settings}");
        world.assert_idle();
    }
}

#[test]
fn percentages_and_sizes() {
    assert_eq!(share("20%"), Some(2000));
    assert_eq!(share("0.05%"), Some(5));
    assert_eq!(share("7.5%"), Some(750));
    for text in ["20", "%", ".5%", "5.%", "1.234%", "-1%", "a%"] {
        assert_eq!(share(text), None, "{text}");
    }
    for (bytes, text) in [
        (0, "0B"),
        (1023, "1023B"),
        (1024, "1.0K"),
        (1536, "1.5K"),
        (64 << 20, "64.0M"),
        ((1 << 30) - 1, "1023.9M"),
        (INFINITY, "15.9E"),
    ] {
        assert_eq!(format_size(bytes), text);
    }
}

#[test]
fn ip_filters_collect_both_families_and_inherit_slice_rules() {
    let unit = parse("IPAddressDeny=any\nIPAddressDeny=\nIPAddressDeny=link-local bad multicast\nIPAddressDeny=192.0.2.5 ::1/128\nIPAddressAllow=localhost");
    assert_eq!(unit.resources.ip.deny.len(), 6);
    assert_eq!(unit.resources.ip.deny[1], ("fe80::".parse().unwrap(), 64));
    assert_eq!(
        unit.resources.ip.deny[4],
        ("192.0.2.5".parse().unwrap(), 32)
    );
    assert_eq!(unit.resources.ip.allow.len(), 2);
    assert!(unit.not_applied().is_empty());
    let mut world = World::new(&[
        ("a.service","[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nSlice=limited.slice\nIPAddressAllow=localhost"),
        ("limited.slice","[Slice]\nIPAddressDeny=any"),
    ]);
    world.start("a.service");
    let rules = world.manager.group(world.id("a.service")).resources.ip;
    assert_eq!(rules.deny.len(), 2);
    assert_eq!(rules.allow.len(), 2);
}

#[test]
fn managed_oom_settings_parse_and_validate() {
    let default = parse("");
    assert_eq!(default.resources.managed_oom.swap, ManagedOomMode::Auto);
    assert_eq!(
        default.resources.managed_oom.memory_pressure,
        ManagedOomMode::Auto
    );
    assert_eq!(default.resources.managed_oom.memory_pressure_limit, 0);
    assert_eq!(
        default.resources.managed_oom.memory_pressure_duration,
        INFINITY
    );
    assert_eq!(
        default.resources.managed_oom.preference,
        ManagedOomPreference::None
    );

    let full = parse(
        "ManagedOOMSwap=kill\n\
         ManagedOOMMemoryPressure=kill\n\
         ManagedOOMMemoryPressureLimit=50%\n\
         ManagedOOMMemoryPressureDurationSec=20s\n\
         ManagedOOMPreference=avoid",
    );
    assert_eq!(full.load, Load::Loaded);
    assert!(full.notices.is_empty(), "{:?}", full.notices);
    assert!(full.not_applied().is_empty());
    assert_eq!(full.resources.managed_oom.swap, ManagedOomMode::Kill);
    assert_eq!(
        full.resources.managed_oom.memory_pressure,
        ManagedOomMode::Kill
    );
    assert_eq!(
        full.resources.managed_oom.memory_pressure_limit,
        u32::MAX / 2 + 1
    );
    assert_eq!(
        full.resources.managed_oom.memory_pressure_duration,
        20 * SEC
    );
    assert_eq!(
        full.resources.managed_oom.preference,
        ManagedOomPreference::Avoid
    );

    // Empty assignments reset back to defaults.
    let reset = parse(
        "ManagedOOMSwap=kill\nManagedOOMSwap=\n\
         ManagedOOMMemoryPressure=kill\nManagedOOMMemoryPressure=\n\
         ManagedOOMMemoryPressureLimit=60%\nManagedOOMMemoryPressureLimit=\n\
         ManagedOOMMemoryPressureDurationSec=5s\nManagedOOMMemoryPressureDurationSec=\n\
         ManagedOOMPreference=omit\nManagedOOMPreference=",
    );
    assert!(reset.notices.is_empty(), "{:?}", reset.notices);
    assert_eq!(reset.resources.managed_oom, default.resources.managed_oom);

    // Permyriad forms (%, ‰, ‱) and sub-second precision on duration >= 1s.
    for (setting, expected_limit) in [
        ("ManagedOOMMemoryPressureLimit=0%", 0),
        ("ManagedOOMMemoryPressureLimit=100%", u32::MAX),
        (
            "ManagedOOMMemoryPressureLimit=55.53%",
            scale_from_permyriad(5553),
        ),
        (
            "ManagedOOMMemoryPressureLimit=555.5‰",
            scale_from_permyriad(5555),
        ),
        ("ManagedOOMMemoryPressureLimit=1000.0‰", u32::MAX),
        (
            "ManagedOOMMemoryPressureLimit=555‱",
            scale_from_permyriad(555),
        ),
    ] {
        let unit = parse(setting);
        assert!(unit.notices.is_empty(), "{setting}: {:?}", unit.notices);
        assert_eq!(
            unit.resources.managed_oom.memory_pressure_limit, expected_limit,
            "{setting}"
        );
    }
    let dur = parse("ManagedOOMMemoryPressureDurationSec=1500ms");
    assert!(dur.notices.is_empty(), "{:?}", dur.notices);
    assert_eq!(
        dur.resources.managed_oom.memory_pressure_duration,
        1500 * MSEC
    );

    // Invalid values leave defaults untouched and emit Invalid notices.
    for bad in [
        "ManagedOOMSwap=yes",
        "ManagedOOMSwap=none",
        "ManagedOOMMemoryPressure=always",
        "ManagedOOMMemoryPressureLimit=50",
        "ManagedOOMMemoryPressureLimit=-1%",
        "ManagedOOMMemoryPressureLimit=100.01%",
        "ManagedOOMMemoryPressureLimit=101%",
        "ManagedOOMMemoryPressureLimit=3.212%",
        "ManagedOOMMemoryPressureLimit=3.22‰",
        "ManagedOOMMemoryPressureLimit=3.2‱",
        "ManagedOOMMemoryPressureLimit=10001‱",
        "ManagedOOMMemoryPressureLimit=%",
        "ManagedOOMMemoryPressureDurationSec=0",
        "ManagedOOMMemoryPressureDurationSec=999ms",
        "ManagedOOMMemoryPressureDurationSec=999999us",
        "ManagedOOMMemoryPressureDurationSec=infinity",
        "ManagedOOMMemoryPressureDurationSec=bogus",
        "ManagedOOMPreference=kill",
        "ManagedOOMPreference=auto",
    ] {
        let unit = parse(bad);
        let kinds: Vec<NoticeKind> = unit.notices.iter().map(|it| it.kind).collect();
        assert_eq!(kinds, [NoticeKind::Invalid], "{bad}");
        assert_eq!(
            unit.resources.managed_oom, default.resources.managed_oom,
            "{bad}"
        );
    }

    // Section support: Slice and Scope support all five; Socket supports only
    // ManagedOOMPreference; Timer rejects all as unknown.
    let tree = Tree::units(&[
        (
            "watched.slice",
            "[Slice]\nManagedOOMSwap=kill\nManagedOOMMemoryPressure=kill\n\
             ManagedOOMMemoryPressureLimit=75%\nManagedOOMMemoryPressureDurationSec=10s\n\
             ManagedOOMPreference=omit",
        ),
        (
            "sock.socket",
            "[Socket]\nListenStream=/run/sock\nManagedOOMPreference=avoid\nManagedOOMSwap=kill",
        ),
        ("t.timer", "[Timer]\nOnBootSec=1\nManagedOOMPreference=omit"),
    ]);
    let slice = tree.load("watched.slice");
    assert!(slice.notices.is_empty(), "{:?}", slice.notices);
    assert!(slice.not_applied().is_empty());
    assert_eq!(slice.resources.managed_oom.swap, ManagedOomMode::Kill);
    assert_eq!(
        slice.resources.managed_oom.preference,
        ManagedOomPreference::Omit
    );
    let mut slice_with_defaults = slice.clone();
    slice_with_defaults.add_defaults(Barriers::Systemd, &|_| false);
    assert!(slice_with_defaults
        .deps(Dep::Wants)
        .iter()
        .any(|d| d.as_str() == "systemd-oomd.service"));
    assert!(slice_with_defaults
        .deps(Dep::After)
        .iter()
        .any(|d| d.as_str() == "systemd-oomd.service"));

    let sock = tree.load("sock.socket");
    assert_eq!(
        sock.resources.managed_oom.preference,
        ManagedOomPreference::Avoid
    );
    assert_eq!(sock.resources.managed_oom.swap, ManagedOomMode::Auto);
    assert_eq!(sock.notices.len(), 1);
    assert_eq!(sock.notices[0].kind, NoticeKind::Invalid);
    assert_eq!(sock.notices[0].key, "ManagedOOMSwap");

    let timer = tree.load("t.timer");
    assert_eq!(timer.notices[0].kind, NoticeKind::Unknown);

    // Every permyriad value 0..=10000 round-trips cleanly through u32 scaling.
    for p in 0..=10_000 {
        assert_eq!(scale_to_permyriad(scale_from_permyriad(p)), p);
    }
    assert_eq!(permyriad("0%"), Some(0));
    assert_eq!(permyriad("100%"), Some(10_000));
    assert_eq!(permyriad("100.00%"), Some(10_000));
    assert_eq!(permyriad("100.01%"), None);
}

#[test]
fn managed_oom_properties_appear_in_show() {
    let mut world = World::new(&[
        ("plain.slice", "[Unit]\nDefaultDependencies=no\n[Slice]\n"),
        (
            "watched.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\n\
             ManagedOOMSwap=kill\n\
             ManagedOOMMemoryPressure=kill\n\
             ManagedOOMMemoryPressureLimit=50%\n\
             ManagedOOMMemoryPressureDurationSec=20s\n\
             ManagedOOMPreference=omit\n",
        ),
    ]);
    world.start("plain.slice");
    world.start("watched.slice");
    let prop = |world: &World, unit: &str, key: &str| {
        world
            .manager
            .properties(world.id(unit))
            .into_iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .unwrap()
    };
    assert_eq!(prop(&world, "plain.slice", "ManagedOOMSwap"), "auto");
    assert_eq!(
        prop(&world, "plain.slice", "ManagedOOMMemoryPressure"),
        "auto"
    );
    assert_eq!(
        prop(&world, "plain.slice", "ManagedOOMMemoryPressureLimit"),
        "0"
    );
    assert_eq!(
        prop(
            &world,
            "plain.slice",
            "ManagedOOMMemoryPressureDurationUSec"
        ),
        "[not set]"
    );
    assert_eq!(prop(&world, "plain.slice", "ManagedOOMPreference"), "none");

    assert_eq!(prop(&world, "watched.slice", "ManagedOOMSwap"), "kill");
    assert_eq!(
        prop(&world, "watched.slice", "ManagedOOMMemoryPressure"),
        "kill"
    );
    assert_eq!(
        prop(&world, "watched.slice", "ManagedOOMMemoryPressureLimit"),
        (u32::MAX / 2 + 1).to_string()
    );
    assert_eq!(
        prop(
            &world,
            "watched.slice",
            "ManagedOOMMemoryPressureDurationUSec"
        ),
        "20s"
    );
    assert_eq!(
        prop(&world, "watched.slice", "ManagedOOMPreference"),
        "omit"
    );
    assert_eq!(prop(&world, "watched.slice", "SettingsNotApplied"), "");
}

#[test]
fn oom_rules_parse_dedupe_reset_and_skip_invalid() {
    let parsed = parse("OOMRules=alpha \"beta\" alpha\nOOMRules=beta gamma");
    assert!(parsed.notices.is_empty(), "{:?}", parsed.notices);
    assert!(parsed.not_applied().is_empty());
    assert_eq!(
        parsed.resources.managed_oom.rules,
        ["alpha", "beta", "gamma"]
    );

    // Empty assignment resets the accumulated list.
    let reset = parse("OOMRules=alpha beta\nOOMRules=\nOOMRules=delta");
    assert!(reset.notices.is_empty(), "{:?}", reset.notices);
    assert_eq!(reset.resources.managed_oom.rules, ["delta"]);

    // Unsafe rule names are skipped with a notice while valid ones on the same
    // line still apply.
    let partly = parse("OOMRules=good-1 ../bad a/b star* good-2 . .. q?mark br[k");
    assert_eq!(partly.resources.managed_oom.rules, ["good-1", "good-2"]);
    assert_eq!(partly.notices.len(), 1);
    assert_eq!(partly.notices[0].kind, NoticeKind::Invalid);
    assert_eq!(partly.notices[0].key, "OOMRules");

    // Non-empty OOMRules pulls in systemd-oomd.service when DefaultDependencies=yes.
    let mut with_defaults = parsed.clone();
    with_defaults.add_defaults(Barriers::Systemd, &|_| false);
    assert!(with_defaults
        .deps(Dep::Wants)
        .iter()
        .any(|d| d.as_str() == "systemd-oomd.service"));
    assert!(with_defaults
        .deps(Dep::After)
        .iter()
        .any(|d| d.as_str() == "systemd-oomd.service"));

    // Only Service, Slice and Scope accept OOMRules.
    let tree = Tree::units(&[
        ("ruled.slice", "[Slice]\nOOMRules=high-mem"),
        (
            "sock.socket",
            "[Socket]\nListenStream=/run/sock\nOOMRules=high-mem",
        ),
        ("t.timer", "[Timer]\nOnBootSec=1\nOOMRules=high-mem"),
    ]);
    let slice = tree.load("ruled.slice");
    assert!(slice.notices.is_empty(), "{:?}", slice.notices);
    assert_eq!(slice.resources.managed_oom.rules, ["high-mem"]);

    let sock = tree.load("sock.socket");
    assert!(sock.resources.managed_oom.rules.is_empty());
    assert_eq!(sock.notices[0].kind, NoticeKind::Invalid);
    assert_eq!(sock.notices[0].key, "OOMRules");

    let timer = tree.load("t.timer");
    assert_eq!(timer.notices[0].kind, NoticeKind::Unknown);
}
