//! The systemd1 objects as clients see them through Properties.GetAll.

use std::collections::BTreeMap;

use crate::common::world::World;
use dbus::Value::{Array, Bool, Bytes, ObjectPath, Struct, I32, U16, U32, U64};
use dbus::{ByteOrder, Reader, Signature, Value, Writer};
use unit::bus::path::{
    bus_label_escape, bus_label_unescape, job_path, parse_job_path, parse_unit_path, unit_path,
};
use unit::bus::{Error, Inputs, Object};
use unit::config::{exec, resources, Dep};
use unit::manager::{Boot, Clock, Event};
use unit::name::Name;
use unit::systemctl::{DiskUse, Usage};
use unit::value::{Exit, INFINITY, SEC};
use unit::words::Environment;

#[test]
fn labels() {
    // The first seven pairs are from systemd's test-bus-marshal.c.
    for (text, label) in [
        ("foo123bar", "foo123bar"),
        ("foo.bar", "foo_2ebar"),
        ("foo_2ebar", "foo_5f2ebar"),
        ("", "_"),
        ("_", "_5f"),
        ("1", "_31"),
        (":1", "_3a1"),
        ("12a_B@é", "_312a_5fB_40_c3_a9"),
    ] {
        assert_eq!(bus_label_escape(text), label);
        assert_eq!(bus_label_unescape(label).as_deref(), Some(text));
    }
    assert_eq!(
        bus_label_unescape("a_2E_zz_f_").as_deref(),
        Some("a._zz_f_")
    );
    assert_eq!(bus_label_unescape("_ff"), None);
}

#[test]
fn paths() {
    let name = Name::new("7-ab@x_y.service");
    assert_eq!(
        unit_path(&name),
        Value::ObjectPath("/org/freedesktop/systemd1/unit/_37_2dab_40x_5fy_2eservice".into())
    );
    assert_eq!(parse_unit_path(&unit_path(&name)), Some(name));
    assert_eq!(
        job_path(42),
        Value::ObjectPath("/org/freedesktop/systemd1/job/42".into())
    );
    for id in [1, 42, u32::MAX] {
        assert_eq!(parse_job_path(&job_path(id)), Some(id));
    }
    for bad in [
        "unit/a_2eservice/b",
        "unit/foo.service",
        "unit/_ff",
        "job/4294967296",
        "job/+2",
        "job/1/2",
    ] {
        let path = Value::ObjectPath(format!("/org/freedesktop/systemd1/{bad}"));
        assert_eq!(parse_unit_path(&path), None);
        assert_eq!(parse_job_path(&path), None);
    }
}

#[test]
fn error_names() {
    assert_eq!(
        Error::TransactionIsDestructive.name(),
        "org.freedesktop.systemd1.TransactionIsDestructive"
    );
    assert_eq!(
        Error::PropertyReadOnly.name(),
        "org.freedesktop.DBus.Error.PropertyReadOnly"
    );
}

fn string(text: &str) -> Value {
    Value::String(text.into())
}

fn strings(items: &[&str]) -> Value {
    Array("s".into(), items.iter().copied().map(string).collect())
}

// The vtable signatures are independent of the Rust types of the counters.
fn signature(name: &str) -> &'static str {
    match name {
        "Version"
        | "Architecture"
        | "Virtualization"
        | "ControlGroup"
        | "DefaultStandardOutput"
        | "DefaultStandardError"
        | "DefaultOOMPolicy"
        | "SystemState"
        | "Id"
        | "Following"
        | "Description"
        | "LoadState"
        | "ActiveState"
        | "SubState"
        | "FreezerState"
        | "LogLevel"
        | "FragmentPath"
        | "SourcePath"
        | "WatchdogDevice"
        | "UnitFileState"
        | "Unit"
        | "UnitFilePreset"
        | "Type"
        | "BusName"
        | "Restart"
        | "PIDFile"
        | "KillMode"
        | "User"
        | "Group"
        | "PAMName"
        | "NotifyAccess"
        | "FileDescriptorStorePreserve"
        | "WorkingDirectory"
        | "RootDirectory"
        | "KeyringMode"
        | "PrivateTmpEx"
        | "PrivateUsersEx"
        | "PrivatePIDs"
        | "NetworkNamespacePath"
        | "IPCNamespacePath"
        | "UserNamespacePath"
        | "ProtectSystem"
        | "ProtectHome"
        | "ProtectProc"
        | "ProcSubset"
        | "ProtectControlGroupsEx"
        | "RuntimeDirectoryPreserve"
        | "StatusText"
        | "Result"
        | "CleanResult"
        | "What"
        | "Where"
        | "Options"
        | "DevicePolicy"
        | "DelegateSubgroup"
        | "Controller"
        | "Slice"
        | "OOMPolicy"
        | "MemoryPressureWatch"
        | "CPUPressureWatch"
        | "IOPressureWatch"
        | "ManagedOOMSwap"
        | "ManagedOOMMemoryPressure"
        | "ManagedOOMPreference"
        | "StandardInput"
        | "StandardInputFileDescriptorName"
        | "StandardOutput"
        | "StandardOutputFileDescriptorName"
        | "StandardError"
        | "StandardErrorFileDescriptorName"
        | "SyslogIdentifier"
        | "StartLimitAction"
        | "RestartMode" => "s",
        "SocketBindAllow" | "SocketBindDeny" => "a(iiqq)",
        "RestrictNetworkInterfaces" | "RestrictAddressFamilies" | "SystemCallFilter" => "(bas)",
        "ProtectHostnameEx" => "(ss)",
        "EnvironmentFiles" => "a(sb)",
        "BindPaths" | "BindReadOnlyPaths" => "a(ssbt)",
        "TemporaryFileSystem" | "DeviceAllow" => "a(ss)",
        "IPAddressAllow" | "IPAddressDeny" => "a(iayu)",
        _ if name.ends_with("DirectorySymlink") => "a(sst)",
        _ if name.ends_with("DirectoryMode") => "u",
        "UMask" => "u",
        "SecureBits" | "SystemCallErrorNumber" => "i",
        "CapabilityBoundingSet"
        | "AmbientCapabilities"
        | "MountFlags"
        | "RestrictNamespaces"
        | "CoredumpFilter" => "t",
        "LogExtraFields" => "aay",
        "PassEnvironment"
        | "UnsetEnvironment"
        | "ExecSearchPath"
        | "SupplementaryGroups"
        | "SystemCallArchitectures"
        | "RuntimeDirectory"
        | "StateDirectory"
        | "CacheDirectory"
        | "LogsDirectory"
        | "ConfigurationDirectory"
        | "ReadWritePaths"
        | "ReadOnlyPaths"
        | "InaccessiblePaths"
        | "ExecPaths"
        | "NoExecPaths"
        | "Environment"
        | "Names"
        | "Documentation"
        | "DropInPaths"
        | "DelegateControllers"
        | "CanClean"
        | "OOMRules" => "as",
        "CanStart"
        | "CanStop"
        | "RefuseManualStart"
        | "RefuseManualStop"
        | "SurviveFinalKillSignal"
        | "CanReload"
        | "CanFreeze"
        | "NeedDaemonReload"
        | "OnClockChange"
        | "OnTimezoneChange"
        | "FixedRandomDelay"
        | "Persistent"
        | "WakeSystem"
        | "RemainAfterElapse"
        | "DeferReactivation"
        | "CanIsolate"
        | "Transient"
        | "StopWhenUnneeded"
        | "DefaultDependencies"
        | "ConditionResult"
        | "SendSIGHUP"
        | "RemainAfterExit"
        | "GuessMainPID"
        | "Accept"
        | "MemoryAccounting"
        | "TasksAccounting"
        | "RootDirectoryStartOnly"
        | "DynamicUser"
        | "NoNewPrivileges"
        | "MountAPIVFS"
        | "BindLogSockets"
        | "PrivateMounts"
        | "PrivateTmp"
        | "PrivateUsers"
        | "PrivateDevices"
        | "PrivateIPC"
        | "PrivateNetwork"
        | "ProtectClock"
        | "ProtectControlGroups"
        | "ProtectHostname"
        | "ProtectKernelLogs"
        | "ProtectKernelModules"
        | "ProtectKernelTunables"
        | "RestrictRealtime"
        | "RestrictSUIDSGID"
        | "LockPersonality"
        | "MemoryDenyWriteExecute"
        | "RemoveIPC"
        | "Delegate"
        | "SyslogLevelPrefix"
        | "AssertResult"
        | "IOAccounting"
        | "IPAccounting"
        | "DefaultIOAccounting"
        | "DefaultIPAccounting"
        | "DefaultMemoryAccounting"
        | "DefaultTasksAccounting" => "b",
        "NFailedUnits"
        | "NNames"
        | "DefaultStartLimitBurst"
        | "NJobs"
        | "MainPID"
        | "ControlPID"
        | "ExecMainPID"
        | "UID"
        | "GID"
        | "NRestarts"
        | "NFileDescriptorStore"
        | "NAccepted"
        | "NConnections"
        | "NRefused"
        | "StartLimitBurst"
        | "RestartSteps"
        | "ManagedOOMMemoryPressureLimit" => "u",
        "KillSignal" | "ExecMainCode" | "ExecMainStatus" | "Priority" => "i",
        "RestartKillSignal"
        | "SyslogPriority"
        | "SyslogLevel"
        | "SyslogFacility"
        | "Nice"
        | "DefaultOOMScoreAdjust" => "i",
        "RestartPreventExitStatus" | "RestartForceExitStatus" => "(aiai)",
        "StandardInputData" => "ay",
        "CPUWeight"
        | "StartupCPUWeight"
        | "MemoryMin"
        | "MemoryLow"
        | "StartupMemoryLow"
        | "MemoryHigh"
        | "MemoryMax"
        | "MemorySwapMax"
        | "StartupMemoryHigh"
        | "StartupMemoryMax"
        | "StartupMemorySwapMax"
        | "TasksMax"
        | "DefaultTasksMax"
        | "MemoryCurrent"
        | "MemoryPeak"
        | "TasksCurrent"
        | "CPUUsageNSec"
        | "RestartUSecNext"
        | "MemorySwapCurrent"
        | "MemorySwapPeak"
        | "MemoryZSwapCurrent"
        | "MemoryAvailable"
        | "OOMKills"
        | "ManagedOOMKills"
        | "IOReadBytes"
        | "IOReadOperations"
        | "IOWriteBytes"
        | "IOWriteOperations"
        | "IPIngressBytes"
        | "IPIngressPackets"
        | "IPEgressBytes"
        | "IPEgressPackets"
        | "LastTriggerUSecMonotonic"
        | "NextElapseUSecRealtime"
        | "NextElapseUSecMonotonic" => "t",
        "InvocationID" => "ay",
        _ if name.ends_with("CPUs") || name.ends_with("MemoryNodes") => "ay",
        "Job" => "(uo)",
        "Conditions" | "Asserts" => "a(sbbsi)",
        "SoftRebootsCount" => "u",
        "LoadError" => "(ss)",
        _ if name.starts_with("Limit") || name.starts_with("DefaultLimit") => "t",
        _ if name.starts_with("Exec") && !name.contains("Timestamp") => {
            match name.ends_with("Ex") {
                true => "a(sasasttttuii)",
                false => "a(sasbttttuii)",
            }
        }
        "Listen" => "a(ss)",
        "TimersMonotonic" => "a(stt)",
        "TimersCalendar" => "a(sst)",
        _ if name.ends_with("USec")
            || name.ends_with("Timestamp")
            || name.ends_with("TimestampMonotonic") =>
        {
            "t"
        }
        _ if Dep::ALL.iter().any(|dep| dep.as_str() == name) => "as",
        _ => panic!("unexpected property {name}"),
    }
}

type Table = BTreeMap<&'static str, Value>;

fn get_all(world: &World, object: Object, interface: &str, inputs: &Inputs<'_>) -> Table {
    let properties = world.manager.get_all(object, interface, inputs).unwrap();
    let mut table = Table::new();
    for p in properties {
        let expected = Signature::new(signature(p.name)).unwrap();
        assert_eq!(p.signature(), expected, "{}", p.name);
        let values = std::slice::from_ref(&p.value);
        let bytes = Writer::new(ByteOrder::Little).write(values).unwrap();
        let decoded = Reader::new(ByteOrder::Little, &bytes)
            .read(&expected)
            .unwrap();
        assert_eq!(decoded, values, "{}", p.name);
        assert!(
            table.insert(p.name, p.value).is_none(),
            "duplicate {}",
            p.name
        );
    }
    table
}

fn unit(world: &World, name: &str, interface: &str) -> Table {
    get_all(
        world,
        Object::Unit(world.id(name)),
        &format!("org.freedesktop.systemd1.{interface}"),
        &Inputs::default(),
    )
}

#[test]
fn a_service_reports_its_job_then_its_invocation_and_usage() {
    let mut world = World::new(&[("web.service",
        "[Unit]\nDescription=Web server\nDefaultDependencies=no\nRefuseManualStop=yes\n\
         [Service]\nType=notify\nExecStart=/daemon\nRestartSec=250ms\nMemoryMax=2M\nBusName=org.example.Web")]);
    world.start("web.service");
    let id = world.id("web.service");
    let job = world
        .manager
        .jobs()
        .into_iter()
        .find(|j| j.unit.as_str() == "web.service")
        .unwrap();
    let starting = unit(&world, "web.service", "Unit");
    assert_eq!(starting["Job"], Struct(vec![U32(job.id), job_path(job.id)]));
    assert_eq!(starting["ActiveState"], string("activating"));
    world.pass(0.25);
    world.notify("web.service", "READY=1\nSTATUS=listening");
    let common = unit(&world, "web.service", "Unit");
    assert_eq!(common["Id"], string("web.service"));
    assert_eq!(common["Names"], strings(&["web.service"]));
    assert_eq!(common["Description"], string("Web server"));
    assert_eq!(common["LoadState"], string("loaded"));
    assert_eq!(common["ActiveState"], string("active"));
    assert_eq!(common["SubState"], string("running"));
    assert_eq!(common["ActiveEnterTimestamp"], U64(world.clock.realtime));
    assert_eq!(
        common["ActiveEnterTimestampMonotonic"],
        U64(world.clock.monotonic)
    );
    assert_eq!(common["Job"], Struct(vec![U32(0), ObjectPath("/".into())]));
    assert_eq!(common["Requires"], strings(&["system.slice"]));
    assert_eq!(common["Wants"], strings(&[]));
    assert_eq!(common["RefuseManualStop"], Bool(true));
    assert_eq!(common["CanStop"], Bool(false));
    assert_eq!(common["ConditionResult"], Bool(true));
    let invocation = u128::from_str_radix(world.manager.invocation(id), 16).unwrap();
    assert_eq!(
        common["InvocationID"],
        Bytes(invocation.to_be_bytes().to_vec())
    );
    assert!(!common.contains_key("Type"));
    assert!(!common.contains_key("ControlGroup"));
    let usage = Usage {
        cpu: Some(2345),
        cpus: vec![0, 1, 9],
        nodes: vec![0],
        tasks: Some(3),
        memory: Some(4096),
        memory_peak: Some(8192),
        disks: Some(DiskUse {
            read_bytes: 12288,
            reads: 2,
            written_bytes: 4096,
            writes: 1,
        }),
        ..Usage::default()
    };
    let inputs = Inputs {
        usage: Some(&usage),
        stored: Some(4),
        owner: [Some(998), None],
        ..Inputs::default()
    };
    let service = get_all(
        &world,
        Object::Unit(id),
        "org.freedesktop.systemd1.Service",
        &inputs,
    );
    assert_eq!(service["Type"], string("notify"));
    assert_eq!(service["BusName"], string("org.example.Web"));
    assert_eq!(service["MainPID"], U32(100));
    assert_eq!(service["ExecMainPID"], U32(100));
    assert_eq!(service["ControlPID"], U32(0));
    assert_eq!(service["ExecMainCode"], I32(0));
    assert_eq!(service["StatusText"], string("listening"));
    assert_eq!(service["RestartUSec"], U64(250_000));
    assert_eq!(service["ControlGroup"], string("/system.slice/web.service"));
    assert_eq!(service["TasksMax"], U64(4915));
    assert_eq!(service["MemoryMax"], U64(2 << 20));
    assert_eq!(service["CPUUsageNSec"], U64(2_345_000));
    assert_eq!(
        service["EffectiveCPUs"],
        Bytes(vec![0b11, 0b10, 0, 0, 0, 0, 0, 0])
    );
    assert_eq!(
        service["EffectiveMemoryNodes"],
        Bytes(vec![1, 0, 0, 0, 0, 0, 0, 0])
    );
    assert_eq!(service["AllowedCPUs"], Bytes(vec![]));
    assert_eq!(service["TasksCurrent"], U64(3));
    assert_eq!(service["MemoryCurrent"], U64(4096));
    assert_eq!(service["MemoryPeak"], U64(8192));
    assert_eq!(service["IOReadBytes"], U64(12288));
    assert_eq!(service["IOReadOperations"], U64(2));
    assert_eq!(service["IOWriteBytes"], U64(4096));
    assert_eq!(service["IOWriteOperations"], U64(1));
    assert_eq!(service["NFileDescriptorStore"], U32(4));
    assert_eq!(service["UID"], U32(998));
    assert_eq!(service["GID"], U32(u32::MAX));
    assert!(!service.contains_key("Id"));
    let all = get_all(&world, Object::Unit(id), "", &inputs);
    assert_eq!(all, common.into_iter().chain(service).collect());
    assert_eq!(
        world
            .manager
            .get_all(Object::Unit(id), "org.freedesktop.systemd1.Socket", &inputs),
        Err(Error::UnknownInterface)
    );
}

#[test]
fn failed_service_and_manager() {
    let mut world = World::new(&[(
        "bad.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/exit 42",
    )]);
    let startup = world.clock;
    world.pass(1.);
    world.start("bad.service");
    let service = unit(&world, "bad.service", "Service");
    assert_eq!(service["Result"], string("exit-code"));
    assert_eq!(service["ExecMainCode"], I32(1));
    assert_eq!(service["ExecMainStatus"], I32(42));
    assert_eq!(service["ExecMainPID"], U32(100));
    assert_eq!(service["MainPID"], U32(0));
    assert!(!service.contains_key("MemoryCurrent"));
    assert_eq!(
        unit(&world, "bad.service", "Unit")["ActiveState"],
        string("failed")
    );
    let env = Environment::from([("LANG".into(), "C".into())]);
    let inputs = Inputs {
        environment: Some(&env),
        ..Inputs::default()
    };
    let manager = get_all(
        &world,
        Object::Manager,
        "org.freedesktop.systemd1.Manager",
        &inputs,
    );
    assert_eq!(manager["Version"], string("262"));
    assert_eq!(manager["ControlGroup"], string(""));
    assert_eq!(manager["Architecture"], string("x86-64"));
    assert_eq!(manager["SystemState"], string("degraded"));
    assert_eq!(manager["Environment"], strings(&["LANG=C"]));
    assert_eq!(manager["NFailedUnits"], U32(1));
    assert_eq!(manager["NJobs"], U32(0));
    assert_eq!(manager["NNames"], U32(world.manager.list().len() as u32));
    assert_eq!(manager["UserspaceTimestamp"], U64(startup.realtime));
    assert_eq!(
        manager["UserspaceTimestampMonotonic"],
        U64(startup.monotonic)
    );
    assert_eq!(get_all(&world, Object::Manager, "", &inputs), manager);
}

#[test]
fn socket_addresses_and_connections() {
    let mut world = World::new(&[
        ("a.socket", "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/a\nAccept=yes\nMaxConnectionsPerSource=1"),
        ("a@.service", "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon"),
    ]);
    world.start("a.socket");
    world.connect("a.socket");
    world.connect("a.socket");
    let socket = unit(&world, "a.socket", "Socket");
    assert_eq!(
        socket["Listen"],
        Array(
            "(ss)".into(),
            vec![Struct(vec![string("Stream"), string("/run/a")])]
        )
    );
    assert_eq!(socket["Accept"], Bool(true));
    assert_eq!(socket["NAccepted"], U32(1));
    assert_eq!(socket["NConnections"], U32(1));
    assert_eq!(socket["NRefused"], U32(1));
    assert_eq!(socket["Slice"], string("system.slice"));
    assert!(!socket.contains_key("OOMPolicy"));
    assert_eq!(world.property("a.socket", "Listen"), "/run/a (Stream)");

    let instance = world.processes[0].unit;
    world.exit_pid(world.processes[0].pid, Exit::SUCCESS);
    assert_eq!(
        world
            .manager
            .get_all(Object::Unit(instance), "", &Inputs::default()),
        Err(Error::UnknownObject)
    );
}

/// The program, its arguments, the prefixes, the four times, the PID and the
/// end of each command.
fn commands(value: &Value) -> Vec<&[Value]> {
    fn fields(item: &Value) -> &[Value] {
        match item {
            Struct(fields) => fields,
            _ => panic!("{item:?} is no command"),
        }
    }
    match value {
        Array(_, items) => items.iter().map(fields).collect(),
        _ => panic!("{value:?} is no list"),
    }
}

#[test]
fn a_unit_tells_how_each_of_its_commands_went() {
    let text = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStartPre=-+/exit 3\n\
        ExecStartPre=/true\nExecStart=:/daemon -x $HOME\nExecStop=/true a";
    let socket = "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/s\nExecStartPre=/exit 0";
    let mut world = World::new(&[("a.service", text), ("b.socket", socket)]);
    let times = |started: Clock, exited: Clock| {
        [started, exited]
            .map(|clock| [U64(clock.realtime), U64(clock.monotonic)])
            .concat()
    };
    let none = Clock::default();
    world.manager.look_up(&Name::new("a.service"));
    let before = unit(&world, "a.service", "Service");
    let not_run = [times(none, none), vec![U32(0), I32(0), I32(0)]].concat();
    assert_eq!(commands(&before["ExecStart"])[0][3..], not_run);

    world.pass(1.);
    let start = world.clock;
    world.start("a.service");
    world.start("b.socket");
    let main = world.main_pid("a.service") as u32;
    let service = unit(&world, "a.service", "Service");
    let pre = commands(&service["ExecStartPre"]);
    assert_eq!(pre.len(), 2);
    let program = |path: &str, arguments: &[&str]| vec![string(path), strings(arguments)];
    let head = [program("/exit", &["/exit", "3"]), vec![Bool(true)]].concat();
    assert_eq!(pre[0][..3], head);
    assert_eq!(pre[0][8..], [I32(1), I32(3)]);
    assert_eq!(pre[1][8..], [I32(1), I32(0)]);
    let pre = commands(&service["ExecStartPreEx"]);
    assert_eq!(pre[0][2], strings(&["ignore-failure", "privileged"]));
    let running = [
        program("/daemon", &["/daemon", "-x", "$HOME"]),
        vec![Bool(false)],
        times(start, none),
        vec![U32(main), I32(0), I32(0)],
    ];
    assert_eq!(commands(&service["ExecStart"]), [running.concat()]);
    let start_ex = commands(&service["ExecStartEx"]);
    assert_eq!(start_ex[0][2], strings(&["no-env-expand"]));
    assert_eq!(commands(&service["ExecStop"])[0][3..], not_run);
    assert_eq!(
        service["ExecCondition"],
        Array("(sasbttttuii)".into(), Vec::new())
    );
    let sockets = unit(&world, "b.socket", "Socket");
    assert_eq!(commands(&sockets["ExecStartPre"])[0][8..], [I32(1), I32(0)]);

    // The numbers stay with a command that a reload leaves as it is.
    world
        .tree
        .unit("a.service", &text.replace("/true a", "/true b"));
    world.event(Event::DaemonReload);
    let service = unit(&world, "a.service", "Service");
    assert_eq!(commands(&service["ExecStart"])[0][7], U32(main));
    world.pass(1.);
    let end = world.clock;
    world.exit(
        "a.service",
        Exit::Signal {
            signal: 9,
            core: false,
        },
    );
    let service = unit(&world, "a.service", "Service");
    let killed = [times(start, end), vec![U32(main), I32(2), I32(9)]].concat();
    assert_eq!(commands(&service["ExecStart"])[0][3..], killed);
    assert_eq!(service["ExecMainExitTimestamp"], U64(end.realtime));

    // Those of another command do not pass for its own.
    world.tree.unit("a.service", &text.replace("-x", "-y"));
    world.event(Event::DaemonReload);
    let service = unit(&world, "a.service", "Service");
    assert_eq!(commands(&service["ExecStart"])[0][3..], not_run);
    assert_eq!(commands(&service["ExecStartPre"])[0][8..], [I32(1), I32(3)]);
}

#[test]
fn the_manager_knows_when_the_boot_ended() {
    let mut world = World::new(&[(
        "a.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/a",
    )]);
    let at = |seconds: u64| Clock {
        monotonic: seconds * 1_000_000,
        realtime: (1000 + seconds) * 1_000_000,
    };
    world.manager.set_boot(Boot {
        initrd: at(1),
        userspace: at(3),
        generators: [at(4), at(5)],
        ..Boot::default()
    });
    let times = |world: &World, name: &str| {
        let manager = get_all(world, Object::Manager, "", &Inputs::default());
        let monotonic = manager[format!("{name}TimestampMonotonic").as_str()].clone();
        (
            manager[format!("{name}Timestamp").as_str()].clone(),
            monotonic,
        )
    };
    let known = |clock: Clock| (U64(clock.realtime), U64(clock.monotonic));
    // Events before the first job do not end the boot.
    world.pass(1.);
    assert_eq!(times(&world, "Finish"), known(Clock::default()));
    world.start("a.service");
    world.pass(2.);
    assert_eq!(times(&world, "Finish"), known(Clock::default()));
    let state = |world: &World| world.manager.system_state();
    assert_eq!(state(&world), "starting");
    assert!(world.startup.is_empty());
    world.exit("a.service", Exit::SUCCESS);
    let finish = world.clock;
    assert_eq!(state(&world), "running");
    // `systemctl is-system-running --wait` waits for the signal if the system
    // still starts, so a later job, which brings none, must not look like it.
    world.start("a.service");
    world.pass(1.);
    assert_eq!(state(&world), "running");
    world.exit("a.service", Exit::SUCCESS);
    let [signal] = &world.startup[..] else {
        panic!("{:?}", world.startup);
    };
    let member = signal.header.field(dbus::field::MEMBER);
    assert_eq!(member, Some(&string("StartupFinished")));
    let userspace = finish.monotonic - at(3).monotonic;
    let spans = [0, 0, SEC, 2 * SEC, userspace, finish.monotonic];
    assert_eq!(signal.body, spans.map(U64));
    for (name, clock) in [
        (
            "Kernel",
            Clock {
                monotonic: 0,
                ..at(0)
            },
        ),
        ("InitRD", at(1)),
        ("Userspace", at(3)),
        ("SecurityStart", at(3)),
        ("SecurityFinish", at(3)),
        ("GeneratorsStart", at(4)),
        ("GeneratorsFinish", at(5)),
        ("Finish", finish),
        ("Loader", Clock::default()),
        ("UnitsLoadStart", Clock::default()),
    ] {
        assert_eq!(times(&world, name), known(clock), "{name}");
    }
}

#[test]
fn a_unit_has_a_file_state_as_long_as_it_has_a_file() {
    let text = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon";
    let mut world = World::new(&[("a.service", text), ("masked.service", "")]);
    world.start("a.service");
    let state = |world: &World, name: &str| unit(world, name, "Unit")["UnitFileState"].clone();
    let preset = |world: &World| unit(world, "a.service", "Unit")["UnitFilePreset"].clone();
    let reload = |world: &mut World| world.event(unit::manager::Event::DaemonReload);
    assert_eq!(state(&world, "a.service"), string("static"));
    assert_eq!(preset(&world), string("enabled"));
    // Both are kept until a reload.
    let install = format!("{text}\n[Install]\nWantedBy=x.target");
    world.tree.unit("a.service", &install);
    let presets = "/etc/systemd/system-preset/00-a.preset";
    world.tree.file(presets, "disable a.service");
    world.event(unit::manager::Event::UnitFilesChanged);
    assert_eq!(state(&world, "a.service"), string("static"));
    assert_eq!(preset(&world), string("enabled"));
    reload(&mut world);
    assert_eq!(state(&world, "a.service"), string("disabled"));
    assert_eq!(preset(&world), string("disabled"));
    world.tree.remove("/etc/systemd/system/a.service");
    assert_eq!(state(&world, "a.service"), string("disabled"));
    reload(&mut world);
    assert_eq!(state(&world, "a.service"), string("bad"));
    assert_eq!(state(&world, "system.slice"), string(""));
}

#[test]
fn a_unit_needs_a_reload_when_its_files_change() {
    let text = |delay| {
        format!("[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nRestartSec={delay}")
    };
    let mut world = World::new(&[("a.service", &text(1)), ("masked.service", "")]);
    world.start("a.service");
    let needed = |world: &World, name: &str| unit(world, name, "Unit")["NeedDaemonReload"].clone();
    assert_eq!(needed(&world, "a.service"), Bool(false));
    let drop_in = "/run/systemd/system/a.service.d/more.conf";
    type Step<'a> = (&'a str, &'a dyn Fn(&World));
    let steps: [Step; 5] = [
        ("written", &|world| world.tree.unit("a.service", &text(2))),
        ("a new drop-in", &|world| {
            world.tree.file(drop_in, "[Service]\nRestartSec=3")
        }),
        ("a drop-in written", &|world| {
            world.tree.file(drop_in, "[Service]\nRestartSec=4")
        }),
        ("no drop-in", &|world| world.tree.remove(drop_in)),
        ("no file", &|world| {
            world.tree.remove("/etc/systemd/system/a.service")
        }),
    ];
    for (step, change) in steps {
        change(&world);
        assert_eq!(needed(&world, "a.service"), Bool(true), "{step}");
        world.event(unit::manager::Event::DaemonReload);
        assert_eq!(needed(&world, "a.service"), Bool(false), "{step}");
    }

    world.manager.look_up(&Name::new("masked.service"));
    assert_eq!(needed(&world, "masked.service"), Bool(false));
    world.tree.unit("masked.service", &text(1));
    assert_eq!(needed(&world, "masked.service"), Bool(true));
}

#[test]
fn every_unit_needs_a_reload_once_a_call_changed_unit_files() {
    let text = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon";
    let mut world = World::new(&[("a.service", text)]);
    world.start("a.service");
    let needed = |world: &World, name: &str| unit(world, name, "Unit")["NeedDaemonReload"].clone();
    for (event, needs) in [
        (unit::manager::Event::UnitFilesChanged, true),
        (unit::manager::Event::DaemonReload, false),
    ] {
        world.event(event);
        for name in ["a.service", "system.slice"] {
            assert_eq!(needed(&world, name), Bool(needs), "{name}");
        }
    }
}

#[test]
fn a_mount_that_only_the_table_knows_of_needs_no_reload() {
    let mut world = World::new(&[]);
    let mounted = unit::mount_table::Mounted {
        number: (0, 1),
        place: "/run/made".into(),
        what: "none".into(),
        kind: "tmpfs".into(),
        options: "rw".into(),
    };
    world.event(unit::manager::Event::Mounts(unit::mount_table::Changes {
        came: vec![mounted],
        ..Default::default()
    }));
    let mount = unit(&world, "run-made.mount", "Unit");
    assert_eq!(mount["NeedDaemonReload"], Bool(false));
}

#[test]
fn a_socket_the_manager_provides_has_an_empty_list_of_addresses() {
    let mut world = World::new(&[]);
    let loader = world.tree.loader().providing(&["own.socket"]);
    world.manager = unit::manager::Manager::new(loader, world.clock, 7);
    world.start("own.socket");
    let socket = unit(&world, "own.socket", "Socket");
    assert_eq!(socket["Listen"], Array("(ss)".into(), Vec::new()));
}

/// The kernel may be built with another filter than what `default` stands for.
#[test]
fn a_service_without_a_filter_of_core_dumps_has_that_of_the_manager() {
    let service = |settings: &str| {
        format!("[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/a\n{settings}")
    };
    let mut world = World::new(&[
        ("own.service", &service("")),
        ("default.service", &service("CoredumpFilter=default")),
    ]);
    for (name, filter) in [("own.service", 0x23), ("default.service", 0x33)] {
        world.start(name);
        let service = unit(&world, name, "Service");
        assert_eq!(service["CoredumpFilter"], U64(filter), "{name}");
    }
}

#[test]
fn a_socket_the_manager_provides_has_counted_no_connection() {
    let mut world = World::new(&[]);
    let loader = world.tree.loader().providing(&["own.socket"]);
    world.manager = unit::manager::Manager::new(loader, world.clock, 7);
    world.start("own.socket");
    let socket = unit(&world, "own.socket", "Socket");
    assert_eq!(socket["Accept"], Value::Bool(false));
    for name in ["NAccepted", "NConnections", "NRefused"] {
        assert_eq!(socket[name], U32(0), "{name}");
    }
}

#[test]
fn timer_clocks_are_distinct() {
    let mut world = World::new(&[
        (
            "a.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=3s\nOnCalendar=*-*-* 08:01:00",
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true",
        ),
    ]);
    world.start("a.timer");
    let timer = unit(&world, "a.timer", "Timer");
    assert_eq!(timer["LastTriggerUSec"], U64(0));
    assert_eq!(
        timer["NextElapseUSecRealtime"],
        U64(world.clock.realtime + 60 * SEC)
    );
    assert_eq!(
        timer["NextElapseUSecMonotonic"],
        U64(world.clock.monotonic + 3 * SEC)
    );
    assert_eq!(
        world.property("a.timer", "NextElapseUSecRealtime"),
        "Fri 2027-01-15 08:01:00 UTC"
    );
    assert_eq!(world.property("a.timer", "LastTriggerUSec"), "");
    world.pass(3.);
    assert_eq!(
        world.property("a.timer", "LastTriggerUSec"),
        "Fri 2027-01-15 08:00:03 UTC"
    );
    let timer = unit(&world, "a.timer", "Timer");
    assert_eq!(timer["LastTriggerUSec"], U64(world.clock.realtime));
    assert_eq!(
        timer["LastTriggerUSecMonotonic"],
        U64(world.clock.monotonic)
    );
    assert!(!timer.contains_key("ControlGroup"));
}

#[test]
fn a_timer_lists_its_settings_with_the_next_time_of_each() {
    let service = "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true";
    let mut world = World::new(&[
        (
            "a.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=3s\nOnUnitActiveSec=1h\n\
             OnCalendar=08:01\nOnCalendar=2001-01-01\nUnit=b.service\nAccuracySec=1us\n\
             RandomizedDelaySec=0\nPersistent=no\nWakeSystem=yes",
        ),
        ("b.service", service),
    ]);
    world.manager.look_up(&Name::new("a.timer"));
    let entry = |base: &str, span, next| Struct(vec![string(base), U64(span), U64(next)]);
    let timer = unit(&world, "a.timer", "Timer");
    assert_eq!(
        timer["TimersMonotonic"],
        Array(
            "(stt)".into(),
            vec![
                entry("OnUnitActiveUSec", 3600 * SEC, 0),
                entry("OnActiveUSec", 3 * SEC, 0),
            ]
        ),
        "a timer that is down waits for nothing"
    );
    world.start("a.timer");
    let started = world.clock;
    let timer = unit(&world, "a.timer", "Timer");
    assert_eq!(timer["Unit"], string("b.service"));
    assert_eq!(timer["AccuracyUSec"], U64(1));
    assert_eq!(timer["RemainAfterElapse"], Bool(true));
    assert_eq!(timer["WakeSystem"], Bool(false), "it has no effect");
    assert_eq!(timer["Result"], string("success"));
    let calendar = |text: &str, next| Struct(vec![string("OnCalendar"), string(text), U64(next)]);
    assert_eq!(
        timer["TimersCalendar"],
        Array(
            "(sst)".into(),
            vec![
                calendar("2001-01-01 00:00:00", 0),
                calendar("*-*-* 08:01:00", started.realtime + 60 * SEC),
            ]
        )
    );
    let first = started.monotonic + 3 * SEC;
    assert_eq!(
        timer["TimersMonotonic"],
        Array(
            "(stt)".into(),
            vec![
                entry("OnUnitActiveUSec", 3600 * SEC, 0),
                entry("OnActiveUSec", 3 * SEC, first),
            ]
        )
    );
    assert_eq!(timer["NextElapseUSecMonotonic"], U64(first));

    world.pass(3.);
    let timer = unit(&world, "a.timer", "Timer");
    let Array(_, timers) = &timer["TimersMonotonic"] else {
        panic!()
    };
    assert_eq!(
        timers[0],
        entry("OnUnitActiveUSec", 3600 * SEC, first + 3600 * SEC)
    );
    assert_eq!(timer["NextElapseUSecMonotonic"], U64(first + 3600 * SEC));
}

#[test]
fn mount_and_slice() {
    let mut world = World::new(&[
        ("srv.mount", "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs\nOptions=nosuid"),
        ("app-web.slice", "[Unit]\nDefaultDependencies=no\n[Slice]\nCPUWeight=250\nMemoryHigh=4M\nMemoryLow=2M\nStartupMemoryLow=3M"),
        ("tight.slice", "[Unit]\nDefaultDependencies=no\n[Slice]\nMemoryMax=1\nMemoryLow=5000"),
    ]);
    world.start("srv.mount");
    world.start("app-web.slice");
    let mount = unit(&world, "srv.mount", "Mount");
    assert_eq!(mount["Where"], string("/srv"));
    assert_eq!(mount["What"], string("tmpfs"));
    assert_eq!(mount["Type"], string("tmpfs"));
    assert_eq!(mount["Options"], string("nosuid"));
    assert_eq!(mount["Result"], string("success"));
    assert_eq!(mount["ControlPID"], U32(0));
    assert_eq!(mount["ControlGroup"], string("/system.slice/srv.mount"));
    let slice = unit(&world, "app-web.slice", "Slice");
    assert_eq!(slice["ControlGroup"], string("/app.slice/app-web.slice"));
    assert_eq!(slice["Slice"], string("app.slice"));
    assert_eq!(slice["MemoryHigh"], U64(4 << 20));
    assert_eq!(slice["MemoryMax"], U64(INFINITY));
    assert_eq!(slice["MemoryMin"], U64(0));
    assert_eq!(slice["MemoryLow"], U64(2 << 20));
    assert_eq!(slice["StartupMemoryLow"], U64(3 << 20));
    // What the kernel makes pages of is told as it was set.
    world.start("tight.slice");
    let tight = unit(&world, "tight.slice", "Slice");
    assert_eq!(tight["MemoryMax"], U64(1));
    assert_eq!(tight["MemoryLow"], U64(5000));
    assert_eq!(slice["MemorySwapMax"], U64(INFINITY));
    assert_eq!(slice["CPUWeight"], U64(250));
    assert_eq!(slice["TasksMax"], U64(INFINITY));
}

#[test]
fn names_include_aliases_and_absent_units_have_a_load_error() {
    let mut world = World::new(&[(
        "a.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
    )]);
    world
        .tree
        .link("/etc/systemd/system/alias.service", "a.service");
    world.start("alias.service");
    let common = unit(&world, "alias.service", "Unit");
    assert_eq!(common["Names"], strings(&["a.service", "alias.service"]));
    assert_eq!(common["Id"], string("a.service"));
    let manager = get_all(&world, Object::Manager, "", &Inputs::default());
    assert_eq!(
        manager["NNames"],
        U32(world.manager.list().len() as u32 + 1)
    );
    assert!(!manager.contains_key("Environment"));

    world.manager.look_up(&Name::new("absent.service"));
    let absent = unit(&world, "absent.service", "Unit");
    assert_eq!(absent["InvocationID"], Bytes(vec![]));
    assert_eq!(
        absent["LoadError"],
        Struct(vec![
            string("org.freedesktop.systemd1.NoSuchUnit"),
            string("Unit absent.service not found."),
        ])
    );
}

#[test]
fn a_timer_deadline_can_fall_outside_the_realtime_clock() {
    let mut world = World::new(&[
        (
            "late.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnBootSec=18446744073709551614us",
        ),
        (
            "late.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
        ),
    ]);
    world.start("late.timer");
    assert_eq!(world.property("late.timer", "NextElapseUSecRealtime"), "");
    assert_eq!(
        unit(&world, "late.timer", "Timer")["NextElapseUSecMonotonic"],
        U64(u64::MAX - 1)
    );
}

#[test]
fn a_slice_with_an_empty_parent_prefix_has_no_parent_name() {
    let mut world = World::new(&[]);
    world.manager.look_up(&Name::new("-app.slice"));
    assert_eq!(unit(&world, "-app.slice", "Slice")["Slice"], string(""));
}

#[test]
fn property_changes_include_status_without_a_state_transition_and_file_reloads() {
    use unit::manager::{Action, Event, Notification};

    let name = "worker.service";
    let mut world = World::new(&[(
        name,
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nNotifyAccess=main",
    )]);
    world.start(name);
    let unit = world.id(name);
    let pid = world.main_pid(name);
    let changed = |actions: &[Action]| {
        actions
            .iter()
            .filter(|action| matches!(action, Action::UnitChanged(id) if *id == unit))
            .count()
    };
    for status in ["STATUS=working", "STATUS=ready"] {
        let event = Event::Notified {
            unit,
            pid,
            message: Notification::parse(status),
        };
        let actions = world.manager.handle(world.clock, event);
        assert_eq!(changed(&actions), 1);
    }
    assert_eq!(changed(&world.manager.handle(world.clock, Event::Tick)), 0);

    world.tree.unit(
        name,
        "[Unit]\nDefaultDependencies=no\nAfter=other.target\n[Service]\nExecStart=/daemon",
    );
    let actions = world.manager.handle(world.clock, Event::DaemonReload);
    assert!(matches!(actions.first(), Some(Action::Reloading(true))));
    assert_eq!(changed(&actions), 1);
    assert!(matches!(actions.last(), Some(Action::Reloading(false))));
}

mod calls {
    mod transient;
    use super::*;
    use dbus::{field, Kind, Limits, Message};
    use unit::bus::{self, Caller, Dispatch};
    use unit::manager::{Action, Event};

    const ROOT: &str = bus::path::MANAGER;
    const MANAGER: &str = "org.freedesktop.systemd1.Manager";
    const UNIT: &str = "org.freedesktop.systemd1.Unit";
    const SERVICE: &str = "org.freedesktop.systemd1.Service";
    const WORKER: &str = "/org/freedesktop/systemd1/unit/worker_2eservice";
    const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

    fn wire(message: Message) -> Message {
        let limits = Limits {
            max_fds: 64,
            ..Limits::default()
        };
        Message::parse(&message.encode(limits).unwrap(), limits).unwrap()
    }

    fn manager(member: &str, args: Vec<Value>) -> Message {
        Message::method_call(77, ROOT, member)
            .interface(MANAGER)
            .body(args)
    }

    fn exchange(world: &mut World, call: Message) -> Vec<Message> {
        exchange_measured(world, call, &|_| (Usage::default(), 0))
    }

    fn exchange_measured(
        world: &mut World,
        call: Message,
        measure: &dyn Fn(&Name) -> (Usage, usize),
    ) -> Vec<Message> {
        let call = wire(call);
        let serial = call.header.serial;
        let caller = Caller {
            client: 31,
            pid: 100,
            stream: &|_, _| None,
            resolve: &|id| {
                let pid = match id {
                    bus::ProcessId::Pid(pid) => pid,
                    bus::ProcessId::PidFd(index) => *world
                        .pidfds
                        .get(index as usize)
                        .ok_or((Error::InvalidArgs, "No pidfd".into()))?,
                };
                if pid != 1 && !world.processes.iter().any(|p| p.pid == pid) {
                    return Err((Error::UnixProcessIdUnknown, "Missing process".into()));
                }
                Ok(unit::manager::Process { pid, pidfd: None })
            },
            uid: Some(0),
            owner: &|_| [None; 2],
            owns: &|_, _| unreachable!(),
            unit_of: &|m, pid| m.owner(pid).map(|id| m.name_of(id).clone()),
            environment: &Environment::new(),
            measure,
        };
        let mut messages = Vec::new();
        match world.manager.dispatch(&call, &caller) {
            Dispatch::Reply(message) => messages.push(message),
            Dispatch::Event(event) => {
                let empty = matches!(event, Event::ResetFailed(_) | Event::DaemonReload);
                world.observe(event, |m, action| match action {
                    Action::JobReply { client: 31, result } => {
                        messages.push(bus::reply(serial, result.clone().map(Some)))
                    }
                    Action::Reply { client: 31, result } => {
                        messages.push(bus::reply(serial, result.clone().map(|()| None)))
                    }
                    _ => messages.extend(m.bus_signals(action)),
                });
                if empty {
                    messages.push(bus::reply(serial, Ok(None)))
                }
            }
            Dispatch::Files(_) => unreachable!(),
        }
        messages.into_iter().map(wire).collect()
    }

    fn answer(world: &mut World, call: Message) -> Message {
        let serial = call.header.serial;
        let messages = exchange(world, call);
        let mut replies = messages
            .into_iter()
            .filter(|m| m.header.kind != Kind::Signal);
        let reply = replies.next().unwrap();
        assert_eq!(reply.header.field(field::REPLY_SERIAL), Some(&U32(serial)));
        assert!(replies.next().is_none());
        reply
    }

    fn error(world: &mut World, call: Message, expected: Error) {
        let reply = answer(world, call);
        assert_eq!(reply.header.kind, Kind::Error);
        assert_eq!(
            reply.header.field(field::ERROR_NAME),
            Some(&string(expected.name()))
        );
    }

    #[test]
    fn the_log_level_is_read_and_set_where_systemctl_looks() {
        let mut world = World::new(&[]);
        let control = "org.freedesktop.LogControl1";
        let call = |member: &str, body: Vec<Value>| {
            Message::method_call(5, "/org/freedesktop/LogControl1", member)
                .interface("org.freedesktop.DBus.Properties")
                .body(body)
        };
        let level = |world: &mut World| {
            let get = call("Get", vec![string(control), string("LogLevel")]);
            answer(world, get).body
        };
        let set = |to: &str| {
            let value = Value::Variant(Box::new(string(to)));
            call("Set", vec![string(control), string("LogLevel"), value])
        };
        let shown = |to: &str| vec![Value::Variant(Box::new(string(to)))];
        assert_eq!(level(&mut world), shown("info"));
        assert!(world.manager.logs(6) && !world.manager.logs(7));
        assert_eq!(answer(&mut world, set("warning")).body, []);
        assert_eq!(level(&mut world), shown("warning"));
        assert!(world.manager.logs(4) && !world.manager.logs(5));
        answer(&mut world, set("7"));
        assert_eq!(level(&mut world), shown("debug"));
        error(&mut world, set("loud"), Error::InvalidArgs);
        assert_eq!(level(&mut world), shown("debug"));
    }

    #[test]
    fn the_log_level_starts_as_it_is_configured() {
        let mut world = World::new(&[]);
        let text = "[Manager]\nLogLevel=warning\n";
        let conf = &unit::system_conf::SystemConf::parse([("system.conf", text)]);
        world.manager.configure_log(conf, "quiet");
        assert!(world.manager.logs(4) && !world.manager.logs(5));
        // The command line has the last word, unless it makes no sense.
        world
            .manager
            .configure_log(conf, "systemd.log_level=3 quiet");
        assert!(world.manager.logs(3) && !world.manager.logs(4));
        world.manager.configure_log(conf, "systemd.log_level=loud");
        assert!(world.manager.logs(4) && !world.manager.logs(5));
    }

    fn dict(value: &Value) -> BTreeMap<&str, &Value> {
        let Array(signature, entries) = value else {
            panic!("{value:?}")
        };
        assert_eq!(signature, "{sv}");
        entries
            .iter()
            .map(|entry| {
                let Value::DictEntry(pair) = entry else {
                    panic!()
                };
                let (Value::String(key), Value::Variant(value)) = pair.as_ref() else {
                    panic!()
                };
                (key.as_str(), value.as_ref())
            })
            .collect()
    }

    fn worker() -> World {
        World::new(&[(
            "worker.service",
            "[Unit]\nDefaultDependencies=no\nDescription=Worker\n[Service]\nExecStart=/daemon",
        )])
    }

    #[test]
    fn environment_changes_are_atomic_and_overlay_service_defaults() {
        let mut world = worker();
        let defaults = Environment::from([("LANG".into(), "C".into())]);
        let get = Message::method_call(8, ROOT, "Get")
            .interface(PROPERTIES)
            .body(vec![string(MANAGER), string("Environment")]);
        let set = manager(
            "SetEnvironment",
            vec![strings(&["LANG=en", "X=a=b", "LISTEN_PID=1"])],
        );
        assert_eq!(answer(&mut world, set).header.kind, Kind::MethodReturn);
        assert_eq!(
            answer(&mut world, get.clone()).body,
            [Value::Variant(Box::new(strings(&["LANG=en", "X=a=b"])))]
        );
        for bad in [&["X=one", "X=two"][..], &["invalid-name=v"], &["Y"]] {
            error(
                &mut world,
                manager(
                    "UnsetAndSetEnvironment",
                    vec![strings(&["LANG"]), strings(bad)],
                ),
                Error::InvalidArgs,
            );
        }
        error(
            &mut world,
            manager("UnsetEnvironment", vec![strings(&["X", "X"])]),
            Error::InvalidArgs,
        );
        assert_eq!(world.manager.service_environment(&defaults)["LANG"], "en");
        let unset = manager("UnsetEnvironment", vec![strings(&["LANG", "X=a"])]);
        assert_eq!(answer(&mut world, unset).header.kind, Kind::MethodReturn);
        assert_eq!(world.manager.service_environment(&defaults)["LANG"], "C");
        assert_eq!(world.manager.service_environment(&defaults)["X"], "a=b");
        let both = manager(
            "UnsetAndSetEnvironment",
            vec![strings(&["X=a=b", "Y"]), strings(&["Y="])],
        );
        assert_eq!(answer(&mut world, both).header.kind, Kind::MethodReturn);
        answer(&mut world, manager("Reload", vec![]));
        assert_eq!(
            answer(&mut world, get).body,
            [Value::Variant(Box::new(strings(&["Y="])))]
        );
    }

    #[test]
    fn job_reply_precedes_completion_and_changes_carry_values() {
        let mut world = worker();
        let name = string("worker.service");
        let messages = exchange(
            &mut world,
            manager("StartUnit", vec![name.clone(), string("replace")]),
        );
        let reply = messages
            .iter()
            .position(|m| m.header.kind == Kind::MethodReturn)
            .unwrap();
        let job = &messages[reply].body[0];
        let id = parse_job_path(job).unwrap();
        assert!(messages[..reply]
            .iter()
            .any(|m| m.header.field(field::MEMBER) == Some(&string("JobNew"))
                && m.body == [U32(id), job.clone(), name.clone()]));
        assert!(messages[reply + 1..]
            .iter()
            .any(
                |m| m.header.field(field::MEMBER) == Some(&string("JobRemoved"))
                    && m.body == [U32(id), job.clone(), name.clone(), string("done")]
            ));
        let changes: Vec<_> = messages
            .iter()
            .filter(|m| {
                m.header.field(field::PATH) == Some(&ObjectPath(WORKER.into()))
                    && m.header.field(field::MEMBER) == Some(&string("PropertiesChanged"))
            })
            .collect();
        assert!(!changes.is_empty());
        for pair in changes.chunks(2) {
            assert_eq!(pair[0].body[0], string(SERVICE));
            assert_eq!(pair[1].body[0], string(UNIT));
            let changed = dict(&pair[1].body[1]);
            for key in [
                "ActiveState",
                "SubState",
                "LoadState",
                "ConditionResult",
                "Job",
                "InvocationID",
            ] {
                assert!(changed.contains_key(key), "{key}");
            }
        }
        let last = dict(&changes.last().unwrap().body[1]);
        assert_eq!(last["ActiveState"], &string("active"));
        assert_eq!(last["ConditionResult"], &Bool(true));
    }

    #[test]
    fn get_matches_get_all_and_measures_only_live_counters() {
        let mut world = World::new(&[
            (
                "a.service",
                "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
            ),
            (
                "a.socket",
                "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/a\nAccept=yes",
            ),
            (
                "a.timer",
                "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=3s",
            ),
        ]);
        let measurements = std::cell::Cell::new(0);
        let measure = |_: &Name| {
            measurements.set(measurements.get() + 1);
            (
                Usage {
                    cpu: Some(42),
                    cpus: vec![0],
                    nodes: vec![0],
                    memory: Some(10),
                    memory_peak: Some(11),
                    tasks: Some(1),
                    ..Usage::default()
                },
                2,
            )
        };
        for (path, interface) in [
            (ROOT, MANAGER),
            ("/org/freedesktop/systemd1/unit/a_2eservice", SERVICE),
            (
                "/org/freedesktop/systemd1/unit/a_2esocket",
                "org.freedesktop.systemd1.Socket",
            ),
            (
                "/org/freedesktop/systemd1/unit/a_2etimer",
                "org.freedesktop.systemd1.Timer",
            ),
            ("/org/freedesktop/systemd1/unit/a_2eservice", ""),
        ] {
            let all = Message::method_call(4, path, "GetAll")
                .interface(PROPERTIES)
                .body(vec![string(interface)]);
            let replies = exchange_measured(&mut world, all, &measure);
            let values = dict(&replies[0].body[0]);
            for (key, value) in values {
                let get = Message::method_call(5, path, "Get")
                    .interface(PROPERTIES)
                    .body(vec![string(interface), string(key)]);
                measurements.set(0);
                let reply = exchange_measured(&mut world, get, &measure);
                let expected = Message::method_return(5, 5)
                    .body(vec![Value::Variant(Box::new(value.clone()))]);
                assert_eq!(reply, [wire(expected)], "{interface}.{key}");
                let live = matches!(
                    key,
                    "CPUUsageNSec"
                        | "EffectiveCPUs"
                        | "EffectiveMemoryNodes"
                        | "MemoryCurrent"
                        | "MemoryPeak"
                        | "TasksCurrent"
                        | "MemorySwapCurrent"
                        | "MemorySwapPeak"
                        | "IOReadBytes"
                        | "IOReadOperations"
                        | "IOWriteBytes"
                        | "IOWriteOperations"
                        | "MemoryAvailable"
                        | "OOMKills"
                        | "ManagedOOMKills"
                        | "NFileDescriptorStore"
                );
                assert_eq!(measurements.get(), u32::from(live), "{interface}.{key}");
            }
        }
    }

    #[test]
    fn queries_and_read_only_properties() {
        let mut world = worker();
        world.start("worker.service");
        let path = ObjectPath(WORKER.into());
        for pid in [0, world.main_pid("worker.service") as u32] {
            let reply = answer(&mut world, manager("GetUnitByPID", vec![U32(pid)]));
            assert_eq!(reply.body, std::slice::from_ref(&path));
        }
        let get = Message::method_call(3, "/org/freedesktop/systemd1/unit/self", "Get")
            .interface(PROPERTIES)
            .body(vec![string(UNIT), string("ActiveState")]);
        assert_eq!(
            answer(&mut world, get).body,
            [Value::Variant(Box::new(string("active")))]
        );
        let all = Message::method_call(4, WORKER, "GetAll")
            .interface(PROPERTIES)
            .body(vec![string("")]);
        let reply = answer(&mut world, all);
        let values = dict(&reply.body[0]);
        assert_eq!(values["Id"], &string("worker.service"));
        assert_eq!(
            values["MainPID"],
            &U32(world.main_pid("worker.service") as u32)
        );
        let set = Message::method_call(5, WORKER, "Set")
            .interface(PROPERTIES)
            .body(vec![
                string(UNIT),
                string("ActiveState"),
                Value::Variant(Box::new(string("failed"))),
            ]);
        error(&mut world, set, Error::PropertyReadOnly);
        for call in [
            manager("ListUnits", vec![]),
            manager("ListUnitsFiltered", vec![strings(&["running"])]),
            manager(
                "ListUnitsByPatterns",
                vec![strings(&["active"]), strings(&["w*.service"])],
            ),
            manager("ListUnitsByNames", vec![strings(&["worker.service"])]),
        ] {
            let reply = answer(&mut world, call);
            let [Array(sig, rows)] = reply.body.as_slice() else {
                panic!("{reply:?}")
            };
            assert_eq!(sig, "(ssssssouso)");
            assert!(rows.contains(&Struct(vec![
                string("worker.service"),
                string("Worker"),
                string("loaded"),
                string("active"),
                string("running"),
                string(""),
                path.clone(),
                U32(0),
                string(""),
                ObjectPath("/".into())
            ])));
        }
    }

    #[test]
    fn list_units_escapes_each_label_after_the_path_prefix() {
        let mut world = World::new(&[(
            "7-ab@x_y.service",
            "[Unit]\nDefaultDependencies=no\nDescription=Example\n[Service]\nExecStart=/daemon",
        )]);
        world.start("7-ab@x_y.service");
        let reply = answer(&mut world, manager("ListUnits", vec![]));
        let [Array(_, rows)] = reply.body.as_slice() else {
            panic!("{reply:?}")
        };
        assert!(rows.iter().any(|row| matches!(row, Struct(fields)
            if fields[0] == string("7-ab@x_y.service")
                && fields[6] == ObjectPath("/org/freedesktop/systemd1/unit/_37_2dab_40x_5fy_2eservice".into())
        )));
    }

    #[test]
    fn refusals_and_unsupported_modes() {
        let mut world = World::new(&[("masked.service", "")]);
        error(
            &mut world,
            manager("GetUnit", vec![string("absent.service")]),
            Error::NoSuchUnit,
        );
        error(
            &mut world,
            manager(
                "StartUnit",
                vec![string("masked.service"), string("replace")],
            ),
            Error::UnitMasked,
        );
        for mode in [
            "flush",
            "triggering",
            "ignore-requirements",
            "restart-dependencies",
            "typo",
        ] {
            error(
                &mut world,
                manager("StartUnit", vec![string("worker.service"), string(mode)]),
                Error::InvalidArgs,
            );
        }
        error(
            &mut world,
            manager("ListUnitsFiltered", vec![Array("u".into(), vec![])]),
            Error::InvalidArgs,
        );
        error(&mut world, manager("Missing", vec![]), Error::UnknownMethod);
        error(
            &mut world,
            Message::method_call(5, ROOT, "Start").interface(UNIT),
            Error::UnknownInterface,
        );
        error(
            &mut world,
            Message::method_call(6, "/unknown", "Ping"),
            Error::UnknownObject,
        );
    }

    #[test]
    fn jobs_are_cancelled_one_by_one_or_all_at_once() {
        let unit = "[Unit]\nDefaultDependencies=no\n[Service]\nType=notify\nExecStart=/daemon";
        let mut world = World::new(&[("one.service", unit), ("two.service", unit)]);
        let start = |name: &str| manager("StartUnit", vec![string(name), string("replace")]);
        let job = |world: &mut World, name: &str| {
            let reply = answer(world, start(name));
            let [ObjectPath(path)] = reply.body.as_slice() else {
                panic!("{reply:?}")
            };
            parse_job_path(&ObjectPath(path.clone())).unwrap()
        };
        let one = job(&mut world, "one.service");
        job(&mut world, "two.service");
        let jobs = |world: &mut World| {
            let reply = answer(world, manager("ListJobs", vec![]));
            let [Array(_, jobs)] = reply.body.as_slice() else {
                panic!("{reply:?}")
            };
            jobs.len()
        };
        assert_eq!(jobs(&mut world), 2);
        let cancel = manager("CancelJob", vec![U32(one)]);
        assert_eq!(
            answer(&mut world, cancel.clone()).header.kind,
            Kind::MethodReturn
        );
        assert_eq!(jobs(&mut world), 1);
        error(&mut world, cancel, Error::NoSuchJob);
        let all = manager("ClearJobs", vec![]);
        assert_eq!(answer(&mut world, all).header.kind, Kind::MethodReturn);
        assert_eq!(jobs(&mut world), 0);
    }

    #[test]
    fn a_job_names_those_that_wait_for_it_and_those_it_waits_for() {
        let unit = |ordering: &str| {
            format!(
                "[Unit]\nDefaultDependencies=no\n{ordering}\n\
                 [Service]\nType=notify\nExecStart=/daemon"
            )
        };
        let (a, b, c) = (
            unit(""),
            unit("After=a.service\nRequires=a.service"),
            unit("After=b.service\nRequires=b.service"),
        );
        let mut world = World::new(&[("a.service", &a), ("b.service", &b), ("c.service", &c)]);
        let start = manager("StartUnit", vec![string("c.service"), string("replace")]);
        answer(&mut world, start);
        let id = |world: &World, name: &str| {
            let jobs = world.manager.jobs();
            let job = jobs.iter().find(|job| job.unit.as_str() == name);
            job.expect("a job").id
        };
        let ids = ["a.service", "b.service", "c.service"].map(|name| id(&world, name));
        let numbers = |reply: Message| -> Vec<u32> {
            let [Array(signature, jobs)] = reply.body.as_slice() else {
                panic!("{reply:?}")
            };
            assert_eq!(signature, "(usssoo)");
            let number = |job: &Value| match job {
                Struct(fields) => match fields[0] {
                    U32(number) => number,
                    _ => panic!("{job:?}"),
                },
                _ => panic!("{job:?}"),
            };
            jobs.iter().map(number).collect()
        };
        let beside = |world: &mut World, method: &str, job: u32| {
            numbers(answer(world, manager(method, vec![U32(job)])))
        };
        // Only those next to it in the order.
        let [a, b, c] = ids;
        assert_eq!(beside(&mut world, "GetJobAfter", a), [b]);
        assert_eq!(beside(&mut world, "GetJobAfter", b), [c]);
        assert_eq!(beside(&mut world, "GetJobAfter", c), Vec::<u32>::new());
        assert_eq!(beside(&mut world, "GetJobBefore", a), Vec::<u32>::new());
        assert_eq!(beside(&mut world, "GetJobBefore", b), [a]);
        assert_eq!(beside(&mut world, "GetJobBefore", c), [b]);
        let path = format!("/org/freedesktop/systemd1/job/{b}");
        for (method, expected) in [("GetAfter", c), ("GetBefore", a)] {
            let call =
                Message::method_call(12, &path, method).interface("org.freedesktop.systemd1.Job");
            assert_eq!(numbers(answer(&mut world, call)), [expected], "{method}");
        }
        let gone = manager("GetJobAfter", vec![U32(c + 1000)]);
        error(&mut world, gone, Error::NoSuchJob);
    }

    #[test]
    fn unit_methods_and_live_job() {
        let mut world = World::new(&[(
            "worker.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=notify\nExecStart=/daemon",
        )]);
        let start = Message::method_call(9, WORKER, "Start")
            .interface(UNIT)
            .body(vec![string("fail")]);
        let reply = answer(&mut world, start);
        let [job @ ObjectPath(path)] = reply.body.as_slice() else {
            panic!("{reply:?}")
        };
        let id = parse_job_path(job).unwrap();
        assert_eq!(
            answer(&mut world, manager("GetJob", vec![U32(id)])).body,
            std::slice::from_ref(job)
        );
        let reply = answer(&mut world, manager("ListJobs", vec![]));
        let [Array(sig, jobs)] = reply.body.as_slice() else {
            panic!()
        };
        assert_eq!(sig, "(usssoo)");
        assert!(jobs.contains(&Struct(vec![
            U32(id),
            string("worker.service"),
            string("start"),
            string("running"),
            job.clone(),
            ObjectPath(WORKER.into())
        ])));
        let all = Message::method_call(10, path, "GetAll")
            .interface(PROPERTIES)
            .body(vec![string("")]);
        let reply = answer(&mut world, all);
        let props = dict(&reply.body[0]);
        assert_eq!(props["State"], &string("running"));
        assert_eq!(props["JobType"], &string("start"));
        assert_eq!(props["Id"], &U32(id));
        assert_eq!(
            props["Unit"],
            &Struct(vec![string("worker.service"), ObjectPath(WORKER.into())])
        );
        let cancel =
            Message::method_call(11, path, "Cancel").interface("org.freedesktop.systemd1.Job");
        assert_eq!(answer(&mut world, cancel).header.kind, Kind::MethodReturn);
        error(
            &mut world,
            manager("GetJob", vec![U32(id)]),
            Error::NoSuchJob,
        );
    }

    #[test]
    fn load_then_reload_and_answer_after_the_last_signal() {
        let mut world = worker();
        let args = vec![string("worker.service")];
        error(
            &mut world,
            manager("GetUnit", args.clone()),
            Error::NoSuchUnit,
        );
        for method in ["LoadUnit", "GetUnit"] {
            let reply = answer(&mut world, manager(method, args.clone()));
            assert_eq!(reply.body, [ObjectPath(WORKER.into())]);
        }
        world.event(Event::Tick);
        for method in ["Reload", "Reexecute"] {
            let messages = exchange(&mut world, manager(method, vec![]));
            let changes: Vec<_> = messages
                .iter()
                .filter(|m| m.header.field(field::MEMBER) == Some(&string("Reloading")))
                .map(|m| &m.body[..])
                .collect();
            assert_eq!(changes, [[Bool(true)], [Bool(false)]]);
            assert_eq!(messages.last().unwrap().header.kind, Kind::MethodReturn);
        }
    }

    #[test]
    fn match_rules_and_subscriptions_are_optional_on_direct_connections() {
        let mut world = worker();
        for method in ["Subscribe", "Unsubscribe"] {
            let reply = answer(&mut world, manager(method, vec![]));
            assert_eq!(reply.header.kind, Kind::MethodReturn);
            assert!(reply.body.is_empty());
        }
        for method in ["AddMatch", "RemoveMatch"] {
            let call = Message::method_call(7, "/org/freedesktop/DBus", method)
                .interface("org.freedesktop.DBus")
                .body(vec![string("type='signal'")]);
            assert_eq!(answer(&mut world, call).header.kind, Kind::MethodReturn);
        }
    }

    #[test]
    fn introspection_describes_methods_and_typed_properties() {
        let mut world = worker();
        for (path, method, property, signature) in [
            (ROOT, "StartUnit", "Version", "s"),
            (WORKER, "Start", "Job", "(uo)"),
        ] {
            let call = Message::method_call(5, path, "Introspect")
                .interface("org.freedesktop.DBus.Introspectable");
            let reply = answer(&mut world, call);
            let [Value::String(xml)] = reply.body.as_slice() else {
                panic!()
            };
            let doc = roxmltree::Document::parse(xml).unwrap();
            assert_eq!(doc.root_element().tag_name().name(), "node");
            for name in [method, "Introspect", "GetAll", "Ping"] {
                assert!(doc.descendants().any(
                    |node| node.has_tag_name("method") && node.attribute("name") == Some(name)
                ));
            }
            assert!(doc.descendants().any(|node| node.has_tag_name("property")
                && node.attribute("name") == Some(property)
                && node.attribute("type") == Some(signature)));
        }
    }

    #[test]
    fn introspection_lists_what_get_all_returns() {
        let none = "[Unit]\nDefaultDependencies=no\n";
        let mut world = World::new(&[
            ("a.service", &format!("{none}[Service]\nExecStart=/daemon")),
            ("a.socket", &format!("{none}[Socket]\nListenStream=/run/a")),
            ("a.timer", &format!("{none}[Timer]\nOnActiveSec=3s")),
            ("a.slice", none),
            ("srv.mount", &format!("{none}[Mount]\nWhat=/dev/vdb")),
            ("dev-vdc.swap", &format!("{none}[Swap]\nWhat=/dev/vdc")),
        ]);
        let unit =
            |name: &str| format!("/org/freedesktop/systemd1/unit/{}", bus_label_escape(name));
        let mut paths = vec![ROOT.to_string()];
        for name in [
            "a.service",
            "a.socket",
            "a.timer",
            "a.slice",
            "srv.mount",
            "dev-vdc.swap",
        ] {
            world.start(name);
            paths.push(unit(name));
        }
        for path in &paths {
            let call = Message::method_call(5, path, "Introspect")
                .interface("org.freedesktop.DBus.Introspectable");
            let reply = answer(&mut world, call);
            let [Value::String(xml)] = reply.body.as_slice() else {
                panic!()
            };
            let doc = roxmltree::Document::parse(xml).unwrap();
            for interface in doc.descendants().filter(|n| n.has_tag_name("interface")) {
                let described: BTreeMap<_, _> = interface
                    .children()
                    .filter(|node| node.has_tag_name("property"))
                    .map(|node| {
                        (
                            node.attribute("name").unwrap(),
                            node.attribute("type").unwrap(),
                        )
                    })
                    .collect();
                if described.is_empty() {
                    continue;
                }
                let name = interface.attribute("name").unwrap();
                let all = Message::method_call(6, path, "GetAll")
                    .interface(PROPERTIES)
                    .body(vec![string(name)]);
                let reply = answer(&mut world, all);
                let returned: BTreeMap<_, _> = dict(&reply.body[0])
                    .into_keys()
                    .map(|name| (name, signature(name)))
                    .collect();
                assert_eq!(described, returned, "{path} {name}");
            }
        }
    }

    use unit::load::Files;

    fn settings(items: Vec<(&str, Value)>) -> Value {
        Array(
            "(sv)".into(),
            items
                .into_iter()
                .map(|(key, value)| Struct(vec![string(key), Value::Variant(Box::new(value))]))
                .collect(),
        )
    }

    fn start_transient(name: &str, items: Vec<(&str, Value)>, aux: Vec<Value>) -> Message {
        manager(
            "StartTransientUnit",
            vec![
                string(name),
                string("replace"),
                settings(items),
                Array("(sa(sv))".into(), aux),
            ],
        )
    }

    fn pids(ids: &[u32]) -> Value {
        Array("u".into(), ids.iter().copied().map(U32).collect())
    }

    fn scope(mut properties: Vec<(&str, Value)>) -> World {
        let mut world = worker();
        world.start("worker.service");
        properties.push(("PIDs", pids(&[0])));
        let reply = answer(
            &mut world,
            start_transient("test.scope", properties, vec![]),
        );
        assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
        assert_eq!(world.state("test.scope"), "active (running)");
        world
    }

    fn runtime() -> World {
        let service = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/runtime";
        let mut world = World::new(&[
            ("first.service", service),
            ("next.service", service),
            ("exec.service", service),
        ]);
        world.start("first.service");
        world.start("next.service");
        world.start("exec.service");
        world
    }

    fn container_properties(slice: &str, pid: u32) -> Vec<(&'static str, Value)> {
        vec![
            ("Slice", string(slice)),
            ("DefaultDependencies", Bool(false)),
            ("PIDs", pids(&[pid])),
            ("Delegate", Bool(true)),
            ("CPUAccounting", Bool(true)),
            ("MemoryAccounting", Bool(true)),
            ("IOAccounting", Bool(true)),
            ("TasksAccounting", Bool(true)),
        ]
    }

    fn allow_device(device: &str) -> (&'static str, Value) {
        let entry = Struct(vec![string(device), string("rwm")]);
        ("DeviceAllow", Array("(ss)".into(), vec![entry]))
    }

    #[test]
    fn crun_retries_without_the_property_named_by_the_manager() {
        let mut world = runtime();
        let name = "libpod-123.scope";
        let start = |extra: bool| {
            let mut items = container_properties("machine.slice", 100);
            items.push(("DevicePolicy", string("strict")));
            items.push(allow_device("/dev/char/1:3"));
            items.push(allow_device("char-136"));
            if extra {
                items.push(("Unsupported", Bool(true)));
            }
            let mut call = start_transient(name, items, vec![]);
            call.body[1] = string("fail");
            call
        };
        let reply = answer(&mut world, start(true));
        assert_eq!(
            reply.header.field(field::ERROR_NAME),
            Some(&string("org.freedesktop.DBus.Error.PropertyReadOnly"))
        );
        assert_eq!(
            reply.body,
            [string(
                "Cannot set property Unsupported, or unknown property."
            )]
        );
        assert!(world.adopted.is_empty());
        let messages = exchange(&mut world, start(false));
        let job = &messages
            .iter()
            .find(|m| m.header.kind == Kind::MethodReturn)
            .unwrap()
            .body[0];
        assert!(messages.iter().any(|m| m.header.field(field::MEMBER)
            == Some(&string("JobRemoved"))
            && m.body
                == [
                    U32(parse_job_path(job).unwrap()),
                    job.clone(),
                    string(name),
                    string("done")
                ]));
        let resources = &world.manager.config(world.id(name)).resources;
        assert_eq!(resources.devices.allow.len(), 2);
        let attach = manager(
            "AttachProcessesToUnit",
            vec![string(name), string("/container"), pids(&[101])],
        );
        assert_eq!(answer(&mut world, attach).header.kind, Kind::MethodReturn);
        assert_eq!(
            world.adopted,
            [(100, None), (101, Some("container".into()))]
        );
    }

    #[test]
    fn podman_finds_the_group_of_an_existing_scope() {
        let mut world = runtime();
        let name = "libpod-conmon-123.scope";
        let start = start_transient(
            name,
            vec![
                ("Slice", string("machine.slice")),
                ("PIDs", pids(&[100])),
                ("Delegate", Bool(true)),
                ("DefaultDependencies", Bool(false)),
            ],
            vec![],
        );
        assert_eq!(
            answer(&mut world, start.clone()).header.kind,
            Kind::MethodReturn
        );
        let exists = answer(&mut world, start);
        assert_eq!(
            exists.header.field(field::ERROR_NAME),
            Some(&string("org.freedesktop.systemd1.UnitExists"))
        );
        assert_eq!(
            exists.body,
            [string(
                "Unit libpod-conmon-123.scope was already loaded or has a fragment file."
            )]
        );
        // go-systemd's GetUnitTypeProperties reads the type interface directly.
        let all = Message::method_call(
            7,
            "/org/freedesktop/systemd1/unit/libpod_2dconmon_2d123_2escope",
            "GetAll",
        )
        .interface(PROPERTIES)
        .body(vec![string("org.freedesktop.systemd1.Scope")]);
        let reply = answer(&mut world, all);
        assert_eq!(
            dict(&reply.body[0])["ControlGroup"],
            &string("/machine.slice/libpod-conmon-123.scope")
        );
    }

    #[test]
    fn runc_resets_a_failed_scope_before_reusing_its_name() {
        let mut world = runtime();
        let get = Message::method_call(8, ROOT, "Get")
            .interface(PROPERTIES)
            .body(vec![string(MANAGER), string("Version")]);
        assert_eq!(
            answer(&mut world, get).body,
            [Value::Variant(Box::new(string("262")))]
        );
        let name = "docker-123.scope";
        let start = |pid| {
            let mut items = container_properties("system.slice", pid);
            items.push(("Description", string("libcontainer container 123")));
            items.push(("OOMPolicy", string("kill")));
            start_transient(name, items, vec![])
        };
        assert_eq!(
            answer(&mut world, start(100)).header.kind,
            Kind::MethodReturn
        );
        world.starve(100);
        error(&mut world, start(101), Error::UnitExists);
        let reset = manager("ResetFailedUnit", vec![string(name)]);
        assert_eq!(answer(&mut world, reset).header.kind, Kind::MethodReturn);
        assert_eq!(
            answer(&mut world, start(101)).header.kind,
            Kind::MethodReturn
        );
        let limits = settings(vec![
            ("DeviceAllow", Array("(ss)".into(), vec![])),
            ("DevicePolicy", string("strict")),
            allow_device("/dev/char/1:3"),
            ("MemoryMax", U64(64 << 20)),
            ("TasksMax", U64(50)),
        ]);
        let set = manager("SetUnitProperties", vec![string(name), Bool(true), limits]);
        assert_eq!(answer(&mut world, set).header.kind, Kind::MethodReturn);
        let resources = &world.manager.config(world.id(name)).resources;
        assert_eq!(resources.memory_max, 64 << 20);
        assert_eq!(resources.tasks_max, Some(50));
        assert_eq!(resources.devices.allow.len(), 1);
        let attach = manager(
            "AttachProcessesToUnit",
            vec![string(name), string("/"), pids(&[102])],
        );
        assert_eq!(answer(&mut world, attach).header.kind, Kind::MethodReturn);
        assert_eq!(world.adopted, [(100, None), (101, None), (102, None)]);
    }

    #[test]
    fn calls_about_units_that_are_not_there_say_so_as_systemd_does() {
        let mut world = World::new(&[]);
        world
            .tree
            .link("/etc/systemd/system/masked.service", "/dev/null");
        let mode = || string("replace");
        for (method, rest, text) in [
            ("GetUnit", vec![], "Unit gone.service not loaded."),
            ("StopUnit", vec![mode()], "Unit gone.service not loaded."),
            (
                "KillUnit",
                vec![string("all"), I32(15)],
                "Unit gone.service not loaded.",
            ),
            ("ResetFailedUnit", vec![], "Unit gone.service not loaded."),
            (
                "CleanUnit",
                vec![strings(&["all"])],
                "Unit gone.service not found.",
            ),
            ("UnrefUnit", vec![], "Unit gone.service not loaded."),
            ("RefUnit", vec![], "Unit gone.service not found."),
            ("StartUnit", vec![mode()], "Unit gone.service not found."),
            ("ReloadUnit", vec![mode()], "Unit gone.service not found."),
            ("RestartUnit", vec![mode()], "Unit gone.service not found."),
            (
                "TryRestartUnit",
                vec![mode()],
                "Unit gone.service not found.",
            ),
        ] {
            let mut arguments = vec![string("gone.service")];
            arguments.extend(rest);
            let reply = answer(&mut world, manager(method, arguments));
            assert_eq!(
                reply.header.field(field::ERROR_NAME),
                Some(&string(Error::NoSuchUnit.name())),
                "{method}"
            );
            assert_eq!(reply.body, [string(text)], "{method}");
            let left = world.manager.find(&Name::new("gone.service"));
            assert_eq!(left, None, "{method}");
        }
        let start = manager("StartUnit", vec![string("masked.service"), mode()]);
        assert_eq!(
            answer(&mut world, start).body,
            [string("Unit masked.service is masked.")]
        );
    }

    #[test]
    fn a_unit_is_cleaned_by_either_object() {
        let files =
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nStateDirectory=a";
        let mut world = World::new(&[("a.service", files), ("a.target", "[Unit]\n")]);
        let unit = |words: &[&str]| {
            Message::method_call(5, "/org/freedesktop/systemd1/unit/a_2eservice", "Clean")
                .interface(UNIT)
                .body(vec![strings(words)])
        };
        let by_name =
            |name: &str, words: &[&str]| manager("CleanUnit", vec![string(name), strings(words)]);
        for (call, name, text) in [
            (
                by_name("a.service", &["state", "homes"]),
                "org.freedesktop.DBus.Error.InvalidArgs",
                "Invalid resource type: homes",
            ),
            (
                by_name("a.service", &["cache", "fdstore"]),
                "org.freedesktop.systemd1.NothingToClean",
                "No matching resources found.",
            ),
            (
                by_name("a.target", &["all"]),
                "org.freedesktop.DBus.Error.NotSupported",
                "Unit 'a.target' does not support cleaning.",
            ),
        ] {
            let reply = answer(&mut world, call);
            assert_eq!(
                reply.header.field(field::ERROR_NAME),
                Some(&string(name)),
                "{text}"
            );
            assert_eq!(reply.body, [string(text)]);
        }
        let reply = answer(&mut world, unit(&["state"]));
        assert_eq!(reply.header.kind, Kind::MethodReturn);
        assert!(reply.body.is_empty());
        let reply = answer(&mut world, by_name("a.service", &["state"]));
        assert_eq!(
            reply.header.field(field::ERROR_NAME),
            Some(&string("org.freedesktop.systemd1.UnitBusy"))
        );
        assert_eq!(
            reply.body,
            [string("Unit is not inactive or has pending job.")]
        );
    }

    #[test]
    fn late_stop_does_not_load_a_collected_scope_again() {
        let mut world = scope(vec![("Delegate", Bool(true))]);
        world.exit_pid(100, Exit::Status(0));
        let name = string("test.scope");
        let stop = manager("StopUnit", vec![name.clone(), string("replace")]);
        let reset = manager("ResetFailedUnit", vec![name.clone()]);
        let get = manager("GetUnit", vec![name]);
        for call in [stop, reset, get] {
            let reply = answer(&mut world, call);
            assert_eq!(
                reply.header.field(field::ERROR_NAME),
                Some(&string(Error::NoSuchUnit.name()))
            );
            assert_eq!(reply.body, [string("Unit test.scope not loaded.")]);
            assert!(world.manager.find(&Name::new("test.scope")).is_none());
        }
    }

    #[test]
    fn scope_adopts_once_and_lives_until_empty_and_unreferenced() {
        let mut world = scope(vec![
            ("AddRef", Bool(true)),
            ("Slice", string("test-1.slice")),
            ("RuntimeMaxUSec", U64(SEC)),
            ("MemoryMax", U64(64 << 20)),
        ]);
        assert_eq!(world.adopted, [(100, None)]);
        world.event(Event::DaemonReload);
        let usage = Usage {
            tasks: Some(1),
            memory: Some(4096),
            ..Usage::default()
        };
        let properties = get_all(
            &world,
            Object::Unit(world.id("test.scope")),
            "org.freedesktop.systemd1.Scope",
            &Inputs {
                usage: Some(&usage),
                ..Inputs::default()
            },
        );
        assert_eq!(properties["TasksCurrent"], U64(1));
        assert_eq!(properties["MemoryCurrent"], U64(4096));
        assert_eq!(
            properties["ControlGroup"],
            string("/test.slice/test-1.slice/test.scope")
        );
        assert_eq!(properties["RuntimeMaxUSec"], U64(SEC));
        assert_eq!(properties["KillMode"], string("control-group"));
        assert_eq!(properties["KillSignal"], I32(15));
        assert_eq!(properties["MemoryMax"], U64(64 << 20));
        assert_eq!(properties["Result"], string("success"));
        let name = string("test.scope");
        let call =
            Message::method_call(5, "/org/freedesktop/systemd1/unit/test_2escope", "Abandon")
                .interface("org.freedesktop.systemd1.Scope");
        let messages = exchange(&mut world, call);
        assert!(messages.iter().any(|m| {
            let [interface, values, _] = m.body.as_slice() else {
                return false;
            };
            interface == &string(UNIT)
                && dict(values).get("SubState").copied() == Some(&string("abandoned"))
        }));
        let abandon = manager("AbandonScope", vec![name.clone()]);
        assert_eq!(
            answer(&mut world, abandon.clone()).header.kind,
            Kind::MethodReturn
        );
        world.pass(2.);
        assert_eq!(world.state("test.scope"), "active (abandoned)");
        world.exit_pid(100, Exit::Status(1));
        assert_eq!(world.state("test.scope"), "inactive (dead)");
        error(&mut world, abandon, Error::ScopeNotRunning);
        let messages = exchange(&mut world, manager("UnrefUnit", vec![name.clone()]));
        assert!(messages.iter().any(|m| m.header.field(field::MEMBER)
            == Some(&string("UnitRemoved"))
            && m.body.first() == Some(&name)));
        assert!(world.manager.find(&Name::new("test.scope")).is_none());
    }

    #[test]
    fn scope_stops_the_group_and_escalates_after_the_deadline() {
        use unit::value::{SIGCONT, SIGHUP, SIGKILL, SIGTERM};
        let mut world = scope(vec![
            ("SendSIGHUP", Bool(true)),
            ("TimeoutStopUSec", U64(SEC)),
        ]);
        world.processes[0].command = "/stubborn".into();
        let mut signals = Vec::new();
        world.observe(
            Event::QueueJob {
                client: 31,
                request: unit::manager::Request::Stop,
                name: Name::new("test.scope"),
                mode: unit::config::JobMode::Replace,
            },
            |_, action| {
                if let Action::Signal { signal, then, .. } = action {
                    signals.push(*signal);
                    signals.extend_from_slice(then);
                }
            },
        );
        assert_eq!(world.state("test.scope"), "deactivating (stop-sigterm)");
        assert_eq!(signals, [SIGTERM, SIGHUP, SIGCONT]);
        world.unkillable.push("test.scope".into());
        world.pass(1.);
        assert_eq!(world.state("test.scope"), "deactivating (stop-sigkill)");
        assert_eq!(world.signals.last().unwrap().1, SIGKILL);
        world.exit_pid(100, Exit::Status(0));
        assert_eq!(world.state("test.scope"), "failed (failed)");
        assert_eq!(world.result("test.scope"), "timeout");
    }

    /// A scope that `:1.7` controls, on a machine with a system bus.
    fn controlled() -> World {
        let mut world = World::new(&[
            (
                "worker.service",
                "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
            ),
            (
                "dbus.socket",
                "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/bus",
            ),
            (
                "dbus.service",
                "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/bus",
            ),
        ]);
        world.start("dbus.socket");
        world.connect("dbus.socket");
        world.start("worker.service");
        assert!(world.manager.bus_running());
        let pid = world.main_pid("worker.service");
        let properties = vec![
            ("PIDs", pids(&[pid as u32])),
            ("AddRef", Bool(true)),
            ("Controller", string(":1.7")),
            ("KillMode", string("mixed")),
            ("TimeoutStopUSec", U64(SEC)),
        ];
        let reply = answer(
            &mut world,
            start_transient("test.scope", properties, vec![]),
        );
        assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
        assert_eq!(world.bus_names[&world.id("test.scope")], ":1.7");
        world.bus_owner(":1.7", Some(7), false);
        assert_eq!(controller(&world), string(":1.7"));
        world.signals.clear();
        world
    }

    fn controller(world: &World) -> Value {
        let object = Object::Unit(world.id("test.scope"));
        let interface = "org.freedesktop.systemd1.Scope";
        get_all(world, object, interface, &Inputs::default())["Controller"].clone()
    }

    /// The signals on the bus that ask for a stop of the scope.
    fn stop_scope(world: &mut World) -> Vec<Message> {
        let mut requests = Vec::new();
        let stop = Event::QueueJob {
            client: 31,
            request: unit::manager::Request::Stop,
            name: Name::new("test.scope"),
            mode: unit::config::JobMode::Replace,
        };
        world.observe(stop, |manager, action| {
            if let Action::RequestStop { .. } = action {
                requests.extend(manager.bus_signals(action));
            }
        });
        requests
    }

    #[test]
    fn scope_asks_its_controller_to_stop_it() {
        use unit::value::SIGKILL;
        let mut world = controlled();
        let requests = stop_scope(&mut world);
        let [request] = requests.as_slice() else {
            panic!("{requests:?}")
        };
        for (field, value) in [
            (field::DESTINATION, string(":1.7")),
            (field::MEMBER, string("RequestStop")),
            (field::INTERFACE, string("org.freedesktop.systemd1.Scope")),
        ] {
            assert_eq!(request.header.field(field), Some(&value));
        }
        assert_eq!(world.state("test.scope"), "deactivating (stop-sigterm)");
        assert!(world.signals.is_empty());
        world.pass(1.);
        assert_eq!(world.signals.last().unwrap().1, SIGKILL);
        assert_eq!(world.result("test.scope"), "timeout");
        assert_eq!(controller(&world), string(""));
        assert!(world.bus_names.is_empty());
    }

    #[test]
    fn scope_without_its_controller_signals_the_processes() {
        use unit::value::SIGKILL;
        // It leaves the bus, or the bus itself goes, whose successor can give
        // the name to somebody else.
        for has_bus in [true, false] {
            let mut world = controlled();
            match has_bus {
                true => world.bus_owner(":1.7", None, true),
                false => world.manager.lost_bus(),
            }
            assert_eq!(controller(&world), string(""));
            assert!(stop_scope(&mut world).is_empty());
            assert_eq!(world.signals.last().unwrap().1, SIGKILL);
        }
        let mut world = worker();
        world.start("worker.service");
        let properties = vec![("PIDs", pids(&[0])), ("Controller", string("no bus name"))];
        error(
            &mut world,
            start_transient("test.scope", properties, vec![]),
            Error::InvalidArgs,
        );
    }

    #[test]
    fn scope_runtime_and_oom_failures_preserve_the_first_cause() {
        let mut world = scope(vec![("RuntimeMaxUSec", U64(SEC)), ("KillSignal", I32(2))]);
        world.pass(1.);
        assert_eq!(world.signals[0].1, 2);
        assert_eq!(world.result("test.scope"), "timeout");
        let mut world = scope(vec![("OOMPolicy", string("kill"))]);
        world.starve(100);
        assert_eq!(world.result("test.scope"), "oom-kill");
        let mut world = scope(vec![]);
        world.event(Event::KilledByOomd {
            unit: world.id("test.scope"),
            processes: None,
        });
        assert_eq!(world.result("test.scope"), "oom-kill");
        let mut world = scope(vec![("Delegate", Bool(true))]);
        world.event(Event::Starved {
            unit: world.id("test.scope"),
        });
        assert_eq!(world.state("test.scope"), "active (running)");
    }

    #[test]
    fn login_scope_requires_only_real_mounts_above_the_home_directory() {
        let mut world = worker();
        world.set_mounts(&["/"]);
        // An ordering edge or an earlier lookup can leave a missing mount
        // in the unit table even when /home is part of the root filesystem.
        world.manager.look_up(&Name::new("home.mount"));
        world.tree.unit(
            "user-runtime-dir@.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/runtime",
        );
        world.start("worker.service");
        world.pidfds.push(100);
        // logind's StartTransientUnit for an SSH session.
        let properties = vec![
            ("Slice", string("user-1000.slice")),
            ("Description", string("Session c1 of User visitor")),
            ("Requires", strings(&["user-runtime-dir@1000.service"])),
            ("After", strings(&["user-runtime-dir@1000.service"])),
            ("Wants", strings(&["user@1000.service"])),
            ("After", strings(&["user@1000.service"])),
            ("After", strings(&["systemd-logind.service"])),
            ("After", strings(&["systemd-user-sessions.service"])),
            ("RequiresMountsFor", strings(&["/home/visitor"])),
            ("SendSIGHUP", Bool(true)),
            ("PIDFDs", Array("h".into(), vec![Value::UnixFd(0)])),
            ("OOMPolicy", string("continue")),
            ("TasksMax", U64(INFINITY)),
        ];
        let mut call = start_transient("session-c1.scope", properties, vec![]).unix_fds(1);
        call.body[1] = string("fail");
        let reply = answer(&mut world, call);
        assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
        assert_eq!(world.adopted, [(100, None)]);
        let scope = world.manager.config(world.id("session-c1.scope"));
        assert!(scope.deps(Dep::Requires).contains(&Name::new("-.mount")));
        assert!(!scope.deps(Dep::Requires).contains(&Name::new("home.mount")));
    }

    #[test]
    fn scope_resolves_pidfds_before_staging_and_rejects_missing_processes() {
        let mut world = worker();
        let start = |settings| start_transient("test.scope", settings, vec![]);
        assert_eq!(
            answer(&mut world, start(vec![])).body,
            [string("Scope has no PIDs. Refusing.")]
        );
        for pid in [1, u32::MAX] {
            error(
                &mut world,
                start(vec![("PIDs", pids(&[pid]))]),
                Error::InvalidArgs,
            );
        }
        error(
            &mut world,
            start(vec![("PIDs", pids(&[940]))]),
            Error::UnixProcessIdUnknown,
        );
        let call = start(vec![("PIDFDs", Array("h".into(), vec![Value::UnixFd(0)]))]).unix_fds(1);
        error(&mut world, call.clone(), Error::InvalidArgs);
        assert!(world.tree.list("/run/systemd/transient").is_empty());
        world.start("worker.service");
        world.pidfds.push(100);
        assert_eq!(answer(&mut world, call).header.kind, Kind::MethodReturn);
        assert_eq!(world.adopted, [(100, None)]);
        world.exit_pid(100, Exit::Status(0));
        assert!(world.manager.find(&Name::new("test.scope")).is_none());
        world.tree.file(
            "/run/systemd/transient/stale.scope",
            "[Scope]\nKillSignal=INT",
        );
        assert!(matches!(
            world.tree.load("stale.scope").load,
            unit::config::Load::Bad(_)
        ));
        world.tree.unit("disk.scope", "[Scope]\nKillSignal=INT");
        assert!(matches!(
            world.tree.load("disk.scope").load,
            unit::config::Load::Bad(_)
        ));
    }

    #[test]
    fn delegated_slice_accepts_processes_below_its_own_group() {
        let mut world = worker();
        world.start("worker.service");
        let call = start_transient(
            "batch.slice",
            vec![
                ("DelegateControllers", strings(&["memory"])),
                ("DelegateSubgroup", string("main")),
            ],
            vec![],
        );
        assert_eq!(answer(&mut world, call).header.kind, Kind::MethodReturn);
        let properties = unit(&world, "batch.slice", "Slice");
        assert_eq!(properties["Delegate"], Bool(true));
        assert_eq!(properties["DelegateControllers"], strings(&["memory"]));
        assert_eq!(properties["DelegateSubgroup"], string("main"));
        let call = manager(
            "AttachProcessesToUnit",
            vec![string("batch.slice"), string("/other"), pids(&[100])],
        );
        assert_eq!(answer(&mut world, call).header.kind, Kind::MethodReturn);
        assert_eq!(world.adopted, [(100, Some("other".into()))]);
    }

    #[test]
    fn scope_waits_for_dependencies_and_fails_if_the_process_exits_first() {
        let mut world = worker();
        world.tree.unit(
            "gate.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/sleep 1",
        );
        world.start("worker.service");
        let call = start_transient(
            "wait.scope",
            vec![
                ("After", strings(&["gate.service"])),
                ("Requires", strings(&["gate.service"])),
                ("PIDs", pids(&[100])),
            ],
            vec![],
        );
        assert_eq!(answer(&mut world, call).header.kind, Kind::MethodReturn);
        assert!(world.adopted.is_empty());
        world.exit_pid(100, Exit::Status(0));
        world.pass(1.);
        assert_eq!(world.state("wait.scope"), "failed (failed)");
        assert_eq!(world.result("wait.scope"), "resources");
        assert!(world.adopted.is_empty());
    }

    #[test]
    fn attachment_checks_every_process_against_both_users_before_moving_any() {
        let mut world = scope(vec![("Delegate", Bool(true))]);
        let call = manager(
            "AttachProcessesToUnit",
            vec![
                string("test.scope"),
                string("/app.slice"),
                pids(&[100, 101]),
            ],
        );
        for (sender, owner, allowed) in [
            (None, Some(1000), false),
            (Some(1000), None, false),
            (Some(1000), Some(1000), true),
            (Some(1000), Some(2000), false),
            (Some(2000), Some(1000), false),
            (Some(0), None, true),
        ] {
            let caller = Caller {
                client: 31,
                pid: 100,
                uid: sender,
                owner: &|_| [owner, None],
                owns: &|pid, uid| Ok(pid == 100 || uid == 1000),
                stream: &|_, _| None,
                resolve: &|id| {
                    let bus::ProcessId::Pid(pid) = id else {
                        unreachable!()
                    };
                    Ok(unit::manager::Process { pid, pidfd: None })
                },
                unit_of: &|_, _| None,
                environment: &Environment::new(),
                measure: &|_| (Usage::default(), 0),
            };
            match world.manager.dispatch(&call, &caller) {
                Dispatch::Event(Event::Attach { .. }) if allowed => {}
                Dispatch::Reply(reply) if !allowed => assert_eq!(
                    reply.header.field(field::ERROR_NAME),
                    Some(&string(Error::AccessDenied.name()))
                ),
                _ => panic!("unexpected attachment result for {sender:?} and {owner:?}"),
            }
        }
    }

    #[test]
    fn attach_requires_a_delegated_live_group_and_a_normalized_path() {
        let attach = |path| {
            manager(
                "AttachProcessesToUnit",
                vec![string("test.scope"), string(path), pids(&[100, 100])],
            )
        };
        let mut world = scope(vec![]);
        error(&mut world, attach("/worker"), Error::InvalidArgs);
        let mut world = scope(vec![
            ("DelegateControllers", strings(&["memory", "pids"])),
            ("DelegateSubgroup", string("leader")),
            ("AddRef", Bool(true)),
        ]);
        assert_eq!(world.adopted, [(100, Some("leader".into()))]);
        for path in ["worker", "/../other", "/x/./y", "/a//b"] {
            error(&mut world, attach(path), Error::InvalidArgs);
        }
        assert_eq!(
            answer(&mut world, attach("/worker/one")).header.kind,
            Kind::MethodReturn
        );
        assert_eq!(&world.adopted[1..], [(100, Some("worker/one".into()))]);
        world.exit_pid(100, Exit::Status(0));
        let call = attach("");
        assert_eq!(
            answer(&mut world, call).body,
            [string("Unit is not active, refusing.")]
        );
    }

    fn daemon() -> Vec<(&'static str, Value)> {
        vec![
            ("DefaultDependencies", Bool(false)),
            (
                "ExecStart",
                Array(
                    "(sasb)".into(),
                    vec![Struct(vec![
                        string("/daemon"),
                        strings(&["/daemon"]),
                        Bool(false),
                    ])],
                ),
            ),
        ]
    }

    #[test]
    fn transient_streams_follow_each_command_across_restarts() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::rc::Rc;

        let mut world = worker();
        let (read, write) = UnixStream::pair().unwrap();
        let input = Rc::new(OwnedFd::from(read));
        let output = Rc::new(OwnedFd::from(write));
        let caller = Caller {
            client: 31,
            pid: 100,
            stream: &|index, write| match (index, write) {
                (0, false) => Some(input.clone()),
                (1, true) => Some(output.clone()),
                _ => None,
            },
            resolve: &|_| unreachable!(),
            uid: Some(0),
            owner: &|_| [None; 2],
            owns: &|_, _| unreachable!(),
            unit_of: &|_, _| None,
            environment: &Environment::new(),
            measure: &|_| (Usage::default(), 0),
        };
        let command = |path: &str| {
            Array(
                "(sasb)".into(),
                vec![Struct(vec![string(path), strings(&[path]), Bool(false)])],
            )
        };
        let start = |err| {
            let mut props = daemon();
            props.extend([
                ("AddRef", Bool(true)),
                ("ExecStartPre", command("/pre")),
                ("ExecStopPost", command("/post")),
                ("Restart", string("on-failure")),
                ("RestartUSec", U64(SEC)),
                ("StandardInputFileDescriptor", Value::UnixFd(0)),
                ("StandardOutputFileDescriptor", Value::UnixFd(1)),
                ("StandardErrorFileDescriptor", err),
            ]);
            wire(start_transient("pipe.service", props, vec![]).unix_fds(2))
        };
        for err in [U32(1), Value::UnixFd(0)] {
            assert!(matches!(world.manager.dispatch(&start(err), &caller),
                Dispatch::Reply(reply) if reply.header.kind == Kind::Error));
            assert_eq!(Rc::strong_count(&input), 1);
            assert_eq!(Rc::strong_count(&output), 1);
        }
        let Dispatch::Event(event) = world.manager.dispatch(&start(Value::UnixFd(1)), &caller)
        else {
            panic!()
        };
        let mut spawned = Vec::new();
        let mut watch =
            |_: &unit::manager::Manager<crate::common::Tree>, action: &Action| match action {
                Action::WriteUnit(file) => assert!(!file.text.contains("FileDescriptor")),
                Action::Spawn(spawn) => {
                    spawned.push(spawn.command().unwrap().program.clone());
                    for (stream, expected) in spawn.streams.iter().zip([&input, &output, &output]) {
                        assert!(Rc::ptr_eq(stream.as_ref().unwrap(), expected));
                    }
                }
                _ => {}
            };
        world.observe(event, &mut watch);
        let unit = world.id("pipe.service");
        for result in [Exit::Status(1), Exit::SUCCESS] {
            for exit in [Exit::SUCCESS, result, Exit::SUCCESS] {
                let pid = world.processes.remove(0).pid;
                world.observe(
                    Event::Exited {
                        unit,
                        pid,
                        exit,
                        starved: false,
                    },
                    &mut watch,
                );
            }
            if result != Exit::SUCCESS {
                assert_eq!(world.state("pipe.service"), "activating (auto-restart)");
                assert_eq!(Rc::strong_count(&input), 2);
                world.clock.monotonic += SEC;
                world.clock.realtime += SEC;
                world.observe(Event::Tick, &mut watch);
            }
        }
        assert_eq!(
            spawned,
            ["/pre", "/daemon", "/post", "/pre", "/daemon", "/post"]
        );
        // AddRef keeps the object but must not hold the pipes open.
        assert_eq!(world.state("pipe.service"), "inactive (dead)");
        assert_eq!(Rc::strong_count(&input), 1);
        assert_eq!(Rc::strong_count(&output), 1);

        // Failed units remain inspectable even without AddRef.
        let mut props = daemon();
        props.push(("StandardInputFileDescriptor", Value::UnixFd(0)));
        let call = wire(start_transient("failed.service", props, vec![]).unix_fds(1));
        let Dispatch::Event(event) = world.manager.dispatch(&call, &caller) else {
            panic!()
        };
        world.event(event);
        world.exit("failed.service", Exit::Status(1));
        assert_eq!(world.state("failed.service"), "failed (failed)");
        assert_eq!(Rc::strong_count(&input), 1);

        // An auxiliary that nobody starts must release its descriptors too.
        let mut props = daemon();
        props.push(("StandardInputFileDescriptor", Value::UnixFd(0)));
        let aux = Struct(vec![string("unused.service"), settings(props)]);
        let call = wire(start_transient("main.service", daemon(), vec![aux]).unix_fds(1));
        let Dispatch::Event(event) = world.manager.dispatch(&call, &caller) else {
            panic!()
        };
        world.event(event);
        assert!(world.manager.find(&Name::new("unused.service")).is_none());
        assert_eq!(Rc::strong_count(&input), 1);
    }

    #[test]
    fn transient_fragment_uses_systemd_sections_escapes_and_resets() {
        let mut world = World::new(&[("base.target", "[Unit]\nDefaultDependencies=no")]);
        let settings = vec![
            ("Description", string("100% ready")),
            ("DefaultDependencies", Bool(false)),
            ("Requires", strings(&["base.target"])),
            ("Wants", strings(&["a.target", "b.target"])),
            ("After", strings(&["base.target"])),
            ("Before", strings(&["end.target"])),
            ("RequiresMountsFor", strings(&["/data", "/other"])),
            ("Slice", string("work-red-web.slice")),
            ("KillMode", string("mixed")),
            ("KillSignal", I32(15)),
            ("SendSIGHUP", Bool(true)),
            ("OOMPolicy", string("kill")),
            ("Delegate", Bool(true)),
            ("MemoryMax", U64(1 << 20)),
            ("MemoryHigh", U64(INFINITY)),
            ("MemoryLow", U64(4096)),
            ("MemoryMin", U64(0)),
            ("MemorySwapMax", U64(0)),
            ("TasksMax", U64(31)),
            ("CPUWeight", U64(123)),
            ("CPUQuotaPerSecUSec", U64(123456)),
            ("CPUQuotaPeriodUSec", U64(25001)),
            ("IOWeight", U64(123)),
            ("CPUAccounting", Bool(true)),
            ("MemoryAccounting", Bool(true)),
            ("TasksAccounting", Bool(false)),
            ("IPAccounting", Bool(true)),
            ("IOAccounting", Bool(false)),
            ("AllowedCPUs", Bytes(vec![0x87, 1])),
            ("AllowedMemoryNodes", Bytes(vec![2])),
            ("DevicePolicy", string("closed")),
            (
                "DeviceAllow",
                Array(
                    "(ss)".into(),
                    vec![
                        Struct(vec![string("/dev/zero"), string("")]),
                        Struct(vec![string("char-pts"), string("wr")]),
                    ],
                ),
            ),
            ("Type", string("simple")),
            ("RemainAfterExit", Bool(false)),
            ("User", string("user")),
            ("Group", string("users")),
            ("PAMName", string("login")),
            ("WorkingDirectory", string("/srv/%i")),
            (
                "Environment",
                strings(&["TEST=a b", "NAME=%n", "QUOTES=\"", "LANGUAGE=é"]),
            ),
            (
                "ExecStart",
                Array(
                    "(sasb)".into(),
                    vec![Struct(vec![
                        string("/daemon"),
                        strings(&["other", "$HOME", "a b", "%n", "a\nb"]),
                        Bool(true),
                    ])],
                ),
            ),
            ("CollectMode", string("inactive-or-failed")),
            ("AddRef", Bool(true)),
        ];
        let reply = answer(
            &mut world,
            start_transient("sample.service", settings, vec![]),
        );
        assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
        // systemd 262 writes the settings in message order and starts a
        // section only when the next property changes it.
        assert_eq!(
            world
                .tree
                .read("/run/systemd/transient/sample.service")
                .unwrap(),
            r#"# This is a transient unit file, created programmatically via the systemd API. Do not edit.
[Unit]
Description=100%% ready
DefaultDependencies=no
Requires=base.target
Wants=a.target
Wants=b.target
After=base.target
Before=end.target
RequiresMountsFor=/data
RequiresMountsFor=/other

[Service]
Slice=work-red-web.slice
KillMode=mixed
KillSignal=TERM
SendSIGHUP=yes
OOMPolicy=kill
Delegate=yes
MemoryMax=1048576
MemoryHigh=infinity
MemoryLow=4096
MemoryMin=0
MemorySwapMax=0
TasksMax=31
CPUWeight=123
CPUQuota=12.34%
CPUQuotaPeriodSec=25.001ms
IOWeight=123
MemoryAccounting=yes
TasksAccounting=no
IPAccounting=yes
IOAccounting=no
AllowedCPUs=
AllowedCPUs=0-2 7-8
AllowedMemoryNodes=
AllowedMemoryNodes=1
DevicePolicy=closed
DeviceAllow=
DeviceAllow=char-pts rw
DeviceAllow=/dev/zero rwm
Type=simple
RemainAfterExit=no
User=user
Group=users
PAMName=login
WorkingDirectory=/srv/%%i
Environment="TEST=a b" "NAME=%%n" "QUOTES=\"" "LANGUAGE=\303\251"
ExecStart=
ExecStart=-@/daemon "other" "$$HOME" "a b" "%%n" "a\nb"

[Unit]
CollectMode=inactive-or-failed
"#
        );
        let id = world.id("sample.service");
        assert_eq!(world.manager.config(id).description, "100% ready");
        assert_eq!(world.manager.config(id).resources.cpu_quota, 123400);
        assert_eq!(world.manager.config(id).resources.cpu_period, 25001);
        for slice in ["work.slice", "work-red.slice", "work-red-web.slice"] {
            assert_eq!(world.active(slice), unit::manager::Active::Active);
        }
        assert_eq!(
            unit(&world, "sample.service", "Unit")["Transient"],
            Bool(true)
        );
    }

    #[test]
    fn auxiliary_slice_precedes_the_service_and_survives_reload() {
        let mut world = World::new(&[]);
        let mut props = daemon();
        props.push(("Slice", string("aux.slice")));
        let slice = Struct(vec![
            string("aux.slice"),
            settings(vec![("MemoryMax", U64(1048576)), ("Delegate", Bool(true))]),
        ]);
        let call = start_transient("worker.service", props, vec![slice]);
        let messages = exchange(&mut world, call.clone());
        let added: Vec<_> = messages
            .iter()
            .filter(|m| m.header.field(field::MEMBER) == Some(&string("UnitNew")))
            .map(|m| m.body[0].clone())
            .collect();
        assert_eq!(added.first(), Some(&string("aux.slice")));
        assert!(added.contains(&string("worker.service")));
        let pid = world.main_pid("worker.service");
        assert_eq!(world.tree.read("/run/systemd/transient/aux.slice").unwrap(), "# This is a transient unit file, created programmatically via the systemd API. Do not edit.\n[Slice]\nMemoryMax=1048576\nDelegate=yes\n");
        error(&mut world, call, Error::UnitExists);
        world.event(Event::DaemonReload);
        assert_eq!(world.main_pid("worker.service"), pid);
        assert!(world
            .manager
            .config(world.id("aux.slice"))
            .resources
            .delegate
            .is_some());
        assert_eq!(unit(&world, "aux.slice", "Unit")["Transient"], Bool(true));
        assert_eq!(
            unit(&world, "aux.slice", "Slice")["MemoryMax"],
            U64(1048576)
        );
        assert_eq!(
            unit(&world, "worker.service", "Unit")["Transient"],
            Bool(true)
        );
    }

    #[test]
    fn refused_transient_calls_leave_no_files() {
        let mut world = worker();
        error(
            &mut world,
            start_transient("worker.service", daemon(), vec![]),
            Error::UnitExists,
        );
        for name in [
            "../other.service",
            "a.scope",
            "x.timer",
            "bad@.service",
            "x--y.slice",
        ] {
            error(
                &mut world,
                start_transient(name, daemon(), vec![]),
                Error::InvalidArgs,
            );
        }
        let aux = Struct(vec![string("aux.slice"), settings(vec![])]);
        let reply = answer(
            &mut world,
            start_transient("new.service", vec![("Unsupported", Bool(false))], vec![aux]),
        );
        assert_eq!(
            reply.header.field(field::ERROR_NAME),
            Some(&string(Error::PropertyReadOnly.name()))
        );
        assert_eq!(
            reply.body,
            [string(
                "Cannot set property Unsupported, or unknown property."
            )]
        );
        for item in [
            ("Description", string("a\n[Service]\nExecStart=/other")),
            ("MemoryMax", I32(4096)),
            ("Slice", string("../x.slice")),
            (
                "ExecStart",
                Array(
                    "(sasb)".into(),
                    vec![Struct(vec![string("/bad"), strings(&[]), Bool(true)])],
                ),
            ),
        ] {
            error(
                &mut world,
                start_transient("new.service", vec![item], vec![]),
                Error::InvalidArgs,
            );
        }
        assert!(world.tree.list("/run/systemd/transient").is_empty());
    }

    #[test]
    fn extended_commands_and_collection_after_the_job() {
        let mut world = World::new(&[]);
        let call = start_transient(
            "worker.service",
            vec![
                ("DefaultDependencies", Bool(false)),
                (
                    "ExecStartEx",
                    Array(
                        "(sasas)".into(),
                        vec![Struct(vec![
                            string("/daemon"),
                            strings(&["/daemon", "$X"]),
                            strings(&["no-env-expand", "ignore-failure"]),
                        ])],
                    ),
                ),
            ],
            vec![],
        );
        let path = "/run/systemd/transient/worker.service";
        for _ in 0..2 {
            let reply = answer(&mut world, call.clone());
            assert_eq!(reply.header.kind, Kind::MethodReturn);
            assert!(world
                .tree
                .read(path)
                .unwrap()
                .ends_with("ExecStart=\nExecStart=-:\"/daemon\" \"$X\"\n"));
            let name = string("worker.service");
            let messages = exchange(
                &mut world,
                manager("KillUnit", vec![name.clone(), string("main"), I32(15)]),
            );
            assert!(messages
                .iter()
                .any(|msg| msg.header.kind == Kind::MethodReturn));
            world.settle();
            assert!(world.tree.read(path).is_none());
            assert!(world.manager.find(&Name::new("worker.service")).is_none());
            world.event(Event::DaemonReload);
        }
    }

    #[test]
    fn references_belong_to_the_caller_and_drop_on_disconnect() {
        let mut world = World::new(&[]);
        let mut props = daemon();
        props.push(("AddRef", Bool(true)));
        let name = Name::new("worker.service");
        let start = start_transient(name.as_str(), props, vec![]);
        answer(&mut world, start.clone());
        let method = |member| Message::method_call(88, WORKER, member).interface(UNIT);
        answer(&mut world, method("Ref"));
        world.exit(name.as_str(), Exit::SUCCESS);
        world.event(Event::Reference {
            client: 45,
            name: name.clone(),
            add: true,
        });
        answer(&mut world, method("Unref"));
        answer(
            &mut world,
            manager("UnrefUnit", vec![string(name.as_str())]),
        );
        error(&mut world, method("Unref"), Error::NotReferenced);
        assert!(world.manager.find(&name).is_some());
        world.manager.disconnect(45);
        let mut signals = Vec::new();
        world.observe(Event::Tick, |m, action| {
            signals.extend(m.bus_signals(action))
        });
        assert!(signals.iter().any(|m| m.header.field(field::MEMBER)
            == Some(&string("UnitRemoved"))
            && m.body == [string(name.as_str()), unit_path(&name)]));
        assert!(world.manager.find(&name).is_none());
        answer(&mut world, start);
        world.manager.disconnect(31);
        world.event(Event::Tick);
        assert!(world.manager.find(&name).is_some());
        world.exit(name.as_str(), Exit::SUCCESS);
        assert!(world.manager.find(&name).is_none());
    }

    #[test]
    fn failed_units_follow_collect_mode() {
        for collect in [true, false] {
            let mut world = World::new(&[]);
            let mut props = daemon();
            if collect {
                props.push(("CollectMode", string("inactive-or-failed")));
            }
            answer(&mut world, start_transient("worker.service", props, vec![]));
            world.exit("worker.service", Exit::Status(1));
            assert_eq!(
                world.manager.find(&Name::new("worker.service")).is_none(),
                collect
            );
            world.event(Event::ResetFailed(vec![]));
            assert!(world.manager.find(&Name::new("worker.service")).is_none());
        }
    }

    #[test]
    fn set_properties_rereads_only_its_unit_and_reapplies_limits() {
        for (runtime, dir) in [
            (true, "/run/systemd/system.control"),
            (false, "/etc/systemd/system.control"),
        ] {
            let mut world = worker();
            world.start("worker.service");
            let pid = world.main_pid("worker.service");
            let props = settings(vec![
                ("MemoryMax", U64(1048576)),
                ("CPUQuotaPerSecUSec", U64(500000)),
            ]);
            let reply = answer(
                &mut world,
                manager(
                    "SetUnitProperties",
                    vec![string("worker.service"), Bool(runtime), props],
                ),
            );
            assert_eq!(reply.header.kind, Kind::MethodReturn);
            assert_eq!(world.main_pid("worker.service"), pid);
            let limits = &world.limited.last().unwrap().1;
            assert_eq!(limits.memory_max, 1048576);
            assert_eq!(limits.cpu_quota, 500000);
            let path = format!("{dir}/worker.service.d/50-CPUQuota.conf");
            assert_eq!(world.tree.read(&path).unwrap(), "# This is a drop-in unit file extension, created via \"systemctl set-property\"\n# or an equivalent operation. Do not edit.\n[Service]\nCPUQuota=50.00%\n");
            world.event(Event::DaemonReload);
            assert_eq!(
                world
                    .manager
                    .config(world.id("worker.service"))
                    .resources
                    .memory_max,
                1048576
            );
        }
    }

    #[test]
    fn an_address_filter_set_on_a_slice_reaches_what_runs_in_it() {
        let mut world = World::new(&[
            (
                "a.service",
                "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nSlice=limited.slice",
            ),
            (
                "b.service",
                "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nSlice=limited.slice",
            ),
            ("limited.slice", "[Slice]"),
        ]);
        world.start("a.service");
        world.limited.clear();
        let any = Struct(vec![I32(2), Bytes(vec![0; 4]), U32(0)]);
        let any = Array("(iayu)".into(), vec![any]);
        let reply = answer(
            &mut world,
            manager(
                "SetUnitProperties",
                vec![
                    string("limited.slice"),
                    Bool(true),
                    settings(vec![("IPAddressDeny", any)]),
                ],
            ),
        );
        assert_eq!(reply.header.kind, Kind::MethodReturn);
        let limited: Vec<_> = (world.limited.iter())
            .map(|(name, resources)| (name.as_str(), resources.ip.deny.len()))
            .collect();
        assert_eq!(limited, [("limited.slice", 1), ("a.service", 1)]);
    }

    #[test]
    fn transient_drop_ins_are_collected_with_the_fragment() {
        let mut world = World::new(&[]);
        answer(
            &mut world,
            start_transient("worker.service", daemon(), vec![]),
        );
        let set = |items| {
            Message::method_call(88, WORKER, "SetProperties")
                .interface(UNIT)
                .body(vec![Bool(false), settings(items)])
        };
        error(
            &mut world,
            set(vec![("MemoryHigh", U64(65536)), ("ExecStart", Bool(true))]),
            Error::PropertyReadOnly,
        );
        let dir = "/run/systemd/transient/worker.service.d";
        assert!(world.tree.list(dir).is_empty());
        let reply = answer(&mut world, set(vec![("MemoryHigh", U64(65536))]));
        assert_eq!(reply.header.kind, Kind::MethodReturn);
        assert_eq!(world.tree.list(dir), ["50-MemoryHigh.conf"]);
        world.exit("worker.service", Exit::SUCCESS);
        assert!(world.tree.list(dir).is_empty());
    }

    #[test]
    fn control_directories_win_even_during_a_property_change() {
        let mut world = worker();
        let name = "worker.service";
        world.tree.file(
            "/run/systemd/transient/worker.service.d/50-MemoryMax.conf",
            "[Service]\nMemoryMax=1M",
        );
        world.tree.unit(
            "worker.service.d/50-MemoryMax.conf",
            "[Service]\nMemoryMax=2M",
        );
        world.start(name);
        let id = world.id(name);
        assert_eq!(world.manager.config(id).resources.memory_max, 1 << 20);
        for (runtime, limit, expected) in [(true, 3, 3), (false, 4, 4), (true, 5, 4)] {
            let reply = answer(
                &mut world,
                manager(
                    "SetUnitProperties",
                    vec![
                        string(name),
                        Bool(runtime),
                        settings(vec![("MemoryMax", U64(limit << 20))]),
                    ],
                ),
            );
            assert_eq!(reply.header.kind, Kind::MethodReturn);
            assert_eq!(
                world.manager.config(id).resources.memory_max,
                expected << 20
            );
            assert_eq!(world.limited.last().unwrap().1.memory_max, expected << 20);
        }
    }

    #[test]
    fn a_missing_dependency_can_become_transient_and_outlive_its_process() {
        let mut world = World::new(&[]);
        let dependency = Name::new("helper.service");
        let old = world.manager.look_up(&dependency);
        let mut props = daemon();
        props.push(("Requires", strings(&[dependency.as_str()])));
        let aux = Struct(vec![string(dependency.as_str()), settings(daemon())]);
        let reply = answer(
            &mut world,
            start_transient("worker.service", props, vec![aux]),
        );
        assert_eq!(reply.header.kind, Kind::MethodReturn);
        assert_eq!(world.id(dependency.as_str()), old);
        world.exit(dependency.as_str(), Exit::SUCCESS);
        assert_eq!(world.manager.find(&dependency), Some(old));
        world.exit("worker.service", Exit::SUCCESS);
        assert_eq!(world.manager.find(&dependency), None);
        world.event(Event::DaemonReload);
        assert_eq!(world.manager.find(&dependency), None);
    }

    #[test]
    fn repeated_exec_start_and_device_allow_stay_linear() {
        let mut world = worker();
        world.start("worker.service");

        // One large ExecStart followed by many small ExecStart properties, plus
        // repeated DeviceAllow properties, must stay linear in input size rather
        // than re-emitting all prior entries on every property.
        let big_arg = "a".repeat(12 * 1024);
        let mut props = vec![
            ("DefaultDependencies", Bool(false)),
            ("AddRef", Bool(true)),
            ("Type", string("oneshot")),
            (
                "ExecStart",
                Array(
                    "(sasb)".into(),
                    vec![Struct(vec![
                        string("/true"),
                        strings(&["/true", &big_arg]),
                        Bool(false),
                    ])],
                ),
            ),
        ];
        for _ in 0..200 {
            props.push((
                "ExecStart",
                Array(
                    "(sasb)".into(),
                    vec![Struct(vec![
                        string("/true"),
                        strings(&["/true"]),
                        Bool(false),
                    ])],
                ),
            ));
        }
        let initial_devices: Vec<Value> = (0..100)
            .map(|i| Struct(vec![string(&format!("/dev/d{i}")), string("rw")]))
            .collect();
        props.push(("DeviceAllow", Array("(ss)".into(), initial_devices)));
        for i in 0..200 {
            props.push((
                "DeviceAllow",
                Array(
                    "(ss)".into(),
                    vec![Struct(vec![
                        string(&format!("/dev/d{}", i % 100)),
                        string("r"),
                    ])],
                ),
            ));
        }
        let call = start_transient("kept.service", props, vec![]);
        let wire_len = call.encode(Limits::default()).unwrap().len();
        let reply = answer(&mut world, call);
        assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
        let fragment = world
            .tree
            .read("/run/systemd/transient/kept.service")
            .unwrap();
        assert!(
            fragment.len() < wire_len * 2,
            "fragment grew to {} bytes for {} byte call",
            fragment.len(),
            wire_len
        );
        let id = world.id("kept.service");
        assert_eq!(world.manager.config(id).resources.devices.allow.len(), 100);
        if let unit::config::Body::Service(svc) = &world.manager.config(id).body {
            assert_eq!(svc.start.len(), 201);
        } else {
            panic!("expected service body");
        }

        // Repeated DeviceAllow and MemoryMax in SetUnitProperties must emit only
        // one drop-in file per directive instead of one per property entry.
        let mut updates = Vec::new();
        let seed_devices: Vec<Value> = (0..100)
            .map(|i| Struct(vec![string(&format!("/dev/d{i}")), string("rw")]))
            .collect();
        updates.push(("DeviceAllow", Array("(ss)".into(), seed_devices)));
        for i in 0..200u64 {
            updates.push((
                "DeviceAllow",
                Array(
                    "(ss)".into(),
                    vec![Struct(vec![
                        string(&format!("/dev/d{}", i % 100)),
                        string("r"),
                    ])],
                ),
            ));
            updates.push(("MemoryMax", U64((i + 1) << 20)));
        }
        let call = manager(
            "SetUnitProperties",
            vec![string("worker.service"), Bool(true), settings(updates)],
        );
        let mut writes = Vec::new();
        let caller = Caller {
            client: 31,
            pid: 100,
            stream: &|_, _| None,
            resolve: &|_| Err((Error::InvalidArgs, "unused".into())),
            uid: Some(0),
            owner: &|_| [None; 2],
            owns: &|_, _| unreachable!(),
            unit_of: &|m, pid| m.owner(pid).map(|id| m.name_of(id).clone()),
            environment: &Environment::new(),
            measure: &|_| (Usage::default(), 0),
        };
        let Dispatch::Event(event) = world.manager.dispatch(&call, &caller) else {
            panic!("expected SetProperties event");
        };
        world.observe(event, |_, action| {
            if let Action::WriteUnit(file) = action {
                writes.push((file.path.clone(), file.text.len()));
            }
        });
        assert_eq!(
            writes.len(),
            2,
            "expected one write per drop-in: {writes:?}"
        );
        assert_eq!(
            world
                .manager
                .config(world.id("worker.service"))
                .resources
                .memory_max,
            200 << 20
        );
    }

    #[test]
    fn pressure_properties_use_microseconds_and_canonical_watch_names() {
        let world = scope(vec![
            ("MemoryPressureWatch", string("on")),
            ("CPUPressureWatch", string("off")),
            ("IOPressureWatch", string("skip")),
            ("IOPressureThresholdUSec", U64(112_233)),
        ]);
        let props = unit(&world, "test.scope", "Scope");
        assert_eq!(props["MemoryPressureWatch"], string("yes"));
        assert_eq!(props["CPUPressureWatch"], string("no"));
        assert_eq!(props["IOPressureWatch"], string("skip"));
        assert_eq!(props["MemoryPressureThresholdUSec"], U64(200_000));
        assert_eq!(props["IOPressureThresholdUSec"], U64(112_233));
    }

    #[test]
    fn managed_oom_properties_on_scope_and_set_unit_properties() {
        let mut world = scope(vec![
            ("ManagedOOMSwap", string("kill")),
            ("ManagedOOMMemoryPressure", string("kill")),
            ("ManagedOOMMemoryPressureLimit", U32(u32::MAX / 2 + 1)),
            ("ManagedOOMMemoryPressureDurationUSec", U64(15 * SEC)),
            ("ManagedOOMPreference", string("avoid")),
            ("OOMRules", strings(&["rule-a", "rule-b", "rule-a"])),
        ]);
        let props = unit(&world, "test.scope", "Scope");
        assert_eq!(props["ManagedOOMSwap"], string("kill"));
        assert_eq!(props["ManagedOOMMemoryPressure"], string("kill"));
        assert_eq!(
            props["ManagedOOMMemoryPressureLimit"],
            U32(u32::MAX / 2 + 1)
        );
        assert_eq!(props["ManagedOOMMemoryPressureDurationUSec"], U64(15 * SEC));
        assert_eq!(props["ManagedOOMPreference"], string("avoid"));
        assert_eq!(props["OOMRules"], strings(&["rule-a", "rule-b"]));

        // Reset duration via INFINITY, update OOMRules with deduplication, and
        // reject sub-second durations or unsafe rule names.
        let reply = answer(
            &mut world,
            manager(
                "SetUnitProperties",
                vec![
                    string("test.scope"),
                    Bool(true),
                    settings(vec![
                        ("ManagedOOMMemoryPressureDurationUSec", U64(INFINITY)),
                        ("ManagedOOMPreference", string("omit")),
                        ("OOMRules", strings(&["rule-c", "rule-c", "rule-d"])),
                    ]),
                ],
            ),
        );
        assert_eq!(reply.header.kind, Kind::MethodReturn);
        let props = unit(&world, "test.scope", "Scope");
        assert_eq!(props["ManagedOOMMemoryPressureDurationUSec"], U64(INFINITY));
        assert_eq!(props["ManagedOOMPreference"], string("omit"));
        assert_eq!(props["OOMRules"], strings(&["rule-c", "rule-d"]));

        // Empty array clears OOMRules.
        let clear = answer(
            &mut world,
            manager(
                "SetUnitProperties",
                vec![
                    string("test.scope"),
                    Bool(true),
                    settings(vec![("OOMRules", strings(&[]))]),
                ],
            ),
        );
        assert_eq!(clear.header.kind, Kind::MethodReturn);
        assert_eq!(
            unit(&world, "test.scope", "Scope")["OOMRules"],
            strings(&[])
        );

        error(
            &mut world,
            manager(
                "SetUnitProperties",
                vec![
                    string("test.scope"),
                    Bool(true),
                    settings(vec![("ManagedOOMMemoryPressureDurationUSec", U64(500))]),
                ],
            ),
            Error::InvalidArgs,
        );

        for unsafe_rule in [
            "", ".", "..", "a/b", "bad*", "bad?", "bad[0]", r"a\b", "a\"b",
        ] {
            error(
                &mut world,
                manager(
                    "SetUnitProperties",
                    vec![
                        string("test.scope"),
                        Bool(true),
                        settings(vec![("OOMRules", strings(&[unsafe_rule]))]),
                    ],
                ),
                Error::InvalidArgs,
            );
        }

        // Socket units cannot set OOMRules via SetUnitProperties.
        world.tree.unit(
            "s.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/s\n",
        );
        error(
            &mut world,
            manager(
                "SetUnitProperties",
                vec![
                    string("s.socket"),
                    Bool(true),
                    settings(vec![("OOMRules", strings(&["rule-a"]))]),
                ],
            ),
            Error::InvalidArgs,
        );
    }
}

#[test]
fn a_unit_tells_what_its_processes_run_in() {
    let mut world = World::new(&[
        ("plain.service", "[Service]\nExecStart=/daemon"),
        (
            "box.service",
            "[Service]\nExecStart=/daemon\nEnvironment=ONE=1 \"TWO=2 two\" ONE=3\n\
             EnvironmentFile=-/run/env\nEnvironmentFile=/etc/env\nDynamicUser=yes\n\
             WorkingDirectory=-/srv\nUMask=0027\nProtectKernelLogs=yes\n\
             CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SYSLOG\n\
             AmbientCapabilities=CAP_NET_BIND_SERVICE\nReadWritePaths=-+/a /b\n\
             BindPaths=-/a:/b\nBindReadOnlyPaths=/c:/d:norbind\nTemporaryFileSystem=/t:ro\n\
             StateDirectory=a:b a:c d::ro\nRuntimeDirectoryPreserve=restart\n\
             FileDescriptorStorePreserve=yes\nProtectHostname=private:box\nMountFlags=slave\nRestrictNamespaces=user net\n\
             RestrictAddressFamilies=AF_NETLINK AF_UNIX\nSystemCallArchitectures=native\n\
             SystemCallFilter=~@raw-io reboot:1\nSystemCallFilter=iopl\n\
             SystemCallErrorNumber=EPERM\nNotifyAccess=all\nIPAddressDeny=any\n\
             IPAddressAllow=10.1.2.3/8 localhost\nDeviceAllow=/dev/null rw\n\
             DeviceAllow=char-pts\nDevicePolicy=closed",
        ),
    ]);
    let names = ["plain.service", "box.service"].map(Name::new);
    let [_, id] = names.map(|name| world.manager.look_up(&name));
    let list = |kind: &str, items: Vec<Vec<Value>>| {
        Array(kind.into(), items.into_iter().map(Struct).collect())
    };
    let named = |allows, names: &[&str]| Struct(vec![Bool(allows), strings(names)]);

    let plain = unit(&world, "plain.service", "Service");
    for (name, value) in [
        ("Environment", strings(&[])),
        ("CapabilityBoundingSet", U64(u64::MAX)),
        ("RestrictNamespaces", U64(u64::MAX)),
        ("RestrictAddressFamilies", named(false, &[])),
        ("SystemCallFilter", named(false, &[])),
        ("SystemCallErrorNumber", I32(i32::MAX - 1)),
        ("ProtectSystem", string("no")),
        ("PrivateTmpEx", string("no")),
        ("KeyringMode", string("private")),
        ("UMask", U32(0o022)),
        ("StateDirectoryMode", U32(0o755)),
        ("NotifyAccess", string("none")),
        ("FileDescriptorStorePreserve", string("restart")),
    ] {
        assert_eq!(plain[name], value, "{name}");
    }

    let service = unit(&world, "box.service", "Service");
    let path = |path: &str, link: &str, flags| vec![string(path), string(link), U64(flags)];
    let address =
        |family, bytes: &[u8], length| vec![I32(family), Bytes(bytes.to_vec()), U32(length)];
    let mut localhost = [0; 16];
    localhost[15] = 1;
    for (name, value) in [
        ("Environment", strings(&["ONE=3", "TWO=2 two"])),
        (
            "EnvironmentFiles",
            list(
                "(sb)",
                vec![
                    vec![string("/run/env"), Bool(true)],
                    vec![string("/etc/env"), Bool(false)],
                ],
            ),
        ),
        ("WorkingDirectory", string("!/srv")),
        ("UMask", U32(0o027)),
        // What other settings bring with them counts.
        ("CapabilityBoundingSet", U64(1 << 10)),
        ("NoNewPrivileges", Bool(true)),
        ("ProtectSystem", string("strict")),
        ("ProtectHome", string("read-only")),
        ("PrivateTmp", Bool(true)),
        ("PrivateTmpEx", string("disconnected")),
        ("RemoveIPC", Bool(true)),
        ("AmbientCapabilities", U64(1 << 10)),
        ("ReadWritePaths", strings(&["-+/a", "/b"])),
        (
            "BindPaths",
            list(
                "(ssbt)",
                vec![vec![string("/a"), string("/b"), Bool(true), U64(16384)]],
            ),
        ),
        (
            "BindReadOnlyPaths",
            list(
                "(ssbt)",
                vec![vec![string("/c"), string("/d"), Bool(false), U64(0)]],
            ),
        ),
        (
            "TemporaryFileSystem",
            list("(ss)", vec![vec![string("/t"), string("ro")]]),
        ),
        ("StateDirectory", strings(&["a", "d"])),
        (
            "StateDirectorySymlink",
            list(
                "(sst)",
                vec![path("a", "b", 0), path("a", "c", 0), path("d", "", 1)],
            ),
        ),
        ("RuntimeDirectoryPreserve", string("restart")),
        ("ProtectHostname", Bool(true)),
        (
            "ProtectHostnameEx",
            Struct(vec![string("private"), string("box")]),
        ),
        ("MountFlags", U64(1 << 19)),
        ("RestrictNamespaces", U64(0x5000_0000)),
        (
            "RestrictAddressFamilies",
            named(true, &["AF_NETLINK", "AF_UNIX"]),
        ),
        ("SystemCallArchitectures", strings(&["native"])),
        (
            "SystemCallFilter",
            named(
                false,
                &[
                    "ioperm",
                    "pciconfig_iobase",
                    "pciconfig_read",
                    "pciconfig_write",
                    "reboot:EPERM",
                    "s390_pci_mmio_read",
                    "s390_pci_mmio_write",
                ],
            ),
        ),
        ("SystemCallErrorNumber", I32(1)),
        ("NotifyAccess", string("all")),
        ("FileDescriptorStorePreserve", string("yes")),
        (
            "IPAddressAllow",
            list(
                "(iayu)",
                vec![
                    address(2, &[10, 0, 0, 0], 8),
                    address(2, &[127, 0, 0, 0], 8),
                    address(10, &localhost, 128),
                ],
            ),
        ),
        (
            "DeviceAllow",
            list(
                "(ss)",
                vec![
                    vec![string("/dev/null"), string("rw")],
                    vec![string("char-pts"), string("rwm")],
                ],
            ),
        ),
        ("DevicePolicy", string("closed")),
    ] {
        assert_eq!(service[name], value, "{name}");
    }

    // The kernel did not take these, so the unit does not have them.
    for setting in [
        "IPAddressAllow",
        "IPAddressDeny",
        "DeviceAllow",
        "DevicePolicy",
    ] {
        world.manager.refused(id, setting);
    }
    let service = unit(&world, "box.service", "Service");
    assert_eq!(service["IPAddressAllow"], list("(iayu)", Vec::new()));
    assert_eq!(service["IPAddressDeny"], list("(iayu)", Vec::new()));
    assert_eq!(service["DeviceAllow"], list("(ss)", Vec::new()));
    assert_eq!(service["DevicePolicy"], string("auto"));
}

#[test]
fn a_setting_nobody_applies_has_no_property() {
    let mut world = World::new(&[(
        "a.service",
        "[Service]\nExecStart=/daemon\nMemoryKSM=yes\nRestrictFileSystems=ext4",
    )]);
    let id = world.manager.look_up(&Name::new("a.service"));
    let service = unit(&world, "a.service", "Service");
    let not_applied = [exec::NOT_APPLIED, resources::NOT_APPLIED].concat();
    // Tools read whether the traffic is counted. It is not, so false is the
    // truth, and SettingsNotApplied still names it for a unit that asks for it.
    let answered = ["IPAccounting"];
    for name in &not_applied {
        match answered.contains(name) {
            true => assert_eq!(service[*name], Value::Bool(false), "{name}"),
            false => assert!(!service.contains_key(name), "{name}"),
        }
    }
    let show = world.manager.properties(id);
    assert!(
        show.contains(&(
            "SettingsNotApplied",
            "MemoryKSM RestrictFileSystems".to_string()
        )),
        "{show:?}"
    );
}
