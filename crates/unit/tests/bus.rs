//! The systemd1 objects as clients see them through Properties.GetAll.

mod common;

use std::collections::BTreeMap;

use common::world::World;
use dbus::Value::{Array, Bool, Bytes, ObjectPath, Struct, I32, U32, U64};
use dbus::{ByteOrder, Reader, Signature, Value, Writer};
use unit::bus::path::{
    bus_label_escape, bus_label_unescape, job_path, parse_job_path, parse_unit_path, unit_path,
};
use unit::bus::{Error, Inputs, Object};
use unit::config::Dep;
use unit::name::Name;
use unit::systemctl::Usage;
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
        | "ControlGroup"
        | "DefaultStandardOutput"
        | "SystemState"
        | "Id"
        | "Following"
        | "Description"
        | "LoadState"
        | "ActiveState"
        | "SubState"
        | "FragmentPath"
        | "Type"
        | "BusName"
        | "Restart"
        | "PIDFile"
        | "KillMode"
        | "User"
        | "Group"
        | "StatusText"
        | "Result"
        | "What"
        | "Where"
        | "Options"
        | "DevicePolicy"
        | "DelegateSubgroup"
        | "Slice"
        | "OOMPolicy" => "s",
        "Environment" | "Names" | "Documentation" | "DropInPaths" | "DelegateControllers" => "as",
        "CanStart"
        | "CanStop"
        | "RefuseManualStart"
        | "RefuseManualStop"
        | "CanReload"
        | "CanIsolate"
        | "Transient"
        | "StopWhenUnneeded"
        | "DefaultDependencies"
        | "ConditionResult"
        | "RemainAfterExit"
        | "Accept"
        | "MemoryAccounting"
        | "TasksAccounting"
        | "Delegate" => "b",
        "NFailedUnits"
        | "NNames"
        | "NJobs"
        | "MainPID"
        | "ControlPID"
        | "ExecMainPID"
        | "NRestarts"
        | "NFileDescriptorStore"
        | "NAccepted"
        | "NConnections"
        | "NRefused" => "u",
        "KillSignal" | "ExecMainCode" | "ExecMainStatus" => "i",
        "CPUWeight"
        | "MemoryHigh"
        | "MemoryMax"
        | "TasksMax"
        | "MemoryCurrent"
        | "MemoryPeak"
        | "TasksCurrent"
        | "CPUUsageNSec"
        | "LastTriggerUSecMonotonic"
        | "NextElapseUSecRealtime"
        | "NextElapseUSecMonotonic" => "t",
        "InvocationID" => "ay",
        "Job" => "(uo)",
        "LoadError" => "(ss)",
        "Listen" => "a(ss)",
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
        tasks: Some(3),
        memory: Some(4096),
        memory_peak: Some(8192),
    };
    let inputs = Inputs {
        usage: Some(&usage),
        stored: Some(4),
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
    assert_eq!(service["TasksCurrent"], U64(3));
    assert_eq!(service["MemoryCurrent"], U64(4096));
    assert_eq!(service["MemoryPeak"], U64(8192));
    assert_eq!(service["NFileDescriptorStore"], U32(4));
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
    assert_eq!(world.property("a.socket", "Listen"), "/run/a");

    let instance = world.processes[0].unit;
    world.exit_pid(world.processes[0].pid, Exit::SUCCESS);
    assert_eq!(
        world
            .manager
            .get_all(Object::Unit(instance), "", &Inputs::default()),
        Err(Error::UnknownObject)
    );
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
        (world.clock.realtime + 3 * SEC).to_string()
    );
    world.pass(3.);
    let timer = unit(&world, "a.timer", "Timer");
    assert_eq!(timer["LastTriggerUSec"], U64(world.clock.realtime));
    assert_eq!(
        timer["LastTriggerUSecMonotonic"],
        U64(world.clock.monotonic)
    );
    assert!(!timer.contains_key("ControlGroup"));
}

#[test]
fn mount_and_slice() {
    let mut world = World::new(&[
        ("srv.mount", "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs\nOptions=nosuid"),
        ("app-web.slice", "[Unit]\nDefaultDependencies=no\n[Slice]\nCPUWeight=250\nMemoryHigh=4M"),
    ]);
    world.start("srv.mount");
    world.start("app-web.slice");
    let mount = unit(&world, "srv.mount", "Mount");
    assert_eq!(mount["Where"], string("/srv"));
    assert_eq!(mount["What"], string("tmpfs"));
    assert_eq!(mount["Type"], string("tmpfs"));
    assert_eq!(mount["Options"], string("nosuid"));
    assert_eq!(mount["ControlGroup"], string("/system.slice/srv.mount"));
    let slice = unit(&world, "app-web.slice", "Slice");
    assert_eq!(slice["ControlGroup"], string("/app.slice/app-web.slice"));
    assert_eq!(slice["Slice"], string("app.slice"));
    assert_eq!(slice["MemoryHigh"], U64(4 << 20));
    assert_eq!(slice["MemoryMax"], U64(INFINITY));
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
    assert_eq!(world.property("late.timer", "NextElapseUSecRealtime"), "0");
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
        let limits = Limits::default();
        Message::parse(&message.encode(limits).unwrap(), limits).unwrap()
    }

    fn manager(member: &str, args: Vec<Value>) -> Message {
        Message::method_call(77, ROOT, member)
            .interface(MANAGER)
            .body(args)
    }

    fn exchange(world: &mut World, call: Message) -> Vec<Message> {
        let call = wire(call);
        let serial = call.header.serial;
        let caller = Caller {
            client: 31,
            pid: 100,
            unit_of: &|m, pid| m.owner(pid).map(|id| m.name_of(id).clone()),
            environment: &Environment::new(),
            measure: &|_| (Usage::default(), 0),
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
}
