//! The bus driver and its clients, with the manager running in memory.

mod common;

use std::collections::VecDeque;

use common::world::World;
use dbus::auth::Status;
use dbus::Value::{String as Str, U32};
use dbus::{field, Kind, Limits, Message, Value};
use unit::bus::system::{activation_failure, Delivery, SystemBus};
use unit::bus::{path, Caller, Dispatch, Error};
use unit::manager::{Action, Event, JobResult, Refusal};
use unit::systemctl::Usage;
use unit::words::Environment;

const DRIVER: &str = "org.freedesktop.DBus";
const PATH: &str = "/org/freedesktop/DBus";
const ACTIVATOR: &str = "org.freedesktop.systemd1.Activator";

fn string(s: &str) -> Value {
    Str(s.into())
}

fn from(name: &str, mut message: Message) -> Message {
    message.header.fields.push((field::SENDER, string(name)));
    message
}

fn call(name: &str, member: &str, body: Vec<Value>) -> Message {
    from(
        name,
        Message::method_call(42, path::MANAGER, member).body(body),
    )
}

fn start(name: &str) -> Message {
    call(
        name,
        "StartUnit",
        vec![string("test.service"), string("replace")],
    )
}

fn left(name: &str) -> Message {
    from(
        DRIVER,
        Message::signal(1, PATH, DRIVER, "NameOwnerChanged").body(vec![
            string(name),
            string(name),
            string(""),
        ]),
    )
}

fn receive(bus: &mut SystemBus, message: Message) -> Vec<Delivery> {
    let mut last = bus.clients().max().unwrap_or(10);
    bus.receive(100, &mut last, message, vec![]).unwrap()
}

// Recorded on the system socket of a disposable aarch64 NixOS guest
// running systemd 262.2 and dbus-broker 37. Each line is one write (>) or
// one received line or frame (<), including intervening NameAcquired signals.
fn registered() -> SystemBus {
    let mut bus = SystemBus::new(0);
    let mut auth = SystemBus::authentication();
    let mut output = VecDeque::from([auth.feed(&[]).unwrap().send]);
    let mut binary = false;
    for line in include_str!("fixtures/dbus-broker.txt").lines() {
        let (direction, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        if direction == ">" {
            assert_eq!(output.pop_front().unwrap(), bytes);
        } else if binary {
            let message = Message::parse(&bytes, Limits::default()).unwrap();
            for delivery in receive(&mut bus, message) {
                let Delivery::Send(request) = delivery else {
                    panic!()
                };
                output.push_back(request.encode(Limits::default()).unwrap());
            }
        } else {
            for byte in bytes {
                let step = auth.feed(&[byte]).unwrap();
                if !step.send.is_empty() {
                    output.push_back(step.send);
                }
                if step.status == (Status::Ready { unix_fd: true }) {
                    binary = true;
                    output.push_back(bus.hello().encode(Limits::default()).unwrap());
                }
            }
        }
    }
    assert!(output.is_empty());
    assert_eq!(bus.deadline(), None);
    bus
}

#[test]
fn registration_and_timeout() {
    let mut bus = SystemBus::new(50);
    let deadline = bus.deadline().unwrap();
    assert!(deadline > 50);
    assert!(receive(
        &mut bus,
        from(
            ":1.2",
            Message::method_return(1, 1).body(vec![string(":1.3")])
        )
    )
    .is_empty());
    assert_eq!(bus.deadline(), Some(deadline));
    assert!(bus
        .receive(
            60,
            &mut 0,
            from(DRIVER, Message::error(1, 1, Error::AccessDenied.name())),
            vec![]
        )
        .is_err());
    registered();
}

fn query_uid(bus: &mut SystemBus, name: &str) -> u32 {
    let deliveries = receive(bus, start(name));
    let [Delivery::Send(query)] = deliveries.as_slice() else {
        panic!()
    };
    assert_eq!(
        query.header.field(field::MEMBER),
        Some(&string("GetConnectionUnixUser"))
    );
    assert_eq!(
        query.header.field(field::DESTINATION),
        Some(&string(DRIVER))
    );
    assert_eq!(query.body, [string(name)]);
    assert!(bus.deadline().is_some());
    query.header.serial
}

fn answer(serial: u32, uid: u32) -> Message {
    from(
        DRIVER,
        Message::method_return(99, serial).body(vec![U32(uid)]),
    )
}

#[test]
fn only_the_driver_can_authorize_parked_calls() {
    let mut bus = registered();
    let serial = query_uid(&mut bus, ":1.2");
    assert!(receive(&mut bus, start(":1.2")).is_empty());
    assert!(receive(
        &mut bus,
        from(":1.2", Message::method_return(2, serial).body(vec![U32(0)]))
    )
    .is_empty());
    let deliveries = receive(&mut bus, answer(serial, 0));
    assert!(matches!(
        deliveries.as_slice(),
        [Delivery::Call { .. }, Delivery::Call { .. }]
    ));
    assert_eq!(bus.deadline(), None);
    assert!(matches!(
        receive(&mut bus, start(":1.2")).as_slice(),
        [Delivery::Call { .. }]
    ));
    let serial = query_uid(&mut bus, ":1.4");
    for replies in [
        receive(&mut bus, answer(serial, 1000)),
        receive(&mut bus, start(":1.4")),
    ] {
        let [Delivery::Send(error)] = replies.as_slice() else {
            panic!()
        };
        assert_eq!(
            error.header.field(field::ERROR_NAME),
            Some(&string(Error::AccessDenied.name()))
        );
        assert_eq!(
            error.header.field(field::DESTINATION),
            Some(&string(":1.4"))
        );
        assert_eq!(error.header.field(field::REPLY_SERIAL), Some(&U32(42)));
    }
    assert!(matches!(
        receive(&mut bus, call(":1.4", "ListUnits", vec![])).as_slice(),
        [Delivery::Call { .. }]
    ));
    receive(&mut bus, left(":1.2"));
    let serial = query_uid(&mut bus, ":1.2");
    receive(&mut bus, left(":1.2"));
    assert!(receive(&mut bus, answer(serial, 0)).is_empty());
}

#[test]
fn attachment_uses_the_drivers_uid_and_resolves_a_zero_pid() {
    let mut bus = registered();
    let attach = || {
        call(
            ":1.7",
            "AttachProcessesToUnit",
            vec![
                string("user@1000.service"),
                string("/app.slice/test.scope"),
                Value::Array("u".into(), vec![U32(0)]),
            ],
        )
    };
    let request = |messages: Vec<Delivery>, member: &str| {
        let [Delivery::Send(query)] = messages.as_slice() else {
            panic!()
        };
        assert_eq!(query.header.field(field::MEMBER), Some(&string(member)));
        query.header.serial
    };
    let serial = request(receive(&mut bus, attach()), "GetConnectionUnixUser");
    let denied = receive(
        &mut bus,
        from(
            DRIVER,
            Message::error(1, serial, Error::AccessDenied.name()),
        ),
    );
    let [Delivery::Send(error)] = denied.as_slice() else {
        panic!()
    };
    assert_eq!(
        error.header.field(field::ERROR_NAME),
        Some(&string(Error::AccessDenied.name()))
    );
    let serial = request(receive(&mut bus, attach()), "GetConnectionUnixUser");
    let serial = request(
        receive(&mut bus, answer(serial, 1000)),
        "GetConnectionUnixProcessID",
    );
    assert!(matches!(
        receive(&mut bus, answer(serial, 321)).as_slice(),
        [Delivery::Call {
            uid: Some(1000),
            pid: 321,
            ..
        }]
    ));
    assert!(
        matches!(receive(&mut bus, start(":1.7")).as_slice(), [Delivery::Send(error)]
        if error.header.field(field::ERROR_NAME) == Some(&string(Error::AccessDenied.name())))
    );
}

#[test]
fn a_reference_tracks_exit_properties_without_subscribe() {
    use unit::name::Name;
    use unit::value::Exit;

    let mut world = World::new(&[(
        "test.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
    )]);
    let mut bus = registered();
    let serial = query_uid(&mut bus, ":1.2");
    receive(&mut bus, answer(serial, 0));
    let client = bus.clients().next().unwrap();
    world.start("test.service");
    let unit = world.id("test.service");
    let change = Action::UnitChanged(unit);
    assert!(!bus.tracks(&world.manager, &change));
    world.event(Event::Reference {
        client,
        name: Name::new("test.service"),
        add: true,
    });
    assert!(!bus.wants(&change, None));
    assert!(bus.tracks(&world.manager, &change));
    let mut signals = Vec::new();
    let exit = Event::Exited {
        unit,
        pid: world.processes.remove(0).pid,
        exit: Exit::Status(42),
        starved: false,
    };
    world.observe(exit, |manager, action| {
        if bus.tracks(manager, action) {
            signals = manager.bus_signals(action);
        }
    });
    let property = |i: usize, key: &str| {
        let Value::Array(_, entries) = &signals[i].body[1] else {
            panic!()
        };
        entries
            .iter()
            .find_map(|entry| match entry {
                Value::DictEntry(pair) if pair.0 == string(key) => Some(pair.1.clone()),
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(
        property(0, "Result"),
        Value::Variant(Box::new(string("exit-code")))
    );
    assert_eq!(
        property(0, "ExecMainStatus"),
        Value::Variant(Box::new(Value::I32(42)))
    );
    assert_eq!(
        property(1, "ActiveState"),
        Value::Variant(Box::new(string("failed")))
    );
    world.manager.disconnect(client);
    assert!(!bus.tracks(&world.manager, &change));
}

fn verdict(serial: u32, authorized: bool, challenge: bool) -> Message {
    let details = Value::Array("{ss}".into(), vec![]);
    let answer = vec![Value::Bool(authorized), Value::Bool(challenge), details];
    Message::method_return(9, serial).body(vec![Value::Struct(answer)])
}

#[test]
fn polkit_decides_about_unit_files_for_others_than_root() {
    let mut bus = registered();
    let mut mask = call(
        ":1.7",
        "MaskUnitFiles",
        vec![
            Value::Array("s".into(), vec![string("test.service")]),
            Value::Bool(false),
            Value::Bool(false),
        ],
    );
    mask.header.flags |= 4;
    let serial = {
        let queries = receive(&mut bus, mask.clone());
        let [Delivery::Send(query)] = queries.as_slice() else {
            panic!()
        };
        query.header.serial
    };
    assert!(matches!(
        receive(&mut bus, answer(serial, 1000)).as_slice(),
        [Delivery::Call {
            uid: Some(1000),
            ..
        }]
    ));

    let (question, asked) = bus.ask_polkit(&mask);
    assert_eq!(asked.header.serial, question);
    let service = "org.freedesktop.PolicyKit1";
    assert_eq!(
        asked.header.field(field::DESTINATION),
        Some(&string(service))
    );
    let name = Value::Variant(Box::new(string(":1.7")));
    let entry = Value::DictEntry(Box::new((string("name"), name)));
    let subject = Value::Struct(vec![
        string("system-bus-name"),
        Value::Array("{sv}".into(), vec![entry]),
    ]);
    assert_eq!(asked.body[0], subject);
    assert_eq!(
        asked.body[1],
        string("org.freedesktop.systemd1.manage-unit-files")
    );
    assert_eq!(asked.body[3], U32(1));
    // A person may take longer than any reply of the driver.
    assert_eq!(bus.deadline(), None);

    let mut decide = |reply: &dyn Fn(u32) -> Message| {
        let (question, _) = bus.ask_polkit(&mask);
        let reply = from(":1.3", reply(question));
        let mut deliveries = receive(&mut bus, reply);
        let Some(Delivery::Verdict {
            question: answered,
            refusal,
        }) = deliveries.pop()
        else {
            panic!()
        };
        assert_eq!(answered, question);
        refusal.map(|(name, _)| name)
    };
    let denied = Some(Error::AccessDenied.name().to_string());
    assert_eq!(decide(&|serial| verdict(serial, true, false)), None);
    assert_eq!(decide(&|serial| verdict(serial, false, false)), denied);
    let person = Error::InteractiveAuthorizationRequired.name().to_string();
    assert_eq!(decide(&|serial| verdict(serial, false, true)), Some(person));
    for (name, known) in [
        ("org.freedesktop.DBus.Error.ServiceUnknown", true),
        ("org.freedesktop.PolicyKit1.Error.Cancelled", true),
        ("org.freedesktop.DBus.Error.NoReply", false),
    ] {
        let told = decide(&|serial| Message::error(9, serial, name));
        assert_eq!(
            told,
            if known {
                denied.clone()
            } else {
                Some(name.into())
            }
        );
    }

    // The answer about a sender that left is for nobody.
    let (question, _) = bus.ask_polkit(&mask);
    receive(&mut bus, left(":1.7"));
    assert!(receive(&mut bus, from(":1.3", verdict(question, true, false))).is_empty());
}

#[test]
fn signals_follow_subscribers_and_requesters() {
    let mut bus = registered();
    let mut world = World::new(&[]);
    let change = Action::Reloading(true);
    let job = Action::JobNew { id: 1, unit: 0 };
    for (member, subscribed) in [
        ("ListUnits", false),
        ("Subscribe", true),
        ("Unsubscribe", false),
        ("Subscribe", true),
    ] {
        let replies = receive(&mut bus, call(":1.2", member, vec![]));
        let [Delivery::Call {
            client, message, ..
        }] = replies.as_slice()
        else {
            panic!()
        };
        let caller = Caller {
            client: *client,
            pid: 0,
            stream: &|_, _| None,
            resolve: &|_| unreachable!(),
            uid: Some(0),
            owner: &|_| [None; 2],
            owns: &|_, _| unreachable!(),
            unit_of: &|_, _| None,
            environment: &Environment::new(),
            measure: &|_| (Usage::default(), 0),
        };
        let Dispatch::Reply(reply) = world.manager.dispatch(message, &caller) else {
            panic!()
        };
        assert_eq!(reply.header.kind, Kind::MethodReturn);
        bus.answered(*client, message, &reply);
        assert_eq!(bus.wants(&change, None), subscribed);
        assert_eq!(bus.wants(&job, Some(900)), subscribed);
        assert!(bus.wants(&job, Some(*client)));
    }
    let client = bus.clients().next().unwrap();
    let unsubscribe = call(":1.2", "Unsubscribe", vec![]);
    bus.answered(client, &unsubscribe, &Message::method_return(1, 42));
    assert!(!bus.wants(&change, None));
    let removed = Action::JobRemoved {
        id: 1,
        unit: 0,
        result: JobResult::Done,
        requesters: vec![client],
    };
    assert!(bus.wants(&removed, None));
    bus.answered(
        client,
        &call(":1.2", "Subscribe", vec![]),
        &Message::method_return(2, 42),
    );
    assert!(bus.wants(&change, None));
    assert!(matches!(
        receive(&mut bus, left(":1.2")).as_slice(),
        [Delivery::Left(_)]
    ));
    assert!(!bus.wants(&change, None));
    assert!(!bus.wants(&removed, None));
    assert!(!bus.wants(&job, Some(client)));
}

#[test]
fn disconnect_discards_the_connection_and_leaves_the_job() {
    let mut world = World::new(&[(
        "test.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nType=notify\nExecStart=/daemon",
    )]);
    let mut bus = registered();
    let serial = query_uid(&mut bus, ":1.2");
    let calls = receive(&mut bus, answer(serial, 0));
    let [Delivery::Call { client, .. }] = calls.as_slice() else {
        panic!()
    };
    world.event(world.manager.activation(*client, "test.service").unwrap());
    let pending = query_uid(&mut bus, ":1.4");
    for client in bus.clients() {
        world.manager.disconnect(client);
    }
    drop(bus);
    let mut bus = registered();
    assert!(bus.clients().next().is_none());
    assert!(receive(&mut bus, answer(pending, 0)).is_empty());
    query_uid(&mut bus, ":1.2");
    world.notify("test.service", "READY=1");
    assert_eq!(world.state("test.service"), "active (running)");
}

#[test]
fn activation_and_shutdown() {
    let mut bus = registered();
    let mut world = World::new(&[
        (
            "test.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon",
        ),
        (
            "dbus.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/dbus/system_bus_socket",
        ),
        (
            "dbus-broker.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=notify\nExecStart=/daemon",
        ),
    ]);
    world
        .tree
        .link("/etc/systemd/system/dbus.service", "dbus-broker.service");
    world.start("dbus.socket");
    assert!(!world.manager.bus_running());
    world.connect("dbus.socket");
    assert!(!world.manager.bus_running());
    world.notify("dbus-broker.service", "READY=1");
    assert!(world.manager.bus_running());
    let activate =
        |name| Message::signal(1, PATH, ACTIVATOR, "ActivationRequest").body(vec![string(name)]);
    assert!(receive(&mut bus, from(":1.2", activate("test.service"))).is_empty());
    for name in ["test.service", "missing.service"] {
        let signals = receive(&mut bus, from(DRIVER, activate(name)));
        let [Delivery::Activate(unit)] = signals.as_slice() else {
            panic!()
        };
        let mut failure = None;
        world.observe(world.manager.activation(1, unit).unwrap(), |_, action| {
            if let Action::JobReply {
                result: Err(error), ..
            } = action
            {
                failure = Some(activation_failure(unit, error.clone()));
            }
        });
        if name == "test.service" {
            assert!(failure.is_none());
            assert_eq!(world.state(name), "active (running)");
        } else {
            let failure = failure.unwrap();
            assert_eq!(
                failure.header.field(field::DESTINATION),
                Some(&string(DRIVER))
            );
            assert_eq!(
                failure.header.field(field::MEMBER),
                Some(&string("ActivationFailure"))
            );
            assert_eq!(failure.body[0], string(name));
            assert_eq!(failure.body[1], string(Error::NoSuchUnit.name()));
        }
    }
    world.manager.handle(
        world.clock,
        Event::QueueJob {
            client: 3,
            name: unit::name::Name::new("dbus.service"),
            request: unit::manager::Request::Stop,
            mode: Default::default(),
        },
    );
    assert!(matches!(
        world.manager.activation(1, "test.service"),
        Err(Refusal::ShuttingDown)
    ));
    assert!(!world.manager.bus_running());
}

#[test]
fn self_uses_the_callers_pid_and_does_not_grant_access() {
    let mut bus = registered();
    let get = || call(":1.3", "GetUnitByPID", vec![U32(0)]);
    let requests = receive(&mut bus, get());
    let [Delivery::Send(request)] = requests.as_slice() else {
        panic!()
    };
    assert_eq!(
        request.header.field(field::MEMBER),
        Some(&string("GetConnectionUnixProcessID"))
    );
    assert!(matches!(
        receive(&mut bus, answer(request.header.serial, 321)).as_slice(),
        [Delivery::Call { pid: 321, .. }]
    ));
    assert!(matches!(
        receive(&mut bus, get()).as_slice(),
        [Delivery::Call { pid: 321, .. }]
    ));
    query_uid(&mut bus, ":1.3");
}

#[test]
fn parked_calls_are_bounded_and_do_not_block_reads() {
    let mut bus = registered();
    let serial = query_uid(&mut bus, ":1.2");
    for _ in 1..64 {
        assert!(receive(&mut bus, start(":1.2")).is_empty());
    }
    let overflow = receive(&mut bus, start(":1.2"));
    let [Delivery::Send(error)] = overflow.as_slice() else {
        panic!()
    };
    assert_eq!(
        error.header.field(field::ERROR_NAME),
        Some(&string(Error::LimitsExceeded.name()))
    );
    assert!(matches!(
        receive(&mut bus, call(":1.3", "ListJobs", vec![])).as_slice(),
        [Delivery::Call { .. }]
    ));
    assert_eq!(receive(&mut bus, answer(serial, 0)).len(), 64);
}

const SERVICE_NAME: &str = "org.example.Service";

fn owner_signal(new: &str) -> Message {
    Message::signal(1, PATH, DRIVER, "NameOwnerChanged").body(vec![
        string(SERVICE_NAME),
        string(":1.20"),
        string(new),
    ])
}

fn watched(bus: &mut SystemBus) -> u32 {
    let calls = bus.watch(100, 7, Some(SERVICE_NAME.into()));
    let [add, lookup] = calls.as_slice() else {
        panic!()
    };
    assert_eq!(add.header.field(field::MEMBER), Some(&string("AddMatch")));
    assert!(
        matches!(add.body.as_slice(), [Str(rule)] if rule.ends_with("member='NameOwnerChanged',arg0='org.example.Service'"))
    );
    assert_eq!(
        lookup.header.field(field::MEMBER),
        Some(&string("GetNameOwner"))
    );
    assert_eq!(lookup.body, [string(SERVICE_NAME)]);
    lookup.header.serial
}

#[test]
fn catch_up_then_ask_for_the_unique_owners_pid() {
    let mut bus = registered();
    let serial = watched(&mut bus);
    let reply = Message::method_return(99, serial).body(vec![string(":1.20")]);
    assert!(receive(&mut bus, from(":1.5", reply.clone())).is_empty());
    assert!(matches!(
        receive(&mut bus, from(DRIVER, reply)).as_slice(),
        [Delivery::Owner { unit: 7, owner: Some(owner), from_signal: false }] if owner == ":1.20"
    ));
    let pid = bus.owner_pid(100, 7, ":1.20");
    assert_eq!(
        pid.header.field(field::MEMBER),
        Some(&string("GetConnectionUnixProcessID"))
    );
    assert_eq!(pid.body, [string(":1.20")]);
    assert!(matches!(
        receive(&mut bus, answer(pid.header.serial, 123)).as_slice(),
        [Delivery::OwnerPid { unit: 7, pid: 123 }]
    ));
    assert_eq!(bus.deadline(), None);
}

#[test]
fn only_a_driver_signal_reports_a_definite_loss_and_retires_pending_lookups() {
    let mut bus = registered();
    let serial = watched(&mut bus);
    assert!(receive(&mut bus, from(":1.9", owner_signal(""))).is_empty());
    assert!(matches!(
        receive(&mut bus, from(DRIVER, owner_signal(":1.21"))).as_slice(),
        [Delivery::Owner { unit: 7, owner: Some(owner), from_signal: true }] if owner == ":1.21"
    ));
    let missing = Message::error(1, serial, "org.freedesktop.DBus.Error.NameHasNoOwner");
    assert!(receive(&mut bus, from(DRIVER, missing)).is_empty());
    let pid = bus.owner_pid(100, 7, ":1.21");
    assert!(matches!(
        receive(&mut bus, from(DRIVER, owner_signal(""))).as_slice(),
        [Delivery::Owner {
            unit: 7,
            owner: None,
            from_signal: true
        }]
    ));
    assert!(receive(&mut bus, answer(pid.header.serial, 123)).is_empty());
    let remove = bus.watch(100, 7, None);
    assert_eq!(
        remove[0].header.field(field::MEMBER),
        Some(&string("RemoveMatch"))
    );
    assert!(receive(&mut bus, from(DRIVER, owner_signal(":1.22"))).is_empty());
    assert_eq!(bus.deadline(), None);
}

#[test]
fn watches_wait_for_registration_and_distinguish_missing_names_from_bus_errors() {
    let mut bus = SystemBus::new(0);
    assert!(bus.watch(0, 7, Some(SERVICE_NAME.into())).is_empty());
    for (serial, body) in [(1, vec![string(":1.1")]), (2, vec![U32(1)]), (3, vec![])] {
        let reply = Message::method_return(1, serial).body(body);
        assert_eq!(receive(&mut bus, from(DRIVER, reply)).len(), 1);
    }
    let calls = receive(&mut bus, from(DRIVER, Message::method_return(1, 4)));
    let [Delivery::Send(_), Delivery::Send(lookup)] = calls.as_slice() else {
        panic!()
    };
    let missing = Message::error(
        1,
        lookup.header.serial,
        "org.freedesktop.DBus.Error.NameHasNoOwner",
    );
    assert!(matches!(
        receive(&mut bus, from(DRIVER, missing)).as_slice(),
        [Delivery::Owner {
            unit: 7,
            owner: None,
            from_signal: false
        }]
    ));
    bus.watch(100, 7, None);
    let serial = watched(&mut bus);
    let error = Message::error(1, serial, Error::AccessDenied.name());
    assert!(receive(&mut bus, from(DRIVER, error)).is_empty());
    assert_eq!(bus.deadline(), None);
}
