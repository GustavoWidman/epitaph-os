//! JSON encoding/decoding and the `io.systemd.ManagedOOM` Varlink interface.

use crate::common::world::World;
use dbus::{Message, Value as BusValue};
use unit::bus::{Caller, Dispatch as BusDispatch};
use unit::dynamic::DynamicUsers;
use unit::json::{self, Value};
use unit::manager::Event;
use unit::name::Name;
use unit::value::{scale_from_permyriad, Exit, SEC};
use unit::varlink::{
    describe, Decoder, Dispatch, ProtocolError, Request, ERROR_INTERFACE_NOT_FOUND,
    ERROR_INVALID_PARAMETER, ERROR_METHOD_NOT_FOUND, ERROR_PERMISSION_DENIED,
    ERROR_SUBSCRIPTION_TAKEN, GET_INFO_METHOD, GET_INTERFACE_DESCRIPTION_METHOD,
    MANAGED_OOM_INTERFACE, OOMD_UNIT, SERVICE_INTERFACE, SUBSCRIBE_METHOD,
};
use unit::words::Environment;

fn decode_frame(bytes: &[u8]) -> Value {
    assert_eq!(bytes.last(), Some(&0), "varlink frame must end in NUL");
    let text = std::str::from_utf8(&bytes[..bytes.len() - 1]).expect("valid UTF-8");
    json::parse(text).expect("valid JSON")
}

fn call(world: &World, raw: &str, caller: Option<&str>, has_subscriber: bool) -> Dispatch {
    let request = Request::parse(raw.as_bytes()).expect("valid request");
    let caller = caller.map(Name::new);
    world
        .manager
        .dispatch_varlink(&request, caller.as_ref(), has_subscriber)
}

#[test]
fn json_round_trip_and_hostile_inputs() {
    let original = Value::Object(vec![
        ("null".into(), Value::Null),
        ("yes".into(), Value::Bool(true)),
        ("no".into(), Value::Bool(false)),
        ("u64".into(), Value::Unsigned(u64::MAX)),
        ("i64".into(), Value::Signed(i64::MIN)),
        (
            "text".into(),
            Value::String("quote:\" slash:\\ nl:\n tab:\t ctrl:\x01 emoji:😀".into()),
        ),
        (
            "list".into(),
            Value::Array(vec![Value::Unsigned(0), Value::String("ok".into())]),
        ),
    ]);
    let encoded = original.encode();
    assert_eq!(json::parse(&encoded).unwrap(), original);

    // Surrogate pairs decode to their Unicode scalar value.
    assert_eq!(
        json::parse(r#""\uD83D\uDE00""#).unwrap(),
        Value::String("😀".into())
    );
    // Valid floats and scientific notation parse cleanly.
    assert_eq!(
        json::parse("1.25e-3").unwrap(),
        Value::Float("1.25e-3".into())
    );

    // Nesting limit is enforced without stack overflow.
    let ok_depth = format!(
        "{}{}",
        "[".repeat(json::MAX_DEPTH),
        "]".repeat(json::MAX_DEPTH)
    );
    assert!(json::parse(&ok_depth).is_ok());
    let too_deep = format!(
        "{}{}",
        "[".repeat(json::MAX_DEPTH + 1),
        "]".repeat(json::MAX_DEPTH + 1)
    );
    assert_eq!(json::parse(&too_deep), Err(json::Error::TooDeep));

    for bad in [
        "",
        "   ",
        "tru",
        "01",
        "-",
        "1.",
        "1e",
        "[1,]",
        r#"{"a":1,}"#,
        r#""unterminated"#,
        "\"raw\nnewline\"",
        r#""\x20""#,
        r#""\uD800""#,
        r#""\uDC00""#,
        r#""\uD800\u0041""#,
        "{} trailing",
    ] {
        assert!(json::parse(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn decoder_bounds_messages_and_isolates_bad_connections() {
    // Valid pipelined messages delivered across arbitrary chunk boundaries.
    let mut good = Decoder::new(256);
    let m1 = br#"{"method":"org.varlink.service.GetInfo"}"#;
    let m2 = br#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#;
    good.feed(&m1[..10]).unwrap();
    assert_eq!(good.next_message().unwrap(), None);
    good.feed(&m1[10..]).unwrap();
    good.feed(b"\0").unwrap();
    good.feed(&m2[..5]).unwrap();
    let r1 = good.next_message().unwrap().unwrap();
    assert_eq!(r1.method, GET_INFO_METHOD);
    assert_eq!(good.next_message().unwrap(), None);
    good.feed(&m2[5..]).unwrap();
    good.feed(b"\0").unwrap();
    let r2 = good.next_message().unwrap().unwrap();
    assert_eq!(r2.method, SUBSCRIBE_METHOD);
    assert!(r2.more);
    assert!(good.finish().is_ok());

    // Oversized message fails without affecting `good`.
    let mut oversized = Decoder::new(32);
    assert_eq!(oversized.feed(&[b'a'; 33]), Err(ProtocolError::TooLarge));

    // Truncated message fails at EOF.
    let mut truncated = Decoder::new(256);
    truncated.feed(br#"{"method":"foo""#).unwrap();
    assert_eq!(truncated.next_message().unwrap(), None);
    assert_eq!(truncated.finish(), Err(ProtocolError::Truncated));

    // Malformed payloads: invalid UTF-8, invalid JSON, missing method,
    // duplicate keys, unknown keys, conflicting flags.
    for bad in [
        &b"\xff\xfe"[..],
        b"",
        b"[]",
        b"{}",
        br#"{"method":""}"#,
        br#"{"method":123}"#,
        br#"{"method":"a","method":"b"}"#,
        br#"{"method":"a","extra":1}"#,
        br#"{"method":"a","parameters":[]}"#,
        br#"{"method":"a","more":true,"oneway":true}"#,
        br#"{"method":"a","more":"yes"}"#,
    ] {
        let mut peer = Decoder::new(256);
        peer.feed(bad).unwrap();
        peer.feed(b"\0").unwrap();
        assert!(peer.next_message().is_err(), "should reject {bad:?}");
    }
}

#[test]
fn subscribe_returns_systemd_json_shape_for_active_units_only() {
    let mut world = World::new(&[
        ("-.slice", "[Slice]\nManagedOOMSwap=kill\n"),
        ("plain.slice", "[Unit]\nDefaultDependencies=no\n[Slice]\n"),
        (
            "watched.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\n\
             ManagedOOMSwap=kill\n\
             ManagedOOMMemoryPressure=kill\n\
             ManagedOOMMemoryPressureLimit=60%\n\
             ManagedOOMMemoryPressureDurationSec=20s\n",
        ),
        (
            "pressure-defaults.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\n\
             ManagedOOMMemoryPressure=kill\n",
        ),
        (
            "inactive.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\n\
             ManagedOOMSwap=kill\n\
             OOMRules=ignored-rule\n",
        ),
        (
            "ruled.slice",
            "[Unit]\nDefaultDependencies=no\n[Slice]\n\
             OOMRules=high-mem low-swap\n",
        ),
        (
            "worker.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\n\
             ExecStart=/daemon\n\
             ManagedOOMSwap=kill\n",
        ),
    ]);

    world.start("-.slice");
    world.start("plain.slice");
    world.start("watched.slice");
    world.start("pressure-defaults.slice");
    world.start("ruled.slice");
    world.start("worker.service");
    // Load inactive.slice without starting it; it must not appear in the snapshot.
    world.manager.look_up(&Name::new("inactive.slice"));

    let Dispatch::Reply(reply) = call(
        &world,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#,
        Some(OOMD_UNIT),
        false,
    ) else {
        panic!("expected reply");
    };
    assert!(reply.subscribe);
    let expected_limit = scale_from_permyriad(6000);
    let expected = format!(
        r#"{{"parameters":{{"cgroups":[{{"mode":"kill","path":"","property":"ManagedOOMSwap"}},{{"mode":"kill","path":"/pressure.slice/pressure-defaults.slice","property":"ManagedOOMMemoryPressure"}},{{"mode":"kill","path":"/ruled.slice","property":"OOMRules","rules":["high-mem","low-swap"]}},{{"mode":"kill","path":"/watched.slice","property":"ManagedOOMSwap"}},{{"mode":"kill","path":"/watched.slice","property":"ManagedOOMMemoryPressure","limit":{expected_limit},"duration":{}}},{{"mode":"kill","path":"/system.slice/worker.service","property":"ManagedOOMSwap"}}]}},"continues":true}}"#,
        20 * SEC
    );
    assert_eq!(
        std::str::from_utf8(&reply.bytes[..reply.bytes.len() - 1]).unwrap(),
        expected
    );

    // Without `more: true`, the call returns a one-shot reply without `continues`
    // and succeeds even when a streaming subscriber already exists.
    let Dispatch::Reply(oneshot) = call(
        &world,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups"}"#,
        Some(OOMD_UNIT),
        true,
    ) else {
        panic!("expected one-shot reply");
    };
    assert!(!oneshot.subscribe);
    let parsed = decode_frame(&oneshot.bytes);
    let Value::Object(fields) = parsed else {
        panic!("expected object");
    };
    assert!(fields.iter().all(|(k, _)| k != "continues"));
}

#[test]
fn updates_are_emitted_on_start_stop_reload_and_failure() {
    let mut world = World::new(&[(
        "worker.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\n\
             ExecStart=/daemon\n\
             ManagedOOMSwap=kill\n\
             ManagedOOMMemoryPressure=kill\n\
             ManagedOOMMemoryPressureLimit=50%\n\
             ManagedOOMMemoryPressureDurationSec=10s\n\
             OOMRules=rule-a rule-b\n",
    )]);
    world.managed_oom_updates.clear();

    // Starting the service sends an update with all three properties enabled.
    world.start("worker.service");
    let worker_updates: Vec<String> = world
        .managed_oom_updates
        .drain(..)
        .map(|b| String::from_utf8(b[..b.len() - 1].to_vec()).unwrap())
        .filter(|s| s.contains("/system.slice/worker.service"))
        .collect();
    let expected_limit = scale_from_permyriad(5000);
    let expected_active = format!(
        r#"{{"parameters":{{"cgroups":[{{"mode":"kill","path":"/system.slice/worker.service","property":"ManagedOOMSwap"}},{{"mode":"kill","path":"/system.slice/worker.service","property":"ManagedOOMMemoryPressure","limit":{expected_limit},"duration":{}}},{{"mode":"kill","path":"/system.slice/worker.service","property":"OOMRules","rules":["rule-a","rule-b"]}}]}},"continues":true}}"#,
        10 * SEC
    );
    assert_eq!(worker_updates, vec![expected_active]);

    // Reloading after clearing ManagedOOMSwap=kill and OOMRules= sends an
    // update reverting both to "auto" while keeping ManagedOOMMemoryPressure=kill.
    world.tree.unit(
        "worker.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\n\
         ExecStart=/daemon\n\
         ManagedOOMMemoryPressure=kill\n",
    );
    world.event(Event::DaemonReload);
    let reload_updates: Vec<String> = world
        .managed_oom_updates
        .drain(..)
        .map(|b| String::from_utf8(b[..b.len() - 1].to_vec()).unwrap())
        .filter(|s| s.contains("/system.slice/worker.service"))
        .collect();
    assert_eq!(
        reload_updates,
        vec![
            r#"{"parameters":{"cgroups":[{"mode":"auto","path":"/system.slice/worker.service","property":"ManagedOOMSwap"},{"mode":"kill","path":"/system.slice/worker.service","property":"ManagedOOMMemoryPressure"},{"mode":"auto","path":"/system.slice/worker.service","property":"OOMRules"}]},"continues":true}"#
        ]
    );

    // Stopping the service sends "auto" for all three properties and omits
    // limit, duration and rules.
    world.stop("worker.service");
    let stop_updates: Vec<String> = world
        .managed_oom_updates
        .drain(..)
        .map(|b| String::from_utf8(b[..b.len() - 1].to_vec()).unwrap())
        .filter(|s| s.contains("/system.slice/worker.service"))
        .collect();
    let expected_inactive = r#"{"parameters":{"cgroups":[{"mode":"auto","path":"/system.slice/worker.service","property":"ManagedOOMSwap"},{"mode":"auto","path":"/system.slice/worker.service","property":"ManagedOOMMemoryPressure"},{"mode":"auto","path":"/system.slice/worker.service","property":"OOMRules"}]},"continues":true}"#;
    assert_eq!(stop_updates, vec![expected_inactive]);

    // Failure also sends the inactive "auto" update even when OOMRules= is set.
    world.tree.unit(
        "worker.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\n\
         ExecStart=/daemon\n\
         OOMRules=rule-a\n",
    );
    world.event(Event::DaemonReload);
    world.start("worker.service");
    world.managed_oom_updates.clear();
    world.exit("worker.service", Exit::Status(1));
    let fail_updates: Vec<String> = world
        .managed_oom_updates
        .drain(..)
        .map(|b| String::from_utf8(b[..b.len() - 1].to_vec()).unwrap())
        .filter(|s| s.contains("/system.slice/worker.service"))
        .collect();
    assert_eq!(fail_updates, vec![expected_inactive]);

    // SetUnitProperties on a running unit writes the drop-in and emits an update.
    world.start("worker.service");
    world.managed_oom_updates.clear();
    let call = Message::method_call(1, "/org/freedesktop/systemd1", "SetUnitProperties")
        .interface("org.freedesktop.systemd1.Manager")
        .body(vec![
            BusValue::String("worker.service".into()),
            BusValue::Bool(true),
            BusValue::Array(
                "(sv)".into(),
                vec![BusValue::Struct(vec![
                    BusValue::String("OOMRules".into()),
                    BusValue::Variant(Box::new(BusValue::Array(
                        "s".into(),
                        vec![
                            BusValue::String("rule-c".into()),
                            BusValue::String("rule-c".into()),
                            BusValue::String("rule-d".into()),
                        ],
                    ))),
                ])],
            ),
        ]);
    let env = Environment::new();
    let caller = Caller {
        client: 1,
        pid: 100,
        stream: &|_, _| None,
        resolve: &|_| unreachable!(),
        uid: Some(0),
        owner: &|_| [None; 2],
        owns: &|_, _| unreachable!(),
        unit_of: &|_, _| None,
        environment: &env,
        measure: &|_| (Default::default(), 0),
    };
    let BusDispatch::Event(event) = world.manager.dispatch(&call, &caller) else {
        panic!("expected SetUnitProperties event");
    };
    world.event(event);
    let prop_updates: Vec<String> = world
        .managed_oom_updates
        .drain(..)
        .map(|b| String::from_utf8(b[..b.len() - 1].to_vec()).unwrap())
        .filter(|s| s.contains("/system.slice/worker.service"))
        .collect();
    assert_eq!(
        prop_updates,
        vec![
            r#"{"parameters":{"cgroups":[{"mode":"auto","path":"/system.slice/worker.service","property":"ManagedOOMSwap"},{"mode":"auto","path":"/system.slice/worker.service","property":"ManagedOOMMemoryPressure"},{"mode":"kill","path":"/system.slice/worker.service","property":"OOMRules","rules":["rule-c","rule-d"]}]},"continues":true}"#
        ]
    );
}

#[test]
fn caller_authorization_and_varlink_errors() {
    let world = World::new(&[]);

    // Only systemd-oomd.service may call SubscribeManagedOOMCGroups.
    for caller in [
        None,
        Some("other.service"),
        Some("init.scope"),
        Some("systemd-oomd.socket"),
    ] {
        let Dispatch::Reply(reply) = call(
            &world,
            r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#,
            caller,
            false,
        ) else {
            panic!("expected error reply");
        };
        assert!(!reply.subscribe);
        assert_eq!(
            decode_frame(&reply.bytes),
            Value::Object(vec![(
                "error".into(),
                Value::String(ERROR_PERMISSION_DENIED.into()),
            )])
        );
    }

    // A second streaming subscriber gets SubscriptionTaken.
    let Dispatch::Reply(taken) = call(
        &world,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","more":true}"#,
        Some(OOMD_UNIT),
        true,
    ) else {
        panic!("expected error reply");
    };
    assert!(!taken.subscribe);
    assert_eq!(
        decode_frame(&taken.bytes),
        Value::Object(vec![(
            "error".into(),
            Value::String(ERROR_SUBSCRIPTION_TAKEN.into()),
        )])
    );

    // Unexpected parameters return InvalidParameter.
    let Dispatch::Reply(bad_param) = call(
        &world,
        r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","parameters":{"bogus":1},"more":true}"#,
        Some(OOMD_UNIT),
        false,
    ) else {
        panic!("expected error reply");
    };
    assert_eq!(
        decode_frame(&bad_param.bytes),
        Value::Object(vec![
            (
                "error".into(),
                Value::String(ERROR_INVALID_PARAMETER.into())
            ),
            (
                "parameters".into(),
                Value::Object(vec![("parameter".into(), Value::String("bogus".into()))]),
            ),
        ])
    );

    // Unknown method returns MethodNotFound.
    let Dispatch::Reply(not_found) = call(
        &world,
        r#"{"method":"io.systemd.ManagedOOM.NoSuchMethod"}"#,
        Some("other.service"),
        false,
    ) else {
        panic!("expected error reply");
    };
    assert_eq!(
        decode_frame(&not_found.bytes),
        Value::Object(vec![
            ("error".into(), Value::String(ERROR_METHOD_NOT_FOUND.into())),
            (
                "parameters".into(),
                Value::Object(vec![(
                    "method".into(),
                    Value::String("io.systemd.ManagedOOM.NoSuchMethod".into()),
                )]),
            ),
        ])
    );

    // Oneway calls receive no reply and never subscribe.
    assert_eq!(
        call(
            &world,
            r#"{"method":"io.systemd.ManagedOOM.SubscribeManagedOOMCGroups","oneway":true}"#,
            Some(OOMD_UNIT),
            false,
        ),
        Dispatch::NoReply
    );

    // org.varlink.service.GetInfo and GetInterfaceDescription are open to any caller.
    let Dispatch::Reply(info) = call(
        &world,
        &format!(r#"{{"method":"{GET_INFO_METHOD}"}}"#),
        Some("other.service"),
        false,
    ) else {
        panic!("expected GetInfo reply");
    };
    let info_text = std::str::from_utf8(&info.bytes[..info.bytes.len() - 1]).unwrap();
    assert!(info_text.contains(MANAGED_OOM_INTERFACE));
    assert!(info_text.contains(SERVICE_INTERFACE));
    assert!(info_text.contains(r#""url":"https://github.com/GustavoWidman/epitaph-os""#));

    let Dispatch::Reply(desc) = call(
        &world,
        &format!(
            r#"{{"method":"{GET_INTERFACE_DESCRIPTION_METHOD}","parameters":{{"interface":"{MANAGED_OOM_INTERFACE}"}}}}"#
        ),
        Some("other.service"),
        false,
    ) else {
        panic!("expected description reply");
    };
    let desc_text = std::str::from_utf8(&desc.bytes[..desc.bytes.len() - 1]).unwrap();
    assert!(desc_text.contains("SubscribeManagedOOMCGroups"));
    assert!(desc_text.contains("SubscriptionTaken"));

    let Dispatch::Reply(missing_iface) = call(
        &world,
        &format!(
            r#"{{"method":"{GET_INTERFACE_DESCRIPTION_METHOD}","parameters":{{"interface":"io.example.Missing"}}}}"#
        ),
        Some("other.service"),
        false,
    ) else {
        panic!("expected InterfaceNotFound reply");
    };
    assert_eq!(
        decode_frame(&missing_iface.bytes),
        Value::Object(vec![
            (
                "error".into(),
                Value::String(ERROR_INTERFACE_NOT_FOUND.into()),
            ),
            (
                "parameters".into(),
                Value::Object(vec![(
                    "interface".into(),
                    Value::String("io.example.Missing".into()),
                )]),
            ),
        ])
    );
}

#[test]
fn a_dynamic_user_is_found_by_name_and_number() {
    let mut users = DynamicUsers::default();
    let ask = |users: &DynamicUsers, method: &str, parameters: &str, more: bool| {
        let raw = format!(
            r#"{{"method":"io.systemd.UserDatabase.{method}","parameters":{{{parameters}}},"more":{more}}}"#
        );
        let request = Request::parse(raw.as_bytes()).unwrap();
        match unit::varlink::users::dispatch(&request, users) {
            Some(Dispatch::Reply(reply)) => {
                assert!(!reply.subscribe);
                String::from_utf8(reply.bytes).unwrap()
            }
            other => panic!("{other:?}"),
        }
    };
    let service = r#""service":"io.systemd.DynamicUser""#;
    let error = |name: &str| format!("{{\"error\":\"io.systemd.UserDatabase.{name}\"}}\0");
    let none = error("NoRecordFound");
    assert_eq!(ask(&users, "GetUserRecord", service, true), none);

    let a = users
        .take("a", &Name::new("a.service"), [], |_| false)
        .unwrap();
    let b = users
        .take("b", &Name::new("b.service"), [], |_| false)
        .unwrap();
    let user = |name: &str, id: u32| {
        format!(
            concat!(
                r#"{{"parameters":{{"record":{{"userName":"{name}","uid":{id},"gid":{id},"#,
                r#""realName":"Dynamic User","homeDirectory":"/","shell":"/sbin/nologin","#,
                r#""locked":true,"service":"io.systemd.DynamicUser","disposition":"dynamic"}}}}"#
            ),
            name = name,
            id = id
        )
    };
    let by_id = format!(r#""uid":{a},{service}"#);
    let found = format!("{}}}\0", user("a", a));
    assert_eq!(ask(&users, "GetUserRecord", &by_id, false), found);
    let by_name = format!(r#""uid":null,"userName":"a",{service}"#);
    assert_eq!(ask(&users, "GetUserRecord", &by_name, false), found);
    let both = format!(r#""uid":{b},"userName":"a",{service}"#);
    let conflict = error("ConflictingRecordFound");
    assert_eq!(ask(&users, "GetUserRecord", &both, false), conflict);
    let missing = format!(r#""userName":"c",{service}"#);
    assert_eq!(ask(&users, "GetUserRecord", &missing, false), none);

    let group = format!(r#""gid":{b},{service}"#);
    let group = ask(&users, "GetGroupRecord", &group, false);
    assert!(group.contains(&format!(
        r#""groupName":"b","description":"Dynamic Group","gid":{b}"#
    )));
    let member = format!(r#""userName":"a",{service}"#);
    assert_eq!(ask(&users, "GetMemberships", &member, true), none);

    // All of them, the last of which says that it is.
    let all = ask(&users, "GetUserRecord", service, true);
    let expected = format!(
        "{},\"continues\":true}}\0{}}}\0",
        user("a", a),
        user("b", b)
    );
    assert_eq!(all, expected);
    let once = ask(&users, "GetUserRecord", service, false);
    assert!(once.contains("org.varlink.service.ExpectedMore"));

    let other = r#""service":"io.systemd.Multiplexer""#;
    assert_eq!(
        ask(&users, "GetUserRecord", other, true),
        error("BadService")
    );
    for wrong in ["", r#""uid":4294967296"#, r#""uid":"1""#, r#""name":"a""#] {
        let parameters = match wrong {
            "" => String::new(),
            _ => format!("{wrong},{service}"),
        };
        let reply = ask(&users, "GetUserRecord", &parameters, false);
        assert!(reply.contains(ERROR_INVALID_PARAMETER), "{wrong}: {reply}");
    }
}

#[test]
fn the_manager_says_whether_a_kernel_started_this_one() {
    let call = |more: &str, is_from_a_kernel| {
        let raw = format!(r#"{{"method":"io.systemd.Manager.Describe"{more}}}"#);
        let request = Request::parse(raw.as_bytes()).unwrap();
        describe::dispatch(&request, is_from_a_kernel).unwrap()
    };
    let count = |is_from_a_kernel| {
        let Dispatch::Reply(reply) = call("", is_from_a_kernel) else {
            panic!("no reply");
        };
        assert!(!reply.subscribe);
        String::from_utf8(reply.bytes).unwrap()
    };
    let reply = |count| {
        let runtime = format!(r#"{{"KExecCount":{count}}}"#);
        format!("{{\"parameters\":{{\"context\":{{}},\"runtime\":{runtime}}}}}\0")
    };
    assert_eq!(count(false), reply(0));
    assert_eq!(count(true), reply(1));
    assert!(matches!(
        call(r#","oneway":true"#, false),
        Dispatch::NoReply
    ));
    let Dispatch::Reply(refusal) = call(r#","parameters":{"x":1}"#, false) else {
        panic!("no reply");
    };
    let refusal = String::from_utf8(refusal.bytes).unwrap();
    assert!(refusal.contains(ERROR_INVALID_PARAMETER), "{refusal}");

    let other = Request::parse(br#"{"method":"io.systemd.Manager.Reload"}"#).unwrap();
    assert!(describe::dispatch(&other, false).is_none());
}
