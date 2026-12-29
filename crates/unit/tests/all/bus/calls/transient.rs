//! Exercise the wire signatures as well as the fragment on disk.
use super::*;

fn records(sig: &str, fields: Vec<Value>) -> Value {
    Array(sig.into(), vec![Struct(fields)])
}

fn pair(a: &str, b: &str) -> Value {
    records("(ss)", vec![string(a), string(b)])
}

// Use an auxiliary unit so even RefuseManualStart and unsatisfied conditions
// can be checked without starting the unit they describe.
fn fragment(name: &str, mut props: Vec<(&str, Value)>) -> String {
    let mut world = worker();
    props.push(("AddRef", Bool(true)));
    let aux = Struct(vec![string(name), settings(props)]);
    let reply = answer(
        &mut world,
        start_transient("main.service", daemon(), vec![aux]),
    );
    assert_eq!(reply.header.kind, Kind::MethodReturn, "{reply:?}");
    world
        .tree
        .read(&format!("/run/systemd/transient/{name}"))
        .unwrap()
}

fn check(name: &str, key: &str, value: Value, expected: &str) {
    let text = fragment(name, vec![(key, value)]);
    assert_eq!(
        text.split_once('\n').unwrap().1,
        format!(
            "[{}]\n{expected}\n",
            match name {
                "test.socket" => "Socket",
                "test.mount" => "Mount",
                "test.path" => "Path",
                "test.timer" => "Timer",
                "test.slice" => "Slice",
                "unit.service" => "Unit",
                _ => "Service",
            }
        ),
        "{key}"
    );
    error(
        &mut worker(),
        start_transient(name, vec![(key, Value::Byte(1))], vec![]),
        Error::InvalidArgs,
    );
}

fn service(key: &str, value: Value, expected: &str) {
    check("test.service", key, value, expected)
}

fn switches(name: &str, keys: &str) {
    for key in keys.split_whitespace() {
        check(name, key, Bool(true), &format!("{key}=yes"))
    }
}

fn durations(name: &str, keys: &str) {
    for base in keys.split_whitespace() {
        check(
            name,
            &format!("{base}USec"),
            U64(SEC),
            &format!("{base}Sec=1s"),
        )
    }
}

#[test]
fn unit_properties() {
    let name = "unit.service";
    switches(name,"AllowIsolate StopWhenUnneeded RefuseManualStart RefuseManualStop IgnoreOnIsolate SurviveFinalKillSignal");
    durations(name, "JobTimeout JobRunningTimeout StartLimitInterval");
    for key in [
        "JobTimeoutAction",
        "StartLimitAction",
        "FailureAction",
        "SuccessAction",
    ] {
        check(name, key, string("reboot"), &format!("{key}=reboot"))
    }
    for key in [
        "Requisite",
        "BindsTo",
        "PartOf",
        "Upholds",
        "Conflicts",
        "OnFailure",
        "OnSuccess",
        "PropagatesReloadTo",
        "ReloadPropagatedFrom",
        "PropagatesStopTo",
        "StopPropagatedFrom",
        "JoinsNamespaceOf",
        "RequiresOverridable",
        "RequisiteOverridable",
    ] {
        check(
            name,
            key,
            strings(&["peer.service"]),
            &format!("{}=peer.service", key.trim_end_matches("Overridable")),
        )
    }
    check(
        name,
        "Documentation",
        strings(&["man:test(1)", "https://example.org"]),
        "Documentation=man:test(1)\nDocumentation=https://example.org",
    );
    check(
        name,
        "WantsMountsFor",
        strings(&["/var/lib"]),
        "WantsMountsFor=/var/lib",
    );
    check(
        name,
        "OnFailureJobMode",
        string("fail"),
        "OnFailureJobMode=fail",
    );
    check(
        name,
        "OnSuccessJobMode",
        string("replace"),
        "OnSuccessJobMode=replace",
    );
    check(
        name,
        "SourcePath",
        string("/etc/test"),
        "SourcePath=/etc/test",
    );
    check(name, "StartLimitBurst", U32(5), "StartLimitBurst=5");
    for base in ["Condition", "Assert"] {
        let key = format!("{base}PathExists");
        check(
            name,
            &format!("{base}s"),
            records(
                "(sbbs)",
                vec![string(&key), Bool(true), Bool(true), string("/%n")],
            ),
            &format!("{key}=|!/%%n"),
        );
    }
}

#[test]
fn service_and_kill_properties() {
    switches(
        "test.service",
        "RootDirectoryStartOnly SendSIGKILL NonBlocking",
    );
    durations("test.service","TimeoutStart TimeoutStop TimeoutAbort RestartMaxDelay RuntimeMax Watchdog LogRateLimitInterval TimeoutClean");
    for key in [
        "RestartKillSignal",
        "FinalKillSignal",
        "WatchdogSignal",
        "ReloadSignal",
    ] {
        service(key, I32(15), &format!("{key}=TERM"))
    }
    for key in [
        "RestartSteps",
        "FileDescriptorStoreMax",
        "LogRateLimitBurst",
    ] {
        service(key, U32(5), &format!("{key}=5"))
    }
    service("NotifyAccess", string("all"), "NotifyAccess=all");
    service("PIDFile", string("sample.pid"), "PIDFile=/run/sample.pid");
    service(
        "FileDescriptorStorePreserve",
        string("yes"),
        "FileDescriptorStorePreserve=yes",
    );
    for key in [
        "SuccessExitStatus",
        "RestartPreventExitStatus",
        "RestartForceExitStatus",
    ] {
        let value = Struct(vec![
            Array("i".into(), vec![I32(42)]),
            Array("i".into(), vec![I32(9)]),
        ]);
        service(key, value, &format!("{key}=42\n{key}=KILL"))
    }
}

#[test]
fn credential_sources_contents_and_resets() {
    service(
        "LoadCredential",
        pair("x", "/run/%n"),
        "LoadCredential=x:/run/%%n",
    );
    service("LoadCredential", pair("x", "x"), "LoadCredential=x:x");
    let inline = records(
        "(say)",
        vec![string("a%n"), Bytes(b"line\n%n\\end".to_vec())],
    );
    service(
        "SetCredential",
        inline.clone(),
        r"SetCredential=a%%n:line\n%n\\end",
    );
    for (key, sig) in [("SetCredential", "(say)"), ("LoadCredential", "(ss)")] {
        service(key, Array(sig.into(), vec![]), &format!("{key}="))
    }
    let text = fragment(
        "test.service",
        vec![
            ("LoadCredential", pair("x", "x")),
            ("SetCredential", inline),
            ("LoadCredential", Array("(ss)".into(), vec![])),
        ],
    );
    assert!(text.contains("SetCredential=a%%n:"));
    assert!(!text.contains("LoadCredential="));
    for key in [
        "LoadCredentialEncrypted",
        "ImportCredential",
        "ImportCredentialEx",
        "SetCredentialEncrypted",
    ] {
        error(
            &mut worker(),
            start_transient("test.service", vec![(key, strings(&[]))], vec![]),
            Error::PropertyReadOnly,
        );
    }
}

#[test]
fn execution_properties() {
    switches(
        "test.service",
        "DynamicUser IgnoreSIGPIPE SyslogLevelPrefix TTYReset TTYVHangup CPUSchedulingResetOnFork",
    );
    for (key, n, text) in [
        ("Nice", -5, "-5"),
        ("OOMScoreAdjust", 42, "42"),
        ("SyslogLevel", 5, "5"),
        ("SyslogFacility", 3, "3"),
        ("LogLevelMax", 6, "6"),
        ("CPUSchedulingPolicy", 1, "fifo"),
        ("CPUSchedulingPriority", 12, "12"),
        ("IOSchedulingClass", 2, "best-effort"),
        ("IOSchedulingPriority", 5, "5"),
    ] {
        service(key, I32(n), &format!("{key}={text}"))
    }
    for key in ["UtmpIdentifier", "SyslogIdentifier"] {
        service(key, string("%n"), &format!("{key}=%%n"))
    }
    service("TimerSlackNSec", U64(100), "TimerSlackNSec=100");
    service("CoredumpFilter", U64(0x33), "CoredumpFilter=0x33");
    let field = |text: &str| Bytes(text.as_bytes().to_vec());
    service(
        "LogExtraFields",
        Array(
            "ay".into(),
            vec![field("TEAM=web"), field("NOTE=100% \"a\"\nb")],
        ),
        r#"LogExtraFields="TEAM=web" "NOTE=100%% \"a\"\nb""#,
    );
    service("CPUAffinity", Bytes(vec![11]), "CPUAffinity=0 1 3");
    service("UMask", U32(0o77), "UMask=0077");
    service(
        "SupplementaryGroups",
        strings(&["one", "two"]),
        "SupplementaryGroups=one two",
    );
    service(
        "EnvironmentFiles",
        records("(sb)", vec![string("/env"), Bool(true)]),
        "EnvironmentFile=\nEnvironmentFile=-/env",
    );
    service(
        "PassEnvironment",
        strings(&["VAR"]),
        r#"PassEnvironment="VAR""#,
    );
    service(
        "UnsetEnvironment",
        strings(&["A=b c"]),
        r#"UnsetEnvironment="A=b c""#,
    );
    service(
        "ExecSearchPath",
        strings(&["/bin", "/opt/bin"]),
        "ExecSearchPath=/bin:/opt/bin",
    );
    for resource in unit::config::exec::LIMITS {
        let key = format!("Limit{resource}");
        let soft = format!("{key}Soft");
        let suffix = if resource == "RTTIME" { "us" } else { "" };
        for prop in [&key, &soft] {
            service(prop, U64(64), &format!("{key}=64{suffix}"))
        }
    }
    let text = fragment(
        "test.service",
        vec![("LimitNOFILE", U64(1024)), ("LimitNOFILESoft", U64(512))],
    );
    assert!(text.ends_with("LimitNOFILE=1024\nLimitNOFILE=512:1024\n"));
    for kind in ["Runtime", "State", "Cache", "Logs", "Configuration"] {
        let key = format!("{kind}Directory");
        service(&key, strings(&["one two"]), &format!("{key}=\"one two\""));
        service(
            &format!("{key}Mode"),
            U32(0o750),
            &format!("{key}Mode=0750"),
        );
        if kind != "Configuration" {
            service(
                &format!("{key}Symlink"),
                records("(sst)", vec![string("one"), string("two"), U64(1)]),
                &format!("{key}=one:two:ro"),
            )
        }
    }
    service(
        "RuntimeDirectoryPreserve",
        string("restart"),
        "RuntimeDirectoryPreserve=restart",
    );
}

#[test]
fn standard_streams() {
    service(
        "StandardInputData",
        Bytes(vec![0, 1, 2, 255]),
        "StandardInputData=AAEC/w==",
    );
    service("TTYPath", string("/dev/tty1"), "TTYPath=/dev/tty1");
    for key in ["StandardInput", "StandardOutput", "StandardError"] {
        service(key, string("null"), &format!("{key}=null"));
        service(
            &format!("{key}FileDescriptorName"),
            string("stdio"),
            &format!("{key}=fd:stdio"),
        );
        service(
            &format!("{key}File"),
            string("/file"),
            &format!("{key}=file:/file"),
        );
        if key != "StandardInput" {
            for op in ["Append", "Truncate"] {
                service(
                    &format!("{key}FileTo{op}"),
                    string("/out"),
                    &format!("{key}={}:/out", op.to_lowercase()),
                )
            }
        }
    }
}

#[test]
fn sandbox_properties() {
    switches("test.service","NoNewPrivileges PrivateTmp PrivateDevices PrivateMounts MountAPIVFS BindLogSockets ProtectClock ProtectControlGroups ProtectHostname ProtectKernelLogs ProtectKernelModules ProtectKernelTunables PrivateUsers PrivateNetwork PrivateIPC RestrictRealtime RestrictSUIDSGID LockPersonality MemoryDenyWriteExecute RemoveIPC");
    for (key, s) in [
        ("PrivateTmpEx", "disconnected"),
        ("PrivateUsersEx", "identity"),
        ("ProtectControlGroupsEx", "private"),
        ("PrivatePIDs", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "tmpfs"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("KeyringMode", "shared"),
    ] {
        service(
            key,
            string(s),
            &format!("{}={s}", key.trim_end_matches("Ex")),
        )
    }
    service(
        "ProtectHostnameEx",
        Struct(vec![string("private"), string("unit")]),
        "ProtectHostname=private:unit",
    );
    for key in [
        "RootDirectory",
        "IPCNamespacePath",
        "UserNamespacePath",
        "NetworkNamespacePath",
    ] {
        service(key, string("/a%n"), &format!("{key}=/a%%n"))
    }
    for key in [
        "ReadWritePaths",
        "ReadOnlyPaths",
        "InaccessiblePaths",
        "ExecPaths",
        "NoExecPaths",
        "ReadWriteDirectories",
        "ReadOnlyDirectories",
        "InaccessibleDirectories",
    ] {
        service(key, strings(&["-/a b"]), &format!("{key}=\"-/a b\""))
    }
    for key in ["BindPaths", "BindReadOnlyPaths"] {
        service(
            key,
            records(
                "(ssbt)",
                vec![string("/a"), string("/b"), Bool(true), U64(16384)],
            ),
            &format!("{key}=-/a:/b:rbind"),
        )
    }
    service(
        "TemporaryFileSystem",
        pair("/var", "ro"),
        "TemporaryFileSystem=/var:ro",
    );
    service("MountFlags", U64(1 << 18), "MountFlags=private");
    service(
        "SystemCallFilter",
        Struct(vec![Bool(false), strings(&["getpid"])]),
        "SystemCallFilter=~getpid",
    );
    service(
        "SystemCallArchitectures",
        strings(&["native"]),
        "SystemCallArchitectures=native",
    );
    service("SystemCallErrorNumber", I32(13), "SystemCallErrorNumber=13");
    service(
        "RestrictAddressFamilies",
        Struct(vec![Bool(true), strings(&["AF_UNIX"])]),
        "RestrictAddressFamilies=AF_UNIX",
    );
    service(
        "RestrictNamespaces",
        U64(0x40000000),
        "RestrictNamespaces=net",
    );
    service("SecureBits", I32(17), "SecureBits=noroot keep-caps");
    for key in ["CapabilityBoundingSet", "AmbientCapabilities"] {
        service(key, U64(3), &format!("{key}=CAP_CHOWN CAP_DAC_OVERRIDE"))
    }
}

#[test]
fn timer_path_and_mount_properties() {
    let name = "test.timer";
    switches(name, "Persistent FixedRandomDelay RemainAfterElapse");
    durations(name, "Accuracy RandomizedDelay");
    check(name, "AccuracySec", U64(SEC), "AccuracySec=1s");
    for key in [
        "OnActiveSec",
        "OnBootSec",
        "OnStartupSec",
        "OnUnitActiveSec",
        "OnUnitInactiveSec",
    ] {
        check(
            name,
            "TimersMonotonic",
            records("(st)", vec![string(key), U64(SEC)]),
            &format!("{key}=1s"),
        );
        check(name, key, U64(SEC), &format!("{key}=1s"));
    }
    check(
        name,
        "TimersCalendar",
        pair("OnCalendar", "daily"),
        "OnCalendar=daily",
    );
    check(name, "OnCalendar", string("daily"), "OnCalendar=daily");
    let name = "test.path";
    switches(name, "MakeDirectory");
    for watch in [
        "PathExists",
        "PathExistsGlob",
        "DirectoryNotEmpty",
        "PathChanged",
        "PathModified",
    ] {
        check(name, "Paths", pair(watch, "/a"), &format!("{watch}=/a"))
    }
    for name in ["test.path", "test.socket"] {
        durations(name, "TriggerLimitInterval");
        check(name, "TriggerLimitBurst", U32(10), "TriggerLimitBurst=10");
    }
    durations("test.socket", "PollLimitInterval");
    check(
        "test.socket",
        "PollLimitBurst",
        U32(10),
        "PollLimitBurst=10",
    );
    for name in ["test.mount", "test.socket", "test.path"] {
        check(name, "DirectoryMode", U32(0o755), "DirectoryMode=0755")
    }
    let name = "test.mount";
    for (key, s) in [
        ("What", "tmpfs"),
        ("Where", "/test"),
        ("Type", "tmpfs"),
        ("Options", "size=1M"),
    ] {
        check(name, key, string(s), &format!("{key}={s}"))
    }
    durations(name, "Timeout");
}

#[test]
fn socket_properties() {
    let name = "test.socket";
    check(
        name,
        "ManagedOOMPreference",
        string("avoid"),
        "ManagedOOMPreference=avoid",
    );
    switches(
        name,
        "Accept Writable KeepAlive NoDelay FreeBind PassCredentials PassPacketInfo ReusePort \
         RemoveOnStop",
    );
    durations(name, "Timeout DeferTriggerMax");
    for (kind, s) in [
        ("Stream", "/run/s"),
        ("Datagram", "1234"),
        ("SequentialPacket", "/run/q"),
        ("FIFO", "/run/f"),
        ("Special", "/dev/null"),
        ("Netlink", "route 1"),
    ] {
        check(name, "Listen", pair(kind, s), &format!("Listen{kind}={s}"))
    }
    for key in ["XAttrEntryPoint", "XAttrListen", "XAttrAccept"] {
        check(name, key, pair("user.x", "y"), &format!("{key}=user.x=y"))
    }
    for key in ["Backlog", "MaxConnections", "MaxConnectionsPerSource"] {
        check(name, key, U32(10), &format!("{key}=10"))
    }
    for key in ["ReceiveBuffer", "SendBuffer"] {
        check(name, key, U64(1024), &format!("{key}=1024"))
    }
    for (key, s) in [
        ("DeferTrigger", "patient"),
        ("BindIPv6Only", "both"),
        ("BindToDevice", "lo"),
        ("FileDescriptorName", "listener"),
        ("SocketUser", "nobody"),
        ("SocketGroup", "nobody"),
    ] {
        check(name, key, string(s), &format!("{key}={s}"))
    }
    check(name, "SocketMode", U32(0o600), "SocketMode=0600");
    check(
        name,
        "Symlinks",
        strings(&["/run/link"]),
        "Symlinks=/run/link",
    );
    for key in [
        "ExecStartPre",
        "ExecStartPost",
        "ExecStopPre",
        "ExecStopPost",
    ] {
        for extended in [false, true] {
            let prop = if extended {
                format!("{key}Ex")
            } else {
                key.to_owned()
            };
            let args = vec![
                string("/a"),
                strings(&["/a"]),
                if extended { strings(&[]) } else { Bool(false) },
            ];
            check(
                name,
                &prop,
                records(if extended { "(sasas)" } else { "(sasb)" }, args),
                &format!("{key}=\n{key}=\"/a\""),
            );
        }
    }
}

#[test]
fn resource_properties() {
    for key in [
        "MemoryHigh",
        "MemoryMax",
        "MemorySwapMax",
        "MemoryZSwapMax",
        "TasksMax",
    ] {
        check(
            "test.slice",
            &format!("{key}Scale"),
            U32(1 << 31),
            &format!("{key}=50.00%"),
        )
    }
    switches("test.slice", "MemoryZSwapWriteback");
    let prefix = records("(iayu)", vec![I32(2), Bytes(vec![10, 0, 0, 0]), U32(8)]);
    for key in ["IPAddressAllow", "IPAddressDeny"] {
        check(
            "test.slice",
            key,
            prefix.clone(),
            &format!("{key}=\n{key}=10.0.0.0/8"),
        );
    }
    let ports = |protocol, count, first| {
        let fields = vec![I32(2), I32(protocol), U16(count), U16(first)];
        records("(iiqq)", fields)
    };
    for key in ["SocketBindAllow", "SocketBindDeny"] {
        let expected = format!("{key}=\n{key}=ipv4:tcp:80-81");
        check("test.slice", key, ports(6, 2, 80), &expected);
    }
    let interfaces = |allow, names: &[&str]| Struct(vec![Bool(allow), strings(names)]);
    let key = "RestrictNetworkInterfaces";
    for (allow, mark) in [(true, ""), (false, "~")] {
        let expected = format!("{key}=\n{key}={mark}eth0 lo");
        check(
            "test.slice",
            key,
            interfaces(allow, &["lo", "eth0"]),
            &expected,
        );
    }
    let mut world = worker();
    world.start("worker.service");
    let props = settings(vec![
        ("SocketBindAllow", ports(17, 0, 0)),
        (key, interfaces(true, &["a", "b"])),
        (key, interfaces(false, &["b"])),
        ("SocketBindAllow", ports(0, 1, 5)),
    ]);
    let call = vec![string("worker.service"), Bool(true), props];
    let reply = answer(&mut world, manager("SetUnitProperties", call));
    assert_eq!(reply.header.kind, Kind::MethodReturn);
    for (key, lines) in [
        (
            "SocketBindAllow",
            "SocketBindAllow=ipv4:udp:any\nSocketBindAllow=ipv4:5",
        ),
        (key, "RestrictNetworkInterfaces=a"),
    ] {
        let path = format!("/run/systemd/system.control/worker.service.d/50-{key}.conf");
        let text = world.tree.read(&path).unwrap();
        assert!(
            text.ends_with(&format!("[Service]\n{key}=\n{lines}\n")),
            "{text}"
        );
    }
    let mut world = worker();
    world.start("worker.service");
    let v6 = records("(iayu)", vec![I32(10), Bytes(vec![0; 16]), U32(0)]);
    let props = settings(vec![("IPAddressAllow", prefix), ("IPAddressAllow", v6)]);
    let reply = answer(
        &mut world,
        manager(
            "SetUnitProperties",
            vec![string("worker.service"), Bool(true), props],
        ),
    );
    assert_eq!(reply.header.kind, Kind::MethodReturn);
    let text = world
        .tree
        .read("/run/systemd/system.control/worker.service.d/50-IPAddressAllow.conf")
        .unwrap();
    assert!(text
        .ends_with("[Service]\nIPAddressAllow=\nIPAddressAllow=10.0.0.0/8\nIPAddressAllow=::/0\n"));
}

#[test]
fn invalid_values_are_atomic() {
    let mut world = worker();
    for (name, key, value) in [
        ("test.service", "LoadCredential", pair("a:b", "x")),
        ("test.service", "LoadCredential", pair("x", "/a/../b")),
        ("test.service", "LoadCredential", pair("x", "other/source")),
        (
            "test.service",
            "SetCredential",
            records("(say)", vec![string("x"), Bytes(vec![0])]),
        ),
        ("test.service", "SetCredential", pair("x", "data")),
        ("test.service", "Nice", I32(20)),
        ("test.service", "FinalKillSignal", I32(0)),
        (
            "test.service",
            "SuccessExitStatus",
            Struct(vec![
                Array("i".into(), vec![I32(256)]),
                Array("i".into(), vec![]),
            ]),
        ),
        (
            "test.service",
            "EnvironmentFiles",
            records("(sb)", vec![string("a"), Bool(true)]),
        ),
        ("test.service", "RuntimeDirectory", strings(&["../bad"])),
        ("test.service", "PassEnvironment", strings(&["A=B"])),
        (
            "test.service",
            "StandardOutputFile",
            string("/out\nExecStart=/other"),
        ),
        ("test.service", "ProtectSystem", string("private")),
        (
            "test.service",
            "BindPaths",
            records(
                "(ssbt)",
                vec![string("/x"), string("/y"), Bool(true), U64(1)],
            ),
        ),
        (
            "test.service",
            "Conditions",
            records(
                "(sbbs)",
                vec![
                    string("ConditionPathExists"),
                    Bool(false),
                    Bool(false),
                    string("relative"),
                ],
            ),
        ),
        (
            "test.slice",
            "IPAddressAllow",
            records("(iayu)", vec![I32(2), Bytes(vec![0; 4]), U32(33)]),
        ),
        (
            "test.slice",
            "SocketBindDeny",
            records("(iiqq)", vec![I32(1), I32(0), U16(0), U16(0)]),
        ),
        (
            "test.slice",
            "SocketBindDeny",
            records("(iiqq)", vec![I32(0), I32(0), U16(1), U16(0)]),
        ),
        ("test.slice", "TasksMaxScale", U32(0)),
        (
            "test.timer",
            "TimersCalendar",
            pair("OnCalendar", "never ever"),
        ),
        (
            "test.timer",
            "TimersMonotonic",
            records("(st)", vec![string("OnCalendar"), U64(0)]),
        ),
        ("test.path", "Paths", pair("PathExists", "relative")),
        ("test.socket", "Listen", pair("Unknown", "/s")),
        ("test.socket", "XAttrAccept", pair("bad", "x")),
        ("test.mount", "Where", string("relative")),
    ] {
        error(
            &mut world,
            start_transient(
                name,
                vec![("Description", string("test")), (key, value)],
                vec![],
            ),
            Error::InvalidArgs,
        );
    }
    assert!(world.tree.list("/run/systemd/transient").is_empty());
    let reply = answer(
        &mut world,
        start_transient(
            "test.service",
            vec![("LoadCredential", pair("..", "x"))],
            vec![],
        ),
    );
    assert_eq!(reply.body, [string("Credential ID is invalid: ..")]);
}
