//! Finding a unit's files and reading its settings.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use crate::common::Tree;
use unit::config::exec::{Credential, DirectoryKind, Privileges, Stream, ALL_CAPABILITIES};
use unit::config::service::{KillMode, NotifyAccess, Type};
use unit::config::socket::{Address, Listen};
use unit::config::{Body, Condition, Dep, Load, NoticeKind, Tested, Unit};
use unit::defaults::Barriers;
use unit::generate::{self, Generated};
use unit::load::{search_path, Files, Loader, SEARCH_PATH};
use unit::name::{Kind, Name};
use unit::value::{INFINITY, MINUTE, SEC};

const SYSTEM: &str = "/etc/systemd/system";

#[test]
fn nixos_commands_search_only_the_package_or_the_explicit_directories() {
    let find = |name, search: &[String]| {
        unit::config::exec::find_command(name, search, "/systemd", |path| {
            matches!(
                path,
                "/systemd/bin/systemctl" | "/run/current-system/sw/bin/echo"
            )
        })
    };
    assert_eq!(find("echo", &[]), None);
    assert_eq!(
        find("systemctl", &[]).as_deref(),
        Some("/systemd/bin/systemctl")
    );
    let explicit = ["/run/current-system/sw/bin".into()];
    assert_eq!(
        find("echo", &explicit).as_deref(),
        Some("/run/current-system/sw/bin/echo")
    );
    assert_eq!(find("systemctl", &explicit), None);
}

fn names(unit: &Unit, dep: Dep) -> Vec<&str> {
    unit.deps(dep).iter().map(Name::as_str).collect()
}

fn service(unit: &Unit) -> &unit::config::service::Service {
    match &unit.body {
        Body::Service(service) => service,
        _ => panic!("{} is no service", unit.name),
    }
}

/// A service from the text of its `[Service]` section.
fn parse(settings: &str) -> Unit {
    let text = format!("[Service]\nExecStart=/daemon\n{settings}\n");
    Tree::units(&[("a.service", &text)]).load("a.service")
}

#[track_caller]
fn refused(settings: &str) {
    let unit = parse(settings);
    assert!(
        matches!(unit.load, Load::Bad(_)),
        "{settings}: {:?}",
        unit.load
    );
}

#[track_caller]
fn accepted(settings: &str) -> unit::config::service::Service {
    let unit = parse(settings);
    assert_eq!(unit.load, Load::Loaded, "{settings}");
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    service(&unit).clone()
}

#[test]
fn the_first_directory_wins() {
    let tree = Tree::default();
    for dir in unit::load::SEARCH_PATH.iter().rev() {
        let text = format!("[Unit]\nDescription=from {dir}\n[Service]\nExecStart=/x");
        tree.file(&format!("{dir}/a.service"), &text);
        assert_eq!(tree.load("a.service").description, format!("from {dir}"));
    }
}

#[test]
fn drop_ins_apply_by_name_whatever_their_directory() {
    let tree = Tree::units(&[("a-b.service", "[Service]\nExecStart=/x\nUser=one\nNice=1")]);
    tree.file(
        &format!("{SYSTEM}/a-b.service.d/20-x.conf"),
        "[Service]\nUser=three",
    );
    tree.file(
        "/run/systemd/system/a-b.service.d/10-x.conf",
        "[Service]\nUser=two\nNice=2",
    );
    tree.file(
        &format!("{SYSTEM}/service.d/05-all.conf"),
        "[Service]\nUMask=0077",
    );
    tree.file(
        &format!("{SYSTEM}/a-.service.d/06-dash.conf"),
        "[Service]\nNice=6",
    );
    // The same name in a directory that comes first hides this one.
    tree.file(
        "/run/systemd/system/a-b.service.d/20-x.conf",
        "[Service]\nNice=9",
    );
    let unit = tree.load("a-b.service");
    let exec = &service(&unit).exec;
    assert_eq!(exec.user.as_deref(), Some("three"));
    assert_eq!(exec.nice, Some(2));
    assert_eq!(exec.umask, 0o077);
    assert_eq!(unit.drop_ins.len(), 4);
}

#[test]
fn an_empty_value_starts_a_list_again() {
    let tree = Tree::units(&[(
        "a.service",
        "[Service]\nExecStart=/one\nEnvironment=A=1\nAmbientCapabilities=CAP_CHOWN",
    )]);
    tree.file(
        &format!("{SYSTEM}/a.service.d/x.conf"),
        "[Service]\nExecStart=\nExecStart=/two\nEnvironment=\nAmbientCapabilities=",
    );
    let unit = tree.load("a.service");
    let service = service(&unit);
    assert_eq!(service.start.len(), 1);
    assert_eq!(service.start[0].program, "/two");
    assert!(service.exec.environment.is_empty());
    assert_eq!(service.exec.ambient, 0);
}

#[test]
fn templates_make_instances() {
    let tree = Tree::units(&[(
        "getty@.service",
        "[Unit]\nDescription=Getty on %I\n[Service]\nExecStart=/getty %i --x '%i y'\n\
         [Install]\nDefaultInstance=tty1",
    )]);
    tree.unit(
        "getty@tty9.service",
        "[Unit]\nDescription=its own\n[Service]\nExecStart=/x",
    );
    tree.file(
        &format!("{SYSTEM}/getty@.service.d/x.conf"),
        "[Service]\nNice=3",
    );
    tree.file(
        &format!("{SYSTEM}/getty@tty2.service.d/y.conf"),
        "[Service]\nNice=4",
    );
    tree.link(&format!("{SYSTEM}/autologin@.service"), "getty@.service");
    let unit = tree.load("getty@tty1.service");
    assert_eq!(unit.description, "Getty on tty1");
    assert_eq!(
        service(&unit).start[0].arguments,
        ["/getty", "tty1", "--x", "tty1 y"]
    );
    assert_eq!(service(&unit).exec.nice, Some(3));
    assert_eq!(service(&tree.load("getty@tty2.service")).exec.nice, Some(4));
    assert_eq!(tree.load("getty@tty9.service").description, "its own");
    let loader = tree.loader();
    let canonical = |name| loader.canonical(&Name::new(name)).to_string();
    assert_eq!(canonical("autologin@tty5.service"), "getty@tty5.service");
    assert!(loader.exists(&Name::new("getty@x.service")));
    assert!(!loader.exists(&Name::new("other@x.service")));
}

#[test]
fn aliases_and_masks() {
    let tree = Tree::units(&[("real.service", "[Service]\nExecStart=/x")]);
    tree.link(&format!("{SYSTEM}/alias.service"), "real.service");
    tree.link(
        &format!("{SYSTEM}/far.service"),
        &format!("{SYSTEM}/alias.service"),
    );
    tree.link(&format!("{SYSTEM}/gone.service"), "/dev/null");
    tree.unit("empty.service", "");
    // A link to a file of the same name is where the unit is kept, as every
    // unit of NixOS is.
    tree.file("/nix/store/x/kept.service", "[Service]\nExecStart=/x");
    tree.link(
        &format!("{SYSTEM}/kept.service"),
        "/nix/store/x/kept.service",
    );
    tree.file(
        &format!("{SYSTEM}/alias.service.d/x.conf"),
        "[Service]\nNice=3",
    );
    let loader = tree.loader();
    for name in ["alias.service", "far.service", "real.service"] {
        assert_eq!(loader.canonical(&Name::new(name)).as_str(), "real.service");
    }
    let unit = tree.load("real.service");
    assert_eq!(unit.aliases.len(), 2);
    assert_eq!(service(&unit).exec.nice, Some(3));
    assert_eq!(tree.load("gone.service").load, Load::Masked);
    assert_eq!(tree.load("empty.service").load, Load::Masked);
    assert_eq!(tree.load("kept.service").load, Load::Loaded);
    assert_eq!(tree.load("nothing.service").load, Load::NotFound);
}

#[test]
fn directories_of_links_add_dependencies() {
    let tree = Tree::units(&[
        ("a.target", "[Unit]\n"),
        ("b.service", "[Service]\nExecStart=/x"),
        ("t@.service", "[Service]\nExecStart=/x"),
        ("u@.service", "[Service]\nExecStart=/x"),
    ]);
    tree.link(
        &format!("{SYSTEM}/a.target.wants/b.service"),
        "../b.service",
    );
    tree.link(&format!("{SYSTEM}/a.target.wants/off.service"), "/dev/null");
    tree.link(
        "/run/systemd/system/a.target.requires/c.service",
        "../c.service",
    );
    tree.link(
        &format!("{SYSTEM}/a.target.upholds/t@x.service"),
        "../t@.service",
    );
    tree.link(
        &format!("{SYSTEM}/u@.service.wants/t@.service"),
        "../t@.service",
    );
    let unit = tree.load("a.target");
    assert_eq!(names(&unit, Dep::Wants), ["b.service"]);
    assert_eq!(names(&unit, Dep::Requires), ["c.service"]);
    assert_eq!(names(&unit, Dep::Upholds), ["t@x.service"]);
    assert_eq!(
        names(&tree.load("u@one.service"), Dep::Wants),
        ["t@one.service"]
    );
}

#[test]
fn default_dependencies_of_each_type() {
    let load = |name: &str, text: &str| {
        let mut unit = Tree::units(&[(name, text)]).load(name);
        unit.add_defaults(Barriers::Systemd, &|_| false);
        unit
    };
    let unit = load("a.service", "[Service]\nExecStart=/x");
    assert_eq!(
        names(&unit, Dep::Requires),
        ["system.slice", "sysinit.target"]
    );
    for after in ["sysinit.target", "basic.target", "system.slice"] {
        assert!(names(&unit, Dep::After).contains(&after));
    }
    assert_eq!(names(&unit, Dep::Conflicts), ["shutdown.target"]);
    assert_eq!(names(&unit, Dep::Before), ["shutdown.target"]);

    let unit = load(
        "a@b.service",
        "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/x",
    );
    assert_eq!(names(&unit, Dep::Requires), ["system-a.slice"]);
    assert!(names(&unit, Dep::Conflicts).is_empty());

    let unit = load("a.socket", "[Socket]\nListenStream=/run/x");
    assert!(names(&unit, Dep::Before).contains(&"sockets.target"));
    assert_eq!(names(&unit, Dep::Triggers), ["a.service"]);
    let unit = load("a.timer", "[Timer]\nOnBootSec=1\nUnit=b.service");
    assert!(names(&unit, Dep::Before).contains(&"timers.target"));
    assert_eq!(names(&unit, Dep::Triggers), ["b.service"]);
    let unit = load("a.path", "[Path]\nPathExists=/x");
    assert!(names(&unit, Dep::Before).contains(&"paths.target"));
    let unit = load("srv-x.mount", "[Mount]\nWhat=/dev/vdb1\nWhere=/srv/x");
    assert!(names(&unit, Dep::Before).contains(&"local-fs.target"));
    assert!(names(&unit, Dep::Requires).contains(&"dev-vdb1.device"));
    let unit = load(
        "srv-x.mount",
        "[Mount]\nWhat=host:/x\nWhere=/srv/x\nType=nfs",
    );
    assert!(names(&unit, Dep::Before).contains(&"remote-fs.target"));
    assert!(!names(&unit, Dep::After).contains(&"swap.target"));
    let unit = load(
        "srv-x.mount",
        "[Mount]\nWhat=tmpfs\nWhere=/srv/x\nType=tmpfs",
    );
    assert!(names(&unit, Dep::After).contains(&"swap.target"));
    let unit = load("a-b.slice", "[Slice]\n");
    assert_eq!(names(&unit, Dep::Requires), ["a.slice"]);
}

#[test]
fn narrow_barriers_change_only_the_default_boot_order() {
    for (name, body) in [
        ("a.service", "[Service]\nExecStart=/x"),
        ("a.socket", "[Socket]\nListenStream=/run/x"),
        ("a.timer", "[Timer]\nOnBootSec=1"),
        ("a.path", "[Path]\nPathExists=/x"),
    ] {
        let load = |settings: &str, barriers| {
            let text = format!("[Unit]\n{settings}\n{body}");
            let mut unit = Tree::units(&[(name, &text)]).load(name);
            assert_eq!(unit.load, Load::Loaded);
            assert!(unit.notices.is_empty(), "{:?}", unit.notices);
            unit.add_defaults(barriers, &|_| false);
            unit
        };
        let full = load("", Barriers::Systemd);
        for policy in [Barriers::Systemd, Barriers::Narrow] {
            let opted = load("X-Epitaph-DefaultBarriers=systemd", policy);
            assert_eq!(opted.deps, full.deps, "{name}");
        }
        let narrow = load("", Barriers::Narrow);
        let mut expected = full;
        expected
            .deps
            .get_mut(&Dep::After)
            .unwrap()
            .retain(|other| !matches!(other.as_str(), "sysinit.target" | "basic.target"));
        expected.deps.retain(|_, names| !names.is_empty());
        for setup in [
            "local-fs.target",
            "systemd-tmpfiles-setup.service",
            "systemd-sysctl.service",
            "systemd-modules-load.service",
        ] {
            expected.add_dep(Dep::After, Name::new(setup));
        }
        assert_eq!(narrow.deps, expected.deps, "{name}");

        let explicit = load(
            "After=sysinit.target basic.target\nRequires=sysinit.target",
            Barriers::Narrow,
        );
        for target in ["sysinit.target", "basic.target"] {
            assert!(names(&explicit, Dep::After).contains(&target));
        }
        assert!(names(&explicit, Dep::Requires).contains(&"sysinit.target"));
        let disabled = "DefaultDependencies=no";
        assert_eq!(
            load(disabled, Barriers::Narrow).deps,
            load(disabled, Barriers::Systemd).deps
        );
    }
}

#[test]
fn paths_need_the_mounts_they_are_on() {
    let tree = Tree::units(&[(
        "a.service",
        "[Unit]\nRequiresMountsFor=/srv/data/x\nWantsMountsFor=/mnt/y\n\
         [Service]\nExecStart=/x\nStateDirectory=a",
    )]);
    let mut unit = tree.load("a.service");
    let mounted = ["-.mount", "srv-data.mount", "var-lib.mount", "mnt.mount"];
    unit.add_defaults(Barriers::Systemd, &|name| mounted.contains(&name.as_str()));
    let requires = names(&unit, Dep::Requires);
    for mount in ["-.mount", "srv-data.mount", "var-lib.mount"] {
        assert!(requires.contains(&mount), "{requires:?}");
    }
    assert!(names(&unit, Dep::Wants).contains(&"mnt.mount"));
    assert!(names(&unit, Dep::After).contains(&"mnt.mount"));
}

#[test]
fn commands_have_prefixes() {
    let service = accepted(
        "ExecStartPre=-/a\nExecStartPre=@/b name arg\nExecStartPre=+-:/c $X\nExecStartPre=!/d\n\
         ExecStartPre=bare x ; /e ';' \\; f",
    );
    let pre = &service.start_pre;
    assert!(pre[0].ignore_failure);
    assert_eq!(
        (pre[1].program.as_str(), pre[1].arguments[0].as_str()),
        ("/b", "name")
    );
    assert!(pre[2].literal && pre[2].ignore_failure);
    assert_eq!(pre[2].privileges, Privileges::Full);
    assert_eq!(pre[3].privileges, Privileges::NoUser);
    assert_eq!(pre[4].program, "bare");
    assert_eq!(pre[5].arguments, ["/e", ";", ";", "f"]);
}

#[test]
fn services_need_something_to_run() {
    let load = |text: &str| Tree::units(&[("a.service", text)]).load("a.service").load;
    assert!(matches!(load("[Service]\nUser=x"), Load::Bad(_)));
    assert!(matches!(
        load("[Service]\nExecStart=/a\nExecStart=/b"),
        Load::Bad(_)
    ));
    assert_eq!(
        load("[Service]\nType=oneshot\nExecStart=/a\nExecStart=/b"),
        Load::Loaded
    );
    assert_eq!(
        load("[Service]\nRemainAfterExit=yes\nExecStop=/a"),
        Load::Loaded
    );
    refused("Type=oneshot\nRestart=always");
    refused("Type=dbus");
}

#[test]
fn a_bus_name_selects_dbus_unless_the_type_is_explicit() {
    for bad in ["", ".a", "a", "a.", "a..b", "a.1b", "a.b'", "a.é"] {
        refused(&format!("Type=dbus\nBusName={bad}"));
    }
    refused(&format!("Type=dbus\nBusName=a.{}", "b".repeat(254)));
    for (settings, kind, socket) in [
        ("BusName=org.example.a-b_1", Type::Dbus, true),
        ("Type=dbus\nBusName=a.b", Type::Dbus, true),
        ("Type=notify\nBusName=a.b", Type::Notify, false),
        (
            "BusName=a.b\n[Unit]\nDefaultDependencies=no",
            Type::Dbus,
            true,
        ),
    ] {
        let mut unit = parse(settings);
        assert_eq!(unit.load, Load::Loaded);
        assert_eq!(service(&unit).kind, kind);
        unit.add_defaults(Barriers::Systemd, &|_| false);
        for dep in [Dep::Requires, Dep::After] {
            assert_eq!(names(&unit, dep).contains(&"dbus.socket"), socket);
        }
    }
}

#[test]
fn defaults_follow_the_type() {
    let service = accepted("Type=notify");
    assert_eq!(service.notify_access(), NotifyAccess::Main);
    assert_eq!(service.start_timeout(), 90 * SEC);
    assert_eq!(service.kill.mode, KillMode::ControlGroup);
    assert_eq!(accepted("Type=simple").notify_access(), NotifyAccess::None);
    assert_eq!(
        accepted("WatchdogSec=1").notify_access(),
        NotifyAccess::Main
    );
    let service = accepted("TimeoutSec=5min\nRestartSec=250ms");
    assert_eq!(service.kind, Type::Simple);
    assert_eq!(
        (service.start_timeout(), service.stop_timeout),
        (5 * MINUTE, 5 * MINUTE)
    );
    let service = accepted("RestartSec=1\nRestartSteps=4\nRestartMaxDelaySec=16");
    let delays: Vec<u64> = (0..6).map(|n| service.delay(n) / SEC).collect();
    assert_eq!(delays, [1, 2, 4, 8, 16, 16]);
    // No wait does not grow, and none is longer than the longest.
    let service = accepted("RestartSec=0\nRestartSteps=4\nRestartMaxDelaySec=16");
    assert_eq!([0, 2, 9].map(|n| service.delay(n)), [0; 3]);
    let service = accepted("RestartSec=20\nRestartMaxDelaySec=16");
    assert_eq!([0, 9].map(|n| service.delay(n) / SEC), [16; 2]);
}

#[test]
fn output_goes_to_the_journal_unless_the_input_takes_it() {
    use unit::config::exec::Stream;
    for (settings, streams) in [
        ("", [Stream::Null, Stream::Journal, Stream::Inherit]),
        (
            "StandardInputText=hello",
            [Stream::Data, Stream::Journal, Stream::Inherit],
        ),
        (
            "StandardInput=socket\nStandardError=journal",
            [Stream::Socket, Stream::Inherit, Stream::Journal],
        ),
        (
            "StandardInput=tty",
            [Stream::Tty, Stream::Inherit, Stream::Inherit],
        ),
        (
            "StandardOutput=null",
            [Stream::Null, Stream::Null, Stream::Inherit],
        ),
    ] {
        let exec = accepted(settings).exec;
        assert_eq!(
            [exec.stdin, exec.stdout, exec.stderr],
            streams,
            "{settings}"
        );
    }
}

#[test]
fn settings_of_the_execution_environment() {
    let service = accepted(
        "User=www\nGroup=%p\nSupplementaryGroups=a b\nEnvironment=A=1 \"B=two words\" 'C=%n'\n\
         EnvironmentFile=-/etc/x\nUnsetEnvironment=Z\nPassEnvironment=P\nUMask=0027\nNice=-5\n\
         OOMScoreAdjust=-900\nLimitNOFILE=1024:infinity\nLimitCORE=infinity\n\
         WorkingDirectory=-/srv\nRuntimeDirectory=a b/c\nRuntimeDirectoryMode=0750\n\
         StateDirectory=s\nNoNewPrivileges=yes\nStandardInput=tty\nTTYPath=/dev/tty7\n\
         StandardOutput=append:/log\nStandardError=null\nSyslogIdentifier=me\n\
         LoadCredential=key:/etc/key\nSetCredential=word:a\\x20b\n\
         CapabilityBoundingSet=CAP_CHOWN CAP_KILL\nAmbientCapabilities=CAP_CHOWN\n\
         SystemCallFilter=~@mount\nSystemCallErrorNumber=EPERM",
    );
    let exec = &service.exec;
    assert_eq!(
        (exec.user.as_deref(), exec.group.as_deref()),
        (Some("www"), Some("a"))
    );
    assert_eq!(exec.supplementary_groups, ["a", "b"]);
    let variable = |at: usize| {
        let (name, value) = &exec.environment[at];
        format!("{name}={value}")
    };
    assert_eq!(
        [variable(0), variable(1), variable(2)],
        ["A=1", "B=two words", "C=a.service"]
    );
    assert_eq!(exec.environment_files, [("/etc/x".to_string(), true)]);
    assert_eq!(
        (exec.umask, exec.nice, exec.oom_score_adjust),
        (0o27, Some(-5), Some(-900))
    );
    assert_eq!(exec.limits.len(), 2);
    assert!(exec
        .working_directory
        .as_ref()
        .is_some_and(|it| it.optional && it.path == "/srv"));
    let runtime = &exec.directories[DirectoryKind::Runtime as usize];
    assert_eq!((runtime.mode, runtime.list.len()), (0o750, 2));
    assert_eq!(exec.stdin, Stream::Tty);
    assert_eq!(exec.stderr, Stream::Null);
    assert!(exec.no_new_privileges);
    assert_eq!(exec.bounding, Some(1 << 0 | 1 << 5));
    assert_eq!(exec.ambient, 1);
    assert!(exec.call_filter.is_some());
    assert!(matches!(&exec.credentials[0], Credential::Load { .. }));
    assert_eq!(exec.credentials.len(), 2);
}

#[test]
fn capability_sets_merge_as_in_the_manual() {
    // The example of CapabilityBoundingSet= in systemd.exec(5).
    let bounding = |text: &str| accepted(text).exec.bounding;
    let bits = |bits: &[u32]| bits.iter().fold(0, |set, bit| set | 1u64 << bit);
    let (a, b, c) = ("CAP_CHOWN", "CAP_KILL", "CAP_SETUID");
    let set = |text: &str| format!("CapabilityBoundingSet={text}\n");
    let both = bounding(&(set(&format!("{a} {b}")) + &set(&format!("{b} {c}"))));
    assert_eq!(both, Some(bits(&[0, 5, 7])));
    let less = bounding(&(set(&format!("{a} {b}")) + &set(&format!("~{b} {c}"))));
    assert_eq!(less, Some(bits(&[0])));
    assert_eq!(
        bounding(&set(&format!("~{a}"))),
        Some(ALL_CAPABILITIES & !1)
    );
    assert_eq!(bounding(&set("")), Some(0));
    assert_eq!(bounding("Nice=0"), None);
}

#[test]
fn what_cannot_be_confined_is_not_run() {
    for settings in [
        "User=a b",
        "User=%k",
        "CapabilityBoundingSet=CAP_NOPE",
        "AmbientCapabilities=CAP_NOPE",
        "NoNewPrivileges=perhaps",
        "SystemCallFilter=@nope",
        "SystemCallFilter=~mount:ENOPE",
        "SystemCallErrorNumber=ENOPE",
        "RootDirectory=x",
        "RootImage=/x",
        "PrivateUsers=managed",
        "PrivateUsers=yes\nUserNamespacePath=/x",
        "DynamicUser=yes\nWorkingDirectory=~",
        "Type=forking\nPrivatePIDs=yes",
    ] {
        refused(settings);
    }
    // Asking for nothing is no reason not to.
    accepted("RootDirectory=\nRootImage=\nAppArmorProfile=");
}

#[test]
fn what_is_unknown_or_has_no_effect_is_said() {
    let unit = parse("Nonsense=1\nNice=loud\nPrivateBPF=yes\nIOWeight=50\nUtmpMode=");
    assert_eq!(unit.load, Load::Loaded);
    let kinds: Vec<(&str, NoticeKind)> = unit
        .notices
        .iter()
        .map(|notice| (notice.key.as_str(), notice.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("Nonsense", NoticeKind::Unknown),
            ("Nice", NoticeKind::Invalid),
            ("PrivateBPF", NoticeKind::NotApplied),
            ("IOWeight", NoticeKind::NotApplied),
        ]
    );
    assert_eq!(unit.not_applied(), ["IOWeight", "PrivateBPF"]);
    assert_eq!(unit.notices[0].line, 3);
    let tree = Tree::units(&[(
        "a.service",
        "[X-Own]\nA=1\n[Wrong]\nB=2\n[Service]\nExecStart=/x",
    )]);
    assert_eq!(tree.load("a.service").notices.len(), 1);
}

#[test]
fn a_socket_buffer_that_is_no_size_is_said_and_changes_nothing() {
    for key in ["ReceiveBuffer", "SendBuffer"] {
        for bad in ["loud", "1Q", "-1", "infinity", ""] {
            let text = format!("[Socket]\nListenStream=/run/a\n{key}=64K\n{key}={bad}\n");
            let unit = Tree::units(&[("a.socket", &text)]).load("a.socket");
            let Body::Socket(socket) = &unit.body else {
                panic!("not a socket");
            };
            let size = match key {
                "ReceiveBuffer" => socket.receive_buffer,
                _ => socket.send_buffer,
            };
            assert_eq!(size, Some(64 << 10), "{key}={bad}");
            assert_eq!(unit.notices.len(), 1, "{key}={bad}");
            let notice = &unit.notices[0];
            assert_eq!((notice.key.as_str(), notice.line), (key, 4));
            assert_eq!(notice.kind, NoticeKind::Invalid);
        }
    }
}

#[test]
fn skipping_pressure_watches_needs_no_controller() {
    for resource in ["Memory", "CPU", "IO"] {
        let key = format!("{resource}PressureWatch");
        for (value, expected) in [
            ("skip", "skip"),
            ("yes", "yes"),
            ("off", "no"),
            ("auto", "auto"),
        ] {
            let unit = parse(&format!(
                "{key}={value}\n{resource}PressureThresholdSec=31ms"
            ));
            assert!(unit.not_applied().is_empty());
            let (_, pressure, _) = unit
                .resources
                .pressure_watches()
                .into_iter()
                .find(|(name, _, _)| resource.eq_ignore_ascii_case(name))
                .unwrap();
            assert_eq!(pressure.watch.as_str(), expected);
            assert_eq!(pressure.threshold, 31_000);
        }
    }
    assert_eq!(parse("IOWeight=skip").not_applied(), ["IOWeight"]);
}

#[test]
fn what_processes_run_in_has_no_effect_on_mounts_and_swaps() {
    for (name, own) in [
        ("data.mount", "[Mount]\nWhat=tmpfs\nWhere=/data\nType=tmpfs"),
        ("disk.swap", "[Swap]\nWhat=/disk"),
    ] {
        let load = |settings: &str| {
            let unit = Tree::units(&[(name, &format!("{own}\n{settings}"))]).load(name);
            assert_eq!(unit.load, Load::Loaded, "{name}: {settings}");
            unit
        };
        let unit = load(
            "Environment=A=1\nLimitNOFILE=64\nUser=user\nPrivateTmp=yes\nUMask=77\nKillMode=process\n\
             SendSIGKILL=no\nNice=5",
        );
        assert_eq!(
            unit.not_applied(),
            [
                "Environment",
                "KillMode",
                "LimitNOFILE",
                "Nice",
                "PrivateTmp",
                "SendSIGKILL",
                "UMask",
                "User",
            ],
            "{name}"
        );
        // A service with one of these does not load.
        let unit = load("RootImage=/image\nAppArmorProfile=strict\nPrivateUsers=managed");
        assert_eq!(
            unit.not_applied(),
            ["AppArmorProfile", "PrivateUsers", "RootImage"],
            "{name}"
        );
        // These ask for what is so anyway.
        let unit = load("TimeoutSec=5\nPrivateTmp=no\nKillMode=control-group\nEnvironment=");
        assert!(unit.notices.is_empty(), "{name}: {:?}", unit.notices);
        let unit = load("Nonsense=1\nNice=loud");
        let kinds: Vec<NoticeKind> = unit.notices.iter().map(|notice| notice.kind).collect();
        assert_eq!(kinds, [NoticeKind::Unknown, NoticeKind::Invalid], "{name}");
    }
}

#[test]
fn every_setting_without_effect_is_found() {
    // The table is searched by halves, so it has to be in order.
    for keys in [
        unit::config::exec::NOT_APPLIED,
        unit::config::resources::NOT_APPLIED,
    ] {
        for key in keys {
            let unit = parse(&format!("{key}=something"));
            assert_eq!(unit.not_applied(), [*key]);
        }
    }
}

#[test]
fn socket_addresses() {
    let tree = Tree::units(&[(
        "a.socket",
        "[Socket]\nListenStream=/run/a\nListenStream=@abstract\nListenStream=80\n\
         ListenStream=127.0.0.1:81\nListenStream=[::1]:82\nListenDatagram=/run/b\n\
         ListenSequentialPacket=/run/c\nListenFIFO=/run/d\nListenSpecial=/dev/kmsg\n\
         SocketMode=0600\nSymlinks=/run/e\nFileDescriptorName=n\nService=b.service\n\
         BindToDevice=lo",
    )]);
    let unit = tree.load("a.socket");
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    let Body::Socket(socket) = &unit.body else {
        panic!("no socket");
    };
    assert_eq!(socket.listen.len(), 9);
    assert!(matches!(&socket.listen[0], Listen::Stream(Address::Unix(path)) if path == "/run/a"));
    assert_eq!(socket.mode, 0o600);
    assert_eq!(socket.interface.as_deref(), Some("lo"));
    assert_eq!(socket.service.as_deref(), Some("b.service"));
}

#[test]
fn fstab_becomes_mounts() {
    let text = "# comment\n/dev/vda1 / ext4 defaults 0 1\n\
                tmpfs /srv/my\\040files tmpfs nofail,x-systemd.device-timeout=5,size=1m\n\
                /dev/vdb1 /data ext4 noauto,x-systemd.requires=a.service\n\
                host:/x /net nfs defaults\n/swapfile none swap sw\nbroken\n";
    let (generated, problems) = generate::fstab(text, &|_| true, &|_| None);
    let find = |wanted: &str| {
        generated.iter().find_map(|it| match it {
            Generated::File { path, text } if path == wanted => Some(text.as_str()),
            Generated::Link { path, target } if path == wanted => Some(target.as_str()),
            _ => None,
        })
    };
    assert!(find("-.mount").is_some_and(|text| text.contains("What=/dev/vda1")));
    assert!(find("local-fs.target.requires/-.mount").is_some());
    let files = find("srv-my\\x20files.mount").expect("it is there");
    assert!(files.contains("Options=nofail,size=1m\n"), "{files}");
    assert!(find("local-fs.target.wants/srv-my\\x20files.mount").is_some());
    assert!(find("data.mount").is_some_and(|text| text.contains("Requires=a.service")));
    assert!(find("local-fs.target.requires/data.mount").is_none());
    assert!(find("remote-fs.target.requires/net.mount").is_some());
    assert_eq!(
        problems,
        [
            "x-systemd.device-timeout=5 of /srv/my files has no effect",
            "too few fields: broken",
        ]
    );
    assert!(find("swapfile.swap").is_some_and(|text| text.contains("What=/swapfile")));
    assert_eq!(
        find("swap.target.requires/swapfile.swap"),
        Some("../swapfile.swap")
    );
    // What is written loads as it is meant.
    let tree = Tree::default();
    for it in &generated {
        match it {
            Generated::File { path, text } => {
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
            Generated::Link { path, target } => {
                tree.link(&format!("/run/systemd/generator/{path}"), target);
            }
        }
    }
    let unit = tree.load("srv-my\\x20files.mount");
    assert_eq!(unit.load, Load::Loaded);
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    assert!(matches!(&unit.body, Body::Mount(mount) if mount.place == "/srv/my files"));
}

#[test]
fn fstab_sets_the_timeouts_of_a_mount() {
    let text = "/dev/vdb1 /data ext4 x-systemd.device-timeout=5s,x-systemd.mount-timeout=2min\n\
                tmpfs /memory tmpfs x-systemd.device-timeout=5s,x-systemd.mount-timeout=infinity\n\
                /dev/vdb2 /plain ext4 defaults\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    let vain = "x-systemd.device-timeout=5s of /memory has no effect";
    assert_eq!(problems, [vain]);
    let tree = Tree::default();
    for it in &generated {
        if let Generated::File { path, text } = it {
            tree.file(&format!("/run/systemd/generator/{path}"), text);
        }
    }
    assert_eq!(tree.load("dev-vdb1.device").job_timeout, 5 * SEC);
    assert_eq!(tree.load("dev-vdb2.device").job_timeout, 90 * SEC);
    assert_eq!(
        generated
            .iter()
            .filter(|it| matches!(it, Generated::File { path, .. } if path.contains("device")))
            .count(),
        1
    );
    let timeout = |name: &str| match tree.load(name).body {
        Body::Mount(mount) => mount.timeout,
        _ => panic!("{name} is no mount"),
    };
    assert_eq!(timeout("data.mount"), Some(120 * SEC));
    assert_eq!(timeout("memory.mount"), Some(INFINITY));
    assert_eq!(timeout("plain.mount"), None);
}

#[test]
fn a_mount_finds_its_device_by_a_tag() {
    let text = "LABEL=a\\040b/c /data ext4\nPARTLABEL=\"Größe\" /size ext4\n";
    let (generated, problems) = generate::fstab(text, &|_| true, &|_| None);
    assert!(problems.is_empty(), "{problems:?}");
    let tree = Tree::units(&[("own.mount", "[Mount]\nWhat=UUID=0a-1\nWhere=/own")]);
    for it in &generated {
        if let Generated::File { path, text } = it {
            tree.file(&format!("/run/systemd/generator/{path}"), text);
        }
    }
    for (name, link) in [
        ("data.mount", r"by-label/a\x20b\x2fc"),
        ("size.mount", "by-partlabel/Größe"),
        ("own.mount", "by-uuid/0a-1"),
    ] {
        let unit = tree.load(name);
        let Body::Mount(mount) = &unit.body else {
            panic!("{unit:?}");
        };
        assert_eq!(mount.what, format!("/dev/disk/{link}"));
    }
}

#[test]
fn fstab_has_filesystems_made() {
    let text = "LABEL=my\\040data /data ext4 x-systemd.makefs,noatime 0 2\n\
                /dev/vda1 / ext4 x-systemd.makefs\n\
                /srv/image /image ext4 x-systemd.makefs\n\
                /dev/vdb1 /any auto x-systemd.makefs\n";
    let (generated, problems) = generate::fstab(text, &|_| true, &|_| None);
    assert_eq!(
        problems,
        [
            "cannot format /image: it is on no device",
            "cannot format /any: its type is not given",
        ]
    );
    let tree = Tree::default();
    // Where NixOS says which programs make them.
    tree.unit(
        "systemd-makefs@.service.d/overrides.conf",
        "[Service]\nEnvironment=PATH=/store/e2fsprogs/bin",
    );
    for it in &generated {
        if let Generated::File { path, text } = it {
            tree.file(&format!("/run/systemd/generator/{path}"), text);
        }
    }
    let device = r"dev-disk-by\x2dlabel-my\x5cx20data";
    let [maker, check] = ["makefs", "fsck"].map(|it| format!("systemd-{it}@{device}.service"));
    let mount = tree.load("data.mount");
    assert_eq!(names(&mount, Dep::Requires), [&*maker, &check]);
    assert_eq!(names(&mount, Dep::After), [&*maker, &check]);

    let unit = tree.load(&maker);
    assert_eq!(unit.load, Load::Loaded);
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    assert_eq!(names(&unit, Dep::BindsTo), [format!("{device}.device")]);
    let first = ["data.mount", &check, "shutdown.target"];
    assert_eq!(names(&unit, Dep::Before), first);
    let service = service(&unit);
    assert_eq!(service.kind, Type::Oneshot);
    let program = "/run/current-system/systemd/lib/systemd/systemd-makefs";
    let command = [program, "ext4", r"/dev/disk/by-label/my\x20data"];
    assert_eq!(service.start[0].arguments, command);
    let path = ("PATH".to_string(), "/store/e2fsprogs/bin".to_string());
    assert!(service.exec.environment.contains(&path));

    let makers = generated.iter().filter(|it| match it {
        Generated::File { path, .. } => path.starts_with("systemd-makefs@"),
        Generated::Link { .. } => false,
    });
    assert_eq!(makers.count(), 1);
}

#[test]
fn an_entry_of_fstab_says_what_starts_it() {
    let text = "/dev/vdb1 /back ext4 x-systemd.wanted-by=backup.service,\
                x-systemd.required-by=copy.service,x-systemd.wants-mounts-for=/srv,x-systemd.growfs\n\
                /dev/vdb2 /usr ext4 noauto,nofail,x-systemd.wanted-by=backup.service\n\
                /dev/vdb3 /typo ext4 noauto,x-systemd.wanted-by=backup\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    assert_eq!(
        problems,
        ["x-systemd.wanted-by=backup of /typo names no unit"]
    );
    let tree = Tree::default();
    let mut links = Vec::new();
    for it in &generated {
        match it {
            Generated::Link { path, .. } => links.push(path.as_str()),
            Generated::File { path, text } => {
                assert!(!path.starts_with("local-fs.target"), "{path}");
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
        }
    }
    assert_eq!(
        links,
        [
            "back.mount.wants/systemd-growfs@back.service",
            "backup.service.wants/back.mount",
            "copy.service.requires/back.mount",
            "local-fs.target.requires/usr.mount",
        ]
    );
    let back = tree.load("back.mount");
    assert!(!back.default_dependencies);
    assert_eq!(names(&back, Dep::Before), ["umount.target"]);
    assert_eq!(names(&back, Dep::Conflicts), ["umount.target"]);
    assert_eq!(back.wants_mounts_for, ["/srv"]);
    let usr = tree.load("usr.mount");
    assert_eq!(names(&usr, Dep::Before), ["local-fs.target"]);
    assert!(matches!(&usr.body, Body::Mount(mount) if mount.options.is_empty()));
}

#[test]
fn what_an_entry_of_fstab_asks_for_in_vain_is_named() {
    let text = "/dev/vdb1 /data ext4 x-mount.mode=0700,x-systemd.pcrfs,x-systemd.device-bound,x-systemd.after=net,x-systemd.wants=\n\
                /dev/vdb2 /plain ext4 x-gvfs-show,x-initrd.mount,comment=mine\n\
                /dev/vdb3 none swap x-systemd.device-bound,x-systemd.device-timeout=5\n\
                /srv/image /image ext4 x-systemd.device-timeout=5,x-systemd.validatefs\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    assert_eq!(
        problems,
        [
            "x-systemd.pcrfs of /data has no effect",
            "x-systemd.wants= of /data names no unit",
            "x-systemd.device-bound of /dev/vdb3 has no effect",
            "x-systemd.device-timeout=5 of /image has no effect",
            "x-systemd.validatefs of /image has no effect",
        ]
    );
    let data = generated.iter().find_map(|it| match it {
        Generated::File { path, text } if path == "data.mount" => Some(text),
        _ => None,
    });
    let data = data.expect("it is there");
    assert!(data.contains("After=net.mount\n"), "{data}");
    assert!(
        data.contains("Options=x-mount.mode=0700,x-systemd.device-bound\n"),
        "{data}"
    );
}

#[test]
fn fstab_has_filesystems_grown() {
    let text = "/dev/vda1 / ext4 x-systemd.growfs\n\
                /dev/vdb1 /my\\040data ext4 x-systemd.growfs,noauto\n\
                /dev/vdb2 none swap x-systemd.growfs\n";
    let (generated, problems) = generate::fstab(text, &|_| true, &|_| None);
    assert_eq!(problems, ["cannot grow /dev/vdb2: it is a swap area"]);
    let tree = Tree::default();
    for it in &generated {
        match it {
            Generated::File { path, text } => {
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
            Generated::Link { path, target } => {
                tree.link(&format!("/run/systemd/generator/{path}"), target);
            }
        }
    }
    tree.unit("local-fs.target", "[Unit]\nDefaultDependencies=no");
    tree.unit(
        "systemd-growfs-root.service",
        "[Service]\nExecStart=/grow /",
    );
    let template = "[Unit]\nAfter=%i.mount\n[Service]\nExecStart=/grow %f";
    tree.unit("systemd-growfs@.service", template);
    let root = "systemd-growfs-root.service";
    let data = r"systemd-growfs@my\x20data.service";
    assert_eq!(names(&tree.load("-.mount"), Dep::Wants), [root]);
    assert_eq!(names(&tree.load(r"my\x20data.mount"), Dep::Wants), [data]);
    assert_eq!(
        names(&tree.load("local-fs.target"), Dep::After),
        [root, data]
    );
    assert_eq!(
        service(&tree.load(data)).start[0].arguments,
        ["/grow", "/my data"]
    );
}

#[test]
fn a_disk_of_the_network_comes_after_it() {
    let text = "/dev/disk/by-path/iscsi /data ext4 _netdev,noatime\nhost:/a /a nfs _netdev\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    assert!(problems.is_empty(), "{problems:?}");
    let tree = Tree::default();
    for it in &generated {
        if let Generated::File { path, text } = it {
            tree.file(&format!("/run/systemd/generator/{path}"), text);
        }
    }
    let device = tree.load(r"dev-disk-by\x2dpath-iscsi.device");
    assert_eq!(names(&device, Dep::Wants), ["network-online.target"]);
    let after = names(&device, Dep::After);
    assert_eq!(after, ["network-online.target", "network.target"]);
    let data = tree.load("data.mount");
    assert!(matches!(&data.body, Body::Mount(mount) if mount.options == "_netdev,noatime"));
    let drop_ins = generated.iter().filter(|it| match it {
        Generated::File { path, .. } => path.contains("netdev"),
        Generated::Link { .. } => false,
    });
    assert_eq!(drop_ins.count(), 1);
}

#[test]
fn a_mount_waits_for_no_device_that_is_none() {
    let tree = Tree::default();
    let devices = |text: &str, name: &str| {
        let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
        assert!(problems.is_empty(), "{problems:?}");
        for it in &generated {
            if let Generated::File { path, text } = it {
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
        }
        let mut unit = tree.load(name);
        unit.add_defaults(Barriers::Systemd, &|_| false);
        let names = names(&unit, Dep::Requires).into_iter();
        let devices = names.filter(|name| name.ends_with(".device"));
        devices.map(str::to_string).collect::<Vec<_>>()
    };
    assert_eq!(devices("/dev/a /a ext4\n", "a.mount"), ["dev-a.device"]);
    assert!(devices("/dev/null /b none bind,ro\n", "b.mount").is_empty());
    assert!(devices("/dev/shm/c /c rbind\n", "c.mount").is_empty());
    assert!(devices("/dev/root /d ext4\n", "d.mount").is_empty());
    assert!(devices("/dev/a / ext4\n", "-.mount").is_empty());
}

#[test]
fn a_mount_that_the_system_needs_stays_until_the_end() {
    let goes = |place: &str, options: &str| {
        let text = format!("tmpfs {place} tmpfs {options}\n");
        let (generated, problems) = generate::fstab(&text, &|_| false, &|_| None);
        assert!(problems.is_empty(), "{problems:?}");
        let tree = Tree::default();
        for it in &generated {
            if let Generated::File { path, text } = it {
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
        }
        let name = Name::from_path(place, Kind::Mount).expect("a path");
        let mut unit = tree.load(name.as_str());
        unit.add_defaults(Barriers::Systemd, &|_| false);
        names(&unit, Dep::Conflicts) == ["umount.target"]
    };
    assert!(goes("/persist", "mode=755"));
    assert!(!goes("/persist", "x-initrd.mount,mode=755"));
    assert!(goes("/etc/nixos", "mode=755"));
    assert!(goes("/nix/var", "mode=755"));
    for place in ["/", "/usr", "/etc", "/nix", "/nix/store"] {
        assert!(!goes(place, "mode=755"), "{place}");
    }
    for place in ["/dev/shm", "/proc/x", "/run/nextroot"] {
        assert!(!goes(place, "mode=755"), "{place}");
    }
}

#[test]
fn an_autofs_in_fstab_is_not_the_managers() {
    let text = "/etc/auto.misc /misc autofs defaults\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    assert!(generated.is_empty() && problems.is_empty());
}

#[test]
fn an_nfs_mount_in_the_background_holds_nothing_up() {
    let text = "host:/a /a nfs bg,retry=5\n\
                host:/b /b nfs4 bg,fg\n\
                host:/c /c nfs bg,x-systemd.automount\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    assert!(problems.is_empty(), "{problems:?}");
    let tree = Tree::default();
    let mut links = Vec::new();
    for it in &generated {
        match it {
            Generated::Link { path, .. } => links.push(path.as_str()),
            Generated::File { path, text } => {
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
        }
    }
    let wanted = [
        "remote-fs.target.wants/a.mount",
        "remote-fs.target.requires/b.mount",
        "remote-fs.target.requires/c.automount",
    ];
    assert_eq!(links, wanted);
    let mount = |name: &str| match tree.load(name).body {
        Body::Mount(mount) => (mount.options, mount.timeout),
        body => panic!("{body:?}"),
    };
    let tries = "retry=10000,nofail,bg,retry=5,fg".to_string();
    assert_eq!(mount("a.mount"), (tries, Some(INFINITY)));
    assert_eq!(mount("b.mount"), ("bg,fg".to_string(), None));
}

#[test]
fn a_mount_of_fstab_is_where_the_links_to_it_end() {
    let link = |path: &str| {
        let target = match path {
            "/var/run" => "/run",
            "/srv/www" => "../data/./sites",
            "/data/sites" => "web",
            "/loop" => "/loop/more",
            _ if path.starts_with("/net/") => panic!("it is on another file system"),
            _ => return None,
        };
        Some(target.to_string())
    };
    let text = "tmpfs /var/run/app tmpfs\n\
                tmpfs /srv/www/a tmpfs\n\
                tmpfs /loop/x tmpfs\n\
                host:/x /net nfs\n\
                host:/y /net/share/deep nfs\n\
                tmpfs /plain tmpfs\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &link);
    assert!(problems.is_empty(), "{problems:?}");
    let mounts = generated.iter().filter_map(|it| match it {
        Generated::File { path, text } => {
            let place = text.lines().find_map(|line| line.strip_prefix("Where="));
            Some((path.as_str(), place.expect("it has one")))
        }
        Generated::Link { .. } => None,
    });
    assert_eq!(
        mounts.collect::<Vec<_>>(),
        [
            ("run-app.mount", "/run/app"),
            ("data-web-a.mount", "/data/web/a"),
            ("loop-x.mount", "/loop/x"),
            ("net.mount", "/net"),
            ("net-share-deep.mount", "/net/share/deep"),
            ("plain.mount", "/plain"),
        ]
    );
}

#[test]
fn an_automount_of_fstab_comes_before_its_mount() {
    let text = "/dev/vdb1 /back\\040up ext4 noauto,x-systemd.automount\n\
                host:/x /net nfs x-systemd.automount,x-systemd.idle-timeout=60\n\
                /dev/vdb2 /old ext4 comment=systemd.automount,nofail\n\
                /dev/vdb3 /usr ext4 x-systemd.automount\n";
    let (generated, problems) = generate::fstab(text, &|_| false, &|_| None);
    assert!(problems.is_empty(), "{problems:?}");
    let tree = Tree::default();
    let mut links = Vec::new();
    for it in &generated {
        match it {
            Generated::Link { path, .. } => links.push(path.as_str()),
            Generated::File { path, text } => {
                assert!(!text.contains("x-systemd"), "{path}: {text}");
                tree.file(&format!("/run/systemd/generator/{path}"), text);
            }
        }
    }
    assert_eq!(
        links,
        [
            "local-fs.target.requires/back\\x20up.automount",
            "remote-fs.target.requires/net.automount",
            "local-fs.target.wants/old.automount",
            "local-fs.target.requires/usr.mount",
        ]
    );
    let automount = |name: &str| {
        let unit = tree.load(name);
        assert_eq!(unit.load, Load::Loaded);
        assert!(unit.notices.is_empty(), "{:?}", unit.notices);
        match unit.body {
            Body::Automount(automount) => *automount,
            _ => panic!("{name} is no automount"),
        }
    };
    let backup = automount("back\\x20up.automount");
    assert_eq!(backup.place, "/back up");
    assert_eq!(backup.idle_seconds(), None);
    let net = automount("net.automount");
    assert_eq!(net.idle_seconds(), Some(60));
    assert_eq!(net.look_interval(), Some(20 * SEC));
}

#[test]
fn fstab_checks_filesystems_with_a_pass_number() {
    let text = "LABEL=ESP /boot vfat umask=0077 0 2\n\
                /dev/vda1 / ext4 defaults 0 1\n\
                /dev/vdb1 /usr ext4 defaults 0 2\n\
                /dev/vdb2 /zero ext4 defaults 0 0\n\
                /dev/vdb3 /short ext4\n\
                /dev/vdb4 /any auto defaults 0 2\n\
                /dev/vdb5 /image squashfs defaults 0 2\n\
                /dev/vdb6 /unknown xfs defaults 0 2\n\
                /dev/vdb7 /bound none bind 0 2\n\
                /srv/image /file ext4 loop 0 2\n\
                host:/x /net nfs defaults 0 2\n\
                tmpfs /memory tmpfs defaults 0 2\n\
                /dev/vdb8 /bad ext4 defaults 0 two\n";
    let has = |program: &str| program != "fsck.xfs";
    let (generated, problems) = generate::fstab(text, &has, &|_| None);
    assert_eq!(
        problems,
        ["not a pass number: /dev/vdb8 /bad ext4 defaults 0 two"]
    );
    let tree = Tree::default();
    for it in &generated {
        if let Generated::File { path, text } = it {
            tree.file(&format!("/run/systemd/generator/{path}"), text);
        }
    }
    let checks = |name: &str, dep: Dep| -> Vec<String> {
        let unit = tree.load(name);
        let names = names(&unit, dep);
        let checks = names
            .iter()
            .filter(|name| name.starts_with("systemd-fsck@"));
        checks.map(|name| name.to_string()).collect()
    };
    let esp = r"systemd-fsck@dev-disk-by\x2dlabel-ESP.service";
    assert_eq!(checks("boot.mount", Dep::Requires), [esp]);
    assert_eq!(checks("boot.mount", Dep::After), [esp]);
    let usr = "systemd-fsck@dev-vdb1.service";
    assert_eq!(checks("usr.mount", Dep::Wants), [usr]);
    assert_eq!(checks("usr.mount", Dep::After), [usr]);
    assert!(checks("usr.mount", Dep::Requires).is_empty());
    let any = "systemd-fsck@dev-vdb4.service";
    assert_eq!(checks("any.mount", Dep::Requires), [any]);
    for name in [
        "-.mount",
        "zero.mount",
        "short.mount",
        "image.mount",
        "unknown.mount",
        "bound.mount",
        "file.mount",
        "net.mount",
        "memory.mount",
    ] {
        for dep in [Dep::Requires, Dep::Wants, Dep::After] {
            assert!(checks(name, dep).is_empty(), "{name}");
        }
    }
}

#[test]
fn mount_options_are_flags_or_for_the_filesystem() {
    use unit::mount::{options, Options, BIND, READ_ONLY, RECURSIVE, REMOUNT};
    let parsed = |flags, propagation, data: &str| {
        Some(Options {
            flags,
            propagation,
            data: data.to_string(),
        })
    };
    assert_eq!(options("defaults"), parsed(0, 0, ""));
    assert_eq!(options(""), parsed(0, 0, ""));
    assert_eq!(
        options("ro,nofail,x-systemd.automount,size=25%,mode=0755,_netdev,comment=a"),
        parsed(READ_ONLY, 0, "size=25%,mode=0755")
    );
    assert_eq!(options("ro,rw,remount,bind"), parsed(REMOUNT | BIND, 0, ""));
    assert_eq!(
        options("rbind,rshared"),
        parsed(BIND | RECURSIVE, 1 << 20 | RECURSIVE, "")
    );
    assert_eq!(
        options("context=\"a,b\",ro"),
        parsed(READ_ONLY, 0, "context=\"a,b\"")
    );
    assert_eq!(options("loop"), None);
}

#[test]
fn some_mounts_need_the_mount_program() {
    use unit::mount::{arguments, needs_program};
    for (kind, options) in [
        ("", ""),
        ("auto", "ro"),
        ("ext4", "ro,loop"),
        ("fuse", "allow_other"),
        ("fuse.sshfs", ""),
        ("nfs", "nofail"),
        ("nfs4", "ro,remount"),
        ("btrfs", "X-mount.subdir=home"),
        ("none", "bind,x-mount.owner=alice"),
    ] {
        assert!(needs_program(kind, options), "{kind} {options}");
    }
    // Who mounts a `fuseblk` serves it already, as does who made a mount
    // whose options change.
    for (kind, options) in [
        ("ext4", "ro"),
        ("none", "bind"),
        ("fuseblk", ""),
        ("fuse.sshfs", "ro,remount"),
        ("ext4", "X-mount.mkdir=0700,x-gvfs-show"),
    ] {
        assert!(!needs_program(kind, options), "{kind} {options}");
    }
    assert_eq!(
        arguments("host:", "/net", "fuse.sshfs", "ro"),
        ["mount", "host:", "/net", "-t", "fuse.sshfs", "-o", "ro"]
    );
    assert_eq!(arguments("/a", "/b", "", ""), ["mount", "/a", "/b"]);
}

#[test]
fn consoles_get_a_login() {
    let links = generate::getty("tty0 ttyS0\n");
    assert_eq!(links.len(), 1);
    assert!(matches!(&links[0], Generated::Link { path, .. }
        if path == "getty.target.wants/serial-getty@ttyS0.service"));
}

#[test]
fn virtual_consoles_get_a_login_if_logind_starts_none() {
    let template = "/etc/systemd/system/getty@.service";
    let paths = |logind: Option<&str>| -> Vec<String> {
        generate::local_getty(logind.map(Path::new), template)
            .into_iter()
            .map(|unit| match unit {
                Generated::Link { path, target } if target == template => path,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let six: Vec<String> = (1..=6)
        .map(|n| format!("getty.target.wants/getty@tty{n}.service"))
        .collect();
    assert_eq!(paths(None), six);
    assert_eq!(paths(Some("/dev/null")), six);
    let unit = "/nix/store/systemd/systemd-logind.service";
    assert_eq!(paths(Some(unit)), [""; 0]);
}

#[test]
fn pam_name_loads_and_validates() {
    assert!(
        !unit::config::exec::NOT_APPLIED.contains(&"PAMName"),
        "PAMName is applied"
    );
    assert_eq!(
        accepted("PAMName=login").exec.pam_name.as_deref(),
        Some("login")
    );
    assert_eq!(
        accepted("PAMName=systemd-user\nKillMode=mixed")
            .exec
            .pam_name
            .as_deref(),
        Some("systemd-user")
    );
    assert_eq!(accepted("PAMName=login\nPAMName=").exec.pam_name, None);
    let template = Tree::units(&[(
        "session@.service",
        "[Service]\nExecStart=/daemon\nPAMName=%i",
    )])
    .load("session@login.service");
    assert_eq!(template.load, Load::Loaded);
    assert!(template.notices.is_empty(), "{:?}", template.notices);
    assert_eq!(service(&template).exec.pam_name.as_deref(), Some("login"));

    // systemd refuses PAMName= with PrivatePIDs= or KillMode=process/none
    // on every unit type that carries a kill context.
    refused("PAMName=login\nPrivatePIDs=yes");
    refused("PAMName=login\nKillMode=process");
    refused("PAMName=login\nKillMode=none");

    for mode in ["process", "none"] {
        let socket = Tree::units(&[(
            "a.socket",
            &format!("[Socket]\nListenStream=/run/a.sock\nPAMName=login\nKillMode={mode}"),
        )])
        .load("a.socket");
        assert!(
            matches!(socket.load, Load::Bad(_)),
            "socket {mode}: {:?}",
            socket.load
        );

        let mount = Tree::units(&[(
            "mnt-data.mount",
            &format!("[Mount]\nWhat=tmpfs\nWhere=/mnt/data\nPAMName=login\nKillMode={mode}"),
        )])
        .load("mnt-data.mount");
        assert!(
            matches!(mount.load, Load::Bad(_)),
            "mount {mode}: {:?}",
            mount.load
        );
    }

    for mode in ["control-group", "mixed"] {
        let socket = Tree::units(&[(
            "a.socket",
            &format!("[Socket]\nListenStream=/run/a.sock\nPAMName=login\nKillMode={mode}"),
        )])
        .load("a.socket");
        assert_eq!(socket.load, Load::Loaded, "socket {mode}");

        let mount = Tree::units(&[(
            "mnt-data.mount",
            &format!("[Mount]\nWhat=tmpfs\nWhere=/mnt/data\nPAMName=login\nKillMode={mode}"),
        )])
        .load("mnt-data.mount");
        assert_eq!(mount.load, Load::Loaded, "mount {mode}");
    }
}

#[test]
fn dependency_names_keep_their_escapes() {
    let device = r"dev-disk-by\x2dlabel-x.device";
    for (key, dep) in [
        ("Requires", Dep::Requires),
        ("Requisite", Dep::Requisite),
        ("Wants", Dep::Wants),
        ("BindsTo", Dep::BindsTo),
        ("PartOf", Dep::PartOf),
        ("Upholds", Dep::Upholds),
        ("Conflicts", Dep::Conflicts),
        ("Before", Dep::Before),
        ("After", Dep::After),
        ("OnFailure", Dep::OnFailure),
        ("OnSuccess", Dep::OnSuccess),
        ("PropagatesReloadTo", Dep::PropagatesReloadTo),
        ("ReloadPropagatedFrom", Dep::ReloadPropagatedFrom),
        ("PropagatesStopTo", Dep::PropagatesStopTo),
        ("StopPropagatedFrom", Dep::StopPropagatedFrom),
        ("JoinsNamespaceOf", Dep::JoinsNamespaceOf),
        ("BindTo", Dep::BindsTo),
        ("PropagateReloadTo", Dep::PropagatesReloadTo),
        ("PropagateReloadFrom", Dep::ReloadPropagatedFrom),
    ] {
        let text = format!("[Unit]\n{key}={device} job@%i.service");
        let name = r"test@a\x2db.target";
        let unit = Tree::units(&[(name, &text)]).load(name);
        assert!(unit.notices.is_empty(), "{key}: {:?}", unit.notices);
        assert_eq!(names(&unit, dep), [device, r"job@a\x2db.service"], "{key}");
    }

    // The quotes are part of a bad unit name. Later names still apply.
    let unit =
        Tree::units(&[("a.target", "[Unit]\nAfter=\"bad.target\" good.target")]).load("a.target");
    assert_eq!(names(&unit, Dep::After), ["good.target"]);
    assert_eq!(unit.notices[0].kind, NoticeKind::Invalid);
}

#[test]
fn install_lists_unquote_but_keep_unit_name_escapes() {
    let unit = parse(
        r#"[Install]
WantedBy='one\x2dtwo.target' three.target
RequiredBy="four\x2dfive.target"
UpheldBy=six\x2dseven.target
Alias=other\x2dname.service
Also=one\x2dtwo.service three\\x2dfour.service"#,
    );
    assert!(unit.notices.is_empty(), "{:?}", unit.notices);
    assert_eq!(
        unit.install.wanted_by,
        [r"one\x2dtwo.target", "three.target"]
    );
    assert_eq!(unit.install.required_by, [r"four\x2dfive.target"]);
    assert_eq!(unit.install.upheld_by, [r"six\x2dseven.target"]);
    assert_eq!(unit.install.alias, [r"other\x2dname.service"]);
    // Also= strips one level of backslashes without decoding C escapes.
    assert_eq!(
        unit.install.also,
        ["onex2dtwo.service", r"three\x2dfour.service"]
    );

    let swap = Tree::units(&[(
        "file.swap",
        "[Swap]\nWhat=/file\n[Install]\nAlias=other.swap",
    )])
    .load("file.swap");
    assert!(swap.install.alias.is_empty());
    assert_eq!(swap.notices[0].kind, NoticeKind::Invalid);
}

#[test]
fn sockets_strip_one_backslash_and_leave_quotes_literal() {
    let unit = parse(
        r#"Sockets=one\x2dtwo.socket "bad.socket" three\\x2dfour.socket
Sockets="#,
    );
    assert_eq!(
        service(&unit).sockets,
        ["onex2dtwo.socket", r"three\x2dfour.socket"]
    );
    assert_eq!(unit.notices[0].kind, NoticeKind::Invalid);
}

#[test]
fn single_unit_names_keep_their_escapes() {
    let target = r"one\x2dtwo.service";
    for (name, settings) in [
        ("a.timer", "[Timer]\nOnBootSec=1\nUnit="),
        ("a.path", "[Path]\nPathExists=/x\nUnit="),
        ("a.socket", "[Socket]\nListenStream=/run/x\nService="),
    ] {
        let unit = Tree::units(&[(name, &format!("{settings}{target}"))]).load(name);
        assert_eq!(unit.triggered(), Some(Name::new(target)));
    }
    assert_eq!(
        parse(r"Slice=one\x2dtwo.slice").slice(),
        Name::new(r"one\x2dtwo.slice")
    );
}

#[test]
fn fstab_dependencies_distinguish_devices_from_mounts() {
    let (files, problems) = generate::fstab(
        "tmpfs /data tmpfs x-systemd.requires=/dev/disk/by-label/x,x-systemd.wants=/sys/devices/a-b,x-systemd.after=/var/my-data",
        &|_| true,
        &|_| None,
    );
    assert!(problems.is_empty());
    let tree = Tree::default();
    for file in files {
        if let Generated::File { path, text } = file {
            tree.file(&format!("/run/systemd/generator/{path}"), &text);
        }
    }
    let unit = tree.load("data.mount");
    let device = r"dev-disk-by\x2dlabel-x.device";
    let sysfs = r"sys-devices-a\x2db.device";
    assert_eq!(names(&unit, Dep::Requires), [device]);
    assert_eq!(names(&unit, Dep::Wants), [sysfs]);
    assert_eq!(
        names(&unit, Dep::After),
        [device, sysfs, r"var-my\x2ddata.mount"]
    );
}

const SCRIPT: &str = "/nix/store/pkg-unit-script-app-start/bin/app-start";

/// Puts a program beside a unit, for the text and the line that it records.
fn add_program(tree: &Tree, unit: &str, line: usize, text: &str, steps: &str) {
    let text = unit::json::Value::String(text.into()).encode();
    tree.unit(
        &format!(".epitaph-programs/{unit}/{line}.json"),
        &format!("[1,{text},{line},{{}},{steps}]"),
    );
}

#[test]
fn a_service_program_belongs_to_one_unchanged_wrapper() {
    let text = format!("[Service]\nType=oneshot\nExecStart=/before\nExecStart=-{SCRIPT}\n");
    let tree = Tree::units(&[("app.service", &text)]);
    let attached = || {
        let unit = tree.load("app.service");
        let start = &service(&unit).start;
        assert!(start[0].script.is_none());
        assert_eq!(start[1].program, SCRIPT);
        start[1].script.is_some()
    };
    assert!(!attached());
    add_program(&tree, "other.service", 4, &text, "[]");
    assert!(!attached());
    add_program(&tree, "app.service", 3, &text, "[]");
    assert!(!attached());
    add_program(&tree, "app.service", 4, &text, "[]");
    assert!(attached());
    for (from, to) in [
        ("=-", "="),
        ("Type=", "Environment=x=y\nType="),
        ("Type=", "Environment=x=y\n\nType="),
        ("bin/app-start\n", "bin/app-start\\\n\n"),
    ] {
        tree.unit("app.service", &text.replacen(from, to, 1));
        assert!(!attached(), "{to:?}");
    }
    tree.unit("app.service", &text);
    assert!(attached());
}

#[test]
fn a_changed_service_does_not_run_its_program() {
    let text = format!("[Service]\nExecStart={SCRIPT}\n");
    for (path, change, runs) in [
        // What `systemctl edit --runtime` and `set-property` write.
        (
            "/run/systemd/system/app.service.d/override.conf",
            "ExecStart=\nExecStart=/bin/other",
            "/bin/other",
        ),
        (
            "/run/systemd/system/app.service.d/override.conf",
            "ExecStartPre=/bin/other",
            SCRIPT,
        ),
        (
            "/run/systemd/system.control/app.service.d/50-Nice.conf",
            "Nice=1",
            SCRIPT,
        ),
        ("/run/systemd/system/service.d/all.conf", "Nice=1", SCRIPT),
        // The same command again. Only the original line has a program.
        (
            "/run/systemd/system/app.service.d/override.conf",
            "ExecStart=\nExecStart=@script@",
            SCRIPT,
        ),
        // A whole file in front of the one with the programs.
        (
            "/run/systemd/system.control/app.service",
            "ExecStart=@script@",
            SCRIPT,
        ),
        (
            "/run/systemd/transient/app.service",
            "ExecStart=/bin/other",
            "/bin/other",
        ),
    ] {
        let tree = Tree::units(&[("app.service", &text)]);
        add_program(&tree, "app.service", 2, &text, "[]");
        let command = |present| {
            let unit = tree.load("app.service");
            let [command] = service(&unit).start.as_slice() else {
                panic!("{path}: {change}");
            };
            assert_eq!(command.script.is_some(), present, "{path}: {change}");
            command.program.clone()
        };
        assert_eq!(command(true), SCRIPT);
        tree.file(
            path,
            &format!("[Service]\n{}\n", change.replace("@script@", SCRIPT)),
        );
        assert_eq!(command(false), runs);
        tree.remove(path);
        assert_eq!(command(true), SCRIPT);
    }
}

#[test]
fn a_file_behind_the_one_with_a_program_changes_nothing() {
    let text = format!("[Service]\nExecStart={SCRIPT}\n");
    let tree = Tree::units(&[("app.service", &text)]);
    add_program(&tree, "app.service", 2, &text, "[]");
    tree.file(
        "/run/systemd/system/app.service",
        "[Service]\nExecStart=/bin/other\n",
    );
    assert!(service(&tree.load("app.service")).start[0].script.is_some());
}

#[test]
fn an_unknown_key_names_no_program() {
    // Generations made by other versions may carry this key.
    let path = ".epitaph-programs/app.service/1.json";
    let text = format!("[Service]\nExecStart={SCRIPT}\nX-Epitaph-Program={path}\n");
    let tree = Tree::units(&[("app.service", &text)]);
    let fragment = unit::json::Value::String(text.clone()).encode();
    tree.unit(path, &format!("[1,{fragment},2,{{}},[]]"));
    let unit = tree.load("app.service");
    assert!(service(&unit).start[0].script.is_none());
    assert!(unit.notices.is_empty());
}

#[test]
fn programs_of_templates_belong_to_their_instances() {
    let text = format!("[Service]\nExecStart={SCRIPT}\n");
    let tree = Tree::units(&[("app@.service", &text), ("app@own.service", &text)]);
    add_program(&tree, "app@.service", 2, &text, "[]");
    let attached = |name| service(&tree.load(name)).start[0].script.is_some();
    assert!(attached("app@one.service"));
    assert!(!attached("app@own.service"));
}

/// `systemctl is-enabled` of systemd 262 says the same of these files.
#[test]
fn a_unit_file_is_enabled_as_systemd_sees_it() {
    const ETC: &str = "/etc/systemd/system";
    const RUN: &str = "/run/systemd/system";
    const LIB: &str = "/usr/lib/systemd/system";
    let install = "[Service]\nExecStart=/a\n[Install]\nWantedBy=multi-user.target\nAlias=b.service";
    let plain = "[Service]\nExecStart=/a";
    type Links<'a> = &'a [(&'a str, &'a str)];
    let cases: [(&str, &str, Links<'_>, &str); 16] = [
        (LIB, plain, &[], "static"),
        (LIB, install, &[], "disabled"),
        (
            LIB,
            "[Service]\nExecStart=/a\n[Install]\nAlso=c.service",
            &[],
            "indirect",
        ),
        ("/run/systemd/generator", plain, &[], "generated"),
        ("/run/systemd/transient", plain, &[], "transient"),
        (LIB, "", &[], "masked"),
        (RUN, "", &[], "masked-runtime"),
        (LIB, plain, &[(ETC, "x.target.wants/a.service")], "enabled"),
        (
            LIB,
            plain,
            &[(ETC, "x.target.upholds/a.service")],
            "enabled",
        ),
        (
            LIB,
            plain,
            &[(RUN, "x.target.requires/a.service")],
            "enabled-runtime",
        ),
        (LIB, plain, &[(LIB, "x.target.wants/a.service")], "static"),
        (LIB, install, &[(ETC, "b.service")], "enabled"),
        (LIB, install, &[(ETC, "c.service")], "indirect"),
        ("/nix/store/units", install, &[(ETC, "a.service")], "linked"),
        (
            "/nix/store/units",
            plain,
            &[(RUN, "a.service")],
            "linked-runtime",
        ),
        (
            "/nix/store/units",
            plain,
            &[(ETC, "a.service"), (ETC, "x.target.wants/a.service")],
            "enabled",
        ),
    ];
    for (home, text, links, state) in cases {
        let tree = Tree::default();
        let file = format!("{home}/a.service");
        tree.file(&file, text);
        for (dir, name) in links {
            tree.link(&format!("{dir}/{name}"), &file);
        }
        let answer = tree.loader().file_state(&Name::new("a.service"));
        assert_eq!(answer, Some(state), "{home} {links:?} {text}");
    }

    let tree = Tree::default();
    tree.file(&format!("{LIB}/a@.service"), plain);
    let link = format!("{LIB}/x.target.wants/a@1.service");
    tree.link(&link, "../a@.service");
    tree.file(&format!("{LIB}/a@.mount"), "[Mount]\nWhere=/a");
    tree.link(
        &format!("{ETC}/other.service"),
        "/usr/lib/systemd/system/o.service",
    );
    tree.file(&format!("{LIB}/o.service"), install);
    tree.link(
        &format!("{ETC}/dangling.service"),
        "/nowhere/dangling.service",
    );
    for (name, state) in [
        ("a@1.service", Some("static")),
        ("a@.service", Some("static")),
        ("a@1.mount", Some("bad")),
        ("other.service", Some("alias")),
        ("dangling.service", Some("bad")),
        ("none.service", None),
        ("b.slice", None),
    ] {
        assert_eq!(tree.loader().file_state(&Name::new(name)), state, "{name}");
    }

    // The manager's own units have the state of the files they replace.
    let loader = tree.loader().providing(&["o.service", "p.service"]);
    assert_eq!(loader.file_state(&Name::new("o.service")), Some("indirect"));
    assert_eq!(loader.file_state(&Name::new("p.service")), None);
}

#[test]
fn the_first_rule_that_matches_is_the_preset() {
    let tree = Tree::units(&[
        ("a.service", "[Service]\nExecStart=/a"),
        ("a@.service", "[Service]\nExecStart=/a"),
        ("b.service", "[Service]\nExecStart=/a"),
        ("c.service", "[Service]\nExecStart=/a"),
        ("d.service", ""),
    ]);
    let preset = |name: &str| {
        let loader = tree.loader();
        loader.file_preset(&loader.load(&Name::new(name)))
    };
    assert_eq!(preset("a.service"), "enabled");
    assert_eq!(preset("absent.service"), "");
    assert_eq!(preset("a.slice"), "");
    tree.file(
        "/usr/lib/systemd/system-preset/50-a.preset",
        "# a comment\nenable a.*\nenable a@.service one two\ndisable b.service\nwhat c.service\n",
    );
    tree.file("/usr/lib/systemd/system-preset/60-b.preset", "enable *");
    tree.file("/etc/systemd/system-preset/60-b.preset", "ignore\t*");
    tree.file("/etc/systemd/system-preset/00-c.conf", "disable *");
    for (name, answer) in [
        ("a.service", "enabled"),
        ("a@three.service", "enabled"),
        ("b.service", "disabled"),
        ("c.service", "ignored"),
        ("d.service", "ignored"),
    ] {
        assert_eq!(preset(name), answer, "{name}");
    }
}

/// Files that count each time the loader looks for a program.
struct Watched {
    tree: Tree,
    looks: Rc<RefCell<Vec<String>>>,
}

impl Watched {
    fn note(&self, kind: &str, path: &str) {
        if let Some((_, rest)) = path.split_once("/.epitaph-programs") {
            self.looks.borrow_mut().push(format!("{kind} {rest}"));
        }
    }
}

impl Files for Watched {
    fn read(&self, path: &str) -> Option<String> {
        self.note("read", path);
        self.tree.read(path)
    }

    fn list(&self, path: &str) -> Vec<String> {
        self.note("list", path);
        self.tree.list(path)
    }

    fn link(&self, path: &str) -> Option<String> {
        self.note("link", path);
        Files::link(&self.tree, path)
    }

    fn stamp(&self, path: &str) -> u128 {
        self.tree.stamp(path)
    }
}

#[test]
fn the_environment_names_more_directories() {
    let usual = SEARCH_PATH.map(str::to_string).to_vec();
    assert_eq!(search_path(None), usual);
    assert_eq!(search_path(Some("")), usual);
    assert_eq!(search_path(Some("/a:/b/")), ["/a", "/b"]);
    let with = search_path(Some("/a:/run/systemd/system:"));
    assert_eq!(with[..2], ["/a", "/run/systemd/system"]);
    // The usual ones follow, each of them once.
    assert_eq!(with.len(), usual.len() + 1);

    let tree = Tree::units(&[("a.service", "[Service]\nExecStart=/bin/usual\n")]);
    tree.file("/a/a.service", "[Service]\nExecStart=/bin/extra\n");
    let loader = Loader::new(tree, crate::common::host(), with);
    let unit = loader.load(&Name::new("a.service"));
    assert_eq!(service(&unit).start[0].program, "/bin/extra");
}

#[test]
fn units_without_programs_cost_no_lookup() {
    let text = format!("[Service]\nType=oneshot\nExecStart={SCRIPT}\nExecStart={SCRIPT}\n");
    let tree = Tree::units(&[
        ("a.service", &text),
        ("b.service", &text),
        ("c.service", &text),
    ]);
    add_program(&tree, "a.service", 4, &text, "[]");
    let looks = Rc::default();
    let files = Watched {
        tree,
        looks: Rc::clone(&looks),
    };
    let paths = SEARCH_PATH.map(str::to_string).to_vec();
    let loader = Loader::new(files, crate::common::host(), paths);
    for name in ["a.service", "b.service", "c.service", "missing.service"] {
        loader.load(&Name::new(name));
    }
    assert_eq!(
        *looks.borrow(),
        ["list ", "list /a.service", "read /a.service/4.json"]
    );
}

#[test]
fn a_service_program_needs_the_script_of_a_package() {
    for (command, accepted) in [
        ("@/nix/store/pkg-app-start/bin/app-start app-start", true),
        ("/nix/store/pkg-app/bin/app", true),
        ("/nix/store/pkg-app/bin/tool", false),
        ("/nix/store/app/bin/app", false),
        ("/nix/store/pkg-app/bin/", false),
        ("/nix/store/pkg-app", false),
        ("@/nix/store/pkg-app/bin/app app x", false),
        ("/bin/app", false),
    ] {
        let text = format!("[Service]\nType=oneshot\nExecStart={command}\n");
        let tree = Tree::units(&[("app.service", &text)]);
        add_program(&tree, "app.service", 3, &text, "[]");
        let unit = tree.load("app.service");
        assert_eq!(
            service(&unit).start[0].script.is_some(),
            accepted,
            "{command}"
        );
    }
}

#[test]
fn a_long_running_service_must_replace_the_interpreter() {
    let run = r#"["run","/nix/store/tool",["tool"]]"#;
    let exec = r#"["exec","/nix/store/tool",["tool"]]"#;
    for kind in ["oneshot", "simple", "exec", "notify"] {
        // The service type need not be known when the program is read.
        let text = format!("[Service]\nExecStart={SCRIPT}\nType={kind}\n");
        let tree = Tree::units(&[("app.service", &text)]);
        for (steps, safe) in [
            (format!(r#"[["if","-e","x",[{exec}],[]]]"#), true),
            (format!(r#"[["if","-e","x",[{run}],[]],{exec}]"#), true),
            (format!(r#"[{run},["if","-e","x",[{exec}],[]]]"#), false),
            (format!(r#"[["if","-e","x",[{exec}],[{run}]]]"#), false),
        ] {
            add_program(&tree, "app.service", 2, &text, &steps);
            let unit = tree.load("app.service");
            assert_eq!(
                service(&unit).start[0].script.is_some(),
                kind == "oneshot" || safe,
                "{kind} {steps}"
            );
            assert_eq!(
                service(&unit).start[0].standalone.is_some(),
                kind != "oneshot" && !safe,
                "{kind} {steps}"
            );
        }
    }
}

#[test]
fn an_empty_credential_setting_clears_its_own_list() {
    for (key, kept) in [
        ("LoadCredential", "Set"),
        ("SetCredential", "Load"),
        ("ImportCredential", "Load Set"),
    ] {
        let unit = parse(&format!(
            "LoadCredential=a:/etc/a\nSetCredential=b:c\n{key}="
        ));
        let names = service(&unit).exec.credentials.iter().map(|it| match it {
            Credential::Load { .. } => "Load",
            Credential::Set { .. } => "Set",
        });
        assert_eq!(names.collect::<Vec<_>>().join(" "), kept, "{key}");
    }
}

#[test]
fn a_bind_mount_gets_its_flags_in_a_second_call() {
    use unit::mount::{options, BIND, READ_ONLY, RECURSIVE, REMOUNT};
    let calls = |text: &str| -> Vec<(u64, bool)> {
        let calls = options(text).expect("no program is needed").calls();
        calls.iter().map(|call| (call.flags, call.full)).collect()
    };
    assert_eq!(calls("ro,size=1m"), [(READ_ONLY, true)]);
    assert_eq!(calls("bind"), [(BIND, true)]);
    assert_eq!(
        calls("ro,rbind,private"),
        [
            (BIND | RECURSIVE, true),
            (REMOUNT | BIND | READ_ONLY, false),
            (1 << 18, false)
        ]
    );
    assert_eq!(
        calls("remount,bind,ro"),
        [(REMOUNT | BIND | READ_ONLY, true)]
    );
}

#[test]
fn conditions_are_tested_last_first_until_one_must_hold_and_does_not() {
    // An argument of `yes` holds, one of `no` does not, and of another there
    // is no telling.
    let tested = |list: &[&str]| {
        let conditions: Vec<_> = list
            .iter()
            .map(|word| {
                let triggering = word.starts_with('|');
                let word = word.trim_start_matches('|');
                Condition {
                    test: "PathExists".into(),
                    argument: word.trim_start_matches('!').into(),
                    negated: word.starts_with('!'),
                    triggering,
                }
            })
            .collect();
        Condition::test_all(&conditions, |it| match it.argument.as_str() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        })
    };
    let found = |results: &[i32], unmet| Tested {
        results: results.to_vec(),
        unmet,
    };
    assert_eq!(tested(&[]), found(&[], None));
    assert_eq!(tested(&["yes", "!no"]), found(&[1, 1], None));
    assert_eq!(tested(&["yes", "no", "yes"]), found(&[0, -1, 1], Some(1)));
    assert_eq!(tested(&["|yes", "|no"]), found(&[1, -1], None));
    assert_eq!(tested(&["|no", "|no", "yes"]), found(&[-1, -1, 1], Some(1)));
    // All are looked at after one that cannot be told.
    assert_eq!(tested(&["yes", "maybe"]), found(&[1, -1], Some(1)));
    assert_eq!(tested(&["no", "!maybe"]), found(&[-1, -1], Some(0)));
}
