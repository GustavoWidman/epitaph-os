//! The sandboxing settings, what they imply, and the mounts they come to.

use crate::common::Tree;
use unit::config::exec::{DirectoryKind, Exec, Scheduling, ALL_CAPABILITIES};
use unit::config::sandbox::{
    Namespace, PrivateTmp, PrivateUsers, Propagation, ProtectControlGroups, ProtectHome,
    ProtectHostname, ProtectSystem,
};
use unit::config::{Body, Dep, Load, Unit};
use unit::defaults::Barriers;
use unit::mounts::{id_map, Change, Plan, Start, State, What, EMPTY};

fn unit(settings: &str) -> Unit {
    let unit = written(&format!("[Service]\nExecStart=/x\n{settings}\n"));
    assert_eq!(unit.load, Load::Loaded, "{settings}");
    unit
}

/// A unit on a system that mounts `/tmp`, `/var` and `/srv`.
fn written(text: &str) -> Unit {
    let mut unit = Tree::units(&[("a.service", text)]).load("a.service");
    let mounts = ["tmp.mount", "var.mount", "srv.mount"];
    unit.add_defaults(Barriers::Systemd, &|name| mounts.contains(&name.as_str()));
    unit
}

fn exec(settings: &str) -> Exec {
    exec_of(unit(settings))
}

fn exec_of(unit: Unit) -> Exec {
    match unit.body {
        Body::Service(service) => service.exec,
        _ => panic!("no service"),
    }
}

fn start(exec: &Exec) -> Start<'_> {
    Start {
        unit: "a.service",
        exec,
        confined: true,
        rooted: true,
        main: true,
        tmp: Some("/tmp/own/tmp"),
        var_tmp: Some("/var/tmp/own/tmp"),
        notify: Some("/run/systemd/notify"),
    }
}

fn plan(settings: &str) -> Plan {
    Plan::new(&start(&exec(settings))).expect("it has mounts")
}

/// The entries as `KIND PATH`, without the credentials every plan hides.
fn entries(plan: &Plan) -> Vec<String> {
    let entries = plan.entries.iter();
    entries
        .filter(|entry| entry.path != "/run/credentials")
        .map(|entry| {
            let kind = match &entry.what {
                What::Bind { source, .. } if *source == entry.path => "self".to_string(),
                What::Bind { source, .. } | What::PrivateTmp { source } => source.clone(),
                What::Tmpfs { .. } => "tmpfs".to_string(),
                What::Proc { options } => format!("proc({options})"),
                what => format!("{what:?}"),
            };
            format!("{kind} {}", entry.path)
        })
        .collect()
}

/// The flags of `mounts` once every entry is mounted.
fn changes<'a>(plan: &mut Plan, mounts: &[&'a str]) -> Vec<(&'a str, Change)> {
    for entry in &mut plan.entries {
        entry.state = State::Mounted;
    }
    plan.changes(mounts)
}

fn read_only(plan: &mut Plan, mounts: &[&'static str]) -> Vec<&'static str> {
    let changes = changes(plan, mounts).into_iter();
    changes
        .filter(|(_, change)| change.read_only)
        .map(|(mount, _)| mount)
        .collect()
}

#[test]
fn a_service_that_asks_for_nothing_has_the_hosts_mounts() {
    for settings in [
        "",
        "PrivateTmp=no\nProtectSystem=\nMountFlags=shared",
        "ProtectClock=yes\nLockPersonality=yes\nPrivateUsers=yes",
        "StateDirectory=x",
        "PrivateNetwork=yes\nPrivateMounts=no",
        "RootDirectory=/",
    ] {
        let exec = exec(settings);
        assert_eq!(Plan::new(&start(&exec)), None, "{settings}");
        assert!(!exec.sandbox.has_root());
    }
}

#[test]
fn values_are_booleans_or_names() {
    let sandbox = exec(
        "PrivateTmp=yes\nProtectSystem=full\nProtectHome=tmpfs\nProtectControlGroups=strict\n\
         ProtectHostname=private:box\nPrivateUsers=self\nMountFlags=slave\nPrivateMounts=off",
    )
    .sandbox;
    assert_eq!(sandbox.private_tmp, PrivateTmp::Connected);
    assert_eq!(sandbox.protect_system, ProtectSystem::Full);
    assert_eq!(sandbox.protect_home, ProtectHome::Tmpfs);
    assert_eq!(sandbox.protect_control_groups, ProtectControlGroups::Strict);
    assert_eq!(sandbox.protect_hostname, ProtectHostname::Private);
    assert_eq!(sandbox.hostname.as_deref(), Some("box"));
    assert_eq!(sandbox.private_users, PrivateUsers::Own);
    assert_eq!(sandbox.propagation, Some(Propagation::Slave));
    assert_eq!(sandbox.private_mounts, Some(false));
    // An empty value resets, and what makes no sense is said and skipped.
    let unit = unit("ProtectHome=yes\nProtectHome=\nProtectSystem=yes\nProtectSystem=most");
    assert_eq!(unit.notices.len(), 1);
    let sandbox = exec_of(unit).sandbox;
    assert_eq!(sandbox.protect_home, ProtectHome::No);
    assert_eq!(sandbox.protect_system, ProtectSystem::Yes);
}

#[test]
fn paths_come_in_lists() {
    let unit = unit(
        "ReadOnlyPaths=/gone\nReadOnlyPaths=\nReadOnlyPaths=/a -/b//c/ +/d relative\n\
         BindPaths=/a /b:/c -/d:/e:norbind\nBindReadOnlyPaths=/f /g:/h:nonsense\n\
         TemporaryFileSystem=/i:ro,mode=0700 /j\nInaccessiblePaths=-+/%p",
    );
    assert_eq!(unit.notices.len(), 2, "relative and nonsense");
    let sandbox = exec_of(unit).sandbox;
    let read_only: Vec<_> = sandbox
        .read_only
        .iter()
        .map(|place| (place.path.as_str(), place.optional, place.below_root))
        .collect();
    assert_eq!(
        read_only,
        [
            ("/a", false, false),
            ("/b/c", true, false),
            ("/d", false, true)
        ]
    );
    let binds: Vec<_> = sandbox
        .binds
        .iter()
        .map(|bind| {
            let flags = (bind.optional, bind.recursive, bind.read_only);
            (bind.source.as_str(), bind.destination.as_str(), flags)
        })
        .collect();
    assert_eq!(
        binds,
        [
            ("/a", "/a", (false, true, false)),
            ("/b", "/c", (false, true, false)),
            ("/d", "/e", (true, false, false)),
            ("/f", "/f", (false, true, true)),
        ]
    );
    assert_eq!(sandbox.temporary[0].options, "ro,mode=0700");
    assert_eq!(sandbox.temporary[1].options, "");
    let hidden = &sandbox.inaccessible[0];
    assert_eq!((hidden.path.as_str(), hidden.below_root), ("/a", true));
}

#[test]
fn scheduling_settings() {
    let set = exec(
        "CPUSchedulingPriority=20\nCPUSchedulingPolicy=rr\nCPUSchedulingResetOnFork=yes\n\
         CPUAffinity=0-2,5\nCPUAffinity=7\nTimerSlackNSec=50us\nSecureBits=keep-caps noroot",
    );
    let round_robin = Scheduling {
        policy: 2,
        priority: 20,
    };
    assert_eq!(set.scheduling, Some(round_robin));
    assert!(set.scheduling_reset);
    assert_eq!(set.affinity, [0, 1, 2, 5, 7]);
    assert_eq!(set.timer_slack, Some(50_000));
    assert_eq!(set.sandbox.secure_bits, 0x11);
    // The priority is moved into the policy's range.
    let batch = exec("CPUSchedulingPriority=20\nCPUSchedulingPolicy=batch");
    assert_eq!(batch.scheduling.map(|it| it.priority), Some(0));
    let fifo = exec("CPUSchedulingPolicy=fifo\nTimerSlackNSec=100");
    assert_eq!(fifo.scheduling.map(|it| it.priority), Some(1));
    assert_eq!(fifo.timer_slack, Some(100));
    assert_eq!(unit("CPUAffinity=numa").not_applied(), ["CPUAffinity"]);
}

#[test]
fn protecting_the_kernel_takes_capabilities() {
    let lost = |settings: &str| ALL_CAPABILITIES & !exec(settings).bounding.unwrap();
    assert_eq!(lost("PrivateDevices=yes"), 1 << 27 | 1 << 17);
    assert_eq!(lost("ProtectKernelModules=yes"), 1 << 16);
    assert_eq!(lost("ProtectKernelLogs=yes"), 1 << 34);
    assert_eq!(lost("ProtectClock=yes"), 1 << 25 | 1 << 35);
    let narrowed = exec("CapabilityBoundingSet=CAP_MKNOD CAP_CHOWN\nPrivateDevices=yes");
    assert_eq!(narrowed.bounding, Some(1));
    assert_eq!(exec("ProtectKernelTunables=yes").bounding, None);
}

#[test]
fn a_process_is_told_who_it_is() {
    let told = |settings: &str, user: &str, home: &str, shell: &str| {
        let variables = exec(settings).login_environment(user, home, shell);
        let texts = variables
            .iter()
            .map(|(name, value)| format!("{name}={value}"));
        texts.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(told("", "root", "/root", "/bin/sh"), "USER=root");
    assert_eq!(
        told("User=user", "user", "/home/user", "/bin/sh"),
        "USER=user LOGNAME=user HOME=/home/user SHELL=/bin/sh"
    );
    assert_eq!(
        told("DynamicUser=yes", "a", "/", "/sbin/nologin"),
        "USER=a LOGNAME=a"
    );
}

#[test]
fn a_process_is_told_what_terminal_it_is_on() {
    let told = |settings: &str, line: &str, console: &str| {
        let exec = exec(settings);
        let words = unit::command_line::words(line);
        let variables = exec.terminal_environment(&words, Some(console));
        let texts = variables
            .iter()
            .map(|(name, value)| format!("{name}={value}"));
        exec.is_on_terminal()
            .then(|| texts.collect::<Vec<_>>().join(" "))
    };
    let told_of = |settings: &str, line: &str, console: &str, text: &str| {
        let told = told(settings, line, console);
        assert_eq!(told.as_deref(), Some(text), "{settings}, {line}, {console}");
    };
    assert_eq!(told("TTYReset=yes", "", "tty0"), None);
    told_of("TTYPath=/dev/tty7", "", "ttyS0", "TERM=linux");
    let serial = "TERM=vt220 COLORTERM=truecolor";
    told_of("TTYPath=/dev/ttyS0", "TERM=xterm", "tty0", serial);
    let line = "systemd.tty.term.ttyS0=dumb systemd.tty.term.ttyS0=xterm";
    told_of("TTYPath=/dev/ttyS0", line, "tty0", "TERM=xterm");
    told_of("StandardOutput=tty", "", "tty0", "TERM=linux");
    told_of("StandardInput=tty", "", "ttyS0", "TERM=vt220");
    let line = "systemd.tty.term.console=vt100";
    told_of("StandardInput=tty", line, "tty0", "TERM=vt100");
    let line = "TERM=xterm COLORTERM=24bit";
    told_of("StandardInput=tty", line, "tty0", line);
}

#[test]
fn a_dynamic_user_is_confined() {
    let exec = exec("DynamicUser=yes\nStateDirectory=x\nRuntimeDirectory=x\nProtectSystem=no");
    let sandbox = &exec.sandbox;
    assert_eq!(sandbox.private_tmp, PrivateTmp::Disconnected);
    assert_eq!(sandbox.protect_system, ProtectSystem::Strict);
    assert_eq!(sandbox.protect_home, ProtectHome::ReadOnly);
    assert!(sandbox.remove_ipc && sandbox.restrict_suid_sgid && exec.no_new_privileges);
    assert!(exec.is_private(DirectoryKind::State));
    assert!(!exec.is_private(DirectoryKind::Runtime));
    assert_eq!(
        (&exec.user, &exec.group),
        (&Some("a".into()), &Some("a".into()))
    );

    let mut plan = Plan::new(&start(&exec)).unwrap();
    assert!(plan.required);
    assert_eq!(
        entries(&plan),
        [
            "Backing /run/systemd/unit-private-tmp",
            "ReadOnly /",
            "Writable /dev",
            "Writable /proc",
            "self /run/x",
            "Writable /sys",
            "/run/systemd/unit-private-tmp/tmp /tmp",
            "Empty /var/lib/private",
            "self /var/lib/private/x",
            "/run/systemd/unit-private-tmp/var-tmp /var/tmp",
        ],
        "/home and the like are as read-only as /"
    );
    let links: Vec<_> = plan
        .links
        .iter()
        .map(|link| (link.path.as_str(), link.target.as_str()))
        .collect();
    assert_eq!(links, [("/var/lib/x", "/var/lib/private/x")]);
    assert_eq!(
        read_only(
            &mut plan,
            &[
                "/",
                "/home",
                "/dev",
                "/dev/shm",
                "/var/lib/private",
                "/var/lib/private/x",
                "/tmp"
            ]
        ),
        ["/", "/home", "/var/lib/private"]
    );
    let all = changes(&mut plan, &["/", "/dev/shm", "/var/lib/private/x"]);
    assert!(all.iter().all(|(_, change)| change.no_suid), "{all:?}");
}

#[test]
fn a_strict_system_leaves_what_is_the_units() {
    let mut plan = plan(
        "ProtectSystem=strict\nStateDirectory=x\nLogsDirectory=x:y:ro\nReadWritePaths=/srv/a\n\
         ReadOnlyPaths=/srv/a/b /usr",
    );
    assert!(!plan.required, "it only makes things read-only");
    assert_eq!(
        read_only(
            &mut plan,
            &[
                "/",
                "/boot",
                "/proc",
                "/run",
                "/sys/fs/cgroup",
                "/srv/a",
                "/srv/a/b",
                "/srv/a/b/c",
                "/var/lib/x",
                "/var/log/x",
            ]
        ),
        ["/", "/boot", "/run", "/srv/a/b", "/srv/a/b/c", "/var/log/x"]
    );
    let paths: Vec<&str> = plan
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert!(!paths.contains(&"/usr"), "/ is read-only already");
    assert_eq!(plan.links.len(), 1);
}

#[test]
fn the_stricter_entry_for_a_path_is_kept() {
    let plan = plan(
        "ReadWritePaths=/a /b/c\nReadOnlyPaths=/a\nInaccessiblePaths=/b\nNoExecPaths=/d\n\
         BindReadOnlyPaths=/x:/d\nBindPaths=/y:/b/e",
    );
    assert_eq!(entries(&plan), ["ReadOnly /a", "Inaccessible /b", "/x /d"]);
    let mut plan = plan;
    let all = changes(&mut plan, &["/a", "/b", "/d", "/d/sub", "/e"]);
    let no_exec = |path: &str| all.iter().find(|(it, _)| *it == path).unwrap().1;
    assert_eq!(no_exec("/d").no_exec, Some(true));
    assert!(no_exec("/d/sub").read_only);
    assert_eq!(no_exec("/a").no_exec, None);
    assert_eq!(all.len(), 4);
}

#[test]
fn programs_run_where_they_may() {
    let mut plan = plan("NoExecPaths=/\nExecPaths=/usr /nix");
    let all = changes(&mut plan, &["/", "/usr", "/nix", "/nix/store", "/var"]);
    let flags: Vec<_> = all.iter().map(|(_, change)| change.no_exec).collect();
    let (no, yes) = (Some(true), Some(false));
    assert_eq!(flags, [no, yes, yes, yes, no]);
}

#[test]
fn kernel_settings_bring_the_filesystems_they_are_about() {
    let tunables = plan("ProtectKernelTunables=yes");
    let paths = entries(&tunables);
    for entry in [
        "proc() /proc",
        "ReadOnly /proc/sys",
        "Inaccessible /proc/kcore",
        "HostSysfs /sys",
        "Writable /sys/fs/cgroup",
        "HostDevices /dev",
        "Run /run",
    ] {
        assert!(paths.contains(&entry.to_string()), "{entry}: {paths:?}");
    }
    let mut tunables = tunables;
    assert_eq!(
        read_only(&mut tunables, &["/sys", "/sys/fs/cgroup", "/proc"]),
        ["/sys"]
    );
    let processes = plan("ProtectProc=invisible\nProcSubset=pid");
    assert!(entries(&processes).contains(&"proc(hidepid=invisible,subset=pid) /proc".to_string()));
    let modules = plan("ProtectKernelModules=yes\nProtectKernelLogs=yes");
    assert_eq!(
        entries(&modules),
        [
            "Inaccessible /dev/kmsg",
            "Inaccessible /proc/kmsg",
            "Inaccessible /usr/lib/modules"
        ]
    );
    let groups = plan("ProtectControlGroups=private");
    assert!(entries(&groups).contains(&"ControlGroups /sys/fs/cgroup".to_string()));
}

#[test]
fn namespaces_bring_their_filesystems() {
    assert_eq!(entries(&plan("PrivateNetwork=yes")), ["PrivateSysfs /sys"]);
    assert_eq!(entries(&plan("PrivateIPC=yes")), ["Mqueue /dev/mqueue"]);
    let exec = exec("PrivatePIDs=yes");
    let main = Plan::new(&start(&exec)).unwrap();
    assert!(entries(&main).contains(&"proc() /proc".to_string()));
    let control = Start {
        main: false,
        ..start(&exec)
    };
    assert_eq!(Plan::new(&control), None, "only the main process has one");
}

#[test]
fn private_tmp() {
    assert_eq!(
        entries(&plan("PrivateTmp=yes")),
        ["/tmp/own/tmp /tmp", "/var/tmp/own/tmp /var/tmp"]
    );
    let exec = exec("PrivateTmp=yes\nInaccessiblePaths=/tmp");
    let full = Start {
        tmp: None,
        var_tmp: Some(EMPTY),
        ..start(&exec)
    };
    let mut plan = Plan::new(&full).unwrap();
    assert_eq!(
        entries(&plan),
        ["Inaccessible /tmp", &format!("{EMPTY} /var/tmp")]
    );
    assert_eq!(read_only(&mut plan, &["/var/tmp"]), ["/var/tmp"]);

    // A unit that does not wait for the mounts does without them.
    let early = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/x\nPrivateTmp=";
    let kinds = |more: &str, kind: &str| {
        let sandbox = exec_of(written(&format!("{early}{kind}\n{more}"))).sandbox;
        (sandbox.private_tmp, sandbox.private_var_tmp)
    };
    let (no, connected, disconnected) = (
        PrivateTmp::No,
        PrivateTmp::Connected,
        PrivateTmp::Disconnected,
    );
    assert_eq!(kinds("", "yes"), (disconnected, connected));
    assert_eq!(
        kinds("[Unit]\nAfter=tmp.mount", "yes"),
        (connected, connected)
    );
    assert_eq!(kinds("", "disconnected"), (disconnected, no));
    assert_eq!(
        kinds("[Unit]\nRequiresMountsFor=/var", "disconnected"),
        (disconnected, disconnected)
    );
}

#[test]
fn a_root_of_its_own() {
    let exec = exec(
        "RootDirectory=/srv/root\nReadOnlyPaths=/srv/root/a /b +/c\nBindReadOnlyPaths=/nix/store\n\
         StateDirectory=x\nNotifyAccess=main",
    );
    let start = start(&exec);
    assert_eq!(start.notify_path(), Some("/run/host/notify"));
    let plan = Plan::new(&start).unwrap();
    assert_eq!(plan.root.as_deref(), Some("/srv/root"));
    assert!(plan.required);
    assert_eq!(
        entries(&plan),
        [
            "ReadOnly /a",
            "ReadOnly /c",
            "HostDevices /dev",
            "self /nix/store",
            "proc() /proc",
            "Run /run",
            "/run/systemd/propagate/.os-release-stage /run/host/.os-release-stage",
            "/run/systemd/notify /run/host/notify",
            "self /run/systemd/journal/dev-log",
            "self /run/systemd/journal/socket",
            "self /run/systemd/journal/stdout",
            "HostSysfs /sys",
            "self /var/lib/x",
        ]
    );
    // A command outside of it, as RootDirectoryStartOnly= has them, keeps
    // the host's.
    let outside = Start {
        rooted: false,
        ..start
    };
    assert_eq!(outside.notify_path(), Some("/run/systemd/notify"));
    assert_eq!(Plan::new(&outside).unwrap().root, None);
}

#[test]
fn a_command_with_full_privileges_sees_the_files_of_the_unit() {
    let exec = exec(
        "ProtectSystem=strict\nPrivateDevices=yes\nBindPaths=/a:/b\nTemporaryFileSystem=/c:ro\n\
         PrivateTmp=yes\nInaccessiblePaths=/d",
    );
    let full = Start {
        confined: false,
        ..start(&exec)
    };
    let mut plan = Plan::new(&full).unwrap();
    assert_eq!(entries(&plan), ["/a /b", "tmpfs /c"]);
    assert_eq!(read_only(&mut plan, &["/", "/b", "/c"]), ["/c"]);
}

#[test]
fn temporary_filesystems_take_options() {
    let options = |settings: &str| {
        let plan = plan(&format!("TemporaryFileSystem={settings}"));
        match &plan.entries[0].what {
            What::Tmpfs { flags, options } => (*flags, options.clone()),
            what => panic!("{what:?}"),
        }
    };
    const NODEV: u64 = 4;
    const NOEXEC: u64 = 8;
    const STRICTATIME: u64 = 1 << 24;
    let (flags, data) = options("/a");
    assert_eq!(flags, NODEV | STRICTATIME);
    assert!(data.starts_with("mode=0755"));
    let (flags, data) = options("/a:noexec,ro,mode=0700");
    assert_eq!(flags, NODEV | NOEXEC | STRICTATIME);
    assert!(data.ends_with(",mode=0700"), "the last one counts: {data}");
}

#[test]
fn links_move_entries() {
    let mut plan = plan("ReadWritePaths=/link/x /z\nProtectSystem=strict");
    let at = |plan: &Plan, path: &str| plan.entries.iter().position(|it| it.path == path);
    let index = at(&plan, "/link/x").unwrap();
    plan.moved(index, "/z/real/x".to_string());
    assert_eq!(at(&plan, "/z/real/x"), None, "/z is writable already");
    assert!(at(&plan, "/z").is_some());
    let index = at(&plan, "/z").unwrap();
    plan.moved(index, "/a".to_string());
    let moved = at(&plan, "/a").unwrap();
    assert_eq!(
        (moved, plan.entries[moved].followed),
        (1, 1),
        "sorted again"
    );
}

#[test]
fn credentials_are_the_units_alone() {
    let credentials = |settings: &str| {
        let plan = plan(&format!("PrivateTmp=yes\n{settings}"));
        let entries = plan.entries.into_iter();
        entries
            .filter(|entry| entry.path.starts_with("/run/credentials"))
            .map(|entry| (entry.path, entry.what == What::Inaccessible))
            .collect::<Vec<_>>()
    };
    assert_eq!(credentials(""), [("/run/credentials".to_string(), true)]);
    assert_eq!(
        credentials("SetCredential=a:b"),
        [
            ("/run/credentials".to_string(), false),
            ("/run/credentials/a.service".to_string(), false)
        ]
    );
}

#[test]
fn units_wait_for_what_their_sandbox_needs() {
    let unit = unit("PrivateTmp=yes\nRootDirectory=/srv/x");
    let wants: Vec<&str> = unit.deps(Dep::Wants).iter().map(|it| it.as_str()).collect();
    assert_eq!(wants, ["srv.mount", "tmp.mount", "var.mount"]);
    let after =
        |unit: &Unit, name: &str| unit.deps(Dep::After).iter().any(|it| it.as_str() == name);
    assert!(after(&unit, "tmp.mount"));
    assert!(after(&unit, "systemd-tmpfiles-setup.service"));
    let unit = self::unit("DynamicUser=yes");
    assert!(after(&unit, "var.mount") && !after(&unit, "tmp.mount"));
    assert!(!after(&unit, "systemd-tmpfiles-setup.service"));
    let unit = self::unit("StateDirectory=x");
    assert!(after(&unit, "systemd-remount-fs.service"));
    let unit = written("[Unit]\nJoinsNamespaceOf=b.service\n[Service]\nExecStart=/x");
    assert_eq!(unit.deps(Dep::JoinsNamespaceOf)[0].as_str(), "b.service");
    assert!(unit.not_applied().is_empty());
}

#[test]
fn directories_are_made_from_the_outside_in() {
    let exec = exec("StateDirectory=a/b:link a c:d:ro a/b:more");
    let list: Vec<_> = exec.directories[1]
        .list
        .iter()
        .map(|it| (it.path.as_str(), it.links.len(), it.read_only, it.nested))
        .collect();
    assert_eq!(
        list,
        [
            ("a", 0, false, false),
            ("a/b", 2, false, true),
            ("c", 1, true, false)
        ]
    );
    for bad in ["/a", "a/../b", "private/x", "a:b:rw"] {
        assert_eq!(unit(&format!("StateDirectory={bad}")).notices.len(), 1);
    }
}

#[test]
fn user_namespaces_map_what_is_asked() {
    assert_eq!(id_map(PrivateUsers::No, 5), None);
    assert_eq!(id_map(PrivateUsers::Own, 5).unwrap(), "0 0 1\n5 5 1\n");
    assert_eq!(id_map(PrivateUsers::Own, 0).unwrap(), "0 0 1\n");
    assert_eq!(id_map(PrivateUsers::Identity, 5).unwrap(), "0 0 65536\n");
    assert_eq!(id_map(PrivateUsers::Full, 5).unwrap(), "0 0 4294967295\n");
}

#[test]
fn utmp_identifiers_use_the_last_four_bytes_of_the_expanded_name() {
    let tree = Tree::units(&[(
        "getty@.service",
        "[Service]\nExecStart=/getty\nUtmpIdentifier=%I",
    )]);
    assert_eq!(
        exec_of(tree.load("getty@ttyAMA0.service")).utmp_id,
        Some(*b"AMA0")
    );
    assert_eq!(exec("UtmpIdentifier=x").utmp_id, Some(*b"x\0\0\0"));
    assert_eq!(exec("UtmpIdentifier=tty1\nUtmpIdentifier=").utmp_id, None);
}

#[test]
fn mount_plan_round_trips_through_binary_encoding() {
    let exec = exec(
        "ProtectSystem=strict\n\
         ProtectHome=read-only\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         ProtectProc=invisible\n\
         ProtectControlGroups=strict\n\
         TemporaryFileSystem=/mnt/tmp:size=4m\n\
         BindPaths=/src:/dst\n\
         InaccessiblePaths=/secret\n\
         NoNewPrivileges=yes",
    );
    let plan = Plan::new(&Start {
        unit: "pam.service",
        exec: &exec,
        confined: true,
        rooted: true,
        main: true,
        tmp: Some("/tmp/systemd-private-tmp"),
        var_tmp: Some("/var/tmp/systemd-private-var-tmp"),
        notify: Some("/run/systemd/notify"),
    })
    .expect("mount plan");
    let encoded = plan.encode();
    assert_eq!(Plan::decode(&encoded), Some(plan));
    assert_eq!(Plan::decode(&encoded[..encoded.len() - 1]), None);
}

#[test]
fn each_setting_that_needs_a_namespace_is_named_without_one() {
    let without = |kind: Namespace, settings: &str| kind.settings(&exec(settings).sandbox);
    for kind in [Namespace::Mount, Namespace::Uts, Namespace::Cgroup] {
        assert_eq!(Namespace::parse(kind.as_str()), Some(kind));
        assert!(without(kind, "PrivateNetwork=yes\nRestrictRealtime=yes").is_empty());
    }
    for setting in [
        "BindLogSockets=yes",
        "BindPaths=/srv",
        "BindReadOnlyPaths=/srv",
        "ExecPaths=/srv",
        "InaccessiblePaths=/srv",
        "MountFlags=slave",
        "NoExecPaths=/srv",
        "PrivateDevices=yes",
        "PrivateMounts=yes",
        "PrivateTmp=yes",
        "ProcSubset=pid",
        "ProtectControlGroups=yes",
        "ProtectHome=yes",
        "ProtectKernelLogs=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelTunables=yes",
        "ProtectProc=invisible",
        "ProtectSystem=yes",
        "ReadOnlyPaths=/srv",
    ] {
        let (name, _) = setting.split_once('=').unwrap();
        assert_eq!(without(Namespace::Mount, setting), [name]);
        // The process runs all the same.
        assert!(!plan(setting).required, "{setting}");
    }
    let both = "ProtectHostname=yes\nProtectControlGroups=strict";
    assert_eq!(without(Namespace::Uts, both), ["ProtectHostname"]);
    assert_eq!(without(Namespace::Cgroup, both), ["ProtectControlGroups"]);
    let plain = "ProtectControlGroups=yes";
    assert!(without(Namespace::Cgroup, plain).is_empty());
}

#[test]
fn a_unit_adds_fields_to_its_journal_entries() {
    let fields = |settings: &str| exec(settings).log_extra_fields;
    assert_eq!(fields(""), [""; 0]);
    let two = "LogExtraFields=TEAM=web \"NOTE=a b=c\" UNIT_NAME=%n\nLogExtraFields=EMPTY=";
    assert_eq!(
        fields(two),
        ["TEAM=web", "NOTE=a b=c", "UNIT_NAME=a.service", "EMPTY="]
    );
    assert_eq!(fields(&format!("{two}\nLogExtraFields=")), [""; 0]);

    let notices = |settings: &str| {
        let text = format!("[Service]\nExecStart=/daemon\nLogExtraFields={settings}");
        let unit = Tree::units(&[("a.service", &text)]).load("a.service");
        unit.notices
            .into_iter()
            .map(|it| it.text)
            .collect::<String>()
    };
    // The names that begin with an underscore are the journal's own.
    let wrong = "_PID=1 team=web 1A=b =c TEAM GOOD=1";
    assert_eq!(fields(&format!("LogExtraFields={wrong}")), ["GOOD=1"]);
    assert_eq!(
        notices(wrong),
        "LogExtraFields=: not journal fields: _PID=1 team=web 1A=b =c TEAM"
    );
    let many = "A=b ".repeat(1015);
    assert_eq!(fields(&format!("LogExtraFields={many}")).len(), 1014);
    assert_eq!(notices(&many), "LogExtraFields=: too many fields");
    let long = format!("A={0} B={0}", "x".repeat(20_000));
    assert_eq!(fields(&format!("LogExtraFields={long}")).len(), 1);
}

#[test]
fn a_core_dump_has_the_memory_its_filter_names() {
    let filter = |settings: &str| exec(settings).coredump_filter;
    assert_eq!(filter(""), None);
    for (value, mask) in [
        ("default", 0x33),
        ("private-anonymous shared-dax", 0x101),
        ("elf-headers 0x4 8", 0x1c),
        ("shared-huge all", 0xffff_ffff),
        ("0", 0),
    ] {
        assert_eq!(filter(&format!("CoredumpFilter={value}")), Some(mask));
    }
    let twice = "CoredumpFilter=default\nCoredumpFilter=shared-file-backed";
    assert_eq!(filter(twice), Some(0x3b));
    assert_eq!(filter(&format!("{twice}\nCoredumpFilter=")), None);
    // One that cannot be read changes nothing.
    assert_eq!(filter("CoredumpFilter=1\nCoredumpFilter=1 stack"), Some(1));
}
