//! Units that start others, sockets, timers and paths, and mounts.

use crate::common::world::World;
use crate::common::Tree;
use unit::config::{JobMode, Load};
use unit::manager::{Action, Event, JobResult, Request};
use unit::name::Name;
use unit::value::{Exit, SEC};

const DAEMON: &str = "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\n";

fn socket(settings: &str) -> String {
    format!("[Unit]\nDefaultDependencies=no\n[Socket]\n{settings}\n")
}

#[test]
fn a_connection_starts_the_service_with_the_socket() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a")),
        ("a.service", DAEMON),
    ]);
    world.start("a.socket");
    assert_eq!(world.state("a.socket"), "active (listening)");
    assert!(world.started.is_empty());
    world.connect("a.socket");
    assert_eq!(world.state("a.socket"), "active (running)");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(
        world.processes[0].sockets,
        [unit::name::Name::new("a.socket")]
    );
    assert!(world.watched.is_empty(), "the service has the socket");
    // What is left unread once it ends starts it again.
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.socket"), "active (listening)");
    world.connect("a.socket");
    assert_eq!(world.started.len(), 2);
}

/// The sockets that open and the commands that start, in their order, once
/// `boot.target` pulls in all of `units`.
fn order_at_boot(world: &mut World, units: &str) -> Vec<String> {
    world.tree.unit(
        "boot.target",
        &format!("[Unit]\nDefaultDependencies=no\nWants={units}"),
    );
    let mut order = Vec::new();
    let start = Event::Request {
        client: None,
        request: Request::Start,
        units: vec![Name::new("boot.target")],
        mode: JobMode::Replace,
    };
    world.observe(start, |manager, action| match action {
        Action::Listen { name, .. } => order.push(name.to_string()),
        Action::Spawn(spawn) => order.push(manager.name_of(spawn.unit).to_string()),
        _ => {}
    });
    order
}

/// Such a service may have the kernel send an event that only a socket gets
/// that is open already.
#[test]
fn sockets_open_before_the_services_that_start_with_them() {
    let early = "[Unit]\nDefaultDependencies=no\n";
    let open = format!("{early}ConditionPathIsReadWrite=/sys\n[Socket]\nListenStream=/run/b");
    let mut world = World::new(&[
        ("a.service", &format!("{early}[Service]\nExecStart=/a")),
        ("b.service", "[Service]\nExecStart=/b"),
        ("b.socket", &open),
        ("c.service", "[Service]\nExecStart=/c"),
        ("c.socket", &format!("{early}[Socket]\nListenStream=/run/c")),
    ]);
    let order = order_at_boot(&mut world, "a.service b.socket c.socket");
    assert_eq!(order, ["c.socket", "b.socket", "a.service"]);

    // One that does not open keeps nobody.
    world = World::new(&[
        ("a.service", &format!("{early}[Service]\nExecStart=/a")),
        ("b.service", "[Service]\nExecStart=/b"),
        ("b.socket", &open),
    ]);
    world.holds = false;
    assert_eq!(
        order_at_boot(&mut world, "a.service b.socket"),
        ["a.service"]
    );
}

#[test]
fn a_socket_that_waits_for_a_service_keeps_none() {
    let early = "[Unit]\nDefaultDependencies=no\n";
    let mut world = World::new(&[
        (
            "a.service",
            &format!("{early}[Service]\nType=oneshot\nExecStart=/a"),
        ),
        ("b.service", "[Service]\nExecStart=/b"),
        (
            "b.socket",
            &format!("{early}After=a.service\n[Socket]\nListenStream=/run/b"),
        ),
        ("c.service", "[Service]\nExecStart=/c"),
        (
            "c.socket",
            &format!("{early}[Socket]\nListenStream=/run/c\nExecStartPre=/prepare"),
        ),
        (
            "d.socket",
            &format!(
                "{early}Requires=dev-d.device\nAfter=dev-d.device\n[Socket]\nListenStream=/run/d"
            ),
        ),
        ("d.service", "[Service]\nExecStart=/d"),
    ]);
    let order = order_at_boot(&mut world, "a.service b.socket c.socket d.socket");
    assert_eq!(order, ["c.socket", "a.service"]);
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("b.socket"), "active (listening)");
    let prepare = world.running("c.socket")[0].pid;
    world.exit_pid(prepare, Exit::SUCCESS);
    assert_eq!(world.state("c.socket"), "active (listening)");
}

#[test]
fn a_service_has_its_sockets_however_it_is_started() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a")),
        (
            "b.socket",
            &socket("ListenStream=/run/b\nService=a.service"),
        ),
        ("a.service", DAEMON),
    ]);
    world.start("a.socket");
    world.start("b.socket");
    world.start("a.service");
    assert_eq!(world.processes[0].sockets.len(), 2);
    assert_eq!(world.state("a.socket"), "active (running)");
}

#[test]
fn accept_starts_an_instance_for_each_connection() {
    let mut world = World::new(&[
        (
            "a.socket",
            &socket("ListenStream=/run/a\nAccept=yes\nMaxConnections=2"),
        ),
        ("a@.service", DAEMON),
    ]);
    world.start("a.socket");
    world.connect("a.socket");
    world.connect("a.socket");
    assert_eq!(world.processes.len(), 2);
    assert_ne!(world.processes[0].name, world.processes[1].name);
    assert_eq!(world.state("a.socket"), "active (listening)");
    world.connect("a.socket");
    assert_eq!(world.processes.len(), 2, "no more than two");
    assert_eq!(world.open_connections.len(), 2);
    assert!(world.logged("Too many incoming connections (2), dropping connection."));
    let pid = world.processes[0].pid;
    let name = world.processes[0].name.clone();
    world.exit_pid(pid, Exit::SUCCESS);
    assert_eq!(world.open_connections.len(), 1);
    assert_eq!(world.state("a.socket"), "active (listening)");
    assert!(world.manager.find(&unit::name::Name::new(&name)).is_none());
    assert_eq!(world.property("a.socket", "NAccepted"), "2");
    world.connect("a.socket");
    assert_eq!(world.processes.len(), 2);
}

#[test]
fn a_service_that_keeps_failing_takes_its_socket_down() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a")),
        ("a.service", &DAEMON.replace("/daemon", "/false")),
    ]);
    world.start("a.socket");
    for _ in 0..10 {
        world.connect("a.socket");
    }
    assert_eq!(world.started.len(), 5);
    assert_eq!(world.state("a.socket"), "failed (failed)");
    assert_eq!(world.result("a.socket"), "service-start-limit-hit");
    assert!(world.listening.is_empty());
}

#[test]
fn a_socket_triggered_too_often_stops() {
    let mut world = World::new(&[
        (
            "a.socket",
            &socket("ListenStream=/run/a\nTriggerLimitBurst=3"),
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\nStartLimitBurst=0\n[Service]\nExecStart=/true\n",
        ),
    ]);
    world.start("a.socket");
    for _ in 0..10 {
        world.connect("a.socket");
    }
    assert_eq!(world.started.len(), 3);
    assert_eq!(world.result("a.socket"), "trigger-limit-hit");
}

#[test]
fn the_trigger_limit_counts_anew_in_each_interval() {
    let limits = "TriggerLimitIntervalSec=10\nTriggerLimitBurst=3";
    let mut world = World::new(&[
        (
            "a.socket",
            &socket(&format!("ListenStream=/run/a\n{limits}")),
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\nStartLimitBurst=0\n[Service]\nExecStart=/true\n",
        ),
    ]);
    world.start("a.socket");
    // The interval runs from the first trigger to second 10.
    for seconds in [0.0, 8.0, 1.0, 1.1, 1.0, 1.0] {
        world.pass(seconds);
        world.connect("a.socket");
        assert_eq!(world.state("a.socket"), "active (listening)");
    }
    assert_eq!(world.started.len(), 6);
    world.pass(1.0);
    world.connect("a.socket");
    assert_eq!(world.result("a.socket"), "trigger-limit-hit");
}

#[test]
fn a_socket_with_too_many_connections_at_once_rests() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a\nAccept=yes")),
        (
            "a@.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/true\n",
        ),
    ]);
    world.start("a.socket");
    for _ in 0..300 {
        world.connect("a.socket");
    }
    assert_eq!(world.started.len(), 150);
    assert_eq!(world.state("a.socket"), "active (listening)");
    world.pass(1.0);
    world.connect("a.socket");
    assert_eq!(world.started.len(), 150);
    world.pass(1.1);
    world.connect("a.socket");
    assert_eq!(world.started.len(), 151);

    let limits = "PollLimitIntervalSec=10\nPollLimitBurst=2";
    let mut world = World::new(&[
        (
            "a.socket",
            &socket(&format!("ListenStream=/run/a\n{limits}")),
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/true\n",
        ),
    ]);
    world.start("a.socket");
    for _ in 0..30 {
        world.connect("a.socket");
    }
    assert_eq!(world.started.len(), 2);
    world.pass(10.1);
    for _ in 0..30 {
        world.connect("a.socket");
    }
    assert_eq!(world.started.len(), 4);
    world.stop("a.socket");
    assert_eq!(world.state("a.socket"), "inactive (dead)");
}

#[test]
fn stopping_a_socket_closes_it_and_leaves_its_service() {
    let mut world = World::new(&[
        (
            "a.socket",
            &socket("ListenStream=/run/a\nExecStartPre=/true pre\nExecStopPost=/true post"),
        ),
        ("a.service", DAEMON),
    ]);
    world.start("a.socket");
    world.connect("a.socket");
    world.stop("a.socket");
    assert_eq!(world.state("a.socket"), "inactive (dead)");
    assert!(world.listening.is_empty());
    assert_eq!(world.state("a.service"), "active (running)");
    world.assert_order(&[
        "a.socket: /true pre",
        "a.service: /daemon",
        "a.socket: /true post",
    ]);
}

#[test]
fn a_connection_that_nobody_took_does_not_outlive_two_stops() {
    let service = format!("{DAEMON}ExecStop=/sleep 1\n");
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a")),
        ("a.service", &service),
    ]);
    world.start("a.socket");
    world.connect("a.socket");
    world.request(Request::Stop, "a.service", JobMode::Replace);
    world.request(Request::Stop, "a.socket", JobMode::Replace);
    assert_eq!(world.state("a.socket"), "active (running)");
    world.pass(1.0);
    world.connect("a.socket");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.state("a.socket"), "inactive (dead)");
    assert_eq!(world.started, ["a.service: /daemon", "a.service: /sleep 1"]);
    world.start("a.socket");
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn a_socket_that_waits_to_be_stopped_turns_connections_away() {
    for accept in ["no", "yes"] {
        let mut world = World::new(&[
            (
                "a.socket",
                &socket(&format!("ListenStream=/run/a\nAccept={accept}")),
            ),
            ("a.service", DAEMON),
            ("a@.service", DAEMON),
            (
                "b.service",
                "[Unit]\nDefaultDependencies=no\nRequires=a.socket\nAfter=a.socket\n\
                 [Service]\nExecStart=/daemon\nExecStop=/sleep 5",
            ),
        ]);
        world.start("b.service");
        world.request(Request::Stop, "a.socket", JobMode::Replace);
        assert_eq!(world.state("a.socket"), "active (listening)");
        world.connect("a.socket");
        assert_eq!(world.flushed, ["a.socket"], "Accept={accept}");
        world.pass(5.0);
        assert_eq!(world.state("a.socket"), "inactive (dead)");
        assert_eq!(
            world.started,
            ["b.service: /daemon", "b.service: /sleep 5"],
            "Accept={accept}"
        );
    }
}

#[test]
fn flush_pending_drops_what_a_service_left_unread() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a\nFlushPending=yes")),
        ("a.service", DAEMON),
    ]);
    world.start("a.socket");
    world.connect("a.socket");
    world.flushed.clear();
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.socket"), "active (listening)");
    assert_eq!(world.flushed, ["a.socket"]);
}

#[test]
fn a_socket_whose_commands_fail_or_hang_does_not_come_up() {
    let mut world = World::new(&[
        (
            "a.socket",
            &socket("ListenStream=/run/a\nExecStartPre=/false"),
        ),
        (
            "b.socket",
            &socket("ListenStream=/run/b\nExecStartPost=/daemon\nTimeoutSec=3"),
        ),
        ("a.service", DAEMON),
        ("b.service", DAEMON),
    ]);
    world.start("a.socket");
    assert_eq!(world.state("a.socket"), "failed (failed)");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    world.start("b.socket");
    assert_eq!(world.state("b.socket"), "activating (start-post)");
    world.pass(10.0);
    assert_eq!(world.state("b.socket"), "failed (failed)");
    assert!(world.listening.is_empty() && world.processes.is_empty());
}

#[test]
fn the_commands_that_stop_a_socket_follow_how_far_it_came() {
    let stop = "ExecStopPre=/true pre\nExecStopPost=/true post";
    let world = |settings: &str| {
        let text = socket(&format!(
            "ListenStream=/run/a\nTimeoutSec=3\n{settings}\n{stop}"
        ));
        let mut world = World::new(&[("a.socket", &text), ("a.service", DAEMON)]);
        world.request(Request::Start, "a.socket", JobMode::Replace);
        world
    };
    let ran = |world: &World| {
        let stops = |line: &&String| line.contains("/true ");
        let lines = world.started.iter().filter(stops);
        lines
            .map(|line| line["a.socket: /true ".len()..].to_string())
            .collect::<Vec<_>>()
    };
    let failed = world("ExecStartPre=/false");
    assert_eq!(ran(&failed), [""; 0]);
    assert_eq!(failed.result("a.socket"), "exit-code");
    let mut late = world("ExecStartPre=/daemon");
    late.pass(4.0);
    assert_eq!(ran(&late), [""; 0]);
    assert_eq!(late.result("a.socket"), "timeout");
    let failed = world("ExecStartPost=/false");
    assert_eq!(ran(&failed), ["pre", "post"]);
    let mut late = world("ExecStartPost=/daemon");
    late.pass(4.0);
    assert_eq!(ran(&late), ["pre", "post"]);
    let mut stopped = world("ExecStartPost=/daemon");
    stopped.stop("a.socket");
    assert_eq!(ran(&stopped), ["post"]);
    assert_eq!(stopped.state("a.socket"), "inactive (dead)");
    let mut up = world("");
    up.stop("a.socket");
    assert_eq!(ran(&up), ["pre", "post"]);
}

#[test]
fn a_socket_does_not_start_beside_its_running_service() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a")),
        ("a.service", DAEMON),
    ]);
    world.start("a.service");
    world.request(Request::Start, "a.socket", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.state("a.socket"), "inactive (dead)");
    assert!(world.listening.is_empty());
    world.stop("a.service");
    world.start("a.socket");
    assert_eq!(world.state("a.socket"), "active (listening)");
}

#[test]
fn a_mount_and_what_needs_it() {
    let mut world = World::new(&[
        (
            "srv.mount",
            "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs",
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\nRequiresMountsFor=/srv/data\n\
             [Service]\nExecStart=/daemon",
        ),
    ]);
    world.start("a.service");
    assert_eq!(world.mounts, ["/srv"]);
    assert_eq!(world.state("srv.mount"), "active (mounted)");
    world.assert_order(&["srv.mount: /true", "a.service: /daemon"]);
    world.stop("srv.mount");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert!(world.mounts.is_empty());
}

#[test]
fn a_reload_mounts_again_with_the_options_of_the_file() {
    // The world runs the options as a command.
    let mount = |options: &str| {
        let text = format!(
            "[Unit]\nDefaultDependencies=no\n\
             [Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs\nTimeoutSec=3\nOptions={options}"
        );
        let mut world = World::new(&[("srv.mount", &text)]);
        world.start("srv.mount");
        world.set_mounts(&["/srv", "/mnt"]);
        world.request(Request::Reload, "srv.mount", JobMode::Replace);
        world
    };
    for (command, result) in [
        ("/true", JobResult::Done),
        ("/false", JobResult::Failed),
        ("/absent", JobResult::Failed),
        ("/daemon", JobResult::Failed),
    ] {
        let mut world = mount(command);
        if command == "/daemon" {
            assert_eq!(world.state("srv.mount"), "reloading (remounting)");
            world.pass(4.0);
        }
        assert_eq!(world.last_result(), Some(result), "{command}");
        assert_eq!(world.state("srv.mount"), "active (mounted)", "{command}");
        assert_eq!(world.result("srv.mount"), "success", "{command}");
        world.assert_idle();
    }
    // Nothing says how a mount without a file is to be.
    let world = mount("/true");
    assert_eq!(world.property("srv.mount", "CanReload"), "yes");
    assert_eq!(world.property("mnt.mount", "CanReload"), "no");
}

#[test]
fn a_failed_unmount_is_forgotten_once_somebody_else_unmounts() {
    let mut world = World::new(&[(
        "srv.mount",
        "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs",
    )]);
    world.start("srv.mount");
    world.set_mounts(&["/srv"]);
    world.unmount_fails = true;
    world.stop("srv.mount");
    assert_eq!(world.state("srv.mount"), "active (mounted)");
    world.set_mounts(&[]);
    assert_eq!(world.state("srv.mount"), "inactive (dead)");
    assert_eq!(world.result("srv.mount"), "success");
}

const SRV: (&str, &str) = (
    "srv.mount",
    "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs",
);

#[test]
fn a_mount_unit_is_there_until_the_last_mount_at_its_place_goes() {
    let mut world = World::new(&[]);
    world.set_mounts(&["/srv", "/mnt", "/srv"]);
    for (mounts, state) in [
        (&["/mnt", "/srv"][..], "active (mounted)"),
        (&["/srv", "/mnt", "/srv"], "active (mounted)"),
        (&["/srv"], "active (mounted)"),
        (&["/mnt"], "inactive (dead)"),
    ] {
        world.set_mounts(mounts);
        assert_eq!(world.state("srv.mount"), state, "with {mounts:?}");
    }
}

#[test]
fn a_mount_that_went_before_the_table_was_read_is_gone() {
    let mut world = World::new(&[SRV]);
    world.set_mounts(&["/"]);
    world.start("srv.mount");
    assert_eq!(world.state("srv.mount"), "active (mounted)");
    world.set_mounts(&["/"]);
    assert_eq!(world.state("srv.mount"), "inactive (dead)");
}

#[test]
fn a_mount_below_the_one_that_a_unit_took_away_is_its_mount() {
    for files in [&[SRV][..], &[]] {
        let mut world = World::new(files);
        world.set_mounts(&["/srv", "/srv"]);
        world.stop("srv.mount");
        world.set_mounts(&["/srv"]);
        assert_eq!(world.state("srv.mount"), "active (mounted)");
        world.stop("srv.mount");
        world.set_mounts(&[]);
        assert_eq!(world.state("srv.mount"), "inactive (dead)");
    }
}

#[test]
fn a_mount_whose_file_went_is_what_the_kernel_says() {
    let mut world = World::new(&[SRV]);
    world.set_mounts(&["/srv"]);
    world.tree.remove("/etc/systemd/system/srv.mount");
    world.event(Event::DaemonReload);
    assert_eq!(world.property("srv.mount", "LoadState"), "loaded");
    assert_eq!(world.property("srv.mount", "What"), "none");
    world.set_mounts(&[]);
    assert_eq!(world.state("srv.mount"), "inactive (dead)");
}

#[test]
fn the_target_starts_required_mounts_after_mount_discovery() {
    let mut world = World::new(&[
        (
            "local-fs.target",
            "[Unit]\nDefaultDependencies=no\nRequires=boot.mount",
        ),
        ("boot.mount", "[Mount]\nWhat=tmpfs\nWhere=/boot\nType=tmpfs"),
    ]);
    world.set_mounts(&["/existing"]);
    world.start("local-fs.target");
    assert_eq!(world.mounts, ["/existing", "/boot"]);
}

#[test]
fn mount_discovery_and_target_lookup_give_the_same_graph_in_either_order() {
    let target = "local-fs.target";
    let files = [
        (target, "[Unit]\nRequires=ready.target"),
        ("ready.target", "[Unit]\nDescription=Ready"),
    ];
    let mut lookup_first = World::new(&files);
    lookup_first.manager.look_up(&unit::name::Name::new(target));
    lookup_first.set_mounts(&["/existing"]);
    let mut mount_first = World::new(&files);
    mount_first.set_mounts(&["/existing"]);
    mount_first.manager.look_up(&unit::name::Name::new(target));
    for dep in ["Requires", "After"] {
        assert_eq!(
            mount_first.property(target, dep),
            lookup_first.property(target, dep)
        );
    }
}

#[test]
fn the_kernels_table_decides_about_mounts() {
    let mut world = World::new(&[
        (
            "srv.mount",
            "[Unit]\nDefaultDependencies=no\n[Mount]\nWhat=tmpfs\nWhere=/srv\nType=tmpfs",
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\nBindsTo=srv.mount\nAfter=srv.mount\n\
             [Service]\nExecStart=/daemon",
        ),
    ]);
    world.set_mounts(&["/", "/proc", "/srv", "/mnt"]);
    assert_eq!(world.state("srv.mount"), "active (mounted)");
    assert_eq!(world.state("mnt.mount"), "active (mounted)");
    assert_eq!(world.state("-.mount"), "active (mounted)");
    world.start("a.service");
    assert_eq!(
        world.started,
        ["a.service: /daemon"],
        "it is mounted already"
    );
    // A mount without a file does not need one to be found again.
    world.event(Event::DaemonReload);
    assert_eq!(world.property("mnt.mount", "LoadState"), "loaded");
    world.set_mounts(&["/", "/proc"]);
    assert_eq!(world.state("srv.mount"), "inactive (dead)");
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn monotonic_timers_elapse_once_or_repeat() {
    let oneshot = "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true";
    let timer = |settings: &str| {
        let text = format!("[Unit]\nDefaultDependencies=no\n[Timer]\n{settings}\n");
        let mut world = World::new(&[("a.timer", &text), ("a.service", oneshot)]);
        world.start("a.timer");
        world
    };
    let mut world = timer("OnActiveSec=5");
    assert_eq!(world.state("a.timer"), "active (waiting)");
    world.pass(4.0);
    assert!(world.started.is_empty());
    world.pass(1.0);
    assert_eq!(world.started.len(), 1);
    world.pass(1000.0);
    assert_eq!(world.started.len(), 1);
    assert_eq!(world.state("a.timer"), "active (elapsed)");
    let mut world = timer("OnActiveSec=5\nRemainAfterElapse=no");
    assert_eq!(world.state("a.timer"), "active (waiting)");
    world.pass(6.0);
    assert_eq!(world.started.len(), 1);
    assert_eq!(world.state("a.timer"), "inactive (dead)");

    let mut world = timer("OnBootSec=12\nOnUnitActiveSec=10");
    world.pass(2.0);
    assert_eq!(world.started.len(), 1, "ten seconds had passed since boot");
    world.pass(35.0);
    assert_eq!(world.started.len(), 4);
    world.stop("a.timer");
    world.pass(35.0);
    assert_eq!(world.started.len(), 4);
}

#[test]
fn a_timer_that_starts_again_does_not_repeat_what_elapses_once() {
    let oneshot = "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true";
    let timer = |settings: &str| {
        let text = format!("[Unit]\nDefaultDependencies=no\n[Timer]\n{settings}\n");
        let mut world = World::new(&[("a.timer", &text), ("a.service", oneshot)]);
        world.start("a.timer");
        world.pass(20.0);
        world
    };
    let again = |world: &mut World| {
        world.stop("a.timer");
        world.start("a.timer");
        world.pass(0.0);
    };
    let mut world = timer("OnBootSec=12");
    assert_eq!(world.started.len(), 1);
    again(&mut world);
    assert_eq!(world.started.len(), 1);
    assert_eq!(world.state("a.timer"), "active (elapsed)");
    // It counts anew once the files have been read again while it was down.
    world.stop("a.timer");
    world.event(Event::DaemonReload);
    world.start("a.timer");
    world.pass(0.0);
    assert_eq!(world.started.len(), 2);

    // The time since the start of the timer is another one with each start.
    let mut world = timer("OnActiveSec=5");
    again(&mut world);
    assert_eq!(world.state("a.timer"), "active (waiting)");
    world.pass(5.0);
    assert_eq!(world.started.len(), 2);

    let mut world = timer("OnBootSec=12\nRemainAfterElapse=no");
    assert_eq!(world.started.len(), 1);
    again(&mut world);
    assert_eq!(world.started.len(), 1);
    assert_eq!(world.state("a.timer"), "inactive (dead)");
}

#[test]
fn a_time_that_passes_while_the_unit_of_a_timer_runs_is_over() {
    let mut world = World::new(&[
        (
            "a.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=5\nOnActiveSec=30",
        ),
        ("a.service", DAEMON),
    ]);
    world.start("a.timer");
    world.pass(60.0);
    assert_eq!(world.started.len(), 1);
    world.exit("a.service", Exit::SUCCESS);
    world.pass(0.0);
    assert_eq!(world.started.len(), 1);
    assert_eq!(world.state("a.timer"), "active (elapsed)");
}

#[test]
fn calendar_timers_elapse_at_their_time() {
    // The world begins on a Friday at 08:00:00.
    let text = "[Unit]\nDefaultDependencies=no\n[Timer]\nOnCalendar=*-*-* 08:01:00\n\
                OnCalendar=Sat 09:00\nPersistent=yes";
    let units = [
        ("a.timer", text),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/true",
        ),
    ];
    let mut world = World::new(&units);
    world.start("a.timer");
    world.pass(59.0);
    assert!(world.started.is_empty());
    world.pass(1.0);
    assert_eq!(world.started.len(), 1);
    world.pass(86_400.0);
    assert_eq!(world.started.len(), 2);
    world.pass(3_600.0);
    assert_eq!(world.started.len(), 3);

    // A day was missed while the machine was off.
    let stamps = world.stamps.clone();
    let mut world = World::new(&units);
    world.stamps = stamps;
    *world.stamps.get_mut("a.timer").expect("it left one") -= 3 * unit::value::DAY;
    world.start("a.timer");
    world.pass(0.0);
    assert_eq!(world.started.len(), 1);
}

#[test]
fn a_path_starts_its_unit() {
    let units = [
        (
            "a.path",
            "[Unit]\nDefaultDependencies=no\n[Path]\nPathExists=/run/x",
        ),
        (
            "b.path",
            "[Unit]\nDefaultDependencies=no\n[Path]\nPathChanged=/run/x",
        ),
        ("a.service", DAEMON),
        ("b.service", DAEMON),
    ];
    let mut world = World::new(&units);
    world.start("a.path");
    assert_eq!(world.state("a.path"), "active (waiting)");
    let there = || Some("/run/x".to_string());
    let event = |world: &World, name: &str, holds, changed| Event::PathChanged {
        unit: world.id(name),
        holds,
        changed,
    };
    world.event(event(&world, "a.path", None, None));
    assert!(world.started.is_empty());
    world.event(event(&world, "a.path", there(), None));
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.state("a.path"), "active (running)");
    // As long as the path is there, its unit is started again.
    world.path_holds = true;
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.started.len(), 2);

    let mut world = World::new(&units);
    world.start("b.path");
    assert!(world.is_watched("b.path"));
    world.event(event(&world, "b.path", None, there()));
    assert_eq!(world.state("b.service"), "active (running)");
    // Nobody watches while the unit runs, which may change the path itself.
    assert!(!world.is_watched("b.path"));
    world.event(event(&world, "b.path", None, there()));
    world.exit("b.service", Exit::SUCCESS);
    assert_eq!(world.state("b.path"), "active (waiting)");
    assert!(world.is_watched("b.path"));
    assert_eq!(world.started.len(), 1);
    world.event(event(&world, "b.path", None, there()));
    assert_eq!(world.started.len(), 2);
}

/// The process that runs `command`, and what it is told of its trigger.
#[track_caller]
fn told(world: &World, command: &str) -> Vec<(String, String)> {
    let mut runs = world.processes.iter().rev();
    let run = runs.find(|it| it.command == command).expect("it runs");
    let trigger = |(name, _): &&(String, String)| name.starts_with("TRIGGER_");
    run.environment.iter().filter(trigger).cloned().collect()
}

#[test]
fn a_service_is_told_which_path_or_timer_started_it() {
    let service = format!("{DAEMON}ExecStartPre=/sleep 1\nRestart=on-failure\nRestartSec=1\n");
    let mut world = triggered(&service, &[]);
    let path = [("TRIGGER_UNIT", "a.path"), ("TRIGGER_PATH", "/x")];
    let path = path.map(|(name, value)| (name.to_string(), value.to_string()));
    world.event(Event::PathChanged {
        unit: world.id("a.path"),
        holds: None,
        changed: Some("/x".to_string()),
    });
    assert_eq!(told(&world, "/sleep 1"), path);
    world.pass(1.0);
    assert_eq!(told(&world, "/daemon"), path);
    // It is restarted for the same reason.
    world.exit("a.service", Exit::Status(1));
    world.pass(2.0);
    assert_eq!(told(&world, "/daemon"), path);
    world.exit("a.service", Exit::SUCCESS);

    world.start("a.service");
    world.pass(1.0);
    assert_eq!(told(&world, "/daemon"), []);
    world.exit("a.service", Exit::SUCCESS);

    let begun = world.clock.monotonic;
    while world.state("a.service") != "active (running)" {
        world.pass(1.0);
    }
    let told = told(&world, "/daemon");
    let names: Vec<&str> = told.iter().map(|(name, _)| &**name).collect();
    let expected = [
        "TRIGGER_UNIT",
        "TRIGGER_TIMER_REALTIME_USEC",
        "TRIGGER_TIMER_MONOTONIC_USEC",
    ];
    assert_eq!(names, expected);
    assert_eq!(told[0].1, "a.timer");
    let at: u64 = told[2].1.parse().expect("a time");
    assert!((begun..=world.clock.monotonic).contains(&at));
}

#[test]
fn a_path_watches_nothing_while_its_unit_runs() {
    let service = format!("{DAEMON}ExecStopPost=/sleep 5\n");
    let units = [
        (
            "a.path",
            "[Unit]\nDefaultDependencies=no\n[Path]\nPathChanged=/run/x",
        ),
        ("a.service", &*service),
    ];
    let mut world = World::new(&units);
    // Somebody else started the unit before the path.
    world.start("a.service");
    world.start("a.path");
    assert_eq!(world.state("a.path"), "active (running)");
    assert!(!world.is_watched("a.path"));
    // Its new files say what to watch once the unit has ended.
    world.event(Event::DaemonReload);
    assert!(!world.is_watched("a.path"));
    // A unit that is about to end has done what it was started for.
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "deactivating (stop-post)");
    assert_eq!(world.state("a.path"), "active (waiting)");
    assert!(world.is_watched("a.path"));
    let unit = world.id("a.path");
    world.event(Event::PathChanged {
        unit,
        holds: None,
        changed: Some("/run/x".to_string()),
    });
    world.pass(6.0);
    assert_eq!(world.state("a.service"), "active (running)");
    let starts = world.started.iter().filter(|line| line.contains("/daemon"));
    assert_eq!(starts.count(), 2);
}

#[test]
fn a_timer_or_path_that_waits_to_be_stopped_starts_nothing() {
    let mut world = World::new(&[
        (
            "a.timer",
            "[Unit]\nDefaultDependencies=no\nBefore=a.service\n[Timer]\nOnActiveSec=5\n",
        ),
        (
            "a.path",
            "[Unit]\nDefaultDependencies=no\nBefore=a.service\n[Path]\nPathChanged=/run/x\n",
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/daemon\nExecStop=/sleep 9\n",
        ),
    ]);
    world.start("a.service");
    world.start("a.timer");
    world.start("a.path");
    for name in ["a.service", "a.timer", "a.path"] {
        world.request(Request::Stop, name, JobMode::Replace);
    }
    assert_eq!(world.state("a.service"), "deactivating (stop)");
    world.event(Event::PathChanged {
        unit: world.id("a.path"),
        holds: None,
        changed: Some("/run/x".to_string()),
    });
    world.pass(9.0);
    for name in ["a.service", "a.timer", "a.path"] {
        assert_eq!(world.state(name), "inactive (dead)");
    }
    assert_eq!(world.started, ["a.service: /daemon", "a.service: /sleep 9"]);
}

#[test]
fn a_reload_changes_what_a_path_and_a_timer_wait_for() {
    let path = |file: &str| format!("[Unit]\nDefaultDependencies=no\n[Path]\nPathExists={file}");
    let timer = |at: &str| {
        format!("[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec={at}\nAccuracySec=1us")
    };
    let mut world = World::new(&[
        ("a.path", &path("/run/x")),
        ("a.service", DAEMON),
        ("b.timer", &timer("1h")),
        ("b.service", DAEMON),
    ]);
    world.start("a.path");
    world.start("b.timer");
    // What did not change is not looked at again.
    world.path_holds = true;
    world.event(Event::DaemonReload);
    assert_eq!(world.state("a.path"), "active (waiting)");

    world.tree.unit("a.path", &path("/run/y"));
    world.tree.unit("b.timer", &timer("1min"));
    world.event(Event::DaemonReload);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.state("a.path"), "active (running)");
    assert_eq!(world.state("b.timer"), "active (waiting)");
    world.pass(60.0);
    assert_eq!(world.state("b.service"), "active (running)");
}

#[test]
fn a_path_that_cannot_be_watched_fails() {
    let path = "[Unit]\nDefaultDependencies=no\n[Path]\nPathExists=/run/x";
    let mut world = World::new(&[("a.path", path), ("a.service", DAEMON)]);
    world.path_fails = true;
    world.start("a.path");
    assert_eq!(world.state("a.path"), "failed (failed)");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    world.path_fails = false;
    world.start("a.path");
    assert_eq!(world.state("a.path"), "active (waiting)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn a_trigger_whose_unit_cannot_start_fails() {
    let mut world = World::new(&[
        ("a.socket", &socket("ListenStream=/run/a")),
        (
            "a.timer",
            "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=1",
        ),
        (
            "a.path",
            "[Unit]\nDefaultDependencies=no\n[Path]\nPathExists=/x",
        ),
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\nRequires=gone.service\n[Service]\nExecStart=/daemon",
        ),
    ]);
    world.path_holds = true;
    for name in ["a.socket", "a.timer", "a.path"] {
        world.request(Request::Start, name, JobMode::Replace);
    }
    world.connect("a.socket");
    world.pass(1.0);
    for name in ["a.socket", "a.timer", "a.path"] {
        assert_eq!(world.state(name), "failed (failed)");
    }
    assert!(world.started.is_empty());
}

#[test]
fn fixed_delay_follows_the_machine_and_unit_across_restarts() {
    let timer = "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=1min\nRandomizedDelaySec=1h\nFixedRandomDelay=yes";
    let mut world = World::new(&[
        ("a.timer", timer),
        ("b.timer", timer),
        ("a.service", DAEMON),
        ("b.service", DAEMON),
    ]);
    let delay = |world: &mut World, name: &str| {
        world.start(name);
        let at = world.manager.deadline().unwrap();
        world.stop(name);
        at - world.clock.monotonic - 60_000_000
    };
    let first = delay(&mut world, "a.timer");
    assert!(first < 3_600_000_000);
    // SipHash-2-4 over the test machine ID, system manager flag, uid 0 and "a.timer".
    assert_eq!(first, 1_630_764_340);
    world.pass(3.);
    assert_eq!(delay(&mut world, "a.timer"), first);
    assert_ne!(delay(&mut world, "b.timer"), first);
    let mut host = crate::common::host();
    host.machine_id = "0123456789abcdef0123456789abcdef".into();
    let loader =
        unit::load::Loader::new(world.tree.clone(), host, vec!["/etc/systemd/system".into()]);
    world.manager = unit::manager::Manager::new(loader, world.clock, 7);
    assert_ne!(delay(&mut world, "a.timer"), first);
}

#[test]
fn the_source_limit_counts_live_connections_of_each_peer() {
    use unit::manager::Peer;
    for peers in [
        [Peer::User(0), Peer::User(1)],
        ["192.0.2.1", "192.0.2.2"].map(|ip| Peer::Ip(ip.parse().unwrap())),
        ["::1", "::2"].map(|ip| Peer::Ip(ip.parse().unwrap())),
    ] {
        let mut world = World::new(&[
            (
                "a.socket",
                &socket("ListenStream=/run/a\nAccept=yes\nMaxConnectionsPerSource=1"),
            ),
            ("a@.service", DAEMON),
        ]);
        world.start("a.socket");
        world.peer = peers[0];
        world.connect("a.socket");
        world.connect("a.socket");
        assert_eq!(world.open_connections.len(), 1);
        world.peer = peers[1];
        world.connect("a.socket");
        assert_eq!(world.processes.len(), 2);
        world.exit_pid(world.processes[0].pid, Exit::SUCCESS);
        world.peer = peers[0];
        world.connect("a.socket");
        assert_eq!(world.property("a.socket", "NAccepted"), "3");
        assert_eq!(world.open_connections.len(), 2);
    }
}

#[test]
fn socket_attributes_expand_reset_and_report_kernel_refusals() {
    let mut world = World::new(&[
        ("a.socket",&socket("ListenStream=/run/a\nXAttrEntryPoint=user.%p=%n\nXAttrListen=user.a=old\nXAttrListen=\nXAttrListen=user.b=one=two\nXAttrAccept=trusted.a=x\nXAttrAccept=user.c=")),
        ("a.service", DAEMON),
    ]);
    world.start("a.socket");
    let id = world.id("a.socket");
    let unit::config::Body::Socket(socket) = &world.manager.config(id).body else {
        panic!()
    };
    assert_eq!(
        socket.xattr_entry_point,
        [("user.a".into(), "a.socket".into())]
    );
    assert_eq!(socket.xattr_listen, [("user.b".into(), "one=two".into())]);
    assert_eq!(socket.xattr_accept, [("user.c".into(), "".into())]);
    assert!(world.manager.refused(id, "XAttrListen"));
    assert!(!world.manager.refused(id, "XAttrListen"));
    assert_eq!(
        world.property("a.socket", "SettingsNotApplied"),
        "XAttrListen"
    );
}

#[test]
fn deferred_triggers_wait_only_for_destructive_conflicts() {
    let blocked = DAEMON.replace(
        "DefaultDependencies=no",
        "DefaultDependencies=no\nConflicts=b.service",
    );
    let setup = |mode: &str| {
        let mut world = World::new(&[
            (
                "a.socket",
                &socket(&format!(
                    "ListenStream=/run/a\nDeferTrigger={mode}\nDeferTriggerMaxSec=2s"
                )),
            ),
            ("a.service", &blocked),
            ("b.service", DAEMON),
            (
                "busy.service",
                "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/sleep 1",
            ),
        ]);
        world.start("a.socket");
        world.start("b.service");
        world
    };
    let mut world = setup("patient");
    world.connect("a.socket");
    assert_eq!(world.state("a.socket"), "active (deferred)");
    assert!(world.watched.is_empty());
    world.stop("b.service");
    assert_eq!(world.state("a.service"), "active (running)");
    let mut world = setup("patient");
    world.connect("a.socket");
    world.pass(2.1);
    assert_eq!(world.result("a.socket"), "timeout");
    assert_eq!(world.state("b.service"), "active (running)");
    let mut world = setup("yes");
    world.request(Request::Start, "busy.service", JobMode::Replace);
    world.connect("a.socket");
    assert_eq!(world.state("a.socket"), "active (deferred)");
    world.pass(1.1);
    assert_eq!(world.result("a.socket"), "resources");
    assert_eq!(world.state("b.service"), "active (running)");
    let mut world = setup("yes");
    world.stop("b.service");
    world.connect("a.socket");
    assert_eq!(world.state("a.service"), "active (running)");
}

/// A socket, a timer and a path for `a.service`, all of them started.
fn triggered(service: &str, others: &[(&str, &str)]) -> World {
    let timer = "[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=10\nOnCalendar=*:0/5";
    let path = "[Unit]\nDefaultDependencies=no\n[Path]\nPathChanged=/x";
    let socket = socket("ListenStream=/run/a");
    let mut units = vec![
        ("a.timer", timer),
        ("a.path", path),
        ("a.socket", &socket),
        ("a.service", service),
    ];
    units.extend(others);
    let mut world = World::new(&units);
    for name in ["a.timer", "a.path", "a.socket"] {
        world.start(name);
        assert!(world.state(name).starts_with("active"));
    }
    world
}

/// Has each of them start the unit once and checks that they wait again when
/// `end` is over, and that they start it once it can.
#[track_caller]
fn they_wait_again(mut world: World, end: impl Fn(&mut World), mend: impl Fn(&mut World)) {
    let path = world.id("a.path");
    let touch = |world: &mut World| {
        let (holds, changed) = (None, Some("/x".to_string()));
        world.event(Event::PathChanged {
            unit: path,
            holds,
            changed,
        });
        world.settle();
    };
    world.pass(10.0);
    end(&mut world);
    touch(&mut world);
    end(&mut world);
    world.connect("a.socket");
    end(&mut world);
    assert_eq!(world.state("a.timer"), "active (waiting)");
    assert_eq!(world.state("a.path"), "active (waiting)");
    assert_eq!(world.state("a.socket"), "active (listening)");
    assert_eq!(world.watched, ["a.socket"]);
    let jobs = world.manager.jobs();
    assert!(jobs.iter().all(|job| job.unit.as_str() != "a.service"));

    mend(&mut world);
    let starts = |world: &World| {
        let of_a = |line: &&String| line.starts_with("a.service");
        world.started.iter().filter(of_a).count()
    };
    assert_eq!(starts(&world), 0);
    world.pass(300.0);
    assert_eq!(starts(&world), 1, "the timer");
    world.exit("a.service", Exit::SUCCESS);
    touch(&mut world);
    assert_eq!(starts(&world), 2, "the path");
    world.exit("a.service", Exit::SUCCESS);
    world.connect("a.socket");
    assert_eq!(starts(&world), 3, "the socket");
}

#[test]
fn what_triggers_a_unit_waits_again_after_a_condition_that_does_not_hold() {
    let service = DAEMON.replace("[Service]", "ConditionPathExists=/x\n[Service]");
    let mut world = triggered(&service, &[]);
    world.holds = false;
    they_wait_again(world, |_| {}, |world| world.holds = true);
}

#[test]
fn what_triggers_a_unit_waits_again_after_its_requirement_fails() {
    let service = DAEMON.replace(
        "[Service]",
        "Requires=b.service\nAfter=b.service\n[Service]",
    );
    let needed = "[Unit]\nDefaultDependencies=no\nStartLimitBurst=0\n[Service]\nType=oneshot\n\
                  RemainAfterExit=yes\nExecStart=/exit 0";
    let world = triggered(
        &service,
        &[("b.service", &needed.replace("exit 0", "exit 1"))],
    );
    let mend = |world: &mut World| {
        world.tree.unit("b.service", needed);
        world.event(Event::DaemonReload);
    };
    they_wait_again(world, |_| {}, mend);
}

#[test]
fn what_triggers_a_unit_waits_again_after_its_job_ends_early() {
    let service = DAEMON.replace("[Service]", "JobTimeoutSec=5\nAfter=b.service\n[Service]");
    let slow = "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/daemon";
    let blocked = || {
        let mut world = triggered(&service, &[("b.service", slow)]);
        world.start("b.service");
        world
    };
    let mend = |world: &mut World| world.stop("b.service");
    they_wait_again(blocked(), |world| world.pass(5.0), mend);
    let cancel = |world: &mut World| {
        let jobs = world.manager.jobs();
        let job = jobs.iter().find(|job| job.unit.as_str() == "a.service");
        let id = job.expect("it has a job").id;
        world.event(Event::CancelJob { client: 1, id });
    };
    they_wait_again(blocked(), cancel, mend);
}

#[test]
fn a_timer_counts_from_its_last_try_if_the_unit_never_ran() {
    for base in ["OnUnitActiveSec", "OnUnitInactiveSec"] {
        let timer = format!("[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=5\n{base}=60");
        let service = DAEMON.replace("[Service]", "ConditionPathExists=/x\n[Service]");
        let mut world = World::new(&[("a.timer", &timer), ("a.service", &service)]);
        world.holds = false;
        world.start("a.timer");
        world.pass(100.0);
        world.holds = true;
        assert!(world.started.is_empty());
        world.pass(30.0);
        assert_eq!(world.started.len(), 1, "{base}");
    }
}

#[test]
fn a_timer_without_a_span_does_not_start_its_unit_in_a_loop() {
    let service = "[Unit]\nDefaultDependencies=no\nConditionPathExists=/x\n\
                   StartLimitIntervalSec=10\nStartLimitBurst=5\n\
                   [Service]\nType=oneshot\nExecStart=/true";
    for base in ["OnUnitActiveSec", "OnUnitInactiveSec"] {
        let timer = format!("[Unit]\nDefaultDependencies=no\n[Timer]\nOnActiveSec=5\n{base}=0");
        let units = [("a.timer", timer.as_str()), ("a.service", service)];
        let mut world = World::new(&units);
        world.start("a.timer");
        // It starts again at once until that is too often, and then waits.
        world.pass(5.0);
        assert_eq!(world.started.len(), 5, "{base}");
        let said = world.log.len();
        world.pass(5.0);
        assert_eq!(world.started.len(), 5, "{base}");
        assert!(world.log.len() - said <= 20, "{base}: {:?}", world.log);
        assert_eq!(world.state("a.timer"), "active (waiting)");
        // The limit no longer counts the first starts.
        world.pass(6.0);
        assert_eq!(world.started.len(), 10, "{base}");

        // A condition that does not hold is looked at once a second.
        let mut world = World::new(&units);
        world.holds = false;
        world.start("a.timer");
        world.pass(7.0);
        assert!(world.started.is_empty());
        world.holds = true;
        world.pass(1.0);
        assert!(!world.started.is_empty(), "{base}");
    }
}

#[test]
fn a_connection_whose_instance_does_not_start_is_closed() {
    let service = DAEMON.replace("[Service]", "ConditionPathExists=/x\n[Service]");
    let mut world = World::new(&[
        (
            "a.socket",
            &socket("ListenStream=/run/a\nAccept=yes\nMaxConnections=1"),
        ),
        ("a@.service", &service),
    ]);
    world.holds = false;
    world.start("a.socket");
    for _ in 0..3 {
        world.connect("a.socket");
        assert!(world.open_connections.is_empty());
        assert_eq!(world.property("a.socket", "NConnections"), "0");
        assert_eq!(world.state("a.socket"), "active (listening)");
    }
}

#[test]
fn a_calendar_timer_follows_a_clock_that_is_set() {
    const HOUR: u64 = 3600 * SEC;
    let timer = "[Unit]\nDefaultDependencies=no\n[Timer]\nOnCalendar=hourly\nAccuracySec=1us";
    let service = DAEMON.replace("[Service]", "[Service]\nType=oneshot");
    let service = service.replace("/daemon", "/true");
    let mut world = World::new(&[("a.timer", timer), ("a.service", &service)]);
    world.start("a.timer");
    world.pass(3600.0);
    assert_eq!(world.started.len(), 1);
    // Ten days back, where an hour has as many seconds.
    world.clock.realtime -= 240 * HOUR;
    world.event(Event::ClockSet);
    world.settle();
    assert_eq!(world.started.len(), 1);
    world.pass(3600.0);
    assert_eq!(world.started.len(), 2);
    // Forward past several of its times, which count as one.
    world.clock.realtime += 5 * HOUR;
    world.event(Event::ClockSet);
    world.pass(1.0);
    assert_eq!(world.started.len(), 3);
}

#[test]
fn a_calendar_timer_misses_nothing_before_its_start() {
    const HOUR: u64 = 3600 * SEC;
    let timer = "[Unit]\nDefaultDependencies=no\n[Timer]\nOnCalendar=hourly\nAccuracySec=1us";
    let service = DAEMON.replace("[Service]", "[Service]\nType=oneshot");
    let service = service.replace("/daemon", "/true");
    let mut world = World::new(&[("a.timer", timer), ("a.service", &service)]);
    world.start("a.timer");
    let start = world.clock.realtime;
    // Back, forward again but not up to the start, and once more.
    for hours in [240, 200, 100] {
        world.clock.realtime = start - hours * HOUR;
        world.event(Event::ClockSet);
        world.pass(1.0);
        assert_eq!(world.started.len(), 0, "{hours} hours before");
    }
    // It still elapses at the next full hour.
    world.pass(3600.0);
    assert_eq!(world.started.len(), 1);

    let mut world = World::new(&[("a.timer", timer), ("a.service", &service)]);
    world.start("a.timer");
    // Past the start, a full hour that was skipped counts.
    for hours in [-240, 2] {
        world.clock.realtime = start.saturating_add_signed(hours * HOUR as i64);
        world.event(Event::ClockSet);
        world.pass(1.0);
    }
    assert_eq!(world.started.len(), 1);
}

#[test]
fn a_socket_that_allows_no_connection_is_refused() {
    for accept in ["", "\nAccept=yes"] {
        let text = socket(&format!("ListenStream=/run/a\nMaxConnections=0{accept}"));
        let load = Tree::units(&[("a.socket", &text)]).load("a.socket").load;
        assert!(matches!(load, Load::Bad(_)), "{load:?}");
    }
}
