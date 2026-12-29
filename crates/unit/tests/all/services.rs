//! The state machine of each service type, with failures and timeouts at
//! every step.

use crate::common::world::World;
use crate::common::Tree;
use unit::config::exec::Stream;
use unit::config::{Body, JobMode};
use unit::manager::{Action, Event, JobResult, Notification, Request};
use unit::name::Name;
use unit::value::{Exit, SIGABRT, SIGHUP, SIGKILL, SIGTERM};

fn service(settings: &str) -> String {
    format!("[Unit]\nDefaultDependencies=no\n[Service]\n{settings}\n")
}

fn world(settings: &str) -> World {
    World::new(&[("a.service", &service(settings))])
}

/// The world with `a.service` asked to start.
fn started(settings: &str) -> World {
    let mut world = world(settings);
    world.start("a.service");
    world
}

fn killed(signal: i32) -> Exit {
    Exit::Signal {
        signal,
        core: false,
    }
}

// Types.

#[test]
fn simple_is_up_once_its_process_is_there() {
    let mut world = started("ExecStart=/daemon");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.result("a.service"), "success");
    assert!(world.released.iter().any(|name| name == "a.service"));

    // Its type does not wait for the program, so the start went well.
    let world = started("ExecStart=/false");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "exit-code");
}

#[test]
fn a_process_that_cannot_be_started_fails_the_service() {
    for kind in ["simple", "exec", "forking", "oneshot", "notify", "idle"] {
        let world = started(&format!("Type={kind}\nExecStart=/absent"));
        assert_eq!(world.last_result(), Some(JobResult::Failed), "{kind}");
        assert_eq!(world.state("a.service"), "failed (failed)", "{kind}");
        assert_eq!(world.result("a.service"), "resources", "{kind}");
        world.assert_idle();
    }
}

#[test]
fn exec_waits_for_the_program_to_run() {
    let world = started("Type=exec\nExecStart=/daemon");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.state("a.service"), "active (running)");
}

#[test]
fn a_service_with_credentials_waits_for_its_program_unless_told_otherwise() {
    for (settings, kind) in [
        ("", "simple"),
        ("LoadCredential=key:/k", "exec"),
        ("SetCredential=key:x", "exec"),
        ("Type=simple\nSetCredential=key:x", "simple"),
        ("BusName=org.example.A\nLoadCredential=key:/k", "dbus"),
    ] {
        let text = service(&format!("ExecStart=/daemon\n{settings}"));
        let unit = Tree::units(&[("a.service", &text)]).load("a.service");
        let Body::Service(service) = &unit.body else {
            panic!("no service");
        };
        assert_eq!(service.kind.as_str(), kind, "{settings}");
    }
}

#[test]
fn oneshot_is_up_when_its_commands_have_ended() {
    let mut world = started("Type=oneshot\nExecStart=/sleep 1 a\nExecStart=/sleep 1 b");
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.started, ["a.service: /sleep 1 a"]);
    world.pass(2.0);
    assert_eq!(world.started.len(), 2);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.last_result(), Some(JobResult::Done));

    let world = started("Type=oneshot\nExecStart=/true\nRemainAfterExit=yes");
    assert_eq!(world.state("a.service"), "active (exited)");
}

#[test]
fn completed_oneshot_can_reload_stop_and_start_again() {
    let mut world = world(
        "Type=oneshot\nRemainAfterExit=yes\nExecStart=/true start\nExecReload=/true reload\nExecStop=/true stop",
    );
    assert!(world
        .manager
        .completed_oneshot(&Name::new("a.service"), true));
    world.start("a.service");
    assert_eq!(world.state("a.service"), "active (exited)");
    assert!(world.started.is_empty());
    world.request(Request::Reload, "a.service", JobMode::Replace);
    world.stop("a.service");
    world.start("a.service");
    assert_eq!(
        world.started,
        [
            "a.service: /true reload",
            "a.service: /true stop",
            "a.service: /true start"
        ]
    );
}

#[test]
fn failed_boot_oneshot_can_be_started_after_repair() {
    let mut world = world("Type=oneshot\nRemainAfterExit=yes\nExecStart=/true");
    assert!(world
        .manager
        .completed_oneshot(&Name::new("a.service"), false));
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "exit-code");
    world.start("a.service");
    assert_eq!(world.started, ["a.service: /true"]);
    assert_eq!(world.state("a.service"), "active (exited)");
}

#[test]
fn inhibited_starts_cover_sockets_and_services() {
    let mut world = World::new(&[
        ("a.service", &service("ExecStart=/daemon")),
        (
            "a.socket",
            "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=80",
        ),
    ]);
    world.manager.inhibit_starts();
    for name in ["a.socket", "a.service"] {
        world.start(name);
        assert_eq!(world.last_result(), Some(JobResult::Dependency));
    }
    assert!(world.listening.is_empty());
    assert!(world.started.is_empty());
}

#[test]
fn oneshot_stops_at_the_first_command_that_fails() {
    let world = started("Type=oneshot\nExecStart=/false\nExecStart=/true");
    assert_eq!(world.started, ["a.service: /false"]);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    let world = started("Type=oneshot\nExecStart=-/false\nExecStart=/true");
    assert_eq!(world.started.len(), 2);
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn oneshot_has_no_start_timeout_but_one_it_is_given() {
    let mut world = started("Type=oneshot\nExecStart=/sleep 4000");
    world.pass(3999.0);
    assert_eq!(world.state("a.service"), "activating (start)");
    let mut world = started("Type=oneshot\nExecStart=/sleep 4000\nTimeoutStartSec=5");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "timeout");
}

#[test]
fn forking_is_up_when_its_first_process_ends() {
    let mut world = world("Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork");
    world.pid_files.insert("/run/a.pid".to_string(), 101);
    world.start("a.service");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.main_pid("a.service"), 101);
    world.exit("a.service", Exit::Status(4));
    assert_eq!(world.result("a.service"), "exit-code");
}

#[test]
fn the_first_process_of_a_forking_service_may_end_by_a_signal() {
    // What it leaves is judged as with a daemon that is told to end.
    for (signal, state) in [
        (SIGTERM, "active (running)"),
        (SIGHUP, "active (running)"),
        (SIGABRT, "failed (failed)"),
    ] {
        let mut world = started("Type=forking\nPIDFile=/run/a.pid\nExecStart=/sleep 1");
        world.pid_files.insert("/run/a.pid".to_string(), 101);
        let starter = world.running("a.service")[0].pid;
        world.exit_pid(starter, killed(signal));
        assert_eq!(world.state("a.service"), state, "{signal}");
    }
}

#[test]
fn a_failure_that_is_ignored_stays_so_after_the_commands_beside_it() {
    let two = |setting: &str| format!("{setting}=/true\n{setting}=/true\n");
    let beside = two("ExecStartPost") + &two("ExecReload");
    let mut world = started(&format!("ExecStart=-/daemon\n{beside}"));
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.result("a.service"), "success");
    let mut world = started(&format!("ExecStart=/daemon\n{beside}"));
    world.request(Request::Reload, "a.service", JobMode::Replace);
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.result("a.service"), "exit-code");
}

fn write_pid_file(world: &mut World, pid: i32) {
    world.pid_files.insert("/run/a.pid".to_string(), pid);
}

#[test]
fn forking_waits_for_a_pid_file_that_comes_late() {
    let settings = "Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork\nTimeoutStartSec=20";
    for post in ["", "ExecStartPost=/sleep 1\nExecStop=/true stop"] {
        let settings = format!("{settings}\n{post}");
        let mut world = started(&settings);
        world.pass(5.0);
        assert!(world.state("a.service").starts_with("activating"));
        write_pid_file(&mut world, 101);
        world.pass(1.0);
        assert_eq!(world.state("a.service"), "active (running)");
        assert_eq!(world.main_pid("a.service"), 101);
        assert_eq!(world.last_result(), Some(JobResult::Done));

        let mut world = started(&settings);
        world.pass(25.0);
        assert_eq!(world.result("a.service"), "timeout");
        assert!(world.running("a.service").is_empty());

        let mut world = started(&settings);
        world.pass(5.0);
        world.exit_pid(101, Exit::SUCCESS);
        assert_eq!(world.state("a.service"), "failed (failed)");
        assert_eq!(world.result("a.service"), "protocol");
        world.assert_idle();
    }
}

#[test]
fn a_command_after_the_start_may_write_the_pid_file() {
    let mut world = started(
        "Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork\nExecStartPost=/sleep 1\n\
         ExecStartPost=/sleep 1",
    );
    assert_eq!(world.state("a.service"), "activating (start-post)");
    write_pid_file(&mut world, 101);
    world.pass(2.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.main_pid("a.service"), 101);
}

#[test]
fn a_daemon_may_name_its_successor_in_the_pid_file() {
    let mut world = world(
        "Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork\nExecStartPost=/fork\nExecReload=/true",
    );
    write_pid_file(&mut world, 101);
    world.start("a.service");
    let pids: Vec<i32> = world.running("a.service").iter().map(|it| it.pid).collect();
    let [first, second] = pids[..] else {
        panic!("{pids:?}")
    };
    assert_eq!(world.main_pid("a.service"), first);

    write_pid_file(&mut world, second);
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.main_pid("a.service"), second);
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.result("a.service"), "exit-code");
}

#[test]
fn a_reload_reads_the_pid_file_again() {
    let mut world = world(
        "Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork\nExecStartPost=/fork\nExecReload=/true",
    );
    write_pid_file(&mut world, 101);
    world.start("a.service");
    let second = world.running("a.service")[1].pid;
    write_pid_file(&mut world, second);
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.main_pid("a.service"), second);
    assert_eq!(world.state("a.service"), "active (running)");
}

#[test]
fn the_commands_beside_a_daemon_leave_it_its_terminal() {
    let streams = |world: &World| {
        let exec = &world.running("a.service").last().expect("it runs").exec;
        (exec.stdin.clone(), exec.stdout.clone())
    };
    for (settings, before, beside) in [
        ("", Stream::Inherit, Stream::Tty),
        ("StandardOutput=journal", Stream::Journal, Stream::Journal),
    ] {
        let mut world = started(&format!(
            "StandardInput=tty\nExecStartPre=/sleep 1\nExecStart=/daemon\n\
             ExecStartPost=/sleep 1\nExecStop=/sleep 1\nExecStopPost=/sleep 1\n{settings}"
        ));
        assert_eq!(streams(&world), (Stream::Tty, before.clone()));
        world.pass(1.0);
        assert_eq!(world.state("a.service"), "activating (start-post)");
        let daemon = &world.running("a.service")[0].exec;
        assert_eq!((&daemon.stdin, &daemon.stdout), (&Stream::Tty, &before));
        assert_eq!(streams(&world), (Stream::Null, beside.clone()));
        world.pass(1.0);
        world.stop("a.service");
        assert_eq!(world.state("a.service"), "deactivating (stop)");
        assert_eq!(streams(&world), (Stream::Null, beside.clone()));
        world.pass(1.0);
        assert_eq!(world.state("a.service"), "deactivating (stop-post)");
        assert_eq!(streams(&world), (Stream::Null, beside));
    }
}

#[test]
fn a_service_gives_its_terminal_back() {
    let mut world = started("ExecStart=/daemon\nTTYPath=/dev/tty7");
    assert!(world.terminals.is_empty());
    world.stop("a.service");
    assert_eq!(world.terminals, ["/dev/tty7"]);

    let mut world = started("ExecStart=/daemon\nStandardInput=tty");
    world.stop("a.service");
    assert_eq!(world.terminals, ["/dev/console"]);

    let mut world = started("ExecStart=/daemon");
    world.stop("a.service");
    assert!(world.terminals.is_empty());
}

#[test]
fn the_pid_file_goes_with_the_service() {
    let mut world = world("Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork");
    write_pid_file(&mut world, 101);
    world.start("a.service");
    world.stop("a.service");
    assert!(world.pid_files.is_empty());
}

#[test]
fn forking_without_a_pid_file_lives_as_long_as_its_processes() {
    let mut world = started("Type=forking\nExecStart=/fork");
    assert_eq!(world.state("a.service"), "active (running)");
    let daemon = world.running("a.service")[0].pid;
    world.exit_pid(daemon, Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn the_only_process_that_a_forking_service_leaves_is_the_main_one() {
    let forking = "Type=forking\nExecStart=/fork\nRestart=on-failure\nRestartSec=1";
    let mut world = started(forking);
    let daemon = world.running("a.service")[0].pid;
    assert_eq!(world.main_pid("a.service"), daemon);
    world.exit("a.service", Exit::Status(3));
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    assert_eq!(world.result("a.service"), "exit-code");
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_ne!(world.main_pid("a.service"), daemon);

    let mut world = started(&format!("{forking}\nGuessMainPID=no"));
    assert_eq!(world.property("a.service", "MainPID"), "0");
    assert_eq!(world.state("a.service"), "active (running)");
    let daemon = world.running("a.service")[0].pid;
    world.exit_pid(daemon, Exit::Status(3));
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn nobody_guesses_which_of_several_processes_is_the_main_one() {
    let mut world = started("Type=forking\nExecStart=/fork 2\nExecReload=/true");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "MainPID"), "0");
    let [first, second] = world.running("a.service")[..] else {
        panic!("{:?}", world.started)
    };
    let (first, second) = (first.pid, second.pid);
    world.exit_pid(first, Exit::SUCCESS);
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.main_pid("a.service"), second);
}

#[test]
fn forking_fails_with_its_first_process() {
    let world = started("Type=forking\nExecStart=/false");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    let mut world = started("Type=forking\nExecStart=/daemon\nTimeoutStartSec=3");
    assert_eq!(world.state("a.service"), "activating (start)");
    world.pass(3.0);
    assert_eq!(world.result("a.service"), "timeout");
}

const BUS_NAME: &str = "org.example.Daemon";

fn dbus_service(extra: &str) -> World {
    let mut world = world(&format!(
        "BusName={BUS_NAME}\nExecStart=/daemon\nTimeoutStartSec=5\n{extra}"
    ));
    world.tree.unit(
        "dbus.socket",
        "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/dbus/system_bus_socket",
    );
    world
        .tree
        .unit("dbus.service", &service("ExecStart=/daemon"));
    world.start("a.service");
    world
}

#[test]
fn dbus_waits_for_ownership_before_running_start_post() {
    let mut world = dbus_service("Type=dbus\nExecStartPost=/sleep 1");
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.state("dbus.socket"), "active (listening)");
    assert!(!world.manager.bus_running());
    let pid = world.main_pid("a.service");
    world.bus_owner(BUS_NAME, None, false);
    world.pass(4.0);
    assert!(world.finished.is_empty());
    world.bus_owner(BUS_NAME, Some(pid), true);
    assert_eq!(world.state("a.service"), "activating (start-post)");
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.main_pid("a.service"), pid);
    world.bus_owner(BUS_NAME, None, true);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.result("a.service"), "success");
    assert!(world.bus_names.is_empty());
}

#[test]
fn dbus_start_times_out_without_a_bus_or_an_owner() {
    let mut world = dbus_service("");
    assert_eq!(world.property("a.service", "Type"), "dbus");
    world.pass(5.0);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.result("a.service"), "timeout");
    assert!(world.bus_names.is_empty());
}

#[test]
fn a_disconnected_bus_does_not_take_down_a_service() {
    let mut world = dbus_service("");
    let pid = world.main_pid("a.service");
    world.connect("dbus.socket");
    assert!(world.manager.bus_running());
    world.reconnect_bus();
    world.bus_owner(BUS_NAME, Some(pid), false);
    world.stop("dbus.service");
    assert!(!world.manager.bus_running());
    world.bus_names.clear();
    world.pass(10.0);
    assert_eq!(world.state("a.service"), "active (running)");
    world.connect("dbus.socket");
    assert!(world.manager.bus_running());
    world.reconnect_bus();
    world.bus_owner(BUS_NAME, None, false);
    world.pass(1.5);
    assert_eq!(world.state("a.service"), "active (running-revalidating)");
    world.bus_owner(BUS_NAME, Some(pid), true);
    world.pass(3.0);
    assert_eq!(world.state("a.service"), "active (running)");
    world.bus_owner(BUS_NAME, None, false);
    world.pass(1.0);
    world.bus_owner(BUS_NAME, None, false);
    world.pass(0.999);
    assert_eq!(world.state("a.service"), "active (running-revalidating)");
    world.pass(0.001);
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn a_bus_name_does_not_replace_notify_readiness_or_a_known_main_pid() {
    let mut world = started("Type=notify\nBusName=org.example.Daemon\nExecStart=/daemon");
    let pid = world.main_pid("a.service");
    assert_eq!(world.property("a.service", "BusName"), BUS_NAME);
    world.bus_owner(BUS_NAME, Some(pid + 1), true);
    assert_eq!(world.state("a.service"), "activating (start)");
    world.notify("a.service", "READY=1");
    world.bus_owner(BUS_NAME, None, true);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.main_pid("a.service"), pid);
}

#[test]
fn a_bus_owner_supplies_a_missing_main_pid() {
    let mut world = started("Type=forking\nBusName=org.example.Daemon\nExecStart=/fork 2");
    let daemon = world.running("a.service")[0].pid;
    assert_eq!(world.property("a.service", "MainPID"), "0");
    world.bus_owner(BUS_NAME, Some(daemon), true);
    assert_eq!(world.main_pid("a.service"), daemon);
    world.exit("a.service", Exit::SUCCESS);
    assert!(world.bus_names.is_empty());
}

#[test]
fn notify_is_up_when_it_says_so() {
    let mut world = started("Type=notify\nExecStart=/daemon");
    assert_eq!(world.state("a.service"), "activating (start)");
    world.notify("a.service", "STATUS=warming up");
    assert_eq!(world.property("a.service", "StatusText"), "warming up");
    assert!(world.finished.is_empty());
    world.notify("a.service", "READY=1\nSTATUS=serving");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "StatusText"), "serving");
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn notify_that_ends_or_waits_too_long_fails() {
    let mut world = started("Type=notify\nExecStart=/daemon");
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.result("a.service"), "protocol");
    let mut world = started("Type=notify\nExecStart=/daemon\nTimeoutStartSec=3");
    world.pass(2.0);
    world.notify("a.service", "EXTEND_TIMEOUT_USEC=5000000");
    world.pass(4.0);
    assert_eq!(world.state("a.service"), "activating (start)");
    world.pass(1.0);
    assert_eq!(world.result("a.service"), "timeout");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
}

#[test]
fn only_those_allowed_may_notify() {
    for (access, main, other) in [
        ("main", true, false),
        ("all", true, true),
        ("exec", true, false),
    ] {
        let settings = format!("Type=notify\nNotifyAccess={access}\nExecStart=/daemon");
        for (from_main, expected) in [(true, main), (false, other)] {
            let mut world = started(&settings);
            let pid = if from_main {
                world.main_pid("a.service")
            } else {
                4
            };
            world.notify_from("a.service", pid, "READY=1");
            let up = world.state("a.service") == "active (running)";
            assert_eq!(up, expected, "{access}, from main: {from_main}");
        }
    }
}

#[test]
fn a_service_names_its_main_process() {
    let mut world = started("Type=notify\nNotifyAccess=all\nExecStart=/daemon");
    let main = world.main_pid("a.service");
    for refused in ["MAINPID=-1", "MAINPID=0", "MAINPID=1", "MAINPID=x"] {
        world.notify("a.service", refused);
        assert_eq!(world.main_pid("a.service"), main, "{refused}");
    }
    world.notify("a.service", "READY=1\nMAINPID=4321");
    assert_eq!(world.property("a.service", "MainPID"), "4321");
}

/// A service that calls 4321, which is not its child, its main process.
fn led_by_another(settings: &str) -> World {
    let mut world = started(&format!(
        "Type=notify\nNotifyAccess=all\nExecStart=/daemon\n{settings}"
    ));
    world.notify("a.service", "MAINPID=4321");
    assert_eq!(world.main_pid("a.service"), 4321);
    world
}

fn vanish(world: &mut World, pid: i32) {
    let unit = world.id("a.service");
    world.event(Event::Vanished { unit, pid });
    world.settle();
}

#[test]
fn a_service_restarts_after_a_main_process_that_leaves_no_status() {
    let mut world = led_by_another("Restart=always\nRestartSec=0");
    let starter = world.running("a.service")[0].pid;
    world.notify_from("a.service", starter, "READY=1");
    vanish(&mut world, 4321);
    // Its parent may clean up after it.
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "MainPID"), "0");
    world.exit_pid(starter, Exit::SUCCESS);
    world.pass(0.0);
    assert_eq!(world.property("a.service", "NRestarts"), "1");
    assert_ne!(world.main_pid("a.service"), starter);
}

#[test]
fn a_reload_ends_with_a_main_process_that_leaves_no_status() {
    let mut world = started("Type=notify-reload\nNotifyAccess=all\nExecStart=/daemon");
    world.notify("a.service", "READY=1\nMAINPID=4321");
    let starter = world.running("a.service")[0].pid;
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "reloading (reload-signal)");
    vanish(&mut world, 4321);
    world.exit_pid(starter, Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn an_exit_that_comes_after_the_group_emptied_ends_the_service() {
    let mut world = led_by_another("Restart=always\nRestartSec=0\nTimeoutStopSec=90");
    let starter = world.running("a.service")[0].pid;
    world.notify_from("a.service", starter, "READY=1");
    let unit = world.id("a.service");
    world.event(Event::Vanished { unit, pid: 4321 });
    // The starter has ended as well, but is still to be reaped.
    world.event(Event::Empty { unit });
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    world.processes.clear();
    world.event(Event::Exited {
        unit,
        pid: starter,
        exit: Exit::SUCCESS,
        starved: false,
    });
    world.pass(0.0);
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.property("a.service", "NRestarts"), "1");
}

#[test]
fn a_stop_ends_with_a_main_process_that_leaves_no_status() {
    let mut world = led_by_another("TimeoutStopSec=90");
    world.notify_from("a.service", 4321, "READY=1");
    world.stop("a.service");
    assert!(world.running("a.service").is_empty());
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    vanish(&mut world, 4321);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.result("a.service"), "success");
}

#[test]
fn a_start_fails_when_nobody_is_left_to_say_it_is_ready() {
    let mut world = led_by_another("");
    let starter = world.running("a.service")[0].pid;
    vanish(&mut world, 4321);
    world.exit_pid(starter, Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "protocol");
}

#[test]
fn only_the_last_main_process_named_counts() {
    let mut world = led_by_another("");
    world.notify_from("a.service", 4321, "READY=1\nMAINPID=4322");
    let unit = world.id("a.service");
    let exited = |pid| Event::Exited {
        unit,
        pid,
        exit: killed(SIGKILL),
        starved: false,
    };
    world.event(exited(4321));
    vanish(&mut world, 4321);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.main_pid("a.service"), 4322);
    world.event(exited(4322));
    world.settle();
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "signal");
}

#[test]
fn a_control_process_does_not_become_the_main_process() {
    let mut world =
        started("Type=notify\nNotifyAccess=all\nExecStart=/daemon\nExecReload=/sleep 5");
    world.notify("a.service", "READY=1");
    let main = world.main_pid("a.service");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    let control = world.running("a.service").iter().map(|it| it.pid).max();
    let control = control.unwrap();
    assert_ne!(control, main);
    world.notify("a.service", &format!("MAINPID={control}"));
    assert_eq!(world.main_pid("a.service"), main);
}

#[test]
fn a_service_names_its_main_process_by_a_descriptor() {
    assert!(Notification::parse("MAINPIDFD=1").main_pidfd);
    assert!(!Notification::parse("MAINPIDFD=0\nMAINPID=7").main_pidfd);
}

#[test]
fn notify_reload_goes_through_a_signal_and_two_messages() {
    let mut world = started("Type=notify-reload\nExecStart=/daemon");
    world.notify("a.service", "READY=1");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "reloading (reload-signal)");
    assert_eq!(world.signals, [("a.service".to_string(), SIGHUP)]);
    world.notify("a.service", "RELOADING=1\nMONOTONIC_USEC=10000000");
    assert_eq!(world.state("a.service"), "reloading (reload-notify)");
    world.notify("a.service", "READY=1");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn a_reload_from_before_the_signal_is_no_answer_to_it() {
    let mut world = started("Type=notify-reload\nExecStart=/daemon");
    world.notify("a.service", "READY=1");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    for early in [
        "RELOADING=1",
        "RELOADING=1\nMONOTONIC_USEC=9999999",
        "READY=1",
        "RELOADING=1\nREADY=1\nMONOTONIC_USEC=9999999",
    ] {
        world.notify("a.service", early);
        assert_eq!(world.state("a.service"), "reloading (reload-signal)");
    }
    world.notify("a.service", "RELOADING=1\nMONOTONIC_USEC=10000001");
    world.notify("a.service", "READY=1");
    assert_eq!(world.state("a.service"), "active (running)");
}

/// What a reload waits for goes by what the service said last while the
/// commands ran.
#[test]
fn notify_reload_sends_its_signal_and_runs_its_commands() {
    const BEGUN: &str = "RELOADING=1\nMONOTONIC_USEC=10000000";
    const AWAITED: &str = "reloading (reload-notify)";
    const OVER: &str = "active (running)";
    for (said, state) in [
        (vec![], OVER),
        (vec!["READY=1", "STATUS=fine"], OVER),
        (vec![BEGUN], AWAITED),
        (vec![BEGUN, "READY=1"], OVER),
        (vec!["RELOADING=1\nREADY=1\nMONOTONIC_USEC=10000000"], OVER),
        (vec![BEGUN, "READY=1", BEGUN], AWAITED),
    ] {
        let settings = "Type=notify-reload\nExecStart=/daemon\nExecReload=/sleep 5";
        let mut world = started(&format!("{settings}\nExecReload=/true second"));
        world.notify("a.service", "READY=1");
        world.request(Request::Reload, "a.service", JobMode::Replace);
        assert_eq!(world.state("a.service"), "reloading (reload)");
        assert_eq!(world.signals, [("a.service".to_string(), SIGHUP)]);
        for message in &said {
            world.notify("a.service", message);
            assert_eq!(world.state("a.service"), "reloading (reload)");
        }
        world.pass(5.0);
        assert_eq!(world.started.last().unwrap(), "a.service: /true second");
        assert_eq!(world.state("a.service"), state, "{said:?}");
        assert_eq!(world.signals.len(), 1, "{said:?}");
        world.notify("a.service", "READY=1");
        assert_eq!(world.state("a.service"), OVER);
        assert_eq!(world.last_result(), Some(JobResult::Done));
    }
}

#[test]
fn a_reload_fails_with_its_command_whatever_the_service_said() {
    for said in ["", "RELOADING=1", "RELOADING=1\nREADY=1"] {
        let mut world = started("Type=notify-reload\nExecStart=/daemon\nExecReload=/daemon 2");
        world.notify("a.service", "READY=1");
        let main = world.main_pid("a.service");
        world.request(Request::Reload, "a.service", JobMode::Replace);
        world.notify("a.service", said);
        let running = world.running("a.service");
        let command = running.iter().map(|it| it.pid).find(|pid| *pid != main);
        world.exit_pid(command.unwrap(), Exit::Status(1));
        if said == "RELOADING=1" {
            assert_eq!(world.state("a.service"), "reloading (reload-notify)");
            world.notify("a.service", "READY=1");
        }
        assert_eq!(world.state("a.service"), "active (running)", "{said}");
        assert_eq!(world.last_result(), Some(JobResult::Failed), "{said}");
        assert_eq!(world.main_pid("a.service"), main);
    }
}

#[test]
fn a_reload_may_begin_and_end_in_one_message() {
    let mut world = started("Type=notify-reload\nExecStart=/daemon");
    world.notify("a.service", "READY=1");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    world.notify("a.service", "RELOADING=1\nREADY=1\nMONOTONIC_USEC=10000000");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.request(Request::Reload, "a.service", JobMode::Replace);
    world.notify("a.service", "RELOADING=1\nMONOTONIC_USEC=10000000");
    world.notify("a.service", "RELOADING=1\nREADY=1\nMONOTONIC_USEC=10000000");
    assert_eq!(world.state("a.service"), "active (running)");
}

#[test]
fn a_reload_of_its_own_accord_reaches_other_units() {
    for told in ["RELOADING=1", "RELOADING=1\nREADY=1"] {
        let mut world = World::new(&[
            (
                "a.service",
                "[Unit]\nDefaultDependencies=no\nPropagatesReloadTo=b.service c.service\n\
                 [Service]\nType=notify\nExecStart=/daemon\n",
            ),
            (
                "b.service",
                &service("ExecStart=/daemon\nExecReload=/true reload"),
            ),
            (
                "c.service",
                &service("ExecStart=/daemon\nExecReload=/true reload"),
            ),
        ]);
        world.start("b.service");
        world.start("a.service");
        world.notify("a.service", "READY=1");
        assert!(!world
            .started
            .contains(&"b.service: /true reload".to_string()));
        world.notify("a.service", told);
        assert!(world
            .started
            .contains(&"b.service: /true reload".to_string()));
        assert_eq!(world.state("c.service"), "inactive (dead)");
        world.notify("a.service", "READY=1");
        assert_eq!(world.state("a.service"), "active (running)");
    }
}

/// What a service says while commands run holds once they are done.
#[test]
fn a_service_may_say_what_it_does_while_commands_run() {
    let post = "Type=notify\nExecStart=/daemon\nExecStartPost=/sleep 5";
    let reload = "Type=notify\nExecStart=/daemon\nExecReload=/sleep 5";
    for settings in [post, reload] {
        for (said, state) in [
            (vec!["STOPPING=1"], "deactivating (stop-sigterm)"),
            (vec!["RELOADING=1"], "reloading (reload-notify)"),
            (vec!["RELOADING=1", "READY=1"], "active (running)"),
            (
                vec!["RELOADING=1", "STOPPING=1"],
                "deactivating (stop-sigterm)",
            ),
        ] {
            let mut world = started(settings);
            world.notify("a.service", "READY=1");
            if settings == reload {
                world.request(Request::Reload, "a.service", JobMode::Replace);
            }
            let before = world.state("a.service");
            for message in &said {
                world.notify("a.service", message);
                assert_eq!(world.state("a.service"), before, "{said:?}");
            }
            world.pass(5.0);
            assert_eq!(world.state("a.service"), state, "{settings}: {said:?}");
            assert!(world.signals.is_empty());
            world.notify("a.service", "READY=1");
            world.exit("a.service", Exit::SUCCESS);
            assert_eq!(world.result("a.service"), "success");
            world.assert_idle();
        }
    }
}

#[test]
fn a_reload_has_one_timeout_for_both_of_its_steps() {
    let mut world = started("Type=notify-reload\nExecStart=/daemon\nTimeoutStartSec=10");
    world.notify("a.service", "READY=1");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    world.pass(6.0);
    world.notify("a.service", "RELOADING=1\nMONOTONIC_USEC=16000000");
    world.pass(3.0);
    assert_eq!(world.state("a.service"), "reloading (reload-notify)");
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
}

#[test]
fn a_service_may_stop_in_the_middle_of_a_reload() {
    for told in ["", "RELOADING=1\nMONOTONIC_USEC=10000000"] {
        let mut world = started("Type=notify-reload\nExecStart=/daemon");
        world.notify("a.service", "READY=1");
        world.request(Request::Reload, "a.service", JobMode::Replace);
        world.notify("a.service", told);
        world.notify("a.service", "STOPPING=1");
        assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
        world.exit("a.service", Exit::SUCCESS);
        assert_eq!(world.state("a.service"), "inactive (dead)");
        assert_eq!(world.result("a.service"), "success");
    }
}

#[test]
fn a_service_that_ends_in_a_reload_runs_its_stop_commands() {
    for told in ["", "RELOADING=1\nMONOTONIC_USEC=10000000"] {
        for exit in [Exit::SUCCESS, Exit::Status(1)] {
            let mut world = started("Type=notify-reload\nExecStart=/daemon\nExecStop=/true");
            world.notify("a.service", "READY=1");
            world.request(Request::Reload, "a.service", JobMode::Replace);
            world.notify("a.service", told);
            world.exit("a.service", exit);
            assert_eq!(world.started.last().unwrap(), "a.service: /true");
            let result = match exit {
                Exit::SUCCESS => "success",
                _ => "exit-code",
            };
            assert_eq!(world.result("a.service"), result);
            world.assert_idle();
        }
    }
}

#[test]
fn a_stop_during_a_reload_does_not_run_the_stop_commands() {
    let rest = "ExecStart=/daemon\nExecStop=/true stop\nExecStopPost=/true post";
    for (settings, state) in [
        ("ExecReload=/daemon 2", "reloading (reload)"),
        ("Type=notify-reload", "reloading (reload-signal)"),
    ] {
        let mut world = started(&format!("{settings}\n{rest}"));
        world.notify("a.service", "READY=1");
        world.request(Request::Reload, "a.service", JobMode::Replace);
        assert_eq!(world.state("a.service"), state);
        world.stop("a.service");
        assert!(world.running("a.service").is_empty());
        assert_eq!(world.state("a.service"), "inactive (dead)");
        assert_eq!(world.result("a.service"), "success");
        assert!(!world.started.contains(&"a.service: /true stop".to_string()));
        assert_eq!(world.started.last().unwrap(), "a.service: /true post");
    }
}

#[test]
fn a_service_may_say_who_speaks_for_it() {
    let mut world = started("Type=notify\nExecStart=/daemon\nRestart=always");
    let main = world.main_pid("a.service");
    world.notify_from("a.service", main + 100, "STATUS=not mine");
    assert_eq!(world.property("a.service", "StatusText"), "");
    world.notify("a.service", "READY=1\nNOTIFYACCESS=all");
    assert_eq!(world.property("a.service", "NotifyAccess"), "all");
    world.notify_from("a.service", main + 100, "STATUS=mine");
    assert_eq!(world.property("a.service", "StatusText"), "mine");
    world.notify("a.service", "NOTIFYACCESS=everybody");
    assert_eq!(world.property("a.service", "NotifyAccess"), "all");
    assert!(world.logged("NOTIFYACCESS=everybody names no access"));
    // The next run begins with the setting.
    world.exit("a.service", Exit::SUCCESS);
    world.pass(1.0);
    assert_eq!(world.property("a.service", "NotifyAccess"), "main");
}

#[test]
fn a_service_may_have_its_restarts_forgotten() {
    let mut world = started("Type=notify\nExecStart=/daemon\nRestart=always");
    for _ in 0..2 {
        world.notify("a.service", "READY=1");
        world.exit("a.service", Exit::SUCCESS);
        world.pass(1.0);
    }
    // One that is not up yet may not.
    world.notify("a.service", "RESTART_RESET=1");
    assert_eq!(world.property("a.service", "NRestarts"), "2");
    world.notify("a.service", "READY=1\nRESTART_RESET=1");
    assert_eq!(world.property("a.service", "NRestarts"), "0");
    assert!(world.logged("resetting restart counter from 2"));
}

#[test]
fn another_process_may_say_that_the_service_is_ready() {
    let settings = "Type=notify\nRemainAfterExit=yes\nExecStart=/fork";
    let mut world = started(&format!("{settings}\nNotifyAccess=all"));
    assert_eq!(world.state("a.service"), "activating (start)");
    let other = world.running("a.service")[0].pid;
    world.notify_from("a.service", other, "READY=1");
    assert_eq!(world.state("a.service"), "active (exited)");
    assert_eq!(world.last_result(), Some(JobResult::Done));

    // Nobody is left who could.
    let mut world = started(&format!("{settings}\nNotifyAccess=all"));
    let other = world.running("a.service")[0].pid;
    world.exit_pid(other, Exit::SUCCESS);
    assert_eq!(world.result("a.service"), "protocol");

    let world = started(settings);
    assert_eq!(world.result("a.service"), "protocol");
}

#[test]
fn idle_starts_while_another_job_is_running() {
    for output in ["journal", "tty"] {
        let mut world = World::new(&[
            (
                "a.service",
                &service(&format!(
                    "Type=idle\nStandardOutput={output}\nExecStart=/daemon"
                )),
            ),
            ("b.service", &service("Type=oneshot\nExecStart=/sleep 10")),
        ]);
        let now = world.clock.monotonic;
        world.start("b.service");
        world.start("a.service");
        assert_eq!(world.clock.monotonic, now);
        assert_eq!(
            world.started,
            ["b.service: /sleep 10", "a.service: /daemon"]
        );
        assert_eq!(world.state("b.service"), "activating (start)");
        assert_eq!(world.state("a.service"), "active (running)");
        assert_eq!(world.property("a.service", "Type"), "idle");
    }
}

#[test]
fn idle_control_commands_run_before_ordered_dependents() {
    let idle =
        service("Type=idle\nExecStartPre=/sleep 1\nExecStart=/daemon\nExecStartPost=/sleep 2");
    let after = "[Unit]\nDefaultDependencies=no\nAfter=a.service\nWants=a.service\n\
                 [Service]\nExecStart=/daemon";
    let mut world = World::new(&[("a.service", &idle), ("b.service", after)]);
    world.start("b.service");
    assert_eq!(world.state("a.service"), "activating (start-pre)");
    assert_eq!(world.started, ["a.service: /sleep 1"]);
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "activating (start-post)");
    assert_eq!(
        world.started,
        [
            "a.service: /sleep 1",
            "a.service: /daemon",
            "a.service: /sleep 2"
        ]
    );
    world.pass(2.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.state("b.service"), "active (running)");
    assert_eq!(world.started[3], "b.service: /daemon");
}

#[test]
fn stopping_an_idle_service_kills_its_running_program() {
    let mut world = World::new(&[
        ("a.service", &service("Type=idle\nExecStart=/daemon")),
        ("b.service", &service("Type=oneshot\nExecStart=/sleep 2")),
    ]);
    world.start("b.service");
    world.start("a.service");
    assert_eq!(world.started, ["b.service: /sleep 2", "a.service: /daemon"]);
    let pid = world.main_pid("a.service");
    world.stop("a.service");
    assert!(world.signals.contains(&("a.service".into(), SIGTERM)));
    assert!(!world.processes.iter().any(|process| process.pid == pid));
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn status_lines_stay_in_the_journal_while_the_console_is_in_use() {
    let mut world = World::new(&[
        (
            "login.service",
            &service("StandardInput=tty\nTTYPath=/dev/ttyAMA0\nExecStart=/daemon"),
        ),
        (
            "other.service",
            &service("StandardOutput=tty\nTTYPath=/dev/tty1\nExecStart=/daemon"),
        ),
        ("probe.service", &service("ExecStart=/daemon")),
    ]);
    world.start("other.service");
    world.start("login.service");
    world.start("probe.service");
    let started = "Started probe.service.";
    assert!(world.journal.range().any(|n| {
        let entry = world.journal.get(n).unwrap();
        entry.message.starts_with(started.as_bytes())
    }));
    assert!(!world.console.iter().any(|line| line.starts_with(started)));
    world.stop("probe.service");
    world.stop("login.service");
    world.start("probe.service");
    assert!(world.console.iter().any(|line| line.starts_with(started)));
}

// The commands around the main one.

#[test]
fn control_commands_stop_at_the_first_unignored_failure() {
    for phase in [
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
        "ExecStop",
        "ExecStopPost",
    ] {
        let mut world = started(&format!(
            "Type=oneshot\nRemainAfterExit=yes\nExecStart=/true\n\
             {phase}=-/false ignored\n{phase}=/false fatal\n{phase}=/true skipped"
        ));
        match phase {
            "ExecReload" => world.request(Request::Reload, "a.service", JobMode::Replace),
            "ExecStop" | "ExecStopPost" => world.stop("a.service"),
            _ => {}
        }
        let commands: Vec<_> = world
            .started
            .iter()
            .filter(|line| *line != "a.service: /true")
            .map(String::as_str)
            .collect();
        assert_eq!(
            commands,
            ["a.service: /false ignored", "a.service: /false fatal"],
            "{phase}"
        );
    }
}

#[test]
fn commands_run_in_order() {
    let mut world = started(
        "ExecCondition=/true cond\nExecStartPre=/true pre1\nExecStartPre=-/false pre2\n\
         ExecStart=/daemon\nExecStartPost=/true post\nExecStop=/true stop\n\
         ExecStopPost=/true stop-post\nExecReload=/true reload",
    );
    assert_eq!(world.state("a.service"), "active (running)");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.stop("a.service");
    assert_eq!(
        world.started,
        [
            "/true cond",
            "/true pre1",
            "/false pre2",
            "/daemon",
            "/true post",
            "/true reload",
            "/true stop",
            "/true stop-post"
        ]
        .map(|command| format!("a.service: {command}"))
    );
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn a_failed_start_pre_keeps_the_service_down() {
    let world = started("ExecStartPre=/false\nExecStart=/daemon\nExecStopPost=/true post");
    assert_eq!(
        world.started,
        ["a.service: /false", "a.service: /true post"]
    );
    assert_eq!(world.result("a.service"), "exit-code");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
}

#[test]
fn a_failed_start_post_ends_the_service_without_its_stop_commands() {
    let rest = "ExecStop=/true stop\nExecStopPost=/true post\nTimeoutStartSec=4";
    for (command, result) in [("/false", "exit-code"), ("/daemon 2", "timeout")] {
        let mut world = started(&format!(
            "ExecStart=/daemon\nExecStartPost={command}\n{rest}"
        ));
        world.pass(4.0);
        assert!(world.running("a.service").is_empty());
        assert_eq!(world.state("a.service"), "failed (failed)");
        assert_eq!(world.result("a.service"), result);
        let start_post = format!("a.service: {command}");
        assert_eq!(
            world.started,
            ["a.service: /daemon", &start_post, "a.service: /true post"]
        );
    }
}

#[test]
fn a_command_that_cannot_be_started_ends_what_runs() {
    let world = started("ExecStart=/daemon\nExecStartPost=/absent\nExecStopPost=/true post");
    assert!(world.running("a.service").is_empty());
    assert_eq!(
        world.started,
        ["a.service: /daemon", "a.service: /true post"]
    );
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "resources");
    assert_eq!(world.last_result(), Some(JobResult::Failed));

    // The service was up if the first command after it is what cannot start.
    for (commands, stops) in [
        ("ExecStartPost=/absent", true),
        ("ExecStartPost=/true 1\nExecStartPost=/absent", false),
    ] {
        let world = started(&format!(
            "ExecStart=/daemon\n{commands}\nExecStop=/true stop"
        ));
        assert!(world.running("a.service").is_empty());
        assert_eq!(world.result("a.service"), "resources");
        let stopped = world.started.contains(&"a.service: /true stop".to_string());
        assert_eq!(stopped, stops, "{commands}");
    }

    let world = started("ExecStart=/absent\nExecStopPost=/true post");
    assert_eq!(world.started, ["a.service: /true post"]);
    assert_eq!(world.result("a.service"), "resources");
}

#[test]
fn exec_condition_skips_without_failing() {
    let world = started("ExecCondition=/exit 1\nExecStart=/daemon");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.result("a.service"), "exec-condition");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    let world = started(
        "ExecCondition=/exit 1\nExecStart=/daemon\nExecStopPost=/true post\nRestart=always",
    );
    assert_eq!(
        world.started,
        ["a.service: /exit 1", "a.service: /true post"]
    );
    assert_eq!(world.state("a.service"), "inactive (dead)");
    let world = started("ExecCondition=/exit 255\nExecStart=/daemon");
    assert_eq!(world.state("a.service"), "failed (failed)");
}

#[test]
fn exec_condition_may_ignore_a_status_or_take_it_for_success() {
    for (settings, state) in [
        ("ExecCondition=/exit 3", "inactive (dead)"),
        ("ExecCondition=-/exit 3", "active (running)"),
        ("ExecCondition=-/exit 255", "active (running)"),
        (
            "ExecCondition=/exit 3\nSuccessExitStatus=3",
            "active (running)",
        ),
        ("ExecCondition=/exit 255", "failed (failed)"),
    ] {
        let world = started(&format!("ExecStart=/daemon\n{settings}"));
        assert_eq!(world.state("a.service"), state, "{settings}");
    }
}

#[test]
fn a_failed_reload_leaves_the_service_up() {
    let mut world = started("ExecStart=/daemon\nExecReload=/false");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.state("a.service"), "active (running)");
    let mut world = started("ExecStart=/daemon\nExecReload=/daemon 2\nTimeoutStartSec=4");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "reloading (reload)");
    world.pass(4.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.running("a.service").len(), 1);
}

#[test]
fn a_reload_of_a_service_that_has_none_or_is_down_does_not_happen() {
    let mut world = started("ExecStart=/daemon");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_ne!(world.last_result(), Some(JobResult::Done));
    world.request(Request::ReloadOrRestart, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.started.len(), 2);
    world.stop("a.service");
    world.request(Request::TryRestart, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    world.request(Request::Reload, "a.service", JobMode::Replace);
    assert_ne!(world.last_result(), Some(JobResult::Done));
    world.assert_idle();
}

#[test]
fn a_list_of_commands_goes_on_behind_the_one_that_runs() {
    let files = |commands: &[&str]| {
        let commands = commands.iter().map(|it| format!("{it}\n"));
        format!(
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\n{}",
            commands.collect::<String>()
        )
    };
    let reloaded = |before: &[&str], after: &[&str]| {
        let mut world = World::new(&[("a.service", &files(before))]);
        world.start("a.service");
        world.tree.unit("a.service", &files(after));
        world.event(unit::manager::Event::DaemonReload);
        // Another one changes nothing.
        world.event(unit::manager::Event::DaemonReload);
        world.pass(5.0);
        assert_eq!(world.state("a.service"), "inactive (dead)");
        assert_eq!(world.last_result(), Some(JobResult::Done));
        let started = world.started.iter();
        let started = started.map(|it| it.trim_start_matches("a.service: /").to_string());
        started.collect::<Vec<_>>()
    };
    let (one, two) = ("ExecStart=/sleep 1 a", "ExecStart=/sleep 1 b");
    let (three, before) = ("ExecStart=/sleep 1 c", "ExecStartPre=/sleep 1 before");
    let moved = reloaded(&[one, two], &[three, one, three]);
    assert_eq!(moved, ["sleep 1 a", "sleep 1 c"]);
    let gone = reloaded(&[one, two], &[three, two]);
    assert_eq!(gone, ["sleep 1 a"]);
    let control = reloaded(
        &[before, one],
        &["ExecStartPre=/true", "ExecStartPre=/true 2", two],
    );
    assert_eq!(control, ["sleep 1 before", "sleep 1 b"]);
}

#[test]
fn commands_see_what_became_of_the_service() {
    let mut world = started("ExecStart=/daemon\nExecStop=/daemon stop\nExecStopPost=/daemon post");
    let main = world.main_pid("a.service").to_string();
    let variable = |world: &World, command: &str, name: &str| {
        let process = world.processes.iter().find(|it| it.command == command);
        let environment = &process.expect("it runs").environment;
        let value = environment.iter().find(|(key, _)| key == name);
        value.map(|(_, value)| value.clone())
    };
    let invocation = variable(&world, "/daemon", "INVOCATION_ID").expect("it has one");
    assert_eq!(invocation.len(), 32);
    world.stop("a.service");
    assert_eq!(variable(&world, "/daemon stop", "MAINPID"), Some(main));
    world.exit("a.service", killed(SIGKILL));
    let control = world.running("a.service")[0].pid;
    world.exit_pid(control, Exit::SUCCESS);
    let of_post = |name| variable(&world, "/daemon post", name);
    assert_eq!(of_post("SERVICE_RESULT").as_deref(), Some("signal"));
    assert_eq!(of_post("EXIT_CODE").as_deref(), Some("killed"));
    assert_eq!(of_post("EXIT_STATUS").as_deref(), Some("KILL"));
    assert_eq!(of_post("INVOCATION_ID"), Some(invocation));
}

#[test]
fn commands_are_told_of_the_pid_file() {
    let mut world = world("Type=forking\nPIDFile=a.pid\nExecStart=/fork\nExecStop=/daemon stop");
    write_pid_file(&mut world, 101);
    world.start("a.service");
    world.stop("a.service");
    let stop = world
        .processes
        .iter()
        .find(|it| it.command == "/daemon stop");
    let expected = ("PIDFILE".to_string(), "/run/a.pid".to_string());
    assert!(stop.expect("it runs").environment.contains(&expected));
}

#[test]
fn a_unit_started_by_a_service_is_told_how_it_ended() {
    const MONITOR: [&str; 5] = [
        "MONITOR_SERVICE_RESULT",
        "MONITOR_EXIT_CODE",
        "MONITOR_EXIT_STATUS",
        "MONITOR_INVOCATION_ID",
        "MONITOR_UNIT",
    ];
    let source = |relation: &str, command: &str| {
        format!("[Unit]\nDefaultDependencies=no\n{relation}=tell.service\n[Service]\nExecStart={command}\n")
    };
    let told = service("ExecStartPre=/true before\nExecStart=/daemon tell");
    let environment = |world: &World, command: &str| {
        let process = world.processes.iter().find(|it| it.command == command);
        let environment = process.expect("it runs").environment.clone();
        MONITOR.map(|name| {
            let value = environment.iter().find(|(key, _)| key == name);
            value.map(|(_, value)| value.clone())
        })
    };
    let some = |text: &str| Some(text.to_string());

    for (relation, exit, result, code, status) in [
        ("OnFailure", Exit::Status(3), "exit-code", "exited", "3"),
        ("OnFailure", killed(SIGKILL), "signal", "killed", "KILL"),
        ("OnSuccess", Exit::SUCCESS, "success", "exited", "0"),
    ] {
        let mut world = World::new(&[
            ("a.service", &source(relation, "/daemon")),
            ("tell.service", &told),
        ]);
        world.start("a.service");
        let main = &world.running("a.service")[0];
        let invocation = main
            .environment
            .iter()
            .find(|(key, _)| key == "INVOCATION_ID");
        let invocation = invocation.expect("it has one").1.clone();
        world.exit("a.service", exit);
        assert_eq!(
            environment(&world, "/daemon tell"),
            [
                some(result),
                some(code),
                some(status),
                Some(invocation),
                some("a.service"),
            ],
            "{relation} {result}"
        );
    }

    // With two that could have started it, it is told of neither.
    let mut world = World::new(&[
        ("a.service", &source("OnFailure", "/daemon")),
        ("b.service", &source("OnFailure", "/daemon")),
        ("tell.service", &told),
    ]);
    world.start("b.service");
    world.stop("b.service");
    world.start("a.service");
    world.exit("a.service", Exit::Status(3));
    assert_eq!(
        environment(&world, "/daemon tell"),
        [None, None, None, None, None]
    );
}

// Stopping.

#[test]
fn stopping_escalates_to_sigkill() {
    let mut world = started("ExecStart=/stubborn\nTimeoutStopSec=7");
    world.stop("a.service");
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    world.pass(6.0);
    assert_eq!(world.signals.len(), 1);
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "timeout");
    let signals: Vec<i32> = world.signals.iter().map(|(_, signal)| *signal).collect();
    assert_eq!(signals[..2], [SIGTERM, SIGKILL]);
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn processes_nothing_can_end_are_given_up_on() {
    let mut world = started("ExecStart=/stubborn\nTimeoutStopSec=1");
    world.unkillable.push("a.service".to_string());
    world.stop("a.service");
    world.pass(10.0);
    assert_eq!(world.state("a.service"), "failed (failed)");
    world.assert_idle();
}

#[test]
fn kill_mode_chooses_who_is_signalled() {
    for (mode, left) in [
        ("control-group", 0),
        ("mixed", 0),
        ("process", 1),
        ("none", 2),
    ] {
        let mut world = world(&format!(
            "Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork\nExecStartPost=/fork\n\
             KillMode={mode}"
        ));
        world.pid_files.insert("/run/a.pid".to_string(), 101);
        world.start("a.service");
        assert_eq!(world.running("a.service").len(), 2, "{mode}");
        world.stop("a.service");
        assert_eq!(world.running("a.service").len(), left, "{mode}");
        assert_eq!(world.state("a.service"), "inactive (dead)", "{mode}");
    }
}

#[test]
fn every_kill_mode_ends_the_command_that_runs_beside_the_main_process() {
    for mode in ["process", "mixed", "control-group"] {
        let mut world = started(&format!(
            "ExecStart=/daemon\nExecStartPost=/daemon post\nKillMode={mode}"
        ));
        assert_eq!(world.running("a.service").len(), 2, "{mode}");
        world.stop("a.service");
        assert!(world.running("a.service").is_empty(), "{mode}");
        assert_eq!(world.state("a.service"), "inactive (dead)", "{mode}");
    }
}

#[test]
fn mixed_ends_the_others_without_asking() {
    let mut world = world(
        "Type=forking\nPIDFile=/run/a.pid\nExecStart=/fork\nExecStartPost=/fork\nKillMode=mixed",
    );
    world.pid_files.insert("/run/a.pid".to_string(), 101);
    world.start("a.service");
    world.stop("a.service");
    let signals: Vec<i32> = world.signals.iter().map(|(_, signal)| *signal).collect();
    assert_eq!(signals[..2], [SIGTERM, SIGKILL]);
}

#[test]
fn kill_signal_and_its_siblings() {
    let mut world = started("ExecStart=/stubborn\nKillSignal=SIGQUIT\nRestartKillSignal=SIGINT");
    world.request(Request::Restart, "a.service", JobMode::Replace);
    assert_eq!(world.signals[0].1, 2);
    world.stop("a.service");
    assert!(world.signals.iter().any(|(_, signal)| *signal == 3));
    let mut world = started("ExecStart=/stubborn\nSendSIGKILL=no\nTimeoutStopSec=1");
    world.stop("a.service");
    world.pass(10.0);
    assert!(world.signals.iter().all(|(_, signal)| *signal != SIGKILL));
    assert_eq!(world.running("a.service").len(), 1);
}

#[test]
fn only_a_plain_stop_hangs_up() {
    let signals = |settings: &str, request: Option<Request>| {
        let mut world = started(&format!("ExecStart=/stubborn\nSendSIGHUP=yes\n{settings}"));
        let event = match request {
            Some(request) => Event::Request {
                client: None,
                request,
                units: vec![Name::new("a.service")],
                mode: JobMode::Replace,
            },
            None => Event::Notified {
                unit: world.id("a.service"),
                pid: world.main_pid("a.service"),
                message: Notification::parse("WATCHDOG=trigger"),
            },
        };
        let mut signals = Vec::new();
        world.observe(event, |_, action| {
            if let Action::Signal { signal, then, .. } = action {
                signals.push((*signal, then.contains(&SIGHUP)));
            }
        });
        signals[0]
    };
    let stop = Some(Request::Stop);
    assert_eq!(signals("", stop), (SIGTERM, true));
    assert_eq!(signals("KillSignal=SIGHUP", stop), (SIGHUP, false));
    assert_eq!(signals("", Some(Request::Restart)), (SIGTERM, false));
    assert_eq!(signals("WatchdogSec=9", None), (SIGABRT, false));
}

/// The job of a start that took too long goes on until the unit is down. As in
/// systemd's `job_install()`, a start that comes meanwhile is part of it.
#[test]
fn a_start_shares_the_end_of_one_that_took_too_long() {
    let mut world =
        started("Type=oneshot\nExecStart=/stubborn\nTimeoutStartSec=2\nTimeoutStopSec=3");
    world.pass(2.0);
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    assert_eq!(world.result("a.service"), "timeout");
    world.event(Event::ResetFailed(vec![Name::new("a.service")]));
    world.start("a.service");
    assert_eq!(world.last_result(), None);
    world.pass(3.0);
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.started.len(), 1);
    world.assert_idle();

    world.start("a.service");
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.started.len(), 2);
}

#[test]
fn a_start_waits_for_a_service_that_ends_by_itself() {
    let mut world = started("ExecStart=/daemon\nExecStopPost=/sleep 3");
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.state("a.service"), "deactivating (stop-post)");
    let results = world.finished.len();
    world.start("a.service");
    world.pass(2.0);
    assert_eq!(world.state("a.service"), "deactivating (stop-post)");
    assert_eq!(world.finished.len(), results);
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.finished.len(), results + 1);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.assert_idle();
}

#[test]
fn a_stop_while_starting_ends_the_start() {
    let mut world = started("ExecStartPre=/daemon pre\nExecStart=/daemon");
    assert_eq!(world.state("a.service"), "activating (start-pre)");
    world.stop("a.service");
    assert!(world.processes.is_empty());
    assert_eq!(world.started.len(), 1);
    world.assert_idle();
}

#[test]
fn a_service_that_says_it_stops_is_not_signalled() {
    let mut world = started("Type=notify\nExecStart=/daemon");
    world.notify("a.service", "READY=1");
    world.notify("a.service", "STOPPING=1");
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    assert!(world.signals.is_empty());
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

#[test]
fn runtime_max_ends_a_service() {
    let mut world = started("ExecStart=/daemon\nRuntimeMaxSec=5");
    world.pass(4.0);
    assert_eq!(world.state("a.service"), "active (running)");
    world.pass(1.0);
    assert_eq!(world.result("a.service"), "timeout");
}

#[test]
fn leftover_processes_go_with_the_main_one() {
    let mut world = started("ExecStart=/daemon\nExecStartPost=/fork");
    assert_eq!(world.running("a.service").len(), 2);
    world.exit("a.service", Exit::SUCCESS);
    assert!(world.processes.is_empty());
    assert_eq!(world.state("a.service"), "inactive (dead)");
}

// Exit statuses and restarts.

#[test]
fn restart_table() {
    // The table of systemd.service(5): what each setting does after a clean
    // exit, an unclean one, a signal, a timeout and a missed watchdog.
    let table = [
        ("no", [false, false, false, false, false]),
        ("always", [true, true, true, true, true]),
        ("on-success", [true, false, false, false, false]),
        ("on-failure", [false, true, true, true, true]),
        ("on-abnormal", [false, false, true, true, true]),
        ("on-abort", [false, false, true, false, false]),
        ("on-watchdog", [false, false, false, false, true]),
    ];
    for (restart, expected) in table {
        for (cause, expected) in expected.into_iter().enumerate() {
            let mut world = started(&format!(
                "Type=notify\nExecStart=/daemon\nRestart={restart}\nRestartSec=1\n\
                 TimeoutStartSec=5\nWatchdogSec=5"
            ));
            if cause != 3 {
                world.notify("a.service", "READY=1");
            }
            match cause {
                0 => world.exit("a.service", Exit::SUCCESS),
                1 => world.exit("a.service", Exit::Status(1)),
                2 => world.exit("a.service", killed(SIGKILL)),
                // Without `READY=1` its time to start is over.
                _ => world.pass(5.0),
            }
            let restarts = world.state("a.service") == "activating (auto-restart)";
            assert_eq!(restarts, expected, "{restart}, cause {cause}");
            world.pass(1.5);
            assert_eq!(world.started.len(), 1 + usize::from(expected));
        }
    }
}

#[test]
fn a_stop_is_not_undone_by_a_restart() {
    let mut world = started("ExecStart=/daemon\nRestart=always");
    world.stop("a.service");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    world.start("a.service");
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    world.stop("a.service");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.started.len(), 2);
}

#[test]
fn restarts_stop_at_the_start_limit() {
    let units = "[Unit]\nDefaultDependencies=no\nStartLimitBurst=3\nStartLimitIntervalSec=20\n\
                 OnFailure=b.service\n[Service]\nExecStart=/false\nRestart=on-failure\n";
    let mut world = World::new(&[
        ("a.service", units),
        ("b.service", &service("ExecStart=/daemon")),
    ]);
    world.start("a.service");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "start-limit-hit");
    assert_eq!(world.started.len(), 4, "three tries and OnFailure=");
    assert_eq!(world.state("b.service"), "active (running)");
    world.start("a.service");
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    world.event(unit::manager::Event::ResetFailed(vec![
        unit::name::Name::new("a.service"),
    ]));
    assert_eq!(world.state("a.service"), "inactive (dead)");
    world.start("a.service");
    assert_eq!(world.last_result(), Some(JobResult::Done));
}

#[test]
fn a_start_that_a_condition_skips_does_not_count_against_the_limit() {
    let mut world = World::new(&[(
        "a.service",
        "[Unit]\nDefaultDependencies=no\nStartLimitBurst=3\nStartLimitIntervalSec=20\n\
         ConditionPathExists=/x\n[Service]\nExecStart=/daemon\n",
    )]);
    world.holds = false;
    for _ in 0..5 {
        world.start("a.service");
        assert_eq!(world.last_result(), Some(JobResult::Done));
        assert_eq!(world.state("a.service"), "inactive (dead)");
    }
    world.holds = true;
    for start in 1..=3 {
        world.start("a.service");
        assert_eq!(starts(&world, "a.service"), start);
        world.stop("a.service");
    }
    world.start("a.service");
    assert_eq!(world.result("a.service"), "start-limit-hit");
}

#[test]
fn a_service_restarts_whatever_its_conditions_say_by_then() {
    for mode in ["normal", "direct"] {
        let unit = format!(
            "[Unit]\nDefaultDependencies=no\nConditionPathExists=!/made-by-the-service\n\
             [Service]\nExecStart=/daemon\nRestart=on-failure\nRestartMode={mode}\n"
        );
        let mut world = World::new(&[("a.service", &unit)]);
        world.start("a.service");
        world.holds = false;
        world.exit("a.service", Exit::Status(1));
        world.pass(1.0);
        assert_eq!(world.state("a.service"), "active (running)", "{mode}");
        // Somebody who does not wait for it asks for the same.
        world.exit("a.service", Exit::Status(1));
        world.start("a.service");
        assert_eq!(world.state("a.service"), "active (running)", "{mode}");
        // One that begins anew is asked for them again.
        world.stop("a.service");
        world.start("a.service");
        assert_eq!(starts(&world, "a.service"), 3, "{mode}");
        assert_eq!(world.state("a.service"), "inactive (dead)", "{mode}");
    }
}

#[test]
fn a_stop_ends_a_restart_that_waits_for_another_unit() {
    let mut world = World::new(&[
        (
            "a.service",
            "[Unit]\nDefaultDependencies=no\nAfter=b.service\nConditionPathExists=/x\n\
             [Service]\nExecStart=/daemon\nRestart=on-failure\n",
        ),
        (
            "b.service",
            &service("Type=oneshot\nExecStart=/sleep 5\nRemainAfterExit=yes"),
        ),
    ]);
    world.start("a.service");
    world.start("b.service");
    world.exit("a.service", Exit::Status(1));
    world.pass(1.0);
    assert_eq!(starts(&world, "a.service"), 1);
    world.stop("a.service");
    world.holds = false;
    world.pass(5.0);
    world.start("a.service");
    assert_eq!(starts(&world, "a.service"), 1, "its conditions count again");
    world.holds = true;
    world.start("a.service");
    assert_eq!(world.property("a.service", "NRestarts"), "0");
}

/// `a.service`, which restarts as `settings` say until three starts are its
/// limit, with units that are told how it ends.
fn told(settings: &str) -> World {
    World::new(&[
        (
            "a.service",
            &format!(
                "[Unit]\nDefaultDependencies=no\nOnFailure=failed.service\n\
                 OnSuccess=ended.service\nStartLimitBurst=3\nStartLimitIntervalSec=60\n\
                 [Service]\n{settings}\nRestartSec=1\n"
            ),
        ),
        ("failed.service", &service("Type=oneshot\nExecStart=/true")),
        ("ended.service", &service("Type=oneshot\nExecStart=/true")),
    ])
}

/// How often a unit of one command was started.
fn starts(world: &World, unit: &str) -> usize {
    let of = |started: &&String| started.split(':').next() == Some(unit);
    world.started.iter().filter(of).count()
}

#[test]
fn the_end_of_every_run_is_told() {
    for (exit, ends) in [(Exit::Status(1), [3, 0]), (Exit::SUCCESS, [0, 3])] {
        let mut world = told("ExecStart=/daemon\nRestart=always");
        world.start("a.service");
        for run in 1..=3 {
            assert_eq!(world.state("a.service"), "active (running)");
            assert_eq!(starts(&world, "a.service"), run);
            world.exit("a.service", exit);
            let told = ["failed.service", "ended.service"].map(|unit| starts(&world, unit));
            assert_eq!(told, ends.map(|times| times * run / 3), "after run {run}");
            world.pass(1.0);
        }
        // The start beyond the limit is a failure too.
        assert_eq!(world.result("a.service"), "start-limit-hit");
        assert_eq!(starts(&world, "failed.service"), ends[0] + 1);
        assert_eq!(starts(&world, "ended.service"), ends[1]);
    }
}

/// `a.service`, which fails once, with what needs it and what its failure
/// starts, asked for together.
fn fails_once(mode: &str) -> World {
    let mut world = World::new(&[
        (
            "a.service",
            &format!(
                "[Unit]\nDefaultDependencies=no\nOnFailure=c.service\n[Service]\nType=oneshot\n\
                 RemainAfterExit=yes\nExecStart=/daemon\nRestart=on-failure\nRestartSec=1\n\
                 RestartMode={mode}\n"
            ),
        ),
        (
            "b.service",
            "[Unit]\nDefaultDependencies=no\nRequires=a.service\nAfter=a.service\n\
             [Service]\nExecStart=/daemon\n",
        ),
        ("c.service", &service("ExecStart=/daemon")),
    ]);
    world.start("b.service");
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.property("a.service", "RestartMode"), mode);
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    world
}

#[test]
fn a_direct_restart_keeps_who_waits_waiting() {
    let mut world = fails_once("direct");
    assert_eq!(world.last_result(), None);
    assert!(world.logged("a.service: Failed with result 'exit-code'."));
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "activating (start)");
    assert_eq!(world.state("b.service"), "inactive (dead)");
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "active (exited)");
    assert_eq!(world.state("b.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.property("a.service", "NRestarts"), "1");
    assert_eq!(world.state("c.service"), "inactive (dead)");
    world.assert_idle();
}

#[test]
fn a_normal_restart_fails_who_waits() {
    let mut world = fails_once("normal");
    assert_eq!(world.last_result(), Some(JobResult::Dependency));
    world.pass(1.0);
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "active (exited)");
    assert_eq!(world.state("b.service"), "inactive (dead)");
    assert_eq!(world.state("c.service"), "active (running)");
    world.assert_idle();
}

#[test]
fn direct_restarts_end_with_a_failure_at_the_start_limit() {
    let units = "[Unit]\nDefaultDependencies=no\nStartLimitBurst=3\nStartLimitIntervalSec=20\n\
                 OnFailure=c.service\n[Service]\nType=oneshot\nExecStart=/false\n\
                 Restart=on-failure\nRestartMode=direct\n";
    let mut world = World::new(&[
        ("a.service", units),
        ("c.service", &service("ExecStart=/daemon")),
    ]);
    world.start("a.service");
    assert_eq!(world.last_result(), None);
    world.pass(5.0);
    assert_eq!(world.last_result(), Some(JobResult::Failed));
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.result("a.service"), "start-limit-hit");
    assert_eq!(world.state("c.service"), "active (running)");
    world.assert_idle();
}

#[test]
fn a_direct_restart_can_be_stopped() {
    let mut world = fails_once("direct");
    world.stop("a.service");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.state("b.service"), "inactive (dead)");
    world.assert_idle();

    let mut world = started("ExecStart=/daemon\nRestart=always\nRestartMode=direct");
    world.exit("a.service", Exit::SUCCESS);
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    world.stop("a.service");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "inactive (dead)");
    world.assert_idle();
}

/// The service has not failed for good when somebody stops it between two
/// runs. Its result still says how the last one ended.
#[test]
fn a_stop_between_two_runs_leaves_the_service_inactive() {
    let mut world = started("ExecStart=/daemon\nRestart=always\nRestartSec=5");
    world.exit("a.service", Exit::Status(1));
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    world.stop("a.service");
    assert_eq!(world.state("a.service"), "inactive (dead)");
    assert_eq!(world.result("a.service"), "exit-code");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    world.pass(10.0);
    assert_eq!(world.started.len(), 1);
    world.assert_idle();
}

#[test]
fn every_run_that_ends_is_told_of() {
    for (exit, told) in [
        (Exit::Status(1), "failed.service"),
        (Exit::SUCCESS, "ended.service"),
    ] {
        let mut world = World::new(&[
            (
                "a.service",
                "[Unit]\nDefaultDependencies=no\nOnFailure=failed.service\n\
                 OnSuccess=ended.service\n[Service]\nExecStart=/daemon\nRestart=always\n",
            ),
            ("failed.service", &service("Type=oneshot\nExecStart=/true")),
            ("ended.service", &service("Type=oneshot\nExecStart=/true")),
        ]);
        world.start("a.service");
        for runs in 1..=3 {
            world.exit("a.service", exit);
            world.pass(1.0);
            assert_eq!(world.state("a.service"), "active (running)");
            // One start of each run, and one of what is told of its end.
            assert_eq!(world.started.len(), 1 + 2 * runs, "{told}");
        }
        assert!(world.logged("Scheduled restart job"));
    }
}

#[test]
fn direct_restarts_tell_only_of_the_last_end() {
    for exit in [Exit::Status(1), Exit::SUCCESS] {
        let mut world = told("ExecStart=/daemon\nRestart=always\nRestartMode=direct");
        world.start("a.service");
        for _ in 1..=3 {
            assert_eq!(starts(&world, "failed.service"), 0);
            world.exit("a.service", exit);
            world.pass(1.0);
        }
        assert_eq!(world.result("a.service"), "start-limit-hit");
        assert_eq!(starts(&world, "a.service"), 3);
        assert_eq!(starts(&world, "failed.service"), 1);
        assert_eq!(starts(&world, "ended.service"), 0);
    }
}

#[test]
fn only_restarts_of_its_own_count() {
    let mut world = started("ExecStart=/daemon\nRestart=always\nRestartSec=5");
    world.request(Request::Restart, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.property("a.service", "NRestarts"), "0");

    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    assert_eq!(world.property("a.service", "NRestarts"), "0");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "NRestarts"), "1");

    // A start only hurries it up, a restart begins anew.
    world.exit("a.service", Exit::SUCCESS);
    world.start("a.service");
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "NRestarts"), "2");
    world.exit("a.service", Exit::SUCCESS);
    world.request(Request::Restart, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.property("a.service", "NRestarts"), "0");
    world.assert_idle();
}

#[test]
fn a_restart_keeps_the_runtime_directory_if_told_to() {
    let settings = "ExecStart=/daemon\nRuntimeDirectory=a\nRuntimeDirectoryPreserve=restart";
    let mut world = started(settings);
    world.request(Request::Restart, "a.service", JobMode::Replace);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.removed, [""; 0]);
    world.stop("a.service");
    assert_eq!(world.removed, ["a"]);
}

#[test]
fn the_start_limit_forgets() {
    let mut world = started("ExecStart=/false\nRestart=on-failure\nRestartSec=4");
    world.pass(100.0);
    assert!(world.started.len() > 20, "{}", world.started.len());
    world.assert_idle();
}

#[test]
fn the_start_limit_counts_anew_in_each_interval() {
    let mut world = World::new(&[(
        "a.service",
        "[Unit]\nDefaultDependencies=no\nStartLimitBurst=3\nStartLimitIntervalSec=10\n\
         [Service]\nExecStart=/daemon\n",
    )]);
    let mut starts_after = |seconds: f64| {
        world.pass(seconds);
        world.request(Request::Restart, "a.service", JobMode::Replace);
        world.result("a.service")
    };
    // The interval runs from the first start to second 10.
    for seconds in [0.0, 8.0, 1.0, 1.1, 1.0, 1.0] {
        assert_eq!(starts_after(seconds), "success");
    }
    assert_eq!(starts_after(1.0), "start-limit-hit");
    // One that was refused begins none.
    assert_eq!(starts_after(6.0), "start-limit-hit");
    assert_eq!(starts_after(1.1), "success");
}

#[test]
fn a_service_is_told_how_many_descriptors_it_may_store() {
    let told = |settings: &str| {
        let world = started(&format!("ExecStart=/daemon\n{settings}"));
        let environment = &world.running("a.service")[0].environment;
        let value = environment.iter().find(|(key, _)| key == "FDSTORE");
        value.map(|(_, value)| value.clone())
    };
    assert_eq!(told("FileDescriptorStoreMax=7").as_deref(), Some("7"));
    assert_eq!(told("FileDescriptorStoreMax=0"), None);
    assert_eq!(told(""), None);
}

#[test]
fn stored_descriptors_last_through_restarts() {
    let mut world = started("ExecStart=/daemon\nRestart=on-failure\nFileDescriptorStoreMax=1");
    world.request(Request::Restart, "a.service", JobMode::Replace);
    world.exit("a.service", killed(SIGKILL));
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "active (running)");
    assert_eq!(world.forgotten, [""; 0]);
    world.stop("a.service");
    assert_eq!(world.forgotten, ["a.service"]);
}

#[test]
fn stored_descriptors_may_go_with_each_run() {
    for (preserve, forgotten) in [("no", [1, 2, 3]), ("restart", [0, 0, 1]), ("yes", [0; 3])] {
        let mut world = started(&format!(
            "ExecStart=/daemon\nRestart=on-failure\nFileDescriptorStoreMax=1\n\
             FileDescriptorStorePreserve={preserve}"
        ));
        world.request(Request::Restart, "a.service", JobMode::Replace);
        assert_eq!(world.forgotten.len(), forgotten[0], "{preserve}");
        world.exit("a.service", killed(SIGKILL));
        world.pass(1.0);
        assert_eq!(world.forgotten.len(), forgotten[1], "{preserve}");
        world.stop("a.service");
        assert_eq!(world.forgotten.len(), forgotten[2], "{preserve}");
    }
}

#[test]
fn restart_prevent_and_force_statuses() {
    let settings = "ExecStart=/daemon\nRestart=on-failure\nRestartPreventExitStatus=7 SIGUSR1\n\
                    RestartForceExitStatus=0";
    for (exit, restarts) in [
        (Exit::Status(7), false),
        (killed(10), false),
        (Exit::Status(0), true),
        (Exit::Status(8), true),
    ] {
        let mut world = started(settings);
        world.exit("a.service", exit);
        let state = world.state("a.service");
        assert_eq!(state == "activating (auto-restart)", restarts, "{exit}");
    }
}

#[test]
fn a_oneshot_service_that_succeeds_is_not_forced_to_restart() {
    for (command, state) in [
        ("/true", "inactive (dead)"),
        ("/exit 3", "activating (auto-restart)"),
    ] {
        let world = started(&format!(
            "Type=oneshot\nExecStart={command}\nRestartForceExitStatus=0 3"
        ));
        assert_eq!(world.state("a.service"), state, "{command}");
    }
}

#[test]
fn a_service_with_processes_that_may_not_be_killed_does_not_restart() {
    let mut world = started(
        "ExecStart=/stubborn\nExecStop=/true\nSendSIGKILL=no\nTimeoutStopSec=1\nRestart=always\n\
         RuntimeMaxSec=1",
    );
    world.pass(10.0);
    assert_eq!(world.state("a.service"), "failed (failed)");
    assert_eq!(world.running("a.service").len(), 1);
}

#[test]
fn success_exit_status_adds_to_the_clean_ones() {
    let settings = "ExecStart=/daemon\nSuccessExitStatus=42 TEMPFAIL SIGKILL";
    for (exit, result) in [
        (Exit::Status(42), "success"),
        (Exit::Status(75), "success"),
        (killed(SIGKILL), "success"),
        (killed(SIGTERM), "success"),
        (killed(SIGABRT), "signal"),
        (Exit::Status(43), "exit-code"),
        (
            Exit::Signal {
                signal: SIGABRT,
                core: true,
            },
            "core-dump",
        ),
    ] {
        let mut world = started(settings);
        world.exit("a.service", exit);
        assert_eq!(world.result("a.service"), result, "{exit}");
    }
}

#[test]
fn a_core_dump_is_never_a_clean_end() {
    for core in [false, true] {
        let mut world = started("ExecStart=/daemon\nSuccessExitStatus=SIGABRT");
        let signal = SIGABRT;
        world.exit("a.service", Exit::Signal { signal, core });
        let result = if core { "core-dump" } else { "success" };
        assert_eq!(world.result("a.service"), result);
    }
}

#[test]
fn a_restart_takes_dependents_along() {
    let mut world = World::new(&[
        ("a.service", &service("ExecStart=/daemon a")),
        (
            "b.service",
            "[Unit]\nDefaultDependencies=no\nRequires=a.service\nAfter=a.service\n\
             [Service]\nExecStart=/daemon b\n",
        ),
    ]);
    world.start("b.service");
    world.started.clear();
    world.request(Request::Restart, "a.service", JobMode::Replace);
    assert_eq!(
        world.started,
        ["a.service: /daemon a", "b.service: /daemon b"]
    );
}

// The watchdog.

#[test]
fn a_watchdog_has_to_be_fed() {
    let mut world = started("Type=notify\nExecStart=/stubborn\nWatchdogSec=10\nTimeoutStopSec=1");
    world.notify("a.service", "READY=1");
    for _ in 0..5 {
        world.pass(9.0);
        world.notify("a.service", "WATCHDOG=1");
    }
    assert_eq!(world.state("a.service"), "active (running)");
    world.pass(10.0);
    assert_eq!(world.result("a.service"), "watchdog");
    assert_eq!(world.signals[0], ("a.service".to_string(), SIGABRT));
}

#[test]
fn a_watchdog_waits_until_the_service_is_up() {
    let settings = "ExecStart=/fork\nWatchdogSec=2\nTimeoutStartSec=60";
    let is_watched = |world: &mut World, settings: &str| {
        assert_eq!(world.state("a.service"), "active (running)", "{settings}");
        world.pass(1.9);
        assert_eq!(world.state("a.service"), "active (running)", "{settings}");
        world.pass(0.1);
        assert_eq!(world.result("a.service"), "watchdog", "{settings}");
    };
    for kind in ["notify", "notify-reload"] {
        let settings = format!("Type={kind}\n{settings}").replace("/fork", "/daemon");
        let mut world = started(&settings);
        world.pass(30.0);
        assert_eq!(world.state("a.service"), "activating (start)", "{settings}");
        world.notify("a.service", "READY=1");
        is_watched(&mut world, &settings);
    }
    // The process that forks one ends at once, and a file says later which.
    let settings = format!("Type=forking\nPIDFile=/run/a.pid\n{settings}");
    let mut world = started(&settings);
    world.pass(30.0);
    assert!(world.state("a.service").starts_with("activating"));
    write_pid_file(&mut world, 101);
    while world.state("a.service").starts_with("activating") {
        world.pass(0.05);
    }
    is_watched(&mut world, &settings);
}

#[test]
fn a_watchdog_does_not_count_a_time_in_which_nobody_ran() {
    let mut world = started("Type=notify\nExecStart=/daemon\nWatchdogSec=2");
    world.notify("a.service", "READY=1");
    // The last one ends just before the time would be over.
    for seconds in [30.0, 1.95] {
        world.stand_still(seconds);
        assert_eq!(world.state("a.service"), "active (running)");
        world.pass(1.9);
        assert_eq!(world.state("a.service"), "active (running)");
        world.notify("a.service", "WATCHDOG=1");
    }
    world.pass(1.9);
    assert_eq!(world.state("a.service"), "active (running)");
    world.pass(0.1);
    assert_eq!(world.result("a.service"), "watchdog");
}

#[test]
fn a_service_changes_or_trips_its_watchdog() {
    let mut world = started("Type=notify\nExecStart=/daemon\nWatchdogSec=10");
    world.notify("a.service", "READY=1\nWATCHDOG_USEC=2000000");
    world.pass(2.0);
    assert_eq!(world.result("a.service"), "watchdog");
    let mut world = started("Type=notify\nExecStart=/daemon");
    world.notify("a.service", "READY=1");
    world.notify("a.service", "WATCHDOG=trigger");
    assert_eq!(world.result("a.service"), "watchdog");
}

#[test]
fn a_service_that_asks_for_more_time_gets_it_from_its_watchdog_too() {
    // Asked for in the first half of its time, and in the second.
    for before in [0.5, 1.5] {
        let mut world = started("ExecStart=/daemon\nWatchdogSec=2");
        world.pass(before);
        world.notify("a.service", "EXTEND_TIMEOUT_USEC=5000000");
        world.pass(4.9);
        assert_eq!(world.state("a.service"), "active (running)");
        world.pass(0.1);
        assert_eq!(world.result("a.service"), "watchdog");
    }
    // It does not lose any that it has.
    let mut world = started("ExecStart=/daemon\nWatchdogSec=9");
    world.notify("a.service", "EXTEND_TIMEOUT_USEC=1000000");
    world.pass(8.9);
    assert_eq!(world.state("a.service"), "active (running)");
}

#[test]
fn a_stop_does_not_wait_for_a_service_that_aborts() {
    let mut world = started("ExecStart=/stubborn\nWatchdogSec=1\nWatchdogSignal=SIGHUP");
    world.pass(1.0);
    assert_eq!(world.state("a.service"), "deactivating (stop-watchdog)");
    world.stop("a.service");
    assert_eq!(world.state("a.service"), "deactivating (stop-sigterm)");
    assert_eq!(world.signals.last().unwrap().1, SIGTERM);
    world.exit("a.service", killed(SIGTERM));
    assert_eq!(world.result("a.service"), "watchdog");
    world.assert_idle();
}

#[test]
fn a_watchdog_does_not_put_off_the_end_of_a_service() {
    for message in ["WATCHDOG=trigger", "WATCHDOG=1", "WATCHDOG_USEC=1000000"] {
        let mut world = started(
            "NotifyAccess=all\nExecStart=/stubborn\nWatchdogSec=1\nWatchdogSignal=SIGTERM\n\
             TimeoutStopSec=5",
        );
        let pid = world.main_pid("a.service");
        world.stop("a.service");
        for _ in 0..10 {
            if !world.running("a.service").is_empty() {
                world.notify_from("a.service", pid, message);
            }
            world.pass(1.0);
        }
        assert!(world.running("a.service").is_empty(), "{message}");
        let state = world.state("a.service");
        world.notify_from("a.service", pid, message);
        world.pass(2.0);
        assert_eq!(world.state("a.service"), state, "{message}");
    }
}

#[test]
fn a_reload_or_try_restart_leaves_a_unit_that_is_down() {
    for (settings, reloads) in [
        ("ExecStart=/daemon", false),
        ("ExecStart=/daemon\nExecReload=/true", true),
    ] {
        let mut world = started(settings);
        let before = world.main_pid("a.service");
        world.request(Request::ReloadOrTryRestart, "a.service", JobMode::Replace);
        assert_eq!(world.state("a.service"), "active (running)");
        assert_eq!(world.main_pid("a.service") == before, reloads);
        world.stop("a.service");
        world.request(Request::ReloadOrTryRestart, "a.service", JobMode::Replace);
        assert_eq!(world.last_result(), Some(JobResult::Done));
        assert_eq!(world.state("a.service"), "inactive (dead)");
        world.assert_idle();
    }
}

#[test]
fn a_reload_or_try_restart_leaves_a_unit_that_waits_to_start_again() {
    let mut world = started("ExecStart=/daemon\nExecReload=/true\nRestart=always\nRestartSec=5");
    world.exit("a.service", Exit::SUCCESS);
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    world.request(Request::ReloadOrTryRestart, "a.service", JobMode::Replace);
    assert_eq!(world.last_result(), Some(JobResult::Done));
    assert_eq!(world.state("a.service"), "activating (auto-restart)");
    world.pass(5.0);
    assert_eq!(world.state("a.service"), "active (running)");
}
