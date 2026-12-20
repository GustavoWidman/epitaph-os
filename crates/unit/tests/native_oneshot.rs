mod common;

use common::world::World;
use unit::config::JobMode;
use unit::manager::{Action, Event, Request};
use unit::name::Name;

#[test]
fn native_completion_finishes_the_job_and_preserves_restart() {
    let name = "setup.service";
    for success in [true, false] {
        let mut world = World::new(&[(
            name,
            "[Unit]\nDefaultDependencies=no\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/true",
        )]);
        let actions = world.manager.handle(
            world.clock,
            Event::Request {
                client: None,
                request: Request::Start,
                units: vec![Name::new(name)],
                mode: JobMode::Replace,
            },
        );
        let unit = world.id(name);
        assert!(actions
            .iter()
            .any(|a| matches!(a, Action::Spawn(s) if s.unit == unit)));
        assert_eq!(world.state(name), "activating (start)");
        world.event(Event::OneshotFinished { unit, success });
        world.assert_idle();
        assert_eq!(world.property(name, "ExecMainPID"), "0");
        if success {
            assert_eq!(world.state(name), "active (exited)");
            assert_eq!(world.result(name), "success");
        } else {
            assert_eq!(world.state(name), "failed (failed)");
            assert_eq!(world.result(name), "exit-code");
        }
        world.request(Request::Restart, name, JobMode::Replace);
        assert_eq!(world.started, ["setup.service: /true"]);
        assert_eq!(world.state(name), "active (exited)");
    }
}
