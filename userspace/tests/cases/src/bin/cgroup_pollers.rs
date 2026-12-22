//! The kernel's threads that poll the rings of a process are in its control
//! group: they move with it, and leave no trace in a group that is removed
//! once it is empty.

use std::time::Duration;

use cases::groups::{spawn_in, used, Group};
use cases::identity::{expect, must};
use cases::supervise::{end_with_parent, until};
use cases::sys::{self, Pid};
use cases::uring::{enter, setup, sq, Params, Ring, Sqe};

const ROUNDS: usize = 20;

fn main() {
    moves();
    for _ in 0..ROUNDS {
        let group = Group::new("ends", "+cpu");
        let child = polling(&group);
        end(&group, child);
        group.remove();
    }
}

/// A process in `group` with a ring whose poller is at work.
fn polling(group: &Group) -> Pid {
    let child = spawn_in(group, || {
        end_with_parent();
        let params = Params {
            sq_thread_idle: 60_000,
            ..Params::flags(setup::SQPOLL)
        };
        let ring = must(Ring::create(8, params), "a ring with a poller");
        // On Linux it sleeps until the first entry, and then looks for more.
        ring.push(Sqe::nop(0));
        if ring.flags() & sq::NEED_WAKEUP != 0 {
            must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    until("the poller polls", || {
        used([group], Duration::from_millis(5))[0] > Duration::from_millis(1)
    });
    child
}

fn end(group: &Group, child: Pid) {
    group.set("cgroup.kill", 1);
    expect(sys::term_signal(sys::wait(child)), Some(9), "cgroup.kill");
}

/// The group a process was in can go while its poller goes on elsewhere.
fn moves() {
    let (from, to) = (Group::new("from", "+cpu"), Group::new("to", "+cpu"));
    let child = polling(&from);
    to.set("cgroup.procs", child);
    from.remove();
    let [used] = used([&to], Duration::from_millis(100));
    expect(
        used > Duration::from_millis(20),
        true,
        &format!("the poller used {used:?} where its process went"),
    );
    end(&to, child);
    to.remove();
}
