//! The policies and priorities of threads and of their I/O: what each call
//! answers, who may ask for what, what children get, and what `/proc` shows.

use std::fs;
use std::time::Duration;

use cases::identity::{
    become_user, become_user_with, cap, expect, isolated, must, CAP_CHOWN, CAP_KILL, CAP_SYS_NICE,
};
use cases::namespaces::turns as take_turns;
use cases::raw::{call, Sys, E2BIG, EFAULT, EINVAL, EPERM, ESRCH};
use cases::sched::{policy, priority, set, BATCH, FIFO, IDLE, OTHER, RESET_ON_FORK, RR};
use cases::supervise::{end_with_parent, pause, put_down};
use cases::{fail, sys};

const RLIMIT_NICE: u64 = 13;
const RLIMIT_RTPRIO: u64 = 14;
const PR_SET_TIMERSLACK: u64 = 29;
const PR_GET_TIMERSLACK: u64 = 30;
const NOBODY_THERE: i32 = 1 << 22;

const FLAG_RESET: u64 = 0x01;
const FLAG_KEEP_POLICY: u64 = 0x08;
const FLAG_KEEP_PARAMS: u64 = 0x10;

/// `struct sched_attr`, and what a later one may have after it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Attr {
    size: u32,
    policy: u32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
    util_min: u32,
    util_max: u32,
    later: u64,
}

const KNOWN: u32 = 56;

fn set_attr(attr: &mut Attr) -> Result<u64, i32> {
    call(Sys::sched_setattr, [0, attr as *mut Attr as u64, 0])
}

fn get_attr(size: u32) -> Result<Attr, i32> {
    let mut attr = Attr {
        later: u64::MAX,
        ..Attr::default()
    };
    let at = &mut attr as *mut Attr as u64;
    call(Sys::sched_getattr, [0, at, size.into(), 0])?;
    Ok(attr)
}

fn limit(resource: u64, limit: u64) {
    let limits = [limit; 2];
    let at = limits.as_ptr() as u64;
    must(call(Sys::prlimit64, [0, resource, at, 0]), "prlimit64");
}

fn set_nice(nice: i32) -> Result<u64, i32> {
    call(Sys::setpriority, [0, 0, nice as u64])
}

/// The priority, the nice value, the real-time priority and the policy that
/// `/proc` shows of this process.
fn shown() -> [i64; 4] {
    let stat = fs::read_to_string("/proc/self/stat")
        .unwrap_or_else(|err| fail(format!("reading the stat: {err}")));
    let fields: Vec<&str> = stat.rsplit(") ").next().unwrap_or("").split(' ').collect();
    [18, 19, 40, 41].map(|number: usize| {
        let field = fields.get(number - 3).and_then(|field| field.parse().ok());
        field.unwrap_or_else(|| fail(format!("field {number} of {stat:?}")))
    })
}

fn priorities() {
    let range = |policy: u32| {
        let ask = |sys| call(sys, [policy.into()]);
        ask(Sys::sched_get_priority_min).and_then(|min| {
            let max = ask(Sys::sched_get_priority_max)?;
            Ok((min, max))
        })
    };
    for policy in [FIFO, RR] {
        expect(
            range(policy),
            Ok((1, 99)),
            "the priorities of a real-time one",
        );
    }
    for policy in [OTHER, BATCH, IDLE, 6] {
        expect(range(policy), Ok((0, 0)), "the priorities of another");
    }
    for policy in [4, 100] {
        expect(range(policy), Err(EINVAL), "those of no policy");
    }
}

fn policies() {
    expect(policy(0), Ok(OTHER), "the policy to start with");
    expect(priority(0), Ok(0), "its priority");
    for (which, level) in [(FIFO, 1), (RR, 99), (BATCH, 0), (IDLE, 0), (OTHER, 0)] {
        must(set(0, which, level), "sched_setscheduler");
        expect(policy(0), Ok(which), "the policy that was set");
        expect(priority(0), Ok(level), "the priority that was set");
    }
    let wrong = [
        (FIFO, 0),
        (RR, 100),
        (FIFO, -1),
        (OTHER, 1),
        (IDLE, 1),
        (4, 0),
    ];
    for (which, level) in wrong {
        expect(
            set(0, which, level),
            Err(EINVAL),
            "what does not go together",
        );
    }
    expect(set(-1, OTHER, 0), Err(EINVAL), "a negative thread");
    expect(set(NOBODY_THERE, OTHER, 0), Err(ESRCH), "no such thread");
    expect(policy(-1), Err(EINVAL), "a negative thread's policy");
    expect(policy(NOBODY_THERE), Err(ESRCH), "no such thread's policy");
    expect(
        priority(NOBODY_THERE),
        Err(ESRCH),
        "no such thread's priority",
    );
    let scheduler = |policy: u64, at| call(Sys::sched_setscheduler, [0, policy, at]);
    expect(scheduler(0, 0), Err(EINVAL), "no priority");
    expect(scheduler(0, 8), Err(EFAULT), "a priority that is not there");
    expect(scheduler(u64::MAX, 8), Err(EINVAL), "a negative policy");

    let set_priority = |level: i32| {
        let at = &level as *const i32 as u64;
        call(Sys::sched_setparam, [0, at])
    };
    expect(set_priority(5), Err(EINVAL), "a priority for SCHED_OTHER");
    must(set(0, FIFO, 5), "sched_setscheduler");
    must(set_priority(7), "sched_setparam");
    expect(priority(0), Ok(7), "the priority alone");
    expect(policy(0), Ok(FIFO), "which leaves the policy");
    expect(shown(), [-8, 0, 7, 1], "what /proc shows of it");
    must(set_nice(3), "setpriority");
    expect(shown(), [-8, 3, 7, 1], "the nice value it has meanwhile");
    must(set(0, BATCH, 0), "sched_setscheduler");
    expect(shown(), [23, 3, 0, 3], "what /proc shows of SCHED_BATCH");
}

/// How long each policy's turns are.
fn turns() {
    let turn = || {
        let mut interval = [-1i64; 2];
        let at = interval.as_mut_ptr() as u64;
        call(Sys::sched_rr_get_interval, [0, at]).map(|_| interval)
    };
    let other = must(turn(), "sched_rr_get_interval");
    if other[0] != 0 || !(0..1_000_000_000).contains(&other[1]) {
        fail(format!("a turn of SCHED_OTHER is {other:?}"));
    }
    must(set(0, FIFO, 1), "sched_setscheduler");
    expect(turn(), Ok([0, 0]), "SCHED_FIFO, which takes no turns");
    must(set(0, RR, 1), "sched_setscheduler");
    expect(turn(), Ok([0, 100_000_000]), "a turn of SCHED_RR");
    const SETTING: &str = "/proc/sys/kernel/sched_rr_timeslice_ms";
    // Zero and less stand for the usual time.
    for (value, shown) in [("40", 40), ("0", 100), ("1200", 1200), ("-1", 100)] {
        let set = std::fs::write(SETTING, value).map_err(|err| err.raw_os_error());
        expect(set, Ok(()), SETTING);
        let now = std::fs::read_to_string(SETTING).ok();
        expect(now, Some(format!("{shown}\n")), "a set turn");
        let turn_is = [shown / 1000, shown % 1000 * 1_000_000];
        expect(turn(), Ok(turn_is), "a set turn of SCHED_RR");
    }
    let nobody = call(Sys::sched_rr_get_interval, [NOBODY_THERE as u64, 8]);
    expect(nobody, Err(ESRCH), "the turn of no thread");
}

fn attributes() {
    let start = must(get_attr(KNOWN), "sched_getattr");
    let got = (start.size, start.policy, start.nice, start.later);
    expect(
        got,
        (KNOWN, OTHER, 0, u64::MAX),
        "the attributes to start with",
    );
    expect(get_attr(47), Err(EINVAL), "less than the first version");
    expect(
        get_attr(48).map(|attr| attr.size),
        Ok(48),
        "the first version",
    );
    expect(
        get_attr(64).map(|attr| (attr.size, attr.later)),
        Ok((KNOWN, 0)),
        "a later version",
    );

    let attr = |policy, flags, nice, priority| Attr {
        size: KNOWN,
        policy,
        flags,
        nice,
        priority,
        ..Attr::default()
    };
    must(set_attr(&mut attr(BATCH, 0, 4, 0)), "sched_setattr");
    expect(
        (policy(0), shown()[1]),
        (Ok(BATCH), 4),
        "a nice value with it",
    );
    must(set_attr(&mut attr(RR, FLAG_RESET, 9, 20)), "sched_setattr");
    expect(
        policy(0),
        Ok(RR | RESET_ON_FORK),
        "the flag next to the policy",
    );
    let got = must(get_attr(KNOWN), "sched_getattr");
    let got = (got.policy, got.flags, got.priority, got.nice);
    expect(got, (RR, FLAG_RESET, 20, 0), "the attributes that were set");
    expect(shown()[1], 4, "the nice value SCHED_RR leaves");
    let keep = FLAG_RESET | FLAG_KEEP_POLICY;
    must(set_attr(&mut attr(FIFO, keep, 0, 21)), "sched_setattr");
    let kept = (policy(0), priority(0));
    expect(
        kept,
        (Ok(RR | RESET_ON_FORK), Ok(21)),
        "the policy that stays",
    );
    let keep = keep | FLAG_KEEP_PARAMS;
    must(set_attr(&mut attr(FIFO, keep, 0, 0)), "sched_setattr");
    expect(priority(0), Ok(21), "the priority that stays");

    expect(
        set_attr(&mut attr(FIFO, 0, 0, 0)),
        Err(EINVAL),
        "no priority",
    );
    expect(
        set_attr(&mut attr(OTHER, 1 << 40, 0, 0)),
        Err(EINVAL),
        "a flag there is not",
    );
    let mut first = Attr {
        size: 0,
        ..attr(OTHER, 0, 0, 0)
    };
    must(set_attr(&mut first), "sched_setattr of the first version");
    for (size, later) in [(47, 0), (1 << 16, 0), (64, 1)] {
        let mut wrong = Attr {
            size,
            later,
            ..attr(OTHER, 0, 0, 0)
        };
        expect(
            set_attr(&mut wrong),
            Err(E2BIG),
            "a size or fields unheard of",
        );
        expect(wrong.size, KNOWN, "the size that works");
    }
    let mut later = Attr {
        size: 64,
        ..attr(OTHER, 0, 0, 0)
    };
    must(
        set_attr(&mut later),
        "a later version that asks for nothing new",
    );
}

fn inheritance() {
    must(set(0, FIFO, 3), "sched_setscheduler");
    isolated(|| expect((policy(0), priority(0)), (Ok(FIFO), Ok(3)), "a child's"));
    must(set(0, RR | RESET_ON_FORK, 3), "sched_setscheduler");
    isolated(|| {
        expect(
            (policy(0), priority(0)),
            (Ok(OTHER), Ok(0)),
            "a reset child's",
        )
    });
    must(set_nice(-4), "setpriority");
    must(set(0, IDLE | RESET_ON_FORK, 0), "sched_setscheduler");
    isolated(|| {
        expect(policy(0), Ok(IDLE), "a policy that is no privilege");
        expect(shown()[1], 0, "the nice value of a reset child");
    });
}

/// What a thread allows its timers to be late, which children begin with.
fn timer_slack() {
    let get = || call(Sys::prctl, [PR_GET_TIMERSLACK]);
    let set_slack = |slack| must(call(Sys::prctl, [PR_SET_TIMERSLACK, slack]), "the slack");
    expect(get(), Ok(50_000), "the slack to start with");
    set_slack(70_000);
    expect(get(), Ok(70_000), "the slack that was set");
    isolated(|| {
        expect(get(), Ok(70_000), "a child's");
        set_slack(1);
        set_slack(0);
        expect(get(), Ok(70_000), "the one it began with");
    });
    set_slack(0);
    expect(get(), Ok(50_000), "the first again");
    set_slack(70_000);
    must(set(0, FIFO, 1), "sched_setscheduler");
    expect(get(), Ok(0), "that of a real-time thread");
    set_slack(70_000);
    expect(get(), Ok(0), "what it cannot set");
    must(set(0, OTHER, 0), "sched_setscheduler");
    expect(get(), Ok(50_000), "that of an ordinary one again");
}

fn rights() {
    isolated(|| {
        become_user(1234, 1234, &[]);
        expect(set(0, FIFO, 1), Err(EPERM), "a real-time user");
        expect(set(1, OTHER, 0), Err(EPERM), "another user's thread");
        must(set(0, BATCH, 0), "SCHED_BATCH");
        must(set(0, IDLE, 0), "SCHED_IDLE");
        expect(set(0, OTHER, 0), Err(EPERM), "back from SCHED_IDLE");
    });
    isolated(|| {
        limit(RLIMIT_RTPRIO, 5);
        limit(RLIMIT_NICE, 20);
        become_user(1234, 1234, &[]);
        must(set(0, FIFO, 5), "a priority within the limit");
        expect(set(0, FIFO, 6), Err(EPERM), "one above it");
        must(set(0, IDLE, 0), "SCHED_IDLE");
        must(set(0, OTHER | RESET_ON_FORK, 0), "back with a limit");
        expect(set(0, OTHER, 0), Err(EPERM), "taking the reset back");
    });
    isolated(|| {
        must(set(0, FIFO, 50), "sched_setscheduler");
        become_user(1234, 1234, &[]);
        expect(set(0, FIFO, 51), Err(EPERM), "more without a limit");
        expect(set(0, RR, 50), Err(EPERM), "another real-time policy");
        must(set(0, FIFO, 50), "the same");
        must(set(0, FIFO, 40), "less");
        must(set(0, OTHER, 0), "none");
    });
    isolated(|| {
        become_user_with(1234, 1234, &[], 1 << CAP_SYS_NICE);
        must(set(0, FIFO, 99), "with CAP_SYS_NICE");
        must(set(1, OTHER, 0), "another user's thread with it");
    });
}

/// Nobody holds up a thread of theirs that has capabilities they lack.
fn stronger_threads() {
    let child = |kept: u64| {
        let (mine, theirs) = take_turns();
        let pid = sys::spawn(|| {
            end_with_parent();
            become_user_with(1234, 1234, &[], kept);
            theirs.give();
            pause()
        });
        mine.take();
        pid
    };
    let (chown, kill) = (cap(CAP_CHOWN), cap(CAP_KILL));
    let (weak, strong) = (child(0), child(chown | kill));
    let each = |pid: i32| {
        let mask = [1u64];
        let who = pid as u64;
        [
            call(Sys::sched_setaffinity, [who, 8, mask.as_ptr() as u64]),
            set(pid, BATCH, 0),
            call(Sys::setpriority, [0, who, 5]),
            call(Sys::ioprio_set, [WHO_PROCESS, who, io(3, 0)]),
        ]
    };
    for (kept, pid, allowed) in [
        (0, weak, true),
        (0, strong, false),
        (chown, strong, false),
        (chown | kill, strong, true),
        (cap(CAP_SYS_NICE), strong, true),
    ] {
        isolated(|| {
            become_user_with(1234, 1234, &[], kept);
            let wanted = if allowed { Ok(0) } else { Err(EPERM) };
            let what = format!("a thread that has more than {kept:#x}");
            expect(each(pid), [wanted; 4], &what);
        });
    }
    put_down(weak);
    put_down(strong);
}

const WHO_PROCESS: u64 = 1;
const WHO_GROUP: u64 = 2;
const WHO_USER: u64 = 3;

/// An I/O priority by its class and level.
const fn io(class: u64, level: u64) -> u64 {
    class << 13 | level
}

fn io_priorities() {
    let set_io =
        |which: u64, who: i32, priority| call(Sys::ioprio_set, [which, who as u64, priority]);
    let get_io = |which: u64, who: i32| call(Sys::ioprio_get, [which, who as u64]);
    must(call(Sys::setpgid, [0, 0]), "setpgid");
    expect(get_io(WHO_PROCESS, 0), Ok(io(0, 0)), "that nobody set");
    expect(get_io(WHO_GROUP, 0), Ok(io(2, 4)), "what it amounts to");
    must(set_nice(19), "setpriority");
    expect(get_io(WHO_GROUP, 0), Ok(io(2, 7)), "that of a nice thread");
    must(set_io(WHO_PROCESS, 0, io(2, 6)), "ioprio_set");
    expect(get_io(WHO_PROCESS, 0), Ok(io(2, 6)), "what was set");
    isolated(|| expect(get_io(WHO_PROCESS, 0), Ok(io(2, 6)), "a child's"));
    isolated(|| {
        must(set_io(WHO_PROCESS, 0, io(2, 1)), "ioprio_set");
        expect(get_io(WHO_GROUP, 0), Ok(io(2, 1)), "the first of the group");
    });
    expect(
        set_io(WHO_PROCESS, 0, io(0, 1)),
        Err(EINVAL),
        "a level of none",
    );
    expect(
        set_io(WHO_PROCESS, 0, io(4, 0)),
        Err(EINVAL),
        "no such class",
    );
    expect(
        set_io(4, 0, io(2, 0)),
        Err(EINVAL),
        "no such kind of target",
    );
    expect(get_io(0, 0), Err(EINVAL), "no such kind of target");
    expect(
        get_io(WHO_PROCESS, NOBODY_THERE),
        Err(ESRCH),
        "no such thread",
    );
    must(set_io(WHO_PROCESS, 0, io(1, 0)), "a real-time class");
    become_user(1234, 1234, &[]);
    expect(get_io(WHO_USER, 1234), Ok(io(1, 0)), "the user's");
    expect(
        set_io(WHO_PROCESS, 0, io(1, 1)),
        Err(EPERM),
        "a user's real time",
    );
    expect(
        set_io(WHO_PROCESS, 1, io(2, 1)),
        Err(EPERM),
        "another's thread",
    );
    must(set_io(WHO_PROCESS, 0, io(3, 0)), "the idle class");
}

/// A thread of `SCHED_IDLE` goes on under each nice value that it changes to
/// while it runs, which it still has once it is an ordinary one.
fn nice_while_idle() {
    must(set(0, IDLE, 0), "sched_setscheduler");
    for nice in [19, -20, 5, 0] {
        // Between the sleeps it comes to the CPU as nice as it was.
        std::thread::sleep(Duration::from_millis(1));
        must(set_nice(nice), "setpriority");
        std::thread::sleep(Duration::from_millis(1));
        expect(shown()[1], nice.into(), "the nice value");
    }
    must(set_nice(7), "setpriority");
    must(set(0, OTHER, 0), "sched_setscheduler");
    expect(shown(), [27, 7, 0, 0], "an ordinary one again");
}

fn main() {
    priorities();
    let parts = [
        policies,
        turns,
        attributes,
        nice_while_idle,
        inheritance,
        timer_slack,
        rights,
        stronger_threads,
        io_priorities,
    ];
    for part in parts {
        isolated(part);
    }
}
