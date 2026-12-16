//! The weights of the `cpu` controller, which share the CPUs among groups
//! however many tasks each has, and `cpu.stat`, where what a group used
//! stays counted.

use std::thread;
use std::time::Duration;

use cases::cputime::compute;
use cases::groups::{hog, ratios, spawn_in, usage, Group};
use cases::identity::expect;
use cases::raw::{EINVAL, ENOENT};
use cases::sys;

const ERANGE: i32 = 34;

fn main() {
    values();
    counted();
    weights_on_one_cpu();
    weights_on_all_cpus();
    moved();
}

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

fn values() {
    let group = Group::new("values", "+cpu");
    for (file, text, want) in [
        ("cpu.weight", "", Ok("100\n")),
        ("cpu.weight", "1", Ok("1\n")),
        ("cpu.weight", "9999", Ok("9999\n")),
        ("cpu.weight", "0x20", Ok("32\n")),
        ("cpu.weight.nice", "", Ok("5\n")),
        ("cpu.weight", "0", Err(ERANGE)),
        ("cpu.weight", "10001", Err(ERANGE)),
        ("cpu.weight", "-1", Err(EINVAL)),
        ("cpu.weight.nice", "-7", Ok("-7\n")),
        ("cpu.weight", "", Ok("479\n")),
        ("cpu.weight.nice", "20", Err(ERANGE)),
        ("cpu.max", "", Ok("max 100000\n")),
        ("cpu.max", "50000", Ok("50000 100000\n")),
        ("cpu.max", "1000 1000", Ok("1000 1000\n")),
        ("cpu.max", "max", Ok("max 1000\n")),
        ("cpu.max", "999 100000", Err(EINVAL)),
        ("cpu.max", "1000 1000001", Err(EINVAL)),
        ("cpu.max", "5 x", Err(EINVAL)),
        ("cpu.max", "5000  20000 1", Ok("5000 20000\n")),
        ("cpu.stat", "1", Err(EINVAL)),
    ] {
        let what = format!("{file} after writing {text:?}");
        if !text.is_empty() {
            expect(group.write(file, text), want.map(|_| ()), &what);
        }
        if let Ok(shown) = want {
            expect(group.read(file).as_str(), shown, &what);
        }
    }
    // The controller forgets all that when it is taken away.
    let root = Group::root();
    root.set("cgroup.subtree_control", "-cpu");
    expect(group.try_read("cpu.max"), Err(ENOENT), "cpu.max without");
    let text = group.read("cpu.stat");
    expect(text.contains("nr_periods"), false, "cpu.stat without");
    root.set("cgroup.subtree_control", "+cpu");
    expect(group.read("cpu.max").as_str(), "max 100000\n", "cpu.max");
    expect(group.read("cpu.weight").as_str(), "100\n", "cpu.weight");
}

/// What `group`, whose processes have been waited for, has used: the last of
/// them may still be on its way off a CPU.
fn settled(group: &Group) -> Duration {
    loop {
        let used = usage(group);
        thread::sleep(ms(5));
        if usage(group) == used {
            return used;
        }
    }
}

/// `cpu.stat` has what processes used that are gone, in the groups above
/// too, and groups that are.
fn counted() {
    let top = Group::new("counted", "+cpu");
    let low = top.below("low");
    let system = usage(&Group::root());
    sys::wait(spawn_in(&low, || {
        compute(ms(60));
        sys::wait(sys::spawn(|| {
            compute(ms(60));
            0
        }))
    }));
    let used = settled(&low);
    expect((ms(119)..ms(600)).contains(&used), true, "usage_usec");
    let part = |key| low.number("cpu.stat", key);
    let both = part("user_usec ") + part("system_usec ");
    let off = both.abs_diff(used.as_micros() as u64);
    expect(off <= 1, true, &format!("user and system, off by {off}"));
    expect(part("user_usec ") * 2 > both, true, "user time of the work");
    expect(usage(&top), used, "the group above");
    low.remove();
    expect(usage(&top), used, "the group above, without the one below");
    let next = top.below("next");
    let child = spawn_in(&next, || {
        compute(ms(60));
        0
    });
    sys::wait(child);
    let both = usage(&top);
    expect(
        both >= used + ms(59),
        true,
        "the group above, with the next",
    );
    let system = usage(&Group::root()) - system;
    // Linux counts the root's time in ticks, of which a busy host loses some.
    expect(system >= ms(20), true, &format!("the root: {system:?}"));
}

fn weights_on_one_cpu() {
    let (light, heavy) = (Group::new("light", "+cpu"), Group::new("heavy", "+cpu"));
    heavy.set("cgroup.subtree_control", "+cpu");
    let (small, large) = (heavy.below("small"), heavy.below("large"));
    heavy.set("cpu.weight", 300);
    large.set("cpu.weight", 200);
    // As many on each side: Linux gives a group more for each CPU that its
    // tasks could keep busy.
    for group in [&light, &light, &small, &large] {
        hog(group, true);
    }
    let pairs = [(&heavy, &light, 3.0), (&large, &small, 2.0)];
    ratios(&pairs, ms(900), "three times the weight, and twice below");

    // A weight counts from when it is set.
    light.set("cpu.weight", 600);
    let pairs = [(&light, &heavy, 2.0)];
    ratios(&pairs, ms(600), "twice the weight after a change");
}

fn weights_on_all_cpus() {
    let (light, heavy) = (Group::new("light", "+cpu"), Group::new("heavy", "+cpu"));
    heavy.set("cpu.weight", 300);
    for _ in 0..4 {
        hog(&light, false);
        hog(&heavy, false);
    }
    // Until they have spread.
    thread::sleep(ms(300));
    let pairs = [(&heavy, &light, 3.0)];
    ratios(&pairs, ms(900), "three times on all CPUs");
}

/// A task that moves runs under the weight of where it is, and what it used
/// stays where it was used.
fn moved() {
    let (a, b) = (Group::new("a", "+cpu"), Group::new("b", "+cpu"));
    let rival = Group::new("rival", "+cpu");
    b.set("cpu.weight", 300);
    hog(&rival, true);
    let child = hog(&a, true);
    ratios(&[(&a, &rival, 1.0)], ms(400), "the same weight");
    b.set("cgroup.procs", child);
    let left = usage(&a);
    ratios(&[(&b, &rival, 3.0)], ms(500), "after the move");
    expect(usage(&a), left, "the group it left");
}
