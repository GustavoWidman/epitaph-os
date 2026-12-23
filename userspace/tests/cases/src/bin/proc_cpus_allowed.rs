//! `Cpus_allowed` and `Cpus_allowed_list` in `status` are the CPUs that
//! `sched_setaffinity` left to a thread, in its own `status` and in that of
//! its process if it is the first. libnuma and hwloc read there how many CPUs
//! they may use. The memory is that of the nodes which are online.

use std::fs;
use std::sync::mpsc;

use cases::identity::must;
use cases::namespaces::with_sys;
use cases::raw::{call, Sys};
use cases::{cpu, fail};

fn main() {
    with_sys(allowed);
}

fn allowed() {
    let cpus = cpu::usable();
    let own = tid();
    let first = &format!("/proc/{own}/status");
    let first_as_thread = &format!("/proc/{own}/task/{own}/status");
    for path in [
        "/proc/self/status",
        "/proc/thread-self/status",
        first,
        first_as_thread,
    ] {
        shows(path, &cpus);
    }
    // One, all but one, and every other.
    let some: Vec<Vec<usize>> = (cpus.iter())
        .flat_map(|&cpu| {
            let others = cpus.iter().copied().filter(|&other| other != cpu);
            [vec![cpu], others.collect()]
        })
        .chain([cpus.iter().copied().step_by(2).collect()])
        .filter(|some| !some.is_empty())
        .collect();
    let (to_thread, asked) = mpsc::channel::<Vec<usize>>();
    let (done, answers) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        for some in asked {
            must(cpu::set_affinity(&cpu::mask_of(&some)), "sched_setaffinity");
            shows("/proc/thread-self/status", &some);
            must(done.send(tid()), "send");
        }
    });
    for some in some {
        must(to_thread.send(some.clone()), "send");
        let other = must(answers.recv(), "recv");
        shows(&format!("/proc/{own}/task/{other}/status"), &some);
        shows(first, &cpus);
        shows(first_as_thread, &cpus);
    }
    drop(to_thread);
    thread.join().unwrap_or_else(|_| fail("the thread failed"));

    let nodes = read("/sys/devices/system/node/online");
    let memory = value(first, "Mems_allowed_list");
    if memory != nodes.trim() {
        fail(format!("memory of nodes {memory}, online are {nodes}"));
    }
}

fn tid() -> u64 {
    must(call(Sys::gettid, []), "gettid")
}

fn read(path: &str) -> String {
    must(fs::read_to_string(path), path)
}

fn value(path: &str, name: &str) -> String {
    let text = read(path);
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(":\t"));
    value
        .unwrap_or_else(|| fail(format!("no {name} in {path}")))
        .to_string()
}

fn shows(path: &str, cpus: &[usize]) {
    for (name, wanted) in [
        ("Cpus_allowed", mask(cpus)),
        ("Cpus_allowed_list", list(cpus)),
    ] {
        let shown = value(path, name);
        if shown != wanted {
            fail(format!(
                "{path}: {name} is {shown}, not {wanted}, for CPUs {cpus:?}"
            ));
        }
    }
}

/// A digit for every four CPUs that there may be, in groups of eight.
fn mask(cpus: &[usize]) -> String {
    let possible = read("/sys/devices/system/cpu/possible");
    let last = possible.trim().rsplit(['-', ',']).next();
    let last: usize = must(last.unwrap_or_default().parse(), "the last CPU");
    let mut text = String::new();
    for digit in (0..=last / 4).rev() {
        let bits = (0..4).filter(|bit| cpus.contains(&(digit * 4 + bit)));
        let value: u32 = bits.map(|bit| 1 << bit).sum();
        text.push_str(&format!("{value:x}"));
        if digit != 0 && digit % 8 == 0 {
            text.push(',');
        }
    }
    text
}

fn list(cpus: &[usize]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut rest = cpus;
    while let Some(&first) = rest.first() {
        let len = (rest.iter().enumerate())
            .take_while(|&(at, &cpu)| cpu == first + at)
            .count();
        parts.push(match len {
            1 => format!("{first}"),
            _ => format!("{first}-{}", first + len - 1),
        });
        rest = &rest[len..];
    }
    parts.join(",")
}
