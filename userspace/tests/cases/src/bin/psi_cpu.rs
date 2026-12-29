//! PSI format, trigger lifetime and pressure on a single busy CPU.
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::ev;
use cases::groups::{hog, Group};
use cases::raw::{EBUSY, EINVAL};
use cases::supervise::{poll, POLLERR, POLLPRI};
use cases::sys;

fn line(text: &str, which: &str) -> (f64, u64) {
    let mut words = text.split_whitespace();
    assert_eq!(words.next(), Some(which));
    let averages = ["avg10=", "avg60=", "avg300="].map(|name| {
        let value = words.next().unwrap().strip_prefix(name).unwrap();
        assert_eq!(value.split_once('.').unwrap().1.len(), 2);
        let avg: f64 = value.parse().unwrap();
        assert!((0.0..=100.0).contains(&avg));
        avg
    });
    let total = words
        .next()
        .unwrap()
        .strip_prefix("total=")
        .unwrap()
        .parse()
        .unwrap();
    assert!(words.next().is_none());
    (averages[0], total)
}

fn formats(group: &Group) {
    for resource in ["cpu", "memory", "io"] {
        let name = format!("{resource}.pressure");
        for (path, mode, system) in [
            (format!("/proc/pressure/{resource}"), 0o666, true),
            (Group::root().at(&name), 0o644, true),
            (group.at(&name), 0o644, false),
        ] {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                mode,
                "{path}"
            );
            let text = fs::read_to_string(&path).unwrap();
            let mut lines = text.lines();
            line(lines.next().unwrap(), "some");
            let full = lines.next().unwrap();
            line(full, "full");
            if resource == "cpu" && system {
                assert_eq!(full, "full avg10=0.00 avg60=0.00 avg300=0.00 total=0");
            }
            assert!(lines.next().is_none() && text.ends_with('\n'));
        }
    }
}

// Linux checks CAP_SYS_RESOURCE at open, even for an inherited fd.
fn permissions() {
    let open = || {
        OpenOptions::new()
            .write(true)
            .open("/proc/pressure/memory")
            .unwrap()
    };
    // procfs consumes the last of at most 32 bytes as a terminator.
    // Both writes leave a 100000 µs window below the 150000 µs threshold.
    let mut short = open();
    let padded = format!("some 150000 {:>20}\n", 1000000);
    for text in ["some 150000 1000000", &padded] {
        assert_eq!(
            short.write(text.as_bytes()).unwrap_err().raw_os_error(),
            Some(EINVAL)
        );
    }
    short.write_all(b"some 1 1\n").unwrap();
    // Even the root cgroup, which shares the machine counters, takes
    // the entire write without a trailing newline.
    OpenOptions::new()
        .write(true)
        .open(Group::root().at("memory.pressure"))
        .unwrap()
        .write_all(b"some 150000 1000000")
        .unwrap();
    let mut inherited = open();
    let child = sys::spawn(|| {
        cases::identity::become_user(1000, 1000, &[]);
        let mut own = open();
        assert_eq!(
            own.write(b"some 100000 500000\n")
                .unwrap_err()
                .raw_os_error(),
            Some(EINVAL)
        );
        own.write_all(b"some 100000 2000000\n").unwrap();
        inherited.write_all(b"some 100000 500000\n").unwrap();
        0
    });
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
}

fn trigger(group: &Group) -> File {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(group.at("cpu.pressure"))
        .unwrap();
    for text in [
        "other 1 500000",
        "some 0 500000",
        "full 1 10000001",
        "some 500001 500000",
    ] {
        assert_eq!(
            file.write(text.as_bytes()).unwrap_err().raw_os_error(),
            Some(EINVAL)
        );
    }
    file.write_all(b"some 100000 500000\n").unwrap();
    assert_eq!(
        file.write(b"some 1 500000").unwrap_err().raw_os_error(),
        Some(EBUSY)
    );
    file
}

fn cpu(group: &Group) -> (f64, u64) {
    line(group.read("cpu.pressure").lines().next().unwrap(), "some")
}

fn main() {
    let group = Group::new("psi", "");
    if fs::read_to_string("/proc/cmdline")
        .unwrap()
        .split_whitespace()
        .any(|word| word == "psi=0")
    {
        for path in [
            "/proc/pressure".to_owned(),
            group.at("cpu.pressure"),
            group.at("cgroup.pressure"),
        ] {
            assert!(!fs::exists(&path).unwrap(), "{path}");
        }
        return;
    }
    formats(&group);
    permissions();
    assert_eq!(group.read("cgroup.pressure"), "1\n");
    assert_eq!(group.write("cgroup.pressure", 2), Err(34));
    let first = trigger(&group);
    let second = trigger(&group);
    let fd = first.as_raw_fd();
    // SAFETY: epoll_create1 has no pointer arguments.
    let epoll = ev::must(unsafe { ev::epoll_create1(0) } as isize, "epoll") as i32;
    ev::epoll_add(epoll, second.as_raw_fd(), POLLPRI, 17);
    assert_eq!(poll(fd, POLLPRI, Duration::from_millis(150)), 0);
    let start = Instant::now();
    let children = [hog(&group, true), hog(&group, true)];
    assert_eq!(poll(fd, POLLPRI, Duration::from_secs(3)), POLLPRI);
    assert_eq!(ev::epoll_events(epoll, 3000), vec![(POLLPRI, 17)]);
    assert_eq!(poll(fd, POLLPRI, Duration::ZERO), 0);
    sleep(Duration::from_secs(4).saturating_sub(start.elapsed()));
    let (avg, total) = cpu(&group);
    let elapsed = start.elapsed().as_micros() as f64;
    let ratio = total as f64 / elapsed;
    // It moves every two seconds, by 18 % of the way to 100. That over a
    // minute would be at 6 by now.
    assert!(
        (12.0..=40.0).contains(&avg) && (0.8..=1.1).contains(&ratio),
        "avg10 {avg}, total {total} us over {elapsed} us"
    );
    // Linux stops the counters on the next state change. Run the
    // observer on the busy CPU so switching out of it forces one.
    cases::cpu::pin(0);
    group.set("cgroup.pressure", 0);
    assert_eq!(group.read("cgroup.pressure"), "0\n");
    assert!(!fs::exists(group.at("cpu.pressure")).unwrap());
    sleep(Duration::from_millis(400));
    group.set("cgroup.pressure", 1);
    let resumed = cpu(&group).1;
    assert!(
        resumed >= total && resumed - total < 200_000,
        "disabled {total} -> {resumed}"
    );
    sleep(Duration::from_millis(300));
    assert!(cpu(&group).1 > resumed + 150_000);
    group.set("cgroup.kill", 1);
    for child in children {
        sys::wait(child);
    }
    let dead = trigger(&group);
    group.remove();
    assert_ne!(
        poll(dead.as_raw_fd(), POLLPRI, Duration::from_secs(1)) & POLLERR,
        0
    );
}
