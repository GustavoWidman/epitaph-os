//! The files of `/proc` that take writes, and that no others can be made.

use std::fmt::Display;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;

use cases::fail;
use cases::identity::{
    all_caps, become_user, become_user_with, cap, capset, expect, isolated, CAP_NET_ADMIN,
    CAP_SYS_RESOURCE,
};
use cases::raw::{at, call, text, Sys, CWD, EACCES, EINVAL, EIO, EPERM};

const PR_SET_DUMPABLE: u64 = 4;
const W_OK: u64 = 2;

fn must<T>(result: Result<T, impl Display>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
}

fn poweroff_cmd() {
    let path = "/proc/sys/kernel/poweroff_cmd";
    let before = must(fs::read(path), path);
    assert_eq!(before, b"/sbin/poweroff\n");
    assert_eq!(must(fs::metadata(path), path).mode() & 0o7777, 0o644);
    let mut file = must(fs::File::create(path), path);
    isolated(|| {
        become_user(1000, 1000, &[]);
        assert_eq!(must(fs::read(path), path), before);
        assert_eq!(
            fs::write(path, "other").unwrap_err().raw_os_error(),
            Some(EACCES)
        );
        assert_eq!(
            file.write_all(b"other").unwrap_err().raw_os_error(),
            Some(EPERM)
        );
    });
    must(file.write_all(b"/bin/"), path);
    must(file.write_all(b"off now \nignored"), path);
    // The position is now past the string's end.
    must(file.write_all(b"ignored too"), path);
    assert_eq!(must(fs::read(path), path), b"/bin/off now \n");
    must(fs::write(path, b"\xff\0ignored"), path);
    assert_eq!(must(fs::read(path), path), b"\xff\n");
    must(fs::write(path, [b'x'; 300]), path);
    assert_eq!(
        must(fs::read(path), path),
        format!("{}\n", "x".repeat(255)).as_bytes()
    );
    must(fs::write(path, before), path);
}

/// Who gets a descriptor of a setting from root cannot change what root
/// may: each write asks again who calls.
fn handed_over() {
    const OF_ROOT: [&str; 4] = [
        "vm/max_map_count",
        "kernel/sysrq",
        "kernel/panic",
        "kernel/hostname",
    ];
    const OF_NETWORK: [&str; 2] = [
        "net/ipv4/ip_default_ttl",
        "net/ipv4/conf/default/accept_redirects",
    ];
    // Being root does not do for these.
    const FORWARDING: [&str; 2] = ["net/ipv4/ip_forward", "net/ipv4/conf/default/forwarding"];
    const LIMIT: &str = "user/max_user_namespaces";
    const SECRET: &str = "/proc/sys/net/ipv6/conf/default/stable_secret";

    let opened = |name: &'static str| {
        let path = format!("/proc/sys/{name}");
        let value = must(fs::read(&path), &path);
        let file = must(File::options().write(true).open(&path), &path);
        (name, value, file)
    };
    let of_root = OF_ROOT.map(opened);
    let of_network = OF_NETWORK.map(opened);
    let forwarding = FORWARDING.map(opened);
    let limit = [opened(LIMIT)];
    let secret = must(File::open(SECRET), SECRET);

    let write_back = |settings: &[(&str, Vec<u8>, File)], want: Result<(), i32>, who: &str| {
        for (name, value, file) in settings {
            let mut file: &File = file;
            let done = file.write_all(value);
            let done = done.map_err(|err| err.raw_os_error().unwrap_or(0));
            expect(done, want, &format!("{who} writes {name}"));
        }
    };
    let reads = |want: Option<i32>, who: &str| {
        let mut file = &secret;
        let error = file.read(&mut [0; 64]).err();
        let error = error.and_then(|err| err.raw_os_error());
        expect(error, want, &format!("{who} reads {SECRET}"));
    };
    let refused = Err(EPERM);
    isolated(|| {
        become_user(1000, 1000, &[]);
        let who = "a user";
        write_back(&of_root, refused, who);
        write_back(&of_network, refused, who);
        write_back(&forwarding, refused, who);
        write_back(&limit, refused, who);
        reads(Some(EPERM), who);
    });
    isolated(|| {
        become_user_with(1000, 1000, &[], cap(CAP_NET_ADMIN));
        let who = "who administers the network";
        write_back(&of_root, refused, who);
        write_back(&of_network, Ok(()), who);
        write_back(&forwarding, Ok(()), who);
        write_back(&limit, refused, who);
        // It has no secret to show.
        reads(Some(EIO), who);
    });
    isolated(|| {
        become_user_with(1000, 1000, &[], cap(CAP_SYS_RESOURCE));
        let who = "who sets limits";
        write_back(&of_root, refused, who);
        write_back(&of_network, refused, who);
        write_back(&forwarding, refused, who);
        write_back(&limit, Ok(()), who);
    });
    isolated(|| {
        must(capset(0, all_caps(), 0), "capset");
        let who = "root without capabilities";
        write_back(&of_root, Ok(()), who);
        write_back(&of_network, Ok(()), who);
        write_back(&forwarding, refused, who);
        write_back(&limit, refused, who);
        reads(Some(EIO), who);
    });
}

/// A share of memory and a number of bytes say the same, so the one that is
/// set makes the other 0.
fn dirty_limits() {
    let path = |name: &str| format!("/proc/sys/vm/{name}");
    let set = |name: &str, value: &str| {
        fs::write(path(name), value).map_err(|err| err.raw_os_error().unwrap_or(0))
    };
    let reads = |name: &str, want: &str, what: &str| {
        let value = must(fs::read_to_string(path(name)), name);
        expect(value.trim_end(), want, what);
    };
    for (ratio, bytes, default, least) in [
        ("dirty_ratio", "dirty_bytes", "20", 8192),
        ("dirty_background_ratio", "dirty_background_bytes", "10", 1),
    ] {
        reads(ratio, default, ratio);
        reads(bytes, "0", bytes);
        expect(set(bytes, "0x1000000\n"), Ok(()), bytes);
        reads(bytes, "16777216", bytes);
        reads(ratio, "0", "the share beside a number of bytes");
        let too_few = format!("{}", least - 1);
        expect(set(bytes, &too_few), Err(EINVAL), "too few bytes");
        expect(set(bytes, "-1"), Err(EINVAL), "fewer bytes than none");
        expect(set(ratio, "101"), Err(EINVAL), "more than all of memory");
        expect(set(ratio, "-1"), Err(EINVAL), "less than none of memory");
        reads(bytes, "16777216", "the bytes after a refusal");
        expect(set(bytes, &format!("{least}")), Ok(()), "the fewest bytes");
        expect(set(ratio, "100"), Ok(()), "all of memory");
        reads(bytes, "0", "the bytes beside a share");
        expect(set(ratio, default), Ok(()), ratio);
        reads(ratio, default, ratio);
    }
    // Who writes back the 0 that they read changes nothing, but for the
    // limit in the background.
    for (ratio, bytes, left) in [
        ("dirty_ratio", "dirty_bytes", "16384"),
        ("dirty_background_ratio", "dirty_background_bytes", "0"),
    ] {
        let default = must(fs::read_to_string(path(ratio)), ratio);
        expect(set(bytes, "16384"), Ok(()), bytes);
        expect(set(ratio, "0"), Ok(()), ratio);
        reads(bytes, left, "the bytes after a share of 0");
        expect(set(ratio, &default), Ok(()), ratio);
    }
}

fn main() {
    poweroff_cmd();
    handed_over();
    dirty_limits();
    let made = fs::write("/proc/sys/vm/nothing", "1").map_err(|err| err.kind());
    expect(made, Err(ErrorKind::NotFound), "a new file in /proc");
    let count = "/proc/sys/vm/max_map_count";
    let before = must(fs::read_to_string(count), count);
    must(fs::write(count, "70000\n"), count);
    expect(
        fs::read_to_string(count).ok(),
        Some("70000\n".into()),
        count,
    );
    must(fs::write(count, before), count);

    let program = "/proc/sys/kernel/modprobe";
    let before = must(fs::read_to_string(program), program);
    must(fs::write(program, "/bin/true\n"), program);
    expect(
        fs::read_to_string(program).ok(),
        Some("/bin/true\n".into()),
        program,
    );
    must(fs::write(program, before), program);

    // Below 0, a machine that panics resets at once.
    let timeout = "/proc/sys/kernel/panic";
    let before = must(fs::read_to_string(timeout), timeout);
    must(fs::write(timeout, "-1\n"), timeout);
    let set = fs::read_to_string(timeout).ok();
    expect(set, Some("-1\n".into()), timeout);
    must(fs::write(timeout, before), timeout);
    for (name, value, wrong) in [
        ("/proc/sys/kernel/sysrq", "176\n", "-"),
        ("/proc/sys/kernel/kptr_restrict", "2\n", "3"),
        ("/proc/sys/kernel/ctrl-alt-del", "0\n", "-"),
    ] {
        let before = must(fs::read_to_string(name), name);
        must(fs::write(name, value), name);
        expect(fs::read_to_string(name).ok(), Some(value.into()), name);
        let refused = fs::write(name, wrong).map_err(|err| err.raw_os_error());
        expect(refused, Err(Some(EINVAL)), name);
        must(fs::write(name, before), name);
    }
    let trigger = must(fs::metadata("/proc/sysrq-trigger"), "/proc/sysrq-trigger");
    expect(trigger.mode() & 0o7777, 0o200, "who may ask the kernel");

    let directory = text("/proc/sys/kernel");
    let writes = call(Sys::faccessat2, [CWD, at(&directory), W_OK, 0]);
    expect(writes, Err(EACCES), "a directory of settings");

    let name = "/proc/self/comm";
    must(fs::write(name, "a name that is far too long"), name);
    expect(
        fs::read_to_string(name).ok(),
        Some("a name that is \n".into()),
        name,
    );
    let others = fs::write("/proc/1/comm", "other").map_err(|err| err.raw_os_error());
    expect(others, Err(Some(EINVAL)), "another process's name");

    let adjust = "/proc/self/oom_score_adj";
    expect(
        fs::read_to_string(adjust).ok(),
        Some("0\n".into()),
        "the score a process starts with",
    );
    must(fs::write(adjust, "-500"), adjust);
    let child = std::process::Command::new("/bin/cat").arg(adjust).output();
    let inherited = must(child, "cat").stdout;
    expect(inherited, b"-500\n".to_vec(), "the score a child has");
    let wrong = fs::write(adjust, "1001").map_err(|err| err.raw_os_error());
    expect(wrong, Err(Some(EINVAL)), "a score out of range");
    // Without privileges a process may only go up from what it was given.
    isolated(|| {
        become_user(1000, 1000, &[]);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "prctl");
        must(fs::write(adjust, "200"), "a higher score");
        must(fs::write(adjust, "-500"), "the score it was given");
        let lower = fs::write(adjust, "-501").map_err(|err| err.raw_os_error());
        expect(lower, Err(Some(EACCES)), "a lower score");
    });
    must(fs::write(adjust, "0"), adjust);
}
