//! The files of `/proc` that take writes, and that no others can be made.

use std::fmt::Display;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;

use cases::fail;
use cases::identity::expect;
use cases::raw::{at, call, text, Sys, CWD, EACCES, EINVAL, EPERM};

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
    cases::identity::isolated(|| {
        cases::identity::become_user(1000, 1000, &[]);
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

fn main() {
    poweroff_cmd();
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
    cases::identity::isolated(|| {
        cases::identity::become_user(1000, 1000, &[]);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "prctl");
        must(fs::write(adjust, "200"), "a higher score");
        must(fs::write(adjust, "-500"), "the score it was given");
        let lower = fs::write(adjust, "-501").map_err(|err| err.raw_os_error());
        expect(lower, Err(Some(EACCES)), "a lower score");
    });
    must(fs::write(adjust, "0"), adjust);
}
