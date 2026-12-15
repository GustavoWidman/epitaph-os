//! What `/proc/<pid>` still tells of a process that has ended and that its
//! parent has not waited for: its name, its state and whose it was, and
//! nothing of what it gave back.

use std::fs;
use std::io::ErrorKind;

use cases::identity::{become_user, expect};
use cases::raw::{call, Sys};
use cases::sys;

const P_PID: u64 = 1;
const WEXITED: u64 = 4;
const WNOWAIT: u64 = 0x0100_0000;

fn main() {
    let child = sys::spawn(|| {
        fs::write("/proc/self/comm", "gone").expect("a name");
        become_user(1000, 1000, &[]);
        7
    });
    let waited = call(Sys::waitid, [P_PID, child as u64, 0, WEXITED | WNOWAIT, 0]);
    expect(waited, Ok(0), "waitid");

    let file = |name: &str| format!("/proc/{child}/{name}");
    let read = |name: &str| fs::read_to_string(file(name)).map_err(|err| err.kind());
    let stat = read("stat").expect("stat");
    let fields: Vec<&str> = stat.split_whitespace().collect();
    expect(
        fields[1..3].to_vec(),
        vec!["(gone)", "Z"],
        "its name and state",
    );
    expect(fields[3], &*std::process::id().to_string(), "its parent");
    expect(fields[19], "1", "its threads");
    expect(fields[22..24].to_vec(), vec!["0", "0"], "its memory");

    let status = read("status").expect("status");
    let line = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.map(|rest| rest.trim_start_matches(':').trim())
    };
    expect(line("Name"), Some("gone"), "the name in status");
    expect(line("State"), Some("Z (zombie)"), "the state in status");
    expect(line("Uid"), Some("1000\t1000\t1000\t1000"), "whose it was");
    expect(line("Threads"), Some("1"), "the threads in status");
    expect(line("FDSize"), Some("0"), "its descriptors");
    expect(line("Umask"), None, "its umask");
    expect(line("VmSize"), None, "its memory in status");

    expect(read("comm"), Ok("gone\n".into()), "comm");
    expect(read("cmdline"), Ok(String::new()), "cmdline");
    expect(read("statm"), Ok("0 0 0 0 0 0 0\n".into()), "statm");
    let link = |name: &str| fs::read_link(file(name)).map_err(|err| err.kind());
    for name in ["cwd", "root", "exe", "ns/mnt", "ns/net", "ns/uts"] {
        expect(link(name), Err(ErrorKind::NotFound), name);
    }
    expect(link("ns/user").is_ok(), true, "its user namespace");
    expect(link("ns/pid").is_ok(), true, "its pid namespace");

    expect(sys::wait(child), 7 << 8, "its status");
    expect(read("stat"), Err(ErrorKind::NotFound), "stat once reaped");
}
