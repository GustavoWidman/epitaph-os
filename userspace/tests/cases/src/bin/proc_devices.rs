//! `/proc/devices` lists character device drivers on the majors their device
//! nodes actually use.

use std::fs;
use std::os::unix::fs::MetadataExt;

use cases::fail;
use cases::identity::expect;
use cases::pty;

fn major_of(rdev: u64) -> u32 {
    (((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff)) as u32
}

fn stat_major(path: &str) -> u32 {
    let meta = fs::metadata(path).unwrap_or_else(|err| fail(format!("stat {path}: {err}")));
    major_of(meta.rdev())
}

fn main() {
    let text =
        fs::read_to_string("/proc/devices").unwrap_or_else(|err| fail(format!("read: {err}")));
    let mut char_entries: Vec<(u32, String)> = Vec::new();
    let mut in_char = false;
    for line in text.lines() {
        if line == "Character devices:" {
            in_char = true;
            continue;
        }
        if line.is_empty() {
            in_char = false;
            continue;
        }
        if !in_char {
            continue;
        }
        let trimmed = line.trim();
        let Some((major, name)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let major: u32 = major
            .parse()
            .unwrap_or_else(|err| fail(format!("bad major '{major}': {err}")));
        char_entries.push((major, name.trim_start().to_string()));
    }

    let check = |name: &str, expected_major: u32| {
        let found = char_entries
            .iter()
            .any(|(major, entry)| *major == expected_major && entry == name);
        expect(
            found,
            true,
            &format!("/proc/devices lists {expected_major} {name}"),
        );
    };

    check("mem", stat_major("/dev/null"));
    check("/dev/tty", stat_major("/dev/tty"));
    check("/dev/console", stat_major("/dev/console"));
    check("/dev/ptmx", stat_major("/dev/ptmx"));

    let misc_node = if fs::metadata("/dev/loop-control").is_ok() {
        "/dev/loop-control"
    } else {
        "/dev/net/tun"
    };
    check("misc", stat_major(misc_node));

    let (master, pts_path) = pty::master();
    let pts_major = stat_major(&pts_path);
    pty::close(master);
    check("pts", pts_major);
}
