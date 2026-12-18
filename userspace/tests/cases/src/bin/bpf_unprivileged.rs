//! `kernel.unprivileged_bpf_disabled`: default value, capability checks on
//! writes, one-way lock on 1, and gating of unprivileged `bpf()` object
//! creation across values 0, 2 and 1.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;

use cases::identity::{
    become_user, cap, capset, expect, isolated, must, CAP_NET_ADMIN, PR_SET_KEEPCAPS,
};
use cases::ip_bpf::{
    bpf, element, firewall, info, instruction, load, map, put, ARRAY, EXIT, PROG_LOAD, TRIE,
};
use cases::namespaces::{unshare, CLONE_NEWUSER};
use cases::raw::{at, call, text, Sys, E2BIG, EACCES, EINVAL, EPERM};
use cases::supervise::close;

const PATH: &str = "/proc/sys/kernel/unprivileged_bpf_disabled";
const CAP_BPF: u32 = 39;
const CGROUP_DEVICE: u32 = 15;

fn read_sysctl() -> String {
    must(fs::read_to_string(PATH), PATH)
}

fn write_sysctl(value: &str) -> Result<(), i32> {
    fs::write(PATH, value).map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn load_device(program: &[[u8; 8]]) -> Result<i32, i32> {
    let license = text("GPL");
    let mut attributes = [0; 36];
    attributes[0] = CGROUP_DEVICE;
    attributes[1] = program.len() as u32;
    put(&mut attributes, 8, program.as_ptr() as u64);
    put(&mut attributes, 16, at(&license));
    attributes[12] = u32::from_ne_bytes(*b"dev_");
    attributes[13] = u32::from_ne_bytes(*b"test");
    bpf(PROG_LOAD, &mut attributes).map(|fd| fd as i32)
}

/// Drops to uid 1000 while keeping only `caps` in effective and permitted.
fn become_user_with_caps(caps: u64) {
    must(call(Sys::prctl, [PR_SET_KEEPCAPS, 1]), "PR_SET_KEEPCAPS");
    become_user(1000, 100, &[]);
    must(capset(caps, caps, 0), "capset");
}

fn check_unpriv_blocked(allow: [u8; 8]) {
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(map(ARRAY, 4, 2), Err(EPERM), "unprivileged array map");
        expect(map(TRIE, 8, 2), Err(EPERM), "unprivileged trie map");
        expect(load(&[allow, EXIT]), Err(EPERM), "unprivileged cgroup skb");
        expect(
            load_device(&[allow, EXIT]),
            Err(EPERM),
            "unprivileged cgroup device",
        );
    });
}

fn check_cap_bpf_allowed(allow: [u8; 8]) {
    isolated(|| {
        become_user_with_caps(cap(CAP_BPF));
        let array = must(map(ARRAY, 4, 2), "CAP_BPF array map");
        let trie = must(map(TRIE, 8, 2), "CAP_BPF trie map");
        let skb = must(load(&[allow, EXIT]), "CAP_BPF cgroup skb");
        expect(
            load_device(&[allow, EXIT]),
            Err(EPERM),
            "cgroup device without CAP_NET_ADMIN",
        );
        close(skb);
        close(trie);
        close(array);
    });
    isolated(|| {
        become_user_with_caps(cap(CAP_BPF) | cap(CAP_NET_ADMIN));
        let dev = must(
            load_device(&[allow, EXIT]),
            "CAP_BPF + CAP_NET_ADMIN device",
        );
        close(dev);
    });
}

fn main() {
    let allow = instruction(0xb7, 0, 0, 0, 1);

    // Default matches CONFIG_BPF_UNPRIV_DEFAULT_OFF=y.
    let meta = must(fs::metadata(PATH), "metadata");
    expect(meta.mode() & 0o7777, 0o644, "sysctl mode");
    expect(read_sysctl(), "2\n".to_string(), "initial default");

    // Write permission checks: DAC blocks non-root open, CAP_SYS_ADMIN blocks
    // writes even on an already-open descriptor or by root without capabilities.
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(write_sysctl("0"), Err(EACCES), "non-root open for write");
    });
    let mut opened = must(
        OpenOptions::new().write(true).open(PATH),
        "open sysctl as root",
    );
    isolated(|| {
        become_user(1000, 100, &[]);
        let err = opened
            .write_all(b"0\n")
            .map_err(|err| err.raw_os_error().unwrap_or(0));
        expect(err, Err(EPERM), "non-root write on inherited fd");
    });
    drop(opened);
    isolated(|| {
        must(capset(0, 0, 0), "drop all caps as root");
        expect(write_sysctl("0"), Err(EPERM), "root without CAP_SYS_ADMIN");
        expect(
            write_sysctl("3"),
            Err(EPERM),
            "capability check precedes value range",
        );
    });

    // Under 2: unprivileged object creation fails (even with full capabilities
    // inside a child user namespace); CAP_BPF in the initial user namespace
    // bypasses it; out-of-range writes fail with EINVAL.
    check_unpriv_blocked(allow);
    isolated(|| {
        become_user(1000, 100, &[]);
        must(unshare(CLONE_NEWUSER), "unshare(CLONE_NEWUSER)");
        expect(
            map(ARRAY, 4, 2),
            Err(EPERM),
            "array map in child userns under 2",
        );
        expect(
            load(&[allow, EXIT]),
            Err(EPERM),
            "cgroup skb in child userns under 2",
        );
        expect(
            write_sysctl("0"),
            Err(EACCES),
            "sysctl write in child userns",
        );
    });
    check_cap_bpf_allowed(allow);
    for bad in ["3\n", "-1\n", "abc\n"] {
        expect(write_sysctl(bad), Err(EINVAL), "invalid sysctl value");
    }
    expect(read_sysctl(), "2\n".to_string(), "unchanged after EINVAL");

    // Under 0: unprivileged users may create ARRAY maps and load CGROUP_SKB
    // programs, while privileged map and program types still require caps.
    must(write_sysctl("0\n"), "set 0");
    expect(read_sysctl(), "0\n".to_string(), "value 0");
    isolated(|| {
        become_user(1000, 100, &[]);
        let array = must(map(ARRAY, 4, 2), "unprivileged array map under 0");
        expect(element(2, array, &[0], 42, 0), Ok(42), "unpriv map update");
        expect(element(1, array, &[0], 0, 0), Ok(42), "unpriv map lookup");
        expect(element(4, array, &[], 0, 0), Ok(0), "unpriv map next key");
        expect(info(array)[0], ARRAY, "unpriv map info");

        let prog = must(load(&[allow, EXIT]), "unprivileged cgroup skb under 0");
        let prog_info = info(prog);
        expect(prog_info[0], 8, "unpriv prog type");
        expect(prog_info[5], 0, "xlated_prog_len hidden without CAP_BPF");

        let with_map = must(
            load(&firewall(false, None, array)),
            "unprivileged cgroup skb with array map under 0",
        );
        close(with_map);
        close(prog);

        expect(
            map(TRIE, 8, 2),
            Err(EPERM),
            "LPM_TRIE still privileged under 0",
        );
        expect(
            load_device(&[allow, EXIT]),
            Err(EPERM),
            "CGROUP_DEVICE still privileged under 0",
        );
        let too_long = vec![allow; 4097];
        expect(
            load(&too_long),
            Err(E2BIG),
            "unprivileged prog exceeds BPF_MAXINSNS",
        );
        close(array);
    });

    // Returning to 2 blocks new object creation again, while existing map fds
    // remain usable by unprivileged holders.
    let shared_map = must(map(ARRAY, 4, 2), "create array map before 2");
    must(write_sysctl("2\n"), "set 2");
    expect(read_sysctl(), "2\n".to_string(), "back to 2");
    check_unpriv_blocked(allow);
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(
            element(2, shared_map, &[0], 99, 0),
            Ok(99),
            "update existing map fd under 2",
        );
        expect(
            element(1, shared_map, &[0], 0, 0),
            Ok(99),
            "lookup existing map fd under 2",
        );
    });
    close(shared_map);

    // Transition to 1: disabled and permanently locked until reboot.
    must(write_sysctl("1\n"), "set 1");
    expect(read_sysctl(), "1\n".to_string(), "locked at 1");
    check_unpriv_blocked(allow);
    check_cap_bpf_allowed(allow);
    expect(write_sysctl("0\n"), Err(EPERM), "refuse 1 -> 0");
    expect(write_sysctl("2\n"), Err(EPERM), "refuse 1 -> 2");
    expect(
        write_sysctl("3\n"),
        Err(EINVAL),
        "out of range while locked",
    );
    expect(write_sysctl("-1\n"), Err(EINVAL), "negative while locked");
    must(write_sysctl("1\n"), "allow 1 -> 1");
    expect(read_sysctl(), "1\n".to_string(), "still locked at 1");
}
