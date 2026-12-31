//! The compat address randomization, perf and BPF settings used by sysctl.
//! proc_writes checks kernel.poweroff_cmd, including partial writes.
use std::fs;
use std::os::unix::fs::MetadataExt;

use cases::identity::{cap, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH};
use cases::raw::{EACCES, EINVAL, EPERM};
use std::io::Write;

fn setting(key: &str, mode: u32, initial: i32, values: &[i32], bad: &[&str]) {
    let path = format!("/proc/sys/{key}");
    let get = || fs::read_to_string(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, mode, "{key}");
    assert_eq!(get(), format!("{initial}\n"), "{key}");
    let mut inherited = fs::File::create(&path).unwrap();
    cases::identity::isolated(|| {
        cases::identity::become_user(1000, 1000, &[]);
        if mode == 0o600 {
            assert_eq!(fs::read(&path).unwrap_err().raw_os_error(), Some(EACCES));
        } else {
            assert_eq!(get(), format!("{initial}\n"));
        }
        assert_eq!(
            fs::write(&path, "1").unwrap_err().raw_os_error(),
            Some(EACCES)
        );
        assert_eq!(
            inherited.write_all(b"1").unwrap_err().raw_os_error(),
            Some(EPERM)
        );
    });
    // The rights to any file are none to a setting.
    cases::identity::isolated(|| {
        let kept = cap(CAP_DAC_OVERRIDE) | cap(CAP_DAC_READ_SEARCH);
        cases::identity::become_user_with(1000, 1000, &[], kept);
        let error = |result: std::io::Result<()>| result.unwrap_err().raw_os_error();
        assert_eq!(error(fs::write(&path, "1")), Some(EACCES), "{key}");
        if mode == 0o600 {
            assert_eq!(
                error(fs::File::open(&path).map(drop)),
                Some(EACCES),
                "{key}"
            );
        }
    });
    fs::write(&path, format!("{initial:#x}")).unwrap();
    assert_eq!(get(), format!("{initial}\n"));
    for &value in values {
        fs::write(&path, value.to_string()).unwrap();
        assert_eq!(get(), format!("{value}\n"), "{key}");
    }
    fs::write(&path, initial.to_string()).unwrap();
    for value in bad.iter().copied().chain(["invalid"]) {
        assert_eq!(
            fs::write(&path, value).unwrap_err().raw_os_error(),
            Some(EINVAL),
            "{key} {value}"
        );
        assert_eq!(get(), format!("{initial}\n"));
    }
}

fn main() {
    // What NixOS and systemd write at each start.
    fs::write("/proc/sys/kernel/pid_max", "4194304\n").unwrap();
    assert_eq!(
        fs::read_to_string("/proc/sys/kernel/pid_max").unwrap(),
        "4194304\n"
    );
    let too_many = fs::write("/proc/sys/kernel/pid_max", "4194305").unwrap_err();
    assert_eq!(too_many.raw_os_error(), Some(EINVAL));
    let min = if cfg!(target_arch = "aarch64") { 11 } else { 8 };
    setting(
        "vm/mmap_rnd_compat_bits",
        0o600,
        min,
        &[16, min],
        &["7", "17"],
    );
    setting("vm/swappiness", 0o644, 60, &[0, 100, 200], &["201", "-1"]);
    setting(
        "vm/vfs_cache_pressure",
        0o644,
        100,
        &[0, 1000, i32::MAX],
        &["-1", "2147483648"],
    );
    setting(
        "kernel/perf_event_paranoid",
        0o644,
        2,
        &[-1, 4, i32::MAX],
        &["2147483648"],
    );
    setting(
        "net/core/bpf_jit_enable",
        0o644,
        1,
        &[0, 1, 2],
        &["-1", "3"],
    );
    setting("net/core/bpf_jit_harden", 0o600, 0, &[1, 2], &["-1", "3"]);
}
