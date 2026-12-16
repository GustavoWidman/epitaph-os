//! The pipe size limit exposed to unprivileged programs.

use std::fs;

use cases::identity::{expect, must};

fn main() {
    let limit = must(
        fs::read_to_string("/proc/sys/fs/pipe-max-size"),
        "read the pipe size limit",
    );
    expect(limit.trim(), "1048576", "default pipe size limit");
    use cases::identity::{become_user, isolated};
    use cases::raw::{call, Sys, EINVAL, EPERM};
    let path = "/proc/sys/fs/pipe-max-size";
    for (asked, size) in [("0", 4096u32), ("2147483648", 1 << 31), ("4097", 8192)] {
        must(fs::write(path, asked), "set pipe maximum");
        assert_eq!(
            must(fs::read_to_string(path), "pipe maximum").trim(),
            size.to_string()
        );
    }
    for bad in ["-1", "2147483649"] {
        assert_eq!(
            fs::write(path, bad).unwrap_err().raw_os_error(),
            Some(EINVAL)
        );
    }
    isolated(|| {
        become_user(1000, 1000, &[]);
        let (read, _) = cases::sys::pipe_pair();
        let size = |cmd, bytes| call(Sys::fcntl, [read as u64, cmd, bytes]);
        expect(size(1032, 0), Ok(8192), "initial unprivileged capacity");
        expect(size(1031, 8193), Err(EPERM), "growing above the limit");
    });
    must(fs::write(path, limit), "restore pipe maximum");
}
