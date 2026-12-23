//! The flag ioctls and file attributes describe the same inode.
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EOPNOTSUPP, EPERM};
use std::fs::{self, File};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileExt;

const FS_XFLAG_NODUMP: u32 = 0x80;
const FS_XFLAG_DAX: u32 = 0x8000;

fn main() {
    check("/inode-flags", true);
    if !disk::is_on_cairn() {
        inherited("/inode-flags");
    }
    must(fs::create_dir("/inode-tmp"), "directory");
    must(
        cases::namespaces::mount("none", "/inode-tmp", "tmpfs", 0),
        "tmpfs",
    );
    check("/inode-tmp/flags", false);
    must(cases::namespaces::umount("/inode-tmp", 0), "umount");
    must(fs::remove_dir("/inode-tmp"), "rmdir");
}

fn check(path: &str, ext4: bool) {
    let file = must(File::create_new(path), "create");
    let fd = file.as_raw_fd() as u64;
    let get = || {
        let mut flags = 0u32;
        must(
            call(Sys::ioctl, [fd, 0x80086601, &raw mut flags as u64]),
            "get flags",
        );
        flags
    };
    must(file.write_all_at(&[0; 4096], 0), "write");
    let orig = get();
    for flag in [0x10, 0x20] {
        let flags = orig | flag | 0xc0;
        must(
            call(Sys::ioctl, [fd, 0x40086602, &raw const flags as u64]),
            "set flags",
        );
        expect(get(), flags, "flags");
        let touch = call(Sys::utimensat, [fd, 0, 0, 0]);
        if flag == 0x20 {
            expect(touch, Ok(0), "touch append-only");
            expect(call(Sys::fcntl, [fd, 4, 0]), Ok(0), "preserve status");
            expect(call(Sys::fcntl, [fd, 4, 1024]), Err(EPERM), "toggle append");
        } else {
            expect(touch, Err(EPERM), "touch immutable");
            expect(
                call(Sys::copy_file_range, [fd, 0, fd, 0, 1, 0]),
                Err(EPERM),
                "immutable copy destination",
            );
        }
        expect(
            fs::remove_file(path).unwrap_err().raw_os_error(),
            Some(EPERM),
            "unlink",
        );
        expect(
            File::create(path).unwrap_err().raw_os_error(),
            Some(EPERM),
            "truncate",
        );
        if ext4 || flag == 0x20 {
            expect(
                file.set_len(1).err().and_then(|err| err.raw_os_error()),
                Some(EPERM),
                "ftruncate",
            );
        } else {
            must(file.set_len(1), "ftruncate on already open tmpfs file");
        }
        expect(
            fs::hard_link(path, format!("{path}-link"))
                .unwrap_err()
                .raw_os_error(),
            Some(EPERM),
            "link",
        );
        expect(
            fs::rename(path, format!("{path}-new"))
                .unwrap_err()
                .raw_os_error(),
            Some(EPERM),
            "rename",
        );
        if flag == 0x10 && !ext4 {
            must(
                file.write_at(b"i", 0),
                "write through open tmpfs descriptor",
            );
        } else if flag == 0x10 {
            expect(
                file.write_at(b"i", 0).unwrap_err().raw_os_error(),
                Some(EPERM),
                "write immutable",
            );
        } else {
            let append = must(File::options().append(true).open(path), "append");
            must(append.write_at(b"a", 0), "append to append-only file");
        }
        let mut stat = [0u64; 32];
        must(
            call(
                Sys::statx,
                [fd, c"".as_ptr() as u64, 0x1000, 0, stat.as_mut_ptr() as u64],
            ),
            "statx",
        );
        expect(stat[1] & 0x70, u64::from(flag | 0x40), "attributes");
        let mut attr = [0u64; 3];
        let args = [
            fd,
            c"".as_ptr() as u64,
            attr.as_mut_ptr() as u64,
            24,
            0x1000,
        ];
        must(call(Sys::file_getattr, args), "file_getattr");
        expect(attr[0], u64::from((flag >> 1) | 0xc0), "xflags");
        expect(
            xflags(file.as_raw_fd()),
            Ok((flag >> 1) | 0xc0),
            "xflags by ioctl",
        );
        attr[0] = 0;
        must(
            call(
                Sys::file_setattr,
                [fd, c"".as_ptr() as u64, attr.as_ptr() as u64, 24, 0x1000],
            ),
            "file_setattr",
        );
        expect(get(), orig, "cleared");
    }
    must(
        set_xflags(file.as_raw_fd(), FS_XFLAG_NODUMP, 0),
        "set xflags by ioctl",
    );
    expect(get(), orig | 0x40, "flags that the ioctl set");
    // One that only the kernel sets, which is ignored.
    must(
        set_xflags(file.as_raw_fd(), 0x2, 0),
        "clear xflags by ioctl",
    );
    expect(get(), orig, "flags that the ioctl cleared");
    let refused = [(1 << 25, 0), (0, 7)];
    for (flags, project) in refused {
        let set = set_xflags(file.as_raw_fd(), flags, project);
        expect(set, Err(EOPNOTSUPP), "xflags or a project it has not");
    }
    if !ext4 {
        expect(
            set_xflags(file.as_raw_fd(), FS_XFLAG_DAX, 0),
            Err(EOPNOTSUPP),
            "DAX",
        );
    }
    must(fs::remove_file(path), "remove");
}

/// What is made in a directory for persistent memory is for it too, but a
/// directory that moves there stays as it is.
fn inherited(path: &str) {
    let at = |name: &str| format!("{path}/{name}");
    let has = |name: &str| {
        let file = must(File::open(at(name)), name);
        must(xflags(file.as_raw_fd()), "xflags") & FS_XFLAG_DAX != 0
    };
    must(fs::create_dir(path), "mkdir");
    must(fs::create_dir(at("before")), "mkdir");
    let dir = must(File::open(path), "open");
    must(set_xflags(dir.as_raw_fd(), FS_XFLAG_DAX, 0), "DAX");
    must(fs::create_dir(at("dir")), "mkdir");
    must(File::create(at("dir/file")), "create");
    must(File::create(at("before/file")), "create");
    for (name, set) in [
        ("", true),
        ("dir", true),
        ("dir/file", true),
        ("before", false),
        ("before/file", false),
    ] {
        expect(has(name), set, name);
    }
    let file = must(File::open(at("dir/file")), "open");
    must(set_xflags(file.as_raw_fd(), 0, 0), "without DAX");
    expect(has("dir/file"), false, "a file without it again");
    must(fs::remove_dir_all(path), "remove");
}

/// The flags of `struct fsxattr` that `fd` has.
fn xflags(fd: RawFd) -> Result<u32, i32> {
    let mut attr = [u32::MAX; 7];
    let args = [fd as u64, 0x801c_581f, attr.as_mut_ptr() as u64];
    call(Sys::ioctl, args)?;
    expect(&attr[1..], &[0; 6][..], "the rest of the attributes");
    Ok(attr[0])
}

fn set_xflags(fd: RawFd, flags: u32, project: u32) -> Result<u64, i32> {
    let attr = [flags, 0, 0, project, 0, 0, 0];
    call(Sys::ioctl, [fd as u64, 0x401c_5820, attr.as_ptr() as u64])
}
