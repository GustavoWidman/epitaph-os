//! The flag ioctls and file attributes describe the same inode.
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EPERM};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

fn main() {
    check("/inode-flags", true);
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
    must(fs::remove_file(path), "remove");
}
