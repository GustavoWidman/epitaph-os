//! Checks common to the filesystems mounted by sysinit.target.
use std::fs;
use std::os::unix::fs::MetadataExt;

use crate::raw::{at, call, text, Sys, EINVAL};

pub struct Mount {
    pub path: String,
    kind: &'static str,
}

impl Mount {
    pub fn new(kind: &'static str, magic: u64, mode: u32, block: u64) -> Self {
        let filesystems = fs::read_to_string("/proc/filesystems").unwrap();
        assert!(filesystems
            .lines()
            .any(|line| line == format!("nodev\t{kind}")));
        let path = format!("/tmp/{kind}");
        fs::create_dir_all(&path).unwrap();
        let mount = Self { path, kind };
        mount.open("").unwrap();
        mount.owner(mode, 0, 0);
        let mut stat = [0u64; 15];
        call(
            Sys::statfs,
            [at(&text(&mount.path)), stat.as_mut_ptr() as u64],
        )
        .unwrap();
        assert_eq!((stat[0], stat[1]), (magic, block));
        mount.close();
        mount
    }

    pub fn open(&self, options: &str) -> Result<u64, i32> {
        let (name, dir, opts) = (text(self.kind), text(&self.path), text(options));
        call(Sys::mount, [at(&name), at(&dir), at(&name), 0, at(&opts)])
    }

    pub fn owner(&self, mode: u32, uid: u32, gid: u32) {
        let stat = fs::metadata(&self.path).unwrap();
        assert!(stat.is_dir());
        assert_eq!(
            (stat.mode() & 0o7777, stat.uid(), stat.gid()),
            (mode, uid, gid)
        );
    }

    pub fn close(&self) {
        crate::namespaces::umount(&self.path, 0).unwrap();
    }

    pub fn tracing(&self) {
        for bad in ["mode=888", "uid=bad", "gid=-1"] {
            assert_eq!(self.open(bad), Err(EINVAL), "{bad}");
        }
        self.open("mode=0750,uid=12,gid=14").unwrap();
        self.owner(0o750, 12, 14);
        self.close();
        // These mounts share a superblock. Restore its initial attributes.
        self.open("mode=0700,uid=0,gid=0").unwrap();
        self.owner(0o700, 0, 0);
        self.close();
    }
}
