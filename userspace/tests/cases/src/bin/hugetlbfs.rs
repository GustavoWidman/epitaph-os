//! An empty huge page pool still permits creating hugetlbfs files.
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;

use cases::pseudo::Mount;
use cases::raw::{call, Sys, EINVAL, ENOMEM, EPERM};

const HUGE: u64 = 2 << 20;
const COUNT: &str = "/proc/sys/vm/nr_hugepages";

fn main() {
    cases::namespaces::with_sys(|| {
        let dir = "/sys/kernel/mm/hugepages/hugepages-2048kB";
        for name in [
            "free_hugepages",
            "nr_hugepages",
            "resv_hugepages",
            "surplus_hugepages",
            "nr_overcommit_hugepages",
        ] {
            assert_eq!(fs::read_to_string(format!("{dir}/{name}")).unwrap(), "0\n");
        }
        let info = fs::read_to_string("/proc/meminfo").unwrap();
        for (key, expected) in [
            ("HugePages_Total:", "0"),
            ("HugePages_Free:", "0"),
            ("HugePages_Rsvd:", "0"),
            ("HugePages_Surp:", "0"),
            ("Hugepagesize:", "2048 kB"),
            ("Hugetlb:", "0 kB"),
        ] {
            let value = info
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap();
            assert_eq!(value.trim(), expected, "{key}");
        }
        let count = || {
            fs::read_to_string(COUNT)
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap()
        };
        assert_eq!(count(), 0);
        let mut inherited = fs::File::create(COUNT).unwrap();
        cases::identity::isolated(|| {
            cases::identity::become_user(1000, 1000, &[]);
            assert_eq!(
                inherited.write_all(b"1").unwrap_err().raw_os_error(),
                Some(EPERM)
            );
        });
        for bad in ["-1", "+1", "08", "invalid"] {
            assert_eq!(
                fs::write(COUNT, bad).unwrap_err().raw_os_error(),
                Some(EINVAL)
            );
        }
        fs::write(COUNT, "0x0").unwrap();
        fs::write(COUNT, "1").unwrap();
        let reserved = count();
        fs::write(COUNT, "0").unwrap();
        assert_eq!(count(), 0);
        assert!(reserved <= 1);
        if cases::turns::is_epitaph() {
            assert_eq!(reserved, 0);
        }
        let mount = Mount::new("hugetlbfs", 0x958458f6, 0o755, HUGE);
        for bad in [
            "pagesize=4K",
            "unknown",
            "size=bad",
            "nr_inodes=no",
            "min_size=2M,size=0",
            "mode=800",
        ] {
            assert_eq!(mount.open(bad), Err(EINVAL), "{bad}");
        }
        assert_eq!(mount.open("min_size=2M"), Err(ENOMEM));
        mount
            .open("size=50%,min_size=0,nr_inodes=4,pagesize=2048K,mode=1770,uid=12,gid=14")
            .unwrap();
        mount.owner(0o1770, 12, 14);
        mount.close();
        mount.open("pagesize=2M").unwrap();
        let path = format!("{}/file", mount.path);
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        assert_eq!(file.set_len(4096).unwrap_err().raw_os_error(), Some(EINVAL));
        file.set_len(HUGE).unwrap();
        for flags in [1, 2] {
            assert_eq!(
                call(Sys::mmap, [0, HUGE, 3, flags, file.as_raw_fd() as u64, 0]),
                Err(ENOMEM)
            );
        }
        drop(file);
        fs::remove_file(path).unwrap();
        mount.close();
    });
}
