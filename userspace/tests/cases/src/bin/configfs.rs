use cases::{pseudo::Mount, raw::EINVAL};

fn main() {
    cases::namespaces::with_sys(|| {
        assert!(std::path::Path::new("/sys/kernel/config").is_dir());
        let fs = Mount::new("configfs", 0x62656570, 0o755, 4096);
        assert_eq!(fs.open("mode=0700"), Err(EINVAL));
        // Another without options, which nfs-utils mounts.
        let pipes = Mount::new("rpc_pipefs", 0x67596969, 0o555, 4096);
        assert_eq!(pipes.open("mode=0700"), Err(EINVAL));
        // Its daemons watch these for a pipe, and end if they are missing.
        pipes.open("").unwrap();
        for watched in ["nfs", "nfsd"] {
            let path = format!("{}/{watched}", pipes.path);
            assert!(std::path::Path::new(&path).is_dir(), "{watched}");
            let is_listed = std::fs::read_dir(&pipes.path)
                .unwrap()
                .any(|entry| entry.unwrap().file_name() == *watched);
            assert!(is_listed, "{watched}");
        }
        pipes.close();
    });
}
