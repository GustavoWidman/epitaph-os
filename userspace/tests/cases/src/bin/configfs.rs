use cases::{pseudo::Mount, raw::EINVAL};

fn main() {
    cases::namespaces::with_sys(|| {
        assert!(std::path::Path::new("/sys/kernel/config").is_dir());
        let fs = Mount::new("configfs", 0x62656570, 0o755, 4096);
        assert_eq!(fs.open("mode=0700"), Err(EINVAL));
    });
}
