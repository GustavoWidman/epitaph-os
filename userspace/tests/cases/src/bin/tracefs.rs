use cases::{pseudo::Mount, raw::EINVAL};

fn main() {
    cases::namespaces::with_sys(|| {
        assert!(std::path::Path::new("/sys/kernel/tracing").is_dir());
        let fs = Mount::new("tracefs", 0x74726163, 0o700, 4096);
        assert_eq!(fs.open("unknown=1"), Err(EINVAL));
        fs.tracing();
    });
}
