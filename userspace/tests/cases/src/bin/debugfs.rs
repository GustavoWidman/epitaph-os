use cases::pseudo::Mount;

fn main() {
    cases::namespaces::with_sys(|| {
        assert!(std::path::Path::new("/sys/kernel/debug").is_dir());
        let fs = Mount::new("debugfs", 0x64626720, 0o700, 4096);
        fs.open("unknown=1").unwrap();
        fs.close();
        fs.tracing();
    });
}
