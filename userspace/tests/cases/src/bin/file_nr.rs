//! The system-wide file count rises with new open descriptions and falls
//! when their last descriptors close. Linux updates it in batches.
use std::fs::{self, File};

fn allocated() -> u64 {
    let read = |name| fs::read_to_string(format!("/proc/sys/fs/{name}")).unwrap();
    let counts = read("file-nr");
    let mut fields = counts.split_whitespace();
    let used = fields.next().unwrap().parse().unwrap();
    assert_eq!(fields.next(), Some("0"));
    assert_eq!(fields.next(), Some(read("file-max").trim()));
    assert_eq!(fields.next(), None);
    used
}

fn main() {
    let before = allocated();
    let files: Vec<_> = (0..512).map(|_| File::open("/dev/null").unwrap()).collect();
    let during = allocated();
    assert!(during > before);
    drop(files);
    assert!(allocated() < during);
}
