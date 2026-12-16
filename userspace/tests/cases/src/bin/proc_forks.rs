//! The processes line counts every successful fork and clone since boot,
//! including threads, even after they have been reaped.
use cases::identity::isolated;

fn forks() -> u64 {
    std::fs::read_to_string("/proc/stat")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("processes "))
        .unwrap()
        .parse()
        .unwrap()
}

fn main() {
    let before = forks();
    isolated(|| {});
    let after = forks();
    assert!(after > before);
    std::thread::spawn(|| {}).join().unwrap();
    assert!(forks() > after);
}
