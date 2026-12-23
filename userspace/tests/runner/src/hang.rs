//! What the threads of a test are doing, for one that does not end.

use std::fmt::Write;
use std::{fs, thread, time::Duration};

/// The most threads that are shown, and calls of each.
const MOST_THREADS: usize = 64;
const MOST_CALLS: usize = 16;
const STATUS: [&str; 6] = ["Name", "State", "PPid", "SigPnd", "ShdPnd", "SigBlk"];

/// Whether the kernel is Epitaph, and not the Linux that judges the tests.
pub fn is_epitaph() -> bool {
    let version = fs::read_to_string("/proc/version").unwrap_or_default();
    version.contains("(epitaph)")
}

/// Has Epitaph print what every CPU and task is doing. Linux prints pages for
/// each task then, so it is not asked.
pub fn ask_kernel() {
    if is_epitaph() {
        let _ = fs::write("/proc/sysrq-trigger", "t");
    }
}

/// A line for each thread of the processes from `first` on: the test and those
/// that came after it.
pub fn look(first: u32) -> String {
    let threads = numbers("/proc").into_iter().filter(|&pid| pid >= first);
    let threads = threads.flat_map(|pid| {
        let task = format!("/proc/{pid}/task");
        let of = |tid| format!("{task}/{tid}");
        numbers(&task).into_iter().map(of).collect::<Vec<_>>()
    });
    let threads: Vec<String> = threads.take(MOST_THREADS).collect();
    let read = |thread: &str, file| fs::read_to_string(format!("{thread}/{file}"));
    // How long it ran and waited for a CPU, in ns, and how often it got one.
    let times = |thread: &str| read(thread, "schedstat").unwrap_or_default();
    let before: Vec<String> = threads.iter().map(|thread| times(thread)).collect();
    thread::sleep(Duration::from_millis(100));
    let mut out = String::new();
    for (thread, before) in threads.iter().zip(before) {
        let status = read(thread, "status").unwrap_or_default();
        let status = status.lines().filter(|line| {
            let key = line.split_once(':').map_or("", |(key, _)| key);
            STATUS.contains(&key)
        });
        let status: Vec<String> = status.map(|line| line.replace(":\t", " ")).collect();
        let [call, channel, stack] =
            ["syscall", "wchan", "stack"].map(|file| read(thread, file).unwrap_or_default());
        let _ = write!(
            out,
            "{thread}: {}, times {} and 100 ms later {}, in {channel}: {}",
            status.join(", "),
            before.trim(),
            times(thread).trim(),
            call.trim(),
        );
        for call in stack.lines().take(MOST_CALLS) {
            let _ = write!(out, " < {}", call.trim_start_matches("[<0>] "));
        }
        out.push('\n');
    }
    out
}

/// The entries of `dir` that are numbers.
pub fn numbers(dir: &str) -> Vec<u32> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    let numbers = entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    numbers.collect()
}
