//! The memory of page tables counts for who ends first when memory runs out:
//! a program can fill a lot of it and have hardly a page of its own.

use std::ffi::c_int;
use std::fs;

use cases::fail;
use cases::memory::{Region, MAP_ANONYMOUS, MAP_PRIVATE, PAGE, PROT_READ};

const MAP_NORESERVE: c_int = 0x4000;
const MADV_NOHUGEPAGE: c_int = 15;
/// What the pages of one last-level table cover.
const TABLE: usize = 512 * PAGE;
const TABLES: usize = 32 << 10;

fn score() -> i64 {
    let text = fs::read_to_string("/proc/self/oom_score").expect("the score");
    text.trim().parse().expect("a number")
}

/// The machine's memory in bytes.
fn all_memory() -> usize {
    let text = fs::read_to_string("/proc/meminfo").expect("meminfo");
    let line = text.lines().find_map(|line| line.strip_prefix("MemTotal:"));
    let kib = line.and_then(|line| line.trim().strip_suffix(" kB"));
    kib.expect("MemTotal").parse::<usize>().expect("a number") * 1024
}

fn main() {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let memory = Region::map(TABLES * TABLE / PAGE, PROT_READ, flags, -1).expect("mapping");
    memory
        .advise(0..memory.pages, MADV_NOHUGEPAGE)
        .expect("no huge pages");
    let before = score();
    for at in (0..TABLES * TABLE).step_by(TABLE) {
        // SAFETY: the mapping may be read from its start to its end.
        unsafe { memory.at.cast::<u8>().add(at).read_volatile() };
    }
    let after = score();
    // The score has two points for three thousandths of the memory.
    let taken = (TABLES * PAGE * 1000 / all_memory()) as i64 * 2 / 3;
    eprintln!("score {before}, then {after}, with {taken} for the tables");
    if after < before + taken * 9 / 10 {
        fail(format!(
            "the score went from {before} to {after}, not {taken} higher"
        ));
    }
}
