//! A futex in a shared mapping of a file on a disk is the same word for
//! everyone after its page left memory and came back while a thread slept.

use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_RW};
use cases::raw::{call, Sys};
use cases::supervise::until;
use cases::sys;

const PATH: &str = "/futex-file";
const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;

fn map() -> Region {
    let mut options = OpenOptions::new();
    let file = must(options.read(true).write(true).open(PATH), "open");
    must(
        Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd()),
        "map the file",
    )
}

fn main() {
    let group = Group::new("futex-file", "+memory");
    let waiter = spawn_in(&group, || {
        must(fs::write(PATH, [1; PAGE]), "write");
        let word = map();
        let args = [word.at as u64, FUTEX_WAIT, 0x0101_0101, 0, 0, 0];
        i32::from(call(Sys::futex, args) != Ok(0))
    });
    let stat = format!("/proc/{waiter}/stat");
    until("the waiter sleeps", || {
        let sleeps = |stat: String| stat.contains(") S ");
        fs::exists(PATH).unwrap_or(false) && fs::read_to_string(&stat).is_ok_and(sleeps)
    });
    // The page is written back first, and one that was used is spared once.
    until("the page leaves memory", || {
        let _ = group.write("memory.reclaim", "64M");
        map().resident() == Ok(vec![false])
    });
    // Its frame was freed last, and would be the next one that is used.
    let others = Region::anonymous(1024, MAP_PRIVATE);
    (0..1024).for_each(|page| others.set(page, 1));
    let woken = || call(Sys::futex, [map().at as u64, FUTEX_WAKE, 1, 0, 0, 0]) == Ok(1);
    until("a wake finds the waiter", woken);
    expect(sys::wait(waiter), 0, "the wait");
}
