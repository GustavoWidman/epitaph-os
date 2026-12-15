//! Landlock: the signal that a child asks for when its parent ends does not
//! leave the domain of the parent.

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::landlock::{limited, Rules, SIGNAL};
use cases::raw::{call, Sys};
use cases::signals::{block, take_within};
use cases::supervise::{shared, until};
use cases::sys;

const PR_SET_PDEATHSIG: u64 = 1;
const WAITS: usize = 0;
const DONE: usize = 1;
const TOOK: usize = 2;

/// Whether a child outside the domain of its parent hears of its end.
fn heard(confined: bool) -> bool {
    let notes = shared::<3>();
    limited("a parent", || {
        sys::spawn(|| {
            block(&[sys::SIGUSR1]);
            let signal = sys::SIGUSR1 as u64;
            must(
                call(Sys::prctl, [PR_SET_PDEATHSIG, signal, 0, 0, 0]),
                "prctl",
            );
            notes[WAITS].store(1, SeqCst);
            let took = take_within(sys::SIGUSR1, Duration::from_millis(500));
            notes[TOOK].store(took.is_some().into(), SeqCst);
            notes[DONE].store(1, SeqCst);
            0
        });
        until("the child asks", || notes[WAITS].load(SeqCst) == 1);
        if confined {
            Rules::new(0, 0, SIGNAL).enforce();
        }
    });
    until("the child is done", || notes[DONE].load(SeqCst) == 1);
    notes[TOOK].load(SeqCst) == 1
}

fn main() {
    expect(heard(false), true, "the end of a free parent");
    expect(heard(true), false, "the end of a confined parent");
}
