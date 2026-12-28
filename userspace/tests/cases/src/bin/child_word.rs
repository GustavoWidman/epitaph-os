//! The word that `set_tid_address` names is cleared, and who waits for it
//! woken, when a child leaves the memory that it shares with its maker: by its
//! end or by running another program. A child with memory of its own leaves
//! the word that `CLONE_CHILD_CLEARTID` names alone, also in a shared mapping.

use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

use cases::identity::{expect, isolated, must};
use cases::ipc::expect_success;
use cases::raw::{at, call, text, Sys, EAGAIN};
use cases::supervise::{clone3, shared, CloneArgs};
use cases::sys;

extern "C" {
    fn clone(
        body: extern "C" fn(*mut c_void) -> c_int,
        stack: *mut c_void,
        flags: c_int,
        argument: *mut c_void,
        ...
    ) -> c_int;
}

const CLONE_VM: c_int = 0x100;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const STACK: usize = 64 << 10;
const HELD: u32 = 1;

static WORD: AtomicU32 = AtomicU32::new(HELD);

/// The child shares the memory of its parent, and so makes nothing but
/// system calls.
extern "C" fn end(_: *mut c_void) -> c_int {
    let _ = call(Sys::set_tid_address, [WORD.as_ptr() as u64]);
    let _ = call(Sys::exit_group, [0]);
    1
}

extern "C" fn execute(argv: *mut c_void) -> c_int {
    // SAFETY: the parent has the path and the null pointer after it.
    let path = unsafe { *argv.cast::<u64>() };
    let _ = call(Sys::set_tid_address, [WORD.as_ptr() as u64]);
    let _ = call(Sys::execve, [path, argv as u64, 0]);
    let _ = call(Sys::exit_group, [1]);
    1
}

/// Waits until the word is cleared, for as long as somebody wakes it.
fn wait_for_word(what: &str) {
    const FUTEX_WAIT: u64 = 0;
    let limit = [5u64, 0];
    while WORD.load(SeqCst) == HELD {
        let word = WORD.as_ptr() as u64;
        let args = [word, FUTEX_WAIT, HELD.into(), limit.as_ptr() as u64];
        let woken = call(Sys::futex, args);
        if woken != Err(EAGAIN) {
            expect(woken, Ok(0), what);
        }
    }
}

fn shares(body: extern "C" fn(*mut c_void) -> c_int, what: &str) {
    let path = text("/bin/true");
    let mut argv = [at(&path), 0];
    let mut stack = vec![0u128; STACK / 16];
    WORD.store(HELD, SeqCst);
    // SAFETY: the stack is the child's alone, and it and the arguments live
    // until the child has ended.
    let pid = unsafe {
        let top = stack.as_mut_ptr_range().end;
        let argument = argv.as_mut_ptr().cast();
        clone(body, top.cast(), CLONE_VM | sys::SIGCHLD, argument)
    };
    assert!(pid > 0, "clone failed with error {}", sys::errno());
    wait_for_word(what);
    expect_success(pid, what);
}

fn has_its_own() {
    let [word] = shared();
    word.store(HELD.into(), SeqCst);
    let args = CloneArgs {
        flags: CLONE_CHILD_CLEARTID,
        child_tid: word.as_ptr() as u64,
        ..CloneArgs::fork()
    };
    let child = must(clone3(&args, || 0), "clone3");
    expect_success(child, "a child with memory of its own");
    expect(word.load(SeqCst), HELD.into(), "its word");
}

fn main() {
    isolated(|| shares(end, "a child that ends"));
    isolated(|| shares(execute, "a child that runs another program"));
    isolated(has_its_own);
}
