// standalone: Executes a copy of itself.
//! A thread that waits for the child of its `vfork` ends when another thread
//! runs a program: that does not wait for the child.

use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys};
use cases::supervise::{end_with_parent, until};
use cases::trace::wait_status;
use cases::{fail, sys};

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
const CLONE_VFORK: c_int = 0x4000;
const STACK: usize = 64 << 10;
/// What the child ends with once it is let go.
const LET_GO: u64 = 5;

/// The two ends of the pipe that holds the child.
static HOLD: [AtomicI32; 2] = [AtomicI32::new(-1), AtomicI32::new(-1)];
/// The process number of the child.
static CHILD: AtomicI32 = AtomicI32::new(0);

/// The child, which shares the memory of its parent, and so makes nothing
/// but system calls.
extern "C" fn held(_: *mut c_void) -> c_int {
    let mut byte = 0u8;
    let fd = HOLD[0].load(Ordering::Relaxed) as u64;
    CHILD.store(call(Sys::getpid, []).unwrap_or(0) as i32, Ordering::Release);
    let _ = call(Sys::read, [fd, &raw mut byte as u64, 1]);
    let _ = call(Sys::exit_group, [LET_GO]);
    0
}

fn execute(arguments: &[&str]) -> ! {
    let words: Vec<_> = arguments.iter().map(|word| text(word)).collect();
    let mut argv: Vec<u64> = words.iter().map(at).collect();
    argv.push(0);
    let program = text("/proc/self/exe");
    let result = call(Sys::execve, [at(&program), argv.as_ptr() as u64, 0]);
    fail(format!("execve: {result:?}"));
}

/// The program, which has the child for its own.
fn heir(child: &str, fd: &str) {
    let (child, fd): (i32, i32) = (child.parse().unwrap(), fd.parse().unwrap());
    expect(
        must(wait_status(child, sys::WNOHANG), "wait4").0,
        0,
        "the child lives",
    );
    expect(
        call(Sys::write, [fd as u64, at(&text("x")), 1]),
        Ok(1),
        "write",
    );
    let status = must(wait_status(child, 0), "wait4").1;
    expect(sys::exit_code(status), Some(LET_GO as i32), "the child");
}

fn vfork_and_exec() -> c_int {
    end_with_parent();
    let (read, write) = sys::pipe_pair();
    HOLD[0].store(read, Ordering::Relaxed);
    HOLD[1].store(write, Ordering::Relaxed);
    std::thread::spawn(|| {
        until("a child", || CHILD.load(Ordering::Acquire) != 0);
        // The other thread is waiting by then.
        std::thread::sleep(Duration::from_millis(20));
        let child = CHILD.load(Ordering::Relaxed).to_string();
        let write = HOLD[1].load(Ordering::Relaxed).to_string();
        execute(&["vfork-exec", &child, &write])
    });
    let mut stack = vec![0u128; STACK / 16];
    let flags = CLONE_VM | CLONE_VFORK | sys::SIGCHLD;
    // SAFETY: the stack is the child's alone, and lives until it is done
    // with it: this thread goes on only then.
    unsafe {
        let top = stack.as_mut_ptr_range().end;
        clone(held, top.cast(), flags, std::ptr::null_mut());
    }
    fail("the thread went on after its vfork");
}

fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if let [child, fd] = &arguments[..] {
        return heir(child, fd);
    }
    let parent = sys::spawn(vfork_and_exec);
    let mut status = 0;
    until("a program run beside a vfork", || {
        let (ended, how) = must(wait_status(parent, sys::WNOHANG), "wait4");
        status = how;
        ended == parent
    });
    expect(status, 0, "the program");
}
