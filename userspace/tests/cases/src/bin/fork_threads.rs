//! Several threads at once each fork, exec a shell that exits with a code of
//! the thread's choosing, and wait for that child, round after round. Every
//! child must end with its own code, and once the threads are done no child
//! is left to reap.

use std::ffi::{c_char, c_int, CString};
use std::io;
use std::ptr;
use std::thread;

use cases::{fail, sys};

const THREADS: usize = 4;
const ROUNDS: usize = 25;

extern "C" {
    fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
        -> c_int;
}

fn main() {
    let handles: Vec<_> = (0..THREADS)
        .map(|thread| thread::spawn(move || run_children(thread)))
        .collect();
    for handle in handles {
        handle
            .join()
            .unwrap_or_else(|_| fail("a forking thread panicked"));
    }
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    let left = unsafe { sys::waitpid(-1, &mut status, sys::WNOHANG) };
    if left != -1 || sys::errno() != sys::ECHILD {
        fail(format!(
            "after every child was reaped, waitpid(-1) returned {left}: {}",
            io::Error::last_os_error()
        ));
    }
}

fn run_children(thread: usize) {
    for round in 0..ROUNDS {
        let code = (thread * ROUNDS + round) % 200 + 1;
        let script = CString::new(format!("exit {code}")).unwrap();
        let argv = [
            c"/bin/sh".as_ptr(),
            c"-c".as_ptr(),
            script.as_ptr(),
            ptr::null(),
        ];
        let envp = [ptr::null::<c_char>()];
        // SAFETY: the child calls only `execve` and `_exit`, which are safe
        // after a fork from a threaded process; every pointer it passes was
        // built before the fork.
        let pid = match unsafe { sys::fork() } {
            -1 => fail(format!("fork failed: {}", io::Error::last_os_error())),
            0 => unsafe {
                execve(c"/bin/sh".as_ptr(), argv.as_ptr(), envp.as_ptr());
                sys::_exit(127)
            },
            pid => pid,
        };
        let status = sys::wait(pid);
        match sys::exit_code(status) {
            Some(got) if got == code as c_int => {}
            _ => fail(format!(
                "thread {thread} round {round}: `sh -c 'exit {code}'` ended with wait status {status:#x}"
            )),
        }
    }
}
