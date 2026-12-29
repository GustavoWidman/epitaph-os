//! Gives the kernel secrets, and has it start another one. The host looks for
//! them in all of the machine's memory: before the start, when they must be
//! there, and under the next kernel, where nobody has them any more.
//!
//! The program must not have them either by then. It gives no memory back that
//! it has not wiped, and tells the host the secrets with every bit turned.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io;
use std::sync::atomic::{compiler_fence, Ordering};

use cases::identity::{expect, must};
use cases::keys::{ctl, one, two, JOIN_SESSION, LINK, REVOKE, SESSION, USER};
use cases::raw::{at, call, text, Sys};
use disk::next::{self, say, Next, INIT};

/// How many secrets of a kind there are, as some may lie where the next kernel
/// happens to put something.
const COUNT: usize = 16;

struct Wiping;

// SAFETY: every block comes from the system's allocator and goes back there.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the block is the caller's until it goes back.
        unsafe {
            wipe(std::slice::from_raw_parts_mut(block, layout.size()));
            System.dealloc(block, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Wiping = Wiping;

fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: the byte is the caller's.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => without_them(),
        _ => with_them(),
    }
}

/// The first kernel, which has all of them when the next one starts.
fn with_them() -> ! {
    has_keys();
    wait_for_look("kernel 1 has secrets");
    next::start_again()
}

/// The second kernel, which has none until it gets a new one. It leaves that to
/// the third with this program.
fn without_them() -> ! {
    wait_for_look("kernel 2 has none");
    let next = Next::found();
    next.load(1);
    let keys = has_keys();
    wait_for_look("kernel 2 has secrets");
    expect(next::reboot(), Ok(0), "going on under another kernel");
    for key in keys {
        must(one(REVOKE, key), "revoking a key that went on");
    }
    wait_for_look("kernel 3 has none");
    loop {
        std::thread::park();
    }
}

/// Has the host look for what it was told of, and waits until it has.
fn wait_for_look(what: &str) {
    say(what);
    must(io::stdin().read_line(&mut String::new()), "the host's word");
}

/// `len` bytes that nobody knows, of which the host is told as the secret
/// `name`.
fn secret(name: &str, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    let args = [bytes.as_mut_ptr() as u64, len as u64, 0];
    expect(call(Sys::getrandom, args), Ok(len as u64), "getrandom");
    let turned: String = bytes.iter().map(|byte| format!("{:02x}", !byte)).collect();
    say(&format!("secret {name} {turned}"));
    bytes
}

/// Keys in the user's keyring.
fn has_keys() -> [i32; COUNT] {
    must(ctl(JOIN_SESSION, [0; 4]), "a session");
    must(two(LINK, USER, SESSION), "the user's keyring in it");
    std::array::from_fn(|number| {
        let (kind, name) = (text("user"), text(&format!("token-{number}")));
        let payload = secret("key", 96);
        let args = [
            at(&kind),
            at(&name),
            payload.as_ptr() as u64,
            payload.len() as u64,
            USER as u64,
        ];
        must(call(Sys::add_key, args), "add_key") as i32
    })
}
