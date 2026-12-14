use std::ffi::{c_char, c_int, CStr};

use cases::fail;

/// musl's `struct utsname`: six NUL-terminated fields of 65 bytes, `machine`
/// being the fifth.
type Utsname = [[c_char; 65]; 6];
const MACHINE: usize = 4;

extern "C" {
    fn uname(buf: *mut Utsname) -> c_int;
}

fn main() {
    let mut buf: Utsname = [[0; 65]; 6];
    // SAFETY: `buf` has the layout of musl's `struct utsname`.
    if unsafe { uname(&mut buf) } != 0 {
        fail(format!("uname failed: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: the kernel NUL-terminates every field.
    let machine = unsafe { CStr::from_ptr(buf[MACHINE].as_ptr()) }.to_string_lossy();
    let expected = std::env::consts::ARCH;
    if machine != expected {
        fail(format!(
            "uname machine is {machine:?}, expected {expected:?}"
        ));
    }
}
