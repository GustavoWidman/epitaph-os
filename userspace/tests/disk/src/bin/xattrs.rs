//! Extended attributes on ext4: those debugfs set on `/fixtures/xattr/file`
//! (one in the inode, an empty one, and one too large for the inode) and on
//! a directory list and read back, a link is followed by `getxattr` and not
//! by `lgetxattr`, a missing name and a short buffer fail as Linux fails
//! them, and a name set on a new file reads back.

use std::ffi::{c_char, c_int, c_void, CString};
use std::io;

use cases::fail;

const ERANGE: i32 = 34;
const ENODATA: i32 = 61;

extern "C" {
    fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize)
        -> isize;
    fn lgetxattr(
        path: *const c_char,
        name: *const c_char,
        value: *mut c_void,
        size: usize,
    ) -> isize;
    fn listxattr(path: *const c_char, list: *mut c_char, size: usize) -> isize;
    fn llistxattr(path: *const c_char, list: *mut c_char, size: usize) -> isize;
    fn setxattr(
        path: *const c_char,
        name: *const c_char,
        value: *const c_void,
        size: usize,
        flags: c_int,
    ) -> c_int;
}

type Get = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_void, usize) -> isize;
type List = unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> isize;

fn c(text: &str) -> CString {
    CString::new(text).expect("no NUL")
}

/// The value of `name` on `path` through `get`, read with a buffer of
/// `size` bytes.
fn value(get: Get, path: &str, name: &str, size: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; size];
    // SAFETY: both strings are NUL-terminated and `buf` holds `size` bytes.
    let n = unsafe {
        get(
            c(path).as_ptr(),
            c(name).as_ptr(),
            buf.as_mut_ptr().cast(),
            size,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// The names on `path` through `list`, sorted.
fn names(list: List, path: &str) -> Vec<String> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: `path` is NUL-terminated and `buf` holds 4096 bytes.
    let n = unsafe { list(c(path).as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        fail(format!(
            "listing the names on {path} failed: {}",
            io::Error::last_os_error()
        ));
    }
    let mut names: Vec<String> = buf[..n as usize]
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect();
    names.sort();
    names
}

fn expect_value(get: Get, path: &str, name: &str, want: &[u8]) {
    match value(get, path, name, 1024) {
        Ok(got) if got == want => {}
        Ok(got) => fail(format!(
            "{name} on {path} is {:?}, not {:?}",
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(want)
        )),
        Err(err) => fail(format!("reading {name} on {path} failed: {err}")),
    }
}

fn expect_error(result: io::Result<Vec<u8>>, errno: i32, what: &str) {
    match result {
        Err(err) if err.raw_os_error() == Some(errno) => {}
        other => fail(format!("{what} gave {other:?}, not errno {errno}")),
    }
}

fn main() {
    let file = "/fixtures/xattr/file";
    let link = "/fixtures/xattr/link";
    let long = "0123456789".repeat(30);

    let got = names(listxattr, file);
    if got != ["user.color", "user.empty", "user.long"] {
        fail(format!("{file} lists {got:?}"));
    }
    expect_value(getxattr, file, "user.color", b"blue");
    expect_value(getxattr, file, "user.empty", b"");
    expect_value(getxattr, file, "user.long", long.as_bytes());
    expect_value(getxattr, "/fixtures/xattr/dir", "user.kind", b"directory");

    match value(getxattr, file, "user.long", 0) {
        Ok(got) if got.is_empty() => {}
        other => fail(format!("asking the size of user.long gave {other:?}")),
    }
    // SAFETY: a size query: no buffer, size 0.
    let size = unsafe {
        getxattr(
            c(file).as_ptr(),
            c("user.long").as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size != 300 {
        fail(format!("user.long has size {size}, not 300"));
    }
    expect_error(
        value(getxattr, file, "user.long", 299),
        ERANGE,
        "a 299-byte buffer for user.long",
    );
    expect_error(
        value(getxattr, file, "user.missing", 64),
        ENODATA,
        "reading user.missing",
    );

    expect_value(getxattr, link, "user.color", b"blue");
    expect_error(
        value(lgetxattr, link, "user.color", 64),
        ENODATA,
        "lgetxattr of the link",
    );
    let got = names(llistxattr, link);
    if !got.is_empty() {
        fail(format!("the link itself lists {got:?}"));
    }

    // The root takes new names, which read back and go again.
    let probe = "/xattr-probe";
    std::fs::write(probe, b"probe").unwrap_or_else(|err| fail(format!("creating {probe}: {err}")));
    // SAFETY: both strings are NUL-terminated and the value is 1 byte.
    let set = unsafe {
        setxattr(
            c(probe).as_ptr(),
            c("user.new").as_ptr(),
            b"x".as_ptr().cast(),
            1,
            0,
        )
    };
    if set != 0 {
        fail(format!(
            "setxattr on the root failed: {}",
            io::Error::last_os_error()
        ));
    }
    expect_value(getxattr, probe, "user.new", b"x");
    std::fs::remove_file(probe).unwrap_or_else(|err| fail(format!("removing {probe}: {err}")));
}
