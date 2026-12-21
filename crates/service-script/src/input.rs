//! Bash read consumes exactly through its delimiter, even on a pipe.
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt;

/// An error leaves the variables alone. The end of the input does not.
pub(super) fn read(
    raw: bool,
    nul: bool,
    ifs: &[u8],
    names: usize,
) -> io::Result<(i32, Vec<OsString>)> {
    let mut bytes = Vec::new();
    let mut escaped = Vec::new();
    let mut quote = false;
    let delimiter = if nul { 0 } else { b'\n' };
    let status = loop {
        let mut byte = 0u8;
        // SAFETY: a single byte is writable until read returns.
        let count = crate::sys::retry(|| {
            crate::sys::check(unsafe { libc::read(0, (&mut byte as *mut u8).cast(), 1) } as i32)
        })?;
        if count == 0 {
            break 1;
        }
        if !quote && byte == delimiter {
            break 0;
        }
        if byte == 0 {
            continue;
        }
        if !raw && !quote && byte == b'\\' {
            quote = true;
            continue;
        }
        if !(quote && byte == b'\n') {
            bytes.push(byte);
            escaped.push(quote);
        }
        quote = false;
    };
    if names == 0 {
        return Ok((status, vec![OsString::from_vec(bytes)]));
    }
    let sep = |i: usize| i < bytes.len() && !escaped[i] && ifs.contains(&bytes[i]);
    let ws = |i: usize| sep(i) && b" \t\n".contains(&bytes[i]);
    let mut at = 0;
    let mut result = Vec::new();
    for index in 0..names {
        while ws(at) {
            at += 1;
        }
        let start = at;
        while at < bytes.len() && !sep(at) {
            at += 1;
        }
        let mut end = at;
        while ws(at) {
            at += 1;
        }
        if sep(at) {
            at += 1;
        }
        while ws(at) {
            at += 1;
        }
        if index + 1 == names && at < bytes.len() {
            end = bytes.len();
            while end > start && ws(end - 1) {
                end -= 1;
            }
        }
        result.push(OsString::from_vec(bytes[start..end].to_vec()));
    }
    Ok((status, result))
}
