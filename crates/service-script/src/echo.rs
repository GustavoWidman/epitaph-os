//! Echo processes options after expansion. Escapes can produce arbitrary
//! bytes, even NUL, which cannot occur in a shell variable.
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

pub(super) fn render(args: &[OsString], locale: &OsStr) -> Vec<u8> {
    let mut newline = true;
    let mut escapes = false;
    let mut output = Vec::new();
    let mut options = true;
    for word in args {
        let bytes = word.as_bytes();
        if options {
            if bytes.starts_with(b"-")
                && bytes.len() > 1
                && bytes[1..].iter().all(|c| matches!(c, b'n' | b'e' | b'E'))
            {
                for flag in &bytes[1..] {
                    if *flag == b'n' {
                        newline = false;
                    } else {
                        escapes = *flag == b'e';
                    }
                }
                continue;
            }
            options = false;
        } else {
            output.push(b' ');
        }
        if escapes {
            if !expand(bytes, locale, &mut output) {
                return output;
            }
        } else {
            output.extend_from_slice(bytes);
        }
    }
    if newline {
        output.push(b'\n');
    }
    output
}

pub(super) fn expand(mut bytes: &[u8], locale: &OsStr, out: &mut Vec<u8>) -> bool {
    while let Some((&b, rest)) = bytes.split_first() {
        bytes = rest;
        if b != b'\\' || bytes.is_empty() {
            out.push(b);
            continue;
        }
        let code = bytes[0];
        bytes = &bytes[1..];
        let byte = match code {
            b'a' => 7,
            b'b' => 8,
            b'e' | b'E' => 27,
            b'f' => 12,
            b'n' => 10,
            b'r' => 13,
            b't' => 9,
            b'v' => 11,
            b'\\' => b'\\',
            b'c' => return false,
            b'0' | b'x' | b'u' | b'U' => {
                let (radix, limit) = match code {
                    b'0' => (8, 3),
                    b'x' => (16, 2),
                    b'u' => (16, 4),
                    _ => (16, 8),
                };
                let mut value = 0;
                let mut count = 0;
                for digit in bytes.iter().take(limit) {
                    let Some(n) = char::from(*digit).to_digit(radix) else {
                        break;
                    };
                    value = value * radix + n;
                    count += 1;
                }
                bytes = &bytes[count..];
                if count == 0 && code != b'0' {
                    out.extend_from_slice(&[b'\\', code]);
                } else if matches!(code, b'u' | b'U') && value > 127 {
                    unicode(value, locale, out);
                } else {
                    out.push(value as u8);
                }
                continue;
            }
            _ => {
                out.extend_from_slice(&[b'\\', code]);
                continue;
            }
        };
        out.push(byte);
    }
    true
}

// Bash prints a canonical escape in the C locale. Its UTF-8 encoder
// accepts surrogate code points and the historical five/six-byte forms.
fn unicode(mut value: u32, locale: &OsStr, out: &mut Vec<u8>) {
    if value > i32::MAX as u32 {
        return;
    }
    if matches!(locale.as_bytes(), b"C" | b"POSIX") {
        use std::io::Write;
        if value <= 0xffff {
            let _ = write!(out, "\\u{value:04X}");
        } else {
            let _ = write!(out, "\\U{value:08X}");
        }
        return;
    }
    let len = match value {
        0..=0x7ff => 2,
        0x800..=0xffff => 3,
        0x10000..=0x1fffff => 4,
        0x200000..=0x3ffffff => 5,
        _ => 6,
    };
    let mut buf = [0; 6];
    for byte in buf[1..len].iter_mut().rev() {
        *byte = 0x80 | (value as u8 & 63);
        value >>= 6;
    }
    buf[0] = (0xff << (8 - len)) | value as u8;
    out.extend_from_slice(&buf[..len]);
}
