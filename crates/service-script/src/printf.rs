//! The compiler admits only formats with a fixed, known set of conversions.
use super::{expand, Failure, Variables};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

fn quote(data: &[u8], out: &mut Vec<u8>) {
    if data.is_empty() {
        out.extend_from_slice(b"''");
        return;
    }
    let ansi = data.iter().any(|&b| !(32..127).contains(&b));
    if ansi {
        out.extend_from_slice(b"$'")
    }
    for (i, &b) in data.iter().enumerate() {
        if ansi {
            match b {
                b'\n' => out.extend_from_slice(br"\n"),
                b'\t' => out.extend_from_slice(br"\t"),
                b'\r' => out.extend_from_slice(br"\r"),
                7 => out.extend_from_slice(br"\a"),
                8 => out.extend_from_slice(br"\b"),
                11 => out.extend_from_slice(br"\v"),
                12 => out.extend_from_slice(br"\f"),
                27 => out.extend_from_slice(br"\E"),
                b'\'' | b'\\' => out.extend([b'\\', b]),
                32..=126 => out.push(b),
                _ => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
            }
        } else {
            if b" \t\\\"'!$&()*,;<>?[\\]^\x60{|}".contains(&b)
                || (b == b'#' && i == 0)
                || (b == b'~' && (i == 0 || b"=:".contains(&data[i - 1])))
            {
                out.push(b'\\')
            }
            out.push(b);
        }
    }
    if ansi {
        out.push(b'\'')
    }
}

fn decimal(data: &[u8]) -> Option<i64> {
    if data.is_empty() {
        return None;
    }
    if matches!(data[0], b'\'' | b'"') {
        return Some(i64::from(*data.get(1).unwrap_or(&0)));
    }
    let s = std::str::from_utf8(data).ok()?;
    let s = s.trim_start_matches(|c| matches!(c, ' ' | '\t'..='\r'));
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (radix, body) = if digits.starts_with("0x") || digits.starts_with("0X") {
        (16, &digits[2..])
    } else if digits.starts_with('0') {
        (8, digits)
    } else {
        (10, digits)
    };
    let n = i64::from_str_radix(body, radix).ok()?;
    Some(if s.starts_with('-') { -n } else { n })
}

pub(super) fn print(
    fmt: &str,
    args: &[OsString],
    env: &Variables,
    shell: &str,
) -> Result<i32, Failure> {
    // Format into a buffer before writing anything. If Bash needs its
    // locale or numeric diagnostics it can do this one conversion pass.
    let (status, bytes) = if let Some(bytes) = render(fmt, args, expand::locale(env, "LC_CTYPE")) {
        (0, bytes)
    } else {
        let mut values = vec![OsStr::new(fmt)];
        values.extend(args.iter().map(OsString::as_os_str));
        expand::ask(env, shell, r#"printf -- "$@""#, 1, &values)?
    };
    Ok(if super::sys::write_all(1, &bytes).is_err() {
        1
    } else {
        status
    })
}

fn render(fmt: &str, args: &[OsString], locale: &OsStr) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut index = 0;
    loop {
        let before = index;
        let mut format = fmt.as_bytes();
        while let Some((&b, rest)) = format.split_first() {
            format = rest;
            if b == b'\\' {
                let Some((&code, rest)) = format.split_first() else {
                    out.push(b);
                    break;
                };
                if code == b'%' {
                    // A conversion can follow a backslash.
                    out.push(b);
                    continue;
                }
                let count = match code {
                    b'0'..=b'7' => rest
                        .iter()
                        .take(2)
                        .take_while(|n| matches!(n, b'0'..=b'7'))
                        .count(),
                    b'x' | b'u' | b'U' => rest
                        .iter()
                        .take(if code == b'x' {
                            2
                        } else if code == b'u' {
                            4
                        } else {
                            8
                        })
                        .take_while(|n| n.is_ascii_hexdigit())
                        .count(),
                    _ => 0,
                };
                if count == 0 && matches!(code, b'x' | b'u' | b'U') {
                    // Bash has a message for this.
                    return None;
                }
                if (b'0'..=b'7').contains(&code) {
                    let mut n = code - b'0';
                    for &c in &rest[..count] {
                        n = n.wrapping_mul(8).wrapping_add(c - b'0');
                    }
                    out.push(n);
                } else if code == b'c' {
                    out.extend([b'\\', code]);
                } else if matches!(code, b'"' | b'\'' | b'?') {
                    // Echo keeps the backslash of these.
                    out.push(code);
                } else {
                    super::echo::expand(
                        &[&[b, code][..], &rest[..count]].concat(),
                        locale,
                        &mut out,
                    );
                }
                format = &rest[count..];
                continue;
            }
            if b != b'%' {
                out.push(b);
                continue;
            }
            let (&code, rest) = format.split_first()?;
            format = rest;
            if code == b'%' {
                out.push(code);
                continue;
            }
            let word = args.get(index).map_or(&[][..], |s| s.as_bytes());
            index += 1;
            match code {
                b's' => out.extend_from_slice(word),
                b'q' | b'd'
                    if !word.is_ascii() && !matches!(locale.as_bytes(), b"C" | b"POSIX") =>
                {
                    return None
                }
                b'q' => quote(word, &mut out),
                b'd' if index > args.len() => out.push(b'0'),
                b'd' => out.extend_from_slice(decimal(word)?.to_string().as_bytes()),
                _ => return None,
            }
        }
        if index == before || index >= args.len() {
            break;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_of_a_format() {
        let render = |fmt: &str| render(fmt, &["5".into()], OsStr::new("C"));
        for (fmt, expected) in [
            (r#"a\"b"#, r#"a"b"#),
            (r"a\'b", "a'b"),
            (r"a\?b", "a?b"),
            (r"\8\q", r"\8\q"),
            (r"\0101", "\u{8}1"),
            (r"\x414", "A4"),
            (r#"\"%s\"\\"#, r#""5"\"#),
            (r"\%d", r"\5"),
            (r"a\", r"a\"),
        ] {
            assert_eq!(render(fmt).unwrap(), expected.as_bytes(), "{fmt}");
        }
        for fmt in [r"\x", r"\xg", r"\u", r"\U"] {
            assert_eq!(render(fmt), None, "{fmt}");
        }
    }
}
