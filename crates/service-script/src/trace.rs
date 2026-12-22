//! The lines Bash prints under set -x, with its quoting of the words.
use super::expand::{self, locale};
use super::{sys, Failure, Variables};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use unit::config::program::Trace;

pub(super) fn print(
    kind: Trace,
    head: &str,
    words: &[OsString],
    env: &Variables,
    shell: &str,
) -> Result<(), Failure> {
    let mut line = head.as_bytes().to_vec();
    // The locale decides which characters above ASCII are printable.
    let plain = locale(env, "LC_CTYPE") == "C" || words.iter().all(|w| w.as_bytes().is_ascii());
    if matches!(kind, Trace::Words | Trace::Assign) && !plain {
        let script = match kind {
            Trace::Words => r#"PS4= BASH_XTRACEFD=1; set -x; : "$@""#,
            _ => r#"PS4= BASH_XTRACEFD=1; set -x; x=$1"#,
        };
        let values: Vec<&OsStr> = words.iter().map(OsString::as_os_str).collect();
        let text = expand::ask(env, shell, script, 0, &values)?.1;
        // Both scripts print two bytes in front of the words.
        line.extend_from_slice(text.get(2..).unwrap_or_default());
    } else {
        for (i, word) in words.iter().enumerate() {
            let word = word.as_bytes();
            if i > 0 && kind != Trace::Text {
                line.push(b' ');
            }
            match kind {
                Trace::Text | Trace::Assign if word.is_empty() => {}
                _ if word.is_empty() => line.extend_from_slice(b"''"),
                Trace::Words | Trace::Assign => quote(word, &mut line),
                Trace::Condition | Trace::Text => line.extend_from_slice(word),
            }
        }
        if kind == Trace::Condition {
            line.extend_from_slice(b" ]]");
        }
        line.push(b'\n');
    }
    // As in Bash, a closed standard error loses the trace and no more.
    let _ = sys::write_all(2, &line);
    Ok(())
}

fn quote(word: &[u8], out: &mut Vec<u8>) {
    if word.iter().any(|b| !matches!(b, b' '..=b'~')) {
        escaped(word, out);
    } else if special(word) {
        single(word, out);
    } else {
        out.extend_from_slice(word);
    }
}

fn special(word: &[u8]) -> bool {
    word.iter().enumerate().any(|(i, b)| match b {
        b' ' | b'\'' | b'"' | b'\\' | b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>' | b'!'
        | b'{' | b'}' | b'*' | b'[' | b'?' | b']' | b'^' | b'$' | b'`' => true,
        b'~' => i == 0 || matches!(word[i - 1], b'=' | b':'),
        b'#' => i == 0,
        _ => false,
    })
}

fn single(word: &[u8], out: &mut Vec<u8>) {
    if word == b"'" {
        out.extend_from_slice(b"\\'");
        return;
    }
    out.push(b'\'');
    for &b in word {
        out.push(b);
        if b == b'\'' {
            out.extend_from_slice(b"\\''");
        }
    }
    out.push(b'\'');
}

fn escaped(word: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(b"$'");
    for &b in word {
        let letter = match b {
            0x1b => b'E',
            0x07 => b'a',
            0x0b => b'v',
            0x08 => b'b',
            0x0c => b'f',
            b'\n' => b'n',
            b'\r' => b'r',
            b'\t' => b't',
            b'\\' | b'\'' => b,
            b' '..=b'~' => {
                out.push(b);
                continue;
            }
            _ => {
                out.extend_from_slice(format!("\\{b:03o}").as_bytes());
                continue;
            }
        };
        out.extend_from_slice(&[b'\\', letter]);
    }
    out.push(b'\'');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        for (word, expect) in [
            ("a=b%#~", "a=b%#~"),
            ("#a", "'#a'"),
            ("x=~", "'x=~'"),
            ("it's", r"'it'\''s'"),
            ("'", r"\'"),
            ("a\tb\\'\u{1}\u{7f}", r"$'a\tb\\\'\001\177'"),
            ("é", r"$'\303\251'"),
        ] {
            let mut out = Vec::new();
            quote(word.as_bytes(), &mut out);
            assert_eq!(String::from_utf8(out).unwrap(), expect);
        }
    }
}
