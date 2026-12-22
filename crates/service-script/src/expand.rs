//! Only unquoted expansion bytes participate in splitting. Represent a
//! quoted empty part separately so that it can keep an empty argument.
use super::{process::child, sys, Failure, Step as _, Variables, EXEC};
use std::ffi::{OsStr, OsString};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use unit::config::program::Field;

pub(super) fn locale<'a>(env: &'a Variables, key: &str) -> &'a OsStr {
    ["LC_ALL", key, "LANG"]
        .into_iter()
        .find_map(|name| env.get(OsStr::new(name)).filter(|s| !s.is_empty()))
        .map(OsString::as_os_str)
        .unwrap_or(OsStr::new("C"))
}

pub(super) fn c_like(env: &Variables, key: &str) -> bool {
    matches!(
        locale(env, key).as_bytes(),
        b"C" | b"POSIX" | b"C.UTF-8" | b"C.utf8"
    )
}

/// The most bytes that a question has as arguments. The kernel takes 128 KiB
/// for one of them, and for all of them together with a small stack.
const ARGUMENTS: usize = 32 << 10;

/// Ask Bash about values, which are `$1` and so on in the script. Returns its
/// status, up to `highest`, and what it printed. Any higher status means that
/// there is no answer.
pub(super) fn ask(
    env: &Variables,
    shell: &str,
    script: &str,
    highest: i32,
    values: &[&OsStr],
) -> Result<(i32, Vec<u8>), Failure> {
    let size: usize = values.iter().map(|value| value.len() + 1).sum();
    let mut args = vec![
        OsString::from(shell),
        "-c".into(),
        script.into(),
        "expansion".into(),
    ];
    // Run-time strings are never shell source.
    let input = if size <= ARGUMENTS {
        args.extend(values.iter().map(|s| s.to_os_string()));
        None
    } else {
        args[2] =
            format!(r#"mapfile -d "" -t v && set -- "${{v[@]}}" || exit 125; {script}"#).into();
        let mut text = Vec::with_capacity(size);
        for value in values {
            text.extend_from_slice(value.as_bytes());
            text.push(0);
        }
        Some(sys::memory_file(&text).step(EXEC, || "hand a value to Bash".into())?)
    };
    // An exported variable can be longer than what a program takes.
    let env = env
        .iter()
        .filter(|(name, _)| {
            [&b"LANG"[..], b"LC_", b"LOC", b"LD_", b"GLIBC_"]
                .iter()
                .any(|start| name.as_bytes().starts_with(start))
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let (status, output) = child(true, || {
        if let Some(input) = input {
            super::redirect::duplicate(input.as_raw_fd(), 0)
                .step(EXEC, || "hand a value to Bash".into())?;
        }
        Err(super::execute(shell, &args, &env))
    })?;
    if status > highest {
        return Err(Failure {
            status: EXEC,
            problem: format!("Bash did not expand a value: status {status}"),
        });
    }
    Ok((status, output))
}

#[derive(Default)]
struct Name {
    text: Vec<u8>,
    pattern: Vec<u8>,
    glob: bool,
    present: bool,
}

impl Name {
    fn push(&mut self, b: u8, quoted: bool) {
        self.present = true;
        self.text.push(b);
        if quoted && b"*?[]!^-\\".contains(&b) {
            self.pattern.extend([b'\\', b]);
        } else {
            self.glob |= b"*?[".contains(&b);
            self.pattern.push(b);
        }
    }

    fn finish(
        &mut self,
        out: &mut Vec<OsString>,
        env: &Variables,
        shell: &str,
        flags: u32,
    ) -> Result<(), Failure> {
        let name = std::mem::take(self);
        if !name.glob || flags & 4 != 0 {
            out.push(OsString::from_vec(name.text));
            return Ok(());
        }
        paths(
            env,
            shell,
            &name.pattern,
            &name.text,
            flags & 1 != 0,
            flags & 2 != 0,
            out,
        )
    }
}

/// The characters Bash escapes in a quoted part of a pattern.
pub(super) fn literal_pattern(value: &OsStr) -> OsString {
    escape(value, b"*?[]!^-#%\\().:=|")
}

pub(super) fn literal_replacement(value: &OsStr) -> OsString {
    escape(value, b"&\\")
}

fn escape(value: &OsStr, special: &[u8]) -> OsString {
    let mut text = Vec::new();
    for &b in value.as_bytes() {
        if special.contains(&b) {
            text.push(b'\\');
        }
        text.push(b);
    }
    OsString::from_vec(text)
}

pub(super) fn fields(
    env: &Variables,
    shell: &str,
    parts: Vec<(Field, OsString)>,
    ifs: &[u8],
    flags: u32,
) -> Result<Vec<OsString>, Failure> {
    let mut out = Vec::new();
    let mut field = Name::default();
    let mut whitespace = false;
    for (kind, word) in parts {
        if word.is_empty() && kind == Field::Quoted {
            if whitespace && field.present {
                field.finish(&mut out, env, shell, flags)?;
            }
            whitespace = false;
            field.present = true;
        }
        for &b in word.as_bytes() {
            if kind == Field::Split && ifs.contains(&b) {
                if b" \t\n".contains(&b) {
                    whitespace = true;
                } else {
                    field.finish(&mut out, env, shell, flags)?;
                    whitespace = false;
                }
            } else {
                if whitespace && field.present {
                    field.finish(&mut out, env, shell, flags)?;
                }
                whitespace = false;
                field.push(b, kind == Field::Quoted);
            }
        }
    }
    if field.present {
        field.finish(&mut out, env, shell, flags)?;
    }
    Ok(out)
}

pub(super) fn glob(
    env: &Variables,
    shell: &str,
    pattern: &str,
    dot: bool,
    null: bool,
    out: &mut Vec<OsString>,
) -> Result<(), Failure> {
    paths(
        env,
        shell,
        pattern.as_bytes(),
        pattern.as_bytes(),
        dot,
        null,
        out,
    )
}

fn paths(
    env: &Variables,
    shell: &str,
    pattern: &[u8],
    original: &[u8],
    dot: bool,
    null: bool,
    out: &mut Vec<OsString>,
) -> Result<(), Failure> {
    let mut prefixes = vec![Vec::<u8>::new()];
    let mut delegate = false;
    let sorted = c_like(env, "LC_COLLATE");
    let mut expanded = false;
    for part in pattern.split_inclusive(|b| *b == b'/') {
        let name = part.strip_suffix(b"/").unwrap_or(part);
        let directory = part.len() != name.len();
        let wildcard = name.iter().any(|b| b"*?[".contains(b));
        let classes = name.iter().any(|b| b"?[".contains(b));
        if classes && (!sorted || !c_like(env, "LC_CTYPE") || !name.is_ascii() || named(name)) {
            delegate = true;
            break;
        }
        let mut next = Vec::new();
        for mut prefix in prefixes.drain(..) {
            if !wildcard {
                let mut bytes = part.iter().copied();
                while let Some(b) = bytes.next() {
                    prefix.push(if b == b'\\' {
                        bytes.next().unwrap_or(b)
                    } else {
                        b
                    });
                }
                if !expanded || std::fs::metadata(OsStr::from_bytes(&prefix)).is_ok() {
                    next.push(prefix);
                }
                continue;
            }
            let path = if prefix.is_empty() {
                OsStr::new(".")
            } else {
                OsStr::from_bytes(&prefix)
            };
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    let file = entry.file_name();
                    let bytes = file.as_bytes();
                    if !dot && !name.starts_with(b".") && bytes.starts_with(b".") {
                        continue;
                    }
                    if classes && !bytes.is_ascii() {
                        delegate = true;
                        break;
                    }
                    if !unit::pattern::matches_bytes(name, bytes) {
                        continue;
                    }
                    let mut full = prefix.clone();
                    full.extend_from_slice(bytes);
                    if directory {
                        if !std::path::Path::new(OsStr::from_bytes(&full)).is_dir() {
                            continue;
                        }
                        full.push(b'/');
                    }
                    next.push(full);
                }
            }
        }
        prefixes = next;
        expanded |= wildcard;
        if delegate {
            break;
        }
    }
    if delegate || (!sorted && prefixes.len() > 1) {
        let script = format!(
            r#"shopt {} dotglob; shopt -s nullglob; IFS=; for name in $1; do printf '%s\0' "$name"; done"#,
            if dot { "-s" } else { "-u" }
        );
        let (_, bytes) = ask(env, shell, &script, 0, &[OsStr::from_bytes(pattern)])?;
        prefixes = bytes
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
    } else {
        prefixes.sort_unstable();
    }
    if prefixes.is_empty() && !null {
        out.push(OsStr::from_bytes(original).into());
    }
    out.extend(prefixes.into_iter().map(OsString::from_vec));
    Ok(())
}

/// Whether a pattern may have a class like `[:alpha:]`, `[=a=]` or `[.a.]`
/// in brackets, which only Bash knows.
fn named(pattern: &[u8]) -> bool {
    pattern.windows(2).enumerate().any(|(at, pair)| {
        pair[0] == b'['
            && b":=.".contains(&pair[1])
            && pattern[at + 2..]
                .windows(2)
                .any(|end| end == [pair[1], b']'])
    })
}

fn sensitive(env: &Variables, value: &[u8], pattern: &[u8]) -> bool {
    named(pattern)
        || (!value.is_ascii() || !pattern.is_ascii()) && locale(env, "LC_CTYPE") != "C"
        || (pattern.iter().any(|b| b"?[".contains(b))
            && (!c_like(env, "LC_CTYPE") || !c_like(env, "LC_COLLATE")))
}

/// Whether a pattern has an unquoted `?(`, `*(`, `+(`, `@(` or `!(`.
fn extended(pattern: &[u8]) -> bool {
    let mut bytes = pattern.iter();
    let mut previous = b' ';
    while let Some(&b) = bytes.next() {
        if b == b'(' && b"?*+@!".contains(&previous) {
            return true;
        }
        previous = b;
        if b == b'\\' {
            bytes.next();
        }
    }
    false
}

/// Match a pattern of a [[ test, or of a case. Only the test always
/// understands extended patterns.
pub(super) fn matches(
    env: &Variables,
    shell: &str,
    value: &OsStr,
    pattern: &OsStr,
    test: bool,
) -> Result<bool, Failure> {
    if sensitive(env, value.as_bytes(), pattern.as_bytes()) || test && extended(pattern.as_bytes())
    {
        let script = if test {
            "[[ $1 == $2 ]]"
        } else {
            "case $1 in $2) ;; *) exit 1;; esac"
        };
        return Ok(ask(env, shell, script, 1, &[value, pattern])?.0 == 0);
    }
    Ok(unit::pattern::matches_bytes(
        pattern.as_bytes(),
        value.as_bytes(),
    ))
}

pub(super) fn modify(
    env: &Variables,
    shell: &str,
    op: &str,
    value: &OsStr,
    pattern: &OsStr,
    replacement: &OsStr,
) -> Result<OsString, Failure> {
    let bytes = value.as_bytes();
    let pat = pattern.as_bytes();
    // Bash handles a trailing escape differently during replacement
    // than in pattern tests. Ask it for just this expansion.
    let cased = op.starts_with(['^', ',']);
    if sensitive(env, bytes, pat)
        || cased && !c_like(env, "LC_CTYPE")
        || op.starts_with('/') && pat.ends_with(b"\\")
    {
        let script = match op {
            "length" => r#"printf %s "${#1}""#,
            "#" => r#"printf %s "${1#$2}""#,
            "##" => r#"printf %s "${1##$2}""#,
            "%" => r#"printf %s "${1%$2}""#,
            "%%" => r#"printf %s "${1%%$2}""#,
            "/" => r#"printf %s "${1/$2/$3}""#,
            "^" => r#"printf %s "${1^}""#,
            "^^" => r#"printf %s "${1^^}""#,
            "," => r#"printf %s "${1,}""#,
            ",," => r#"printf %s "${1,,}""#,
            _ => r#"printf %s "${1//$2/$3}""#,
        };
        return Ok(OsString::from_vec(
            ask(env, shell, script, 0, &[value, pattern, replacement])?.1,
        ));
    }
    if op == "length" {
        return Ok(bytes.len().to_string().into());
    }
    if cased {
        let mut bytes = bytes.to_vec();
        let end = if op.len() == 1 { 1 } else { bytes.len() };
        for b in bytes.iter_mut().take(end) {
            *b = if op.starts_with('^') {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            };
        }
        return Ok(OsString::from_vec(bytes));
    }
    // An unquoted anchor is significant after expansion, and only for
    // the single replacement operator. Quoted anchors are escaped.
    let (anchor, pat) = match (op, pat) {
        ("/", [c @ (b'#' | b'%'), rest @ ..]) => (Some(*c), rest),
        _ => (None, pat),
    };
    let matches = |s: &[u8]| unit::pattern::matches_bytes(pat, s);
    if op.starts_with(['#', '%']) {
        for i in 0..=bytes.len() {
            let len = if op.len() == 2 { bytes.len() - i } else { i };
            let (candidate, rest) = if op.starts_with('#') {
                bytes.split_at(len)
            } else {
                let (a, b) = bytes.split_at(bytes.len() - len);
                (b, a)
            };
            if matches(candidate) {
                return Ok(OsStr::from_bytes(rest).into());
            }
        }
        return Ok(value.into());
    }
    if pat.is_empty() && anchor.is_none() {
        return Ok(value.into());
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() || at == 0 || (at == bytes.len() && anchor == Some(b'%')) {
        let end = if anchor == Some(b'%') {
            matches(&bytes[at..]).then_some(bytes.len())
        } else if pat.iter().any(|c| b"*?[\\".contains(c)) {
            (at..=bytes.len()).rev().find(|i| matches(&bytes[at..*i]))
        } else {
            bytes[at..].starts_with(pat).then_some(at + pat.len())
        };
        if let Some(end) = end {
            let mut chars = replacement.as_bytes().iter().copied().peekable();
            while let Some(c) = chars.next() {
                if c == b'\\' && matches!(chars.peek(), Some(b'&' | b'\\')) {
                    out.push(chars.next().unwrap());
                } else if c == b'&' {
                    out.extend_from_slice(&bytes[at..end]);
                } else {
                    out.push(c);
                }
            }
            if op == "/" {
                at = end;
                break;
            }
            if end > at {
                at = end;
                continue;
            }
        }
        if at == bytes.len() || anchor == Some(b'#') {
            break;
        }
        out.push(bytes[at]);
        at += 1;
    }
    out.extend_from_slice(&bytes[at..]);
    Ok(OsString::from_vec(out))
}

/// The characters of a value from `start` up to `end`, which count them
/// like the length operator.
pub(super) fn substring(
    env: &Variables,
    shell: &str,
    value: &OsStr,
    start: usize,
    end: usize,
) -> Result<OsString, Failure> {
    if !sensitive(env, value.as_bytes(), b"") {
        return Ok(OsStr::from_bytes(&value.as_bytes()[start..end]).into());
    }
    let (first, count) = (start.to_string(), (end - start).to_string());
    let args = [value, OsStr::new(&first), OsStr::new(&count)];
    let (_, bytes) = ask(env, shell, r#"printf %s "${1:$2:$3}""#, 0, &args)?;
    Ok(OsString::from_vec(bytes))
}
