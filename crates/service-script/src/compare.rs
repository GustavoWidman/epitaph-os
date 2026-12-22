//! Compare the operands of a test.
use super::expand::{ask, c_like};
use super::{Failure, Variables};
use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use unit::config::program::{Comparison, Regex};

pub(super) fn integer(text: &OsStr) -> Option<i64> {
    let blank = |c| matches!(c, ' ' | '\t'..='\r');
    text.to_str()?.trim_matches(blank).parse().ok()
}

pub(super) fn compare(op: Comparison, a: &OsStr, b: &OsStr, double: bool) -> i32 {
    use Comparison::*;
    let result = match op {
        Same => a == b,
        Different => a != b,
        _ => {
            let (Some(a), Some(b)) = (integer(a), integer(b)) else {
                let bad = if integer(a).is_none() { a } else { b };
                let _ = writeln!(
                    io::stderr(),
                    "test: {}: integer expected",
                    bad.to_string_lossy()
                );
                return if double { 1 } else { 2 };
            };
            match op {
                Eq => a == b,
                Ne => a != b,
                Lt => a < b,
                Le => a <= b,
                Gt => a > b,
                Ge => a >= b,
                _ => unreachable!(),
            }
        }
    };
    i32::from(!result)
}

/// The order of `[[ < ]]` and `[[ > ]]`, which is that of the locale.
pub(super) fn ordered(
    env: &Variables,
    shell: &str,
    before: bool,
    left: &OsStr,
    right: &OsStr,
) -> Result<bool, Failure> {
    let (first, second) = if before { (left, right) } else { (right, left) };
    if c_like(env, "LC_COLLATE") {
        return Ok(first < second);
    }
    Ok(ask(env, shell, "[[ $1 < $2 ]]", 1, &[first, second])?.0 == 0)
}

pub(super) fn regex(
    env: &Variables,
    shell: &str,
    value: &OsStr,
    regex: &Regex,
) -> Result<bool, Failure> {
    if !value.as_bytes().is_ascii() || !c_like(env, "LC_CTYPE") || !c_like(env, "LC_COLLATE") {
        let words = [value, OsStr::new(&regex.text)];
        return Ok(ask(env, shell, "[[ $1 =~ $2 ]]", 1, &words)?.0 == 0);
    }
    Ok(finds(regex, value.as_bytes()))
}

fn finds(regex: &Regex, text: &[u8]) -> bool {
    // Where in the text the atoms so far can end.
    let mut ends = vec![!regex.start; text.len() + 1];
    ends[0] = true;
    for (class, needed, more) in &regex.atoms {
        let mut next = if *needed {
            vec![false; ends.len()]
        } else {
            ends.clone()
        };
        for at in 0..text.len() {
            if (ends[at] || *more && next[at])
                && unit::pattern::matches_bytes(class.as_bytes(), &text[at..=at])
            {
                next[at + 1] = true;
            }
        }
        ends = next;
    }
    if regex.end {
        ends[text.len()]
    } else {
        ends.contains(&true)
    }
}
