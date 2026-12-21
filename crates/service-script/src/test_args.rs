//! The test builtin chooses a grammar by argument count after splitting.
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use unit::config::program::Test;

type Result<T> = std::result::Result<T, &'static str>;
type FileTest<'a> = &'a dyn Fn(Test, &OsStr) -> bool;

pub(super) fn run(args: &[OsString], file: FileTest<'_>) -> i32 {
    match expression(args, file, 0) {
        Ok(value) => i32::from(!value),
        Err(message) => {
            let _ = writeln!(io::stderr(), "test: {message}");
            2
        }
    }
}

fn unary(op: &OsStr, v: &OsStr, file: FileTest<'_>) -> Result<bool> {
    use Test::*;
    let meta = || std::fs::metadata(v);
    let test = match op.as_encoded_bytes() {
        // The compiler leaves option queries with a possible option
        // name to Bash. An unknown option is false, but consumes a word.
        b"-o" => return Ok(false),
        b"-n" => return Ok(!v.is_empty()),
        b"-z" => return Ok(v.is_empty()),
        b"-e" | b"-a" => Exists,
        b"-f" => File,
        b"-d" => Directory,
        b"-h" | b"-L" => Link,
        b"-s" => Nonempty,
        b"-r" => Read,
        b"-w" => Write,
        b"-x" => Execute,
        b"-b" => return Ok(meta().is_ok_and(|m| m.file_type().is_block_device())),
        b"-c" => return Ok(meta().is_ok_and(|m| m.file_type().is_char_device())),
        b"-p" => return Ok(meta().is_ok_and(|m| m.file_type().is_fifo())),
        b"-S" => return Ok(meta().is_ok_and(|m| m.file_type().is_socket())),
        b"-u" => return Ok(meta().is_ok_and(|m| m.mode() & 0o4000 != 0)),
        b"-g" => return Ok(meta().is_ok_and(|m| m.mode() & 0o2000 != 0)),
        b"-O" => return Ok(meta().is_ok_and(|m| m.uid() == super::sys::effective_ids().0)),
        b"-G" => return Ok(meta().is_ok_and(|m| m.gid() == super::sys::effective_ids().1)),
        b"-k" => return Ok(meta().is_ok_and(|m| m.mode() & 0o1000 != 0)),
        _ => return Err("unary operator expected"),
    };
    Ok(file(test, v))
}

fn binary(a: &OsStr, op: &OsStr, b: &OsStr) -> Option<Result<bool>> {
    let int = |s: &OsStr| {
        s.to_str()?
            .trim_matches([' ', '\t', '\n'])
            .parse::<i64>()
            .ok()
    };
    Some(Ok(match op.as_encoded_bytes() {
        b"=" | b"==" => a == b,
        b"!=" => a != b,
        b"<" => a < b,
        b">" => a > b,
        b"-nt" | b"-ot" | b"-ef" => {
            let (a, b) = (std::fs::metadata(a).ok(), std::fs::metadata(b).ok());
            match (a, b) {
                (Some(x), Some(y)) if op == "-ef" => x.dev() == y.dev() && x.ino() == y.ino(),
                (Some(x), Some(y)) if op == "-nt" => x.modified().ok() > y.modified().ok(),
                (Some(x), Some(y)) => x.modified().ok() < y.modified().ok(),
                (Some(_), None) => op == "-nt",
                (None, Some(_)) => op == "-ot",
                _ => false,
            }
        }
        b"-eq" | b"-ne" | b"-lt" | b"-le" | b"-gt" | b"-ge" => {
            let (Some(a), Some(b)) = (int(a), int(b)) else {
                return Some(Err("integer expression expected"));
            };
            match op.as_encoded_bytes() {
                b"-eq" => a == b,
                b"-ne" => a != b,
                b"-lt" => a < b,
                b"-le" => a <= b,
                b"-gt" => a > b,
                _ => a >= b,
            }
        }
        _ => return None,
    }))
}

fn expression(args: &[OsString], file: FileTest<'_>, depth: usize) -> Result<bool> {
    if depth > 128 {
        return Err("too many arguments");
    }
    let sub = |expr: &[OsString]| expression(expr, file, depth + 1);
    match args {
        [] => return Ok(false),
        [x] => return Ok(!x.is_empty()),
        [a, b] if a == "!" => return Ok(b.is_empty()),
        [a, b] => return unary(a, b, file),
        [a, op, b] => {
            if let Some(value) = binary(a, op, b) {
                return value;
            }
            // With three arguments a connective in the middle wins over
            // "!" and "(", and joins two plain words.
            let (left, right) = (!a.is_empty(), !b.is_empty());
            return match op.as_encoded_bytes() {
                b"-a" => Ok(left && right),
                b"-o" => Ok(left || right),
                _ if a == "!" => Ok(!sub(&args[1..])?),
                _ if a == "(" && b == ")" => Ok(!op.is_empty()),
                _ => Err("binary operator expected"),
            };
        }
        [a, ..] if args.len() == 4 && a == "!" => return Ok(!sub(&args[1..])?),
        [a, _, _, b] if a == "(" && b == ")" => return sub(&args[1..3]),
        _ => {}
    }
    let mut rest = args;
    let result = group(&mut rest, file, depth, !args[0].is_empty())?;
    if !rest.is_empty() {
        return Err("too many arguments");
    }
    Ok(result)
}

// Consume operands before looking for connectives. For example, the second
// -a in "test -f a -a -a b" is an existence test, and "=" can compare "-o".
fn group(
    args: &mut &[OsString],
    file: FileTest<'_>,
    depth: usize,
    first_word: bool,
) -> Result<bool> {
    let mut any = false;
    let mut all = primary(args, file, depth, first_word)?;
    while let Some((op, rest)) = args.split_first() {
        match op.as_encoded_bytes() {
            b"-a" => *args = rest,
            b"-o" => {
                *args = rest;
                any |= all;
                all = true;
            }
            _ => break,
        }
        // An invalid operand on either side is an error even if the
        // preceding operands already determine the boolean result.
        all &= primary(args, file, depth, first_word)?;
    }
    Ok(any | all)
}

fn primary(
    args: &mut &[OsString],
    file: FileTest<'_>,
    depth: usize,
    first_word: bool,
) -> Result<bool> {
    if depth > 128 {
        return Err("too many arguments");
    }
    let Some((first, rest)) = args.split_first() else {
        return Err("argument expected");
    };
    *args = rest;
    if first == "!" {
        return Ok(!primary(args, file, depth + 1, first_word)?);
    }
    if first == "(" {
        // Bash 5.3 treats up to four enclosed words as a fresh test.
        // The first word is an operand even when it looks like a paren.
        let mut nested = 0;
        for (i, word) in rest.iter().enumerate().skip(1).take(4) {
            if word == "(" {
                nested += 1;
            } else if word == ")" {
                if nested == 0 {
                    // Ordinary four-word expressions use the surrounding
                    // token stream. A unary operator can consume the ")".
                    if i == 4 && rest[0] != "!" && !(rest[0] == "(" && rest[3] == ")") {
                        break;
                    }
                    *args = &rest[i + 1..];
                    // For a single enclosed word Bash tests the first
                    // argument of the whole command.
                    return if i == 1 {
                        Ok(first_word)
                    } else {
                        expression(&rest[..i], file, depth + 1)
                    };
                }
                nested -= 1;
            }
        }
        let value = group(args, file, depth + 1, first_word)?;
        let Some((end, rest)) = args.split_first() else {
            return Err("missing )");
        };
        if end != ")" {
            return Err("missing )");
        }
        *args = rest;
        return Ok(value);
    }
    if let [op, second, rest @ ..] = rest {
        if let Some(result) = binary(first, op, second) {
            *args = rest;
            return result;
        }
    }
    if let Some((arg, rest)) = rest.split_first() {
        if let Ok(result) = unary(first, arg, file) {
            *args = rest;
            return Ok(result);
        }
    }
    Ok(!first.is_empty())
}
