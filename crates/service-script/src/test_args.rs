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
            if a == "!" {
                return Ok(!sub(&args[1..])?);
            }
            if a == "(" && b == ")" {
                return Ok(!op.is_empty());
            }
            if op != "-a" && op != "-o" {
                return Err("binary operator expected");
            }
        }
        [a, ..] if args.len() == 4 && a == "!" => return Ok(!sub(&args[1..])?),
        [a, _, _, b] if a == "(" && b == ")" => return sub(&args[1..3]),
        _ => {}
    }
    let mut rest = args;
    let result = group(&mut rest, file, depth)?;
    if !rest.is_empty() {
        return Err("too many arguments");
    }
    Ok(result)
}

// Consume operands before looking for connectives. For example, the second
// -a in "test -f a -a -a b" is an existence test, and "=" can compare "-o".
fn group(args: &mut &[OsString], file: FileTest<'_>, depth: usize) -> Result<bool> {
    let mut any = false;
    let mut all = primary(args, file, depth)?;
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
        all &= primary(args, file, depth)?;
    }
    Ok(any | all)
}

fn primary(args: &mut &[OsString], file: FileTest<'_>, depth: usize) -> Result<bool> {
    if depth > 128 {
        return Err("too many arguments");
    }
    let Some((first, rest)) = args.split_first() else {
        return Err("argument expected");
    };
    *args = rest;
    if first == "!" {
        return Ok(!primary(args, file, depth + 1)?);
    }
    if first == "(" {
        let value = group(args, file, depth + 1)?;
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
