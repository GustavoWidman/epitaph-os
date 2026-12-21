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
    let int = |s: &OsStr| s.to_str()?.trim().parse::<i64>().ok();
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
        _ => {}
    }
    // -a binds more tightly than -o. Evaluate both sides, including errors.
    let mut level = 0i32;
    let mut and = None;
    for (i, token) in args.iter().enumerate() {
        match token.as_encoded_bytes() {
            b"(" => level += 1,
            b")" => level -= 1,
            b"-o" if level == 0 && i > 0 => return Ok(sub(&args[..i])? | sub(&args[i + 1..])?),
            b"-a" if level == 0 && i > 0 => and = Some(i),
            _ => {}
        }
    }
    if let Some(i) = and {
        return Ok(sub(&args[..i])? & sub(&args[i + 1..])?);
    }
    if args[0] == "!" {
        return Ok(!sub(&args[1..])?);
    }
    if args[0] == "(" && args[args.len() - 1] == ")" {
        return sub(&args[1..args.len() - 1]);
    }
    Err("too many arguments")
}
