//! Compact RFC 8259 JSON reader and writer with bounded nesting depth.

use std::fmt::{self, Write as _};

/// Maximum array/object nesting depth accepted by [`parse`].
pub const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
    /// A valid JSON number with a fraction, exponent, or magnitude outside
    /// `i64`/`u64`.
    Float(String),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnexpectedEof,
    UnexpectedByte,
    InvalidEscape,
    InvalidNumber,
    TooDeep,
    TrailingData,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnexpectedEof => f.write_str("unexpected end of JSON input"),
            Error::UnexpectedByte => f.write_str("unexpected byte in JSON"),
            Error::InvalidEscape => f.write_str("invalid string escape in JSON"),
            Error::InvalidNumber => f.write_str("invalid JSON number"),
            Error::TooDeep => f.write_str("JSON nesting exceeds limit"),
            Error::TrailingData => f.write_str("trailing data after JSON value"),
        }
    }
}

impl std::error::Error for Error {}

impl Value {
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    pub fn write_to(&self, out: &mut String) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Unsigned(n) => {
                let _ = write!(out, "{n}");
            }
            Value::Signed(n) => {
                let _ = write!(out, "{n}");
            }
            Value::Float(s) => out.push_str(s),
            Value::String(s) => write_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            Value::Object(entries) => {
                out.push('{');
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    value.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses one RFC 8259 JSON value from `input`.
pub fn parse(input: &str) -> Result<Value, Error> {
    let mut parser = Parser {
        text: input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let value = parser.value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(Error::TrailingData);
    }
    Ok(value)
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<u8, Error> {
        let byte = self.peek().ok_or(Error::UnexpectedEof)?;
        self.pos += 1;
        Ok(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_bytes(&mut self, literal: &[u8]) -> Result<(), Error> {
        let end = self
            .pos
            .checked_add(literal.len())
            .ok_or(Error::UnexpectedEof)?;
        let slice = self.bytes.get(self.pos..end).ok_or(Error::UnexpectedEof)?;
        if slice != literal {
            return Err(Error::UnexpectedByte);
        }
        self.pos = end;
        Ok(())
    }

    fn value(&mut self) -> Result<Value, Error> {
        match self.peek().ok_or(Error::UnexpectedEof)? {
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            b'"' => self.string().map(Value::String),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Error::UnexpectedByte),
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        if self.next()? != b'"' {
            return Err(Error::UnexpectedByte);
        }
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while let Some(&byte) = self.bytes.get(self.pos) {
            match byte {
                b'"' => {
                    out.push_str(&self.text[chunk_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.text[chunk_start..self.pos]);
                    self.pos += 1;
                    self.escape(&mut out)?;
                    chunk_start = self.pos;
                }
                0x00..=0x1f => return Err(Error::InvalidEscape),
                _ => self.pos += 1,
            }
        }
        Err(Error::UnexpectedEof)
    }

    fn escape(&mut self, out: &mut String) -> Result<(), Error> {
        match self.next()? {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0c'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.hex4()?;
                if (0xD800..=0xDBFF).contains(&code) {
                    self.expect_bytes(b"\\u")
                        .map_err(|_| Error::InvalidEscape)?;
                    let low = self.hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(Error::InvalidEscape);
                    }
                    let combined =
                        0x10000 + ((u32::from(code - 0xD800)) << 10) + u32::from(low - 0xDC00);
                    let ch = char::from_u32(combined).ok_or(Error::InvalidEscape)?;
                    out.push(ch);
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(Error::InvalidEscape);
                } else {
                    let ch = char::from_u32(u32::from(code)).ok_or(Error::InvalidEscape)?;
                    out.push(ch);
                }
            }
            _ => return Err(Error::InvalidEscape),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u16, Error> {
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = match self.next().map_err(|_| Error::InvalidEscape)? {
                b @ b'0'..=b'9' => b - b'0',
                b @ b'a'..=b'f' => b - b'a' + 10,
                b @ b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(Error::InvalidEscape),
            };
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(Error::InvalidNumber);
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(Error::InvalidNumber),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::InvalidNumber);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::InvalidNumber);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = &self.text[start..self.pos];
        if !is_float {
            if !negative {
                if let Ok(n) = slice.parse::<u64>() {
                    return Ok(Value::Unsigned(n));
                }
            } else if let Ok(n) = slice.parse::<i64>() {
                return Ok(Value::Signed(n));
            }
        }
        Ok(Value::Float(slice.to_string()))
    }

    fn array(&mut self) -> Result<Value, Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.next()? {
                b',' => self.skip_ws(),
                b']' => {
                    self.depth -= 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(Error::UnexpectedByte),
            }
        }
    }

    fn object(&mut self) -> Result<Value, Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Object(entries));
        }
        loop {
            let key = self.string()?;
            self.skip_ws();
            if self.next()? != b':' {
                return Err(Error::UnexpectedByte);
            }
            self.skip_ws();
            let value = self.value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.next()? {
                b',' => self.skip_ws(),
                b'}' => {
                    self.depth -= 1;
                    return Ok(Value::Object(entries));
                }
                _ => return Err(Error::UnexpectedByte),
            }
        }
    }
}
