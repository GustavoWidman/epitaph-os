//! Values that hold several words: quoting, C-style escapes, and the
//! variables of a command line.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnbalancedQuotes,
    BadEscape,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::UnbalancedQuotes => "unbalanced quoting",
            Error::BadEscape => "invalid escape sequence",
        })
    }
}

/// Splits at whitespace. Quotes, single or double, hold whitespace in a word
/// and may start anywhere in it; backslash escapes are C's.
pub fn split(text: &str) -> Result<Vec<String>, Error> {
    split_with(text, Syntax::C)
}

/// How a setting treats quotes and backslashes when extracting words.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Syntax {
    /// Remove quotes and decode C escapes.
    C,
    /// Remove quotes but keep backslashes, as in WantedBy=.
    Unquote,
    /// Only a backslash quotes the next character, as in Sockets=.
    Backslash,
    /// As [`Syntax::C`], but an escape that means nothing stays as it is
    /// written, as in ExecStart=.
    Relaxed,
}

pub(crate) fn split_with(text: &str, syntax: Syntax) -> Result<Vec<String>, Error> {
    let mut words = Words::new(text);
    let mut all = Vec::new();
    while let Some(word) = words.next_with(syntax)? {
        all.push(word.text);
    }
    Ok(all)
}

/// A word, and whether it was written with no quote or escape: an unquoted
/// `;` separates commands where `\;` and `";"` are arguments.
pub struct Word {
    pub text: String,
    pub bare: bool,
}

pub struct Words<'a> {
    rest: &'a [u8],
}

impl<'a> Words<'a> {
    pub fn new(text: &'a str) -> Words<'a> {
        Words {
            rest: text.as_bytes(),
        }
    }

    /// What is left after the words taken so far.
    pub fn rest(&self) -> &'a str {
        // Words end at ASCII characters, and the text was valid.
        std::str::from_utf8(self.rest).unwrap_or_default()
    }

    pub fn next_word(&mut self) -> Result<Option<Word>, Error> {
        self.next_with(Syntax::C)
    }

    /// A word of a command line, where `a\ b` is one word with its backslash.
    pub fn next_of_command(&mut self) -> Result<Option<Word>, Error> {
        self.next_with(Syntax::Relaxed)
    }

    fn next_with(&mut self, syntax: Syntax) -> Result<Option<Word>, Error> {
        self.rest = self.rest.trim_ascii_start();
        if self.rest.is_empty() {
            return Ok(None);
        }
        let mut word = Vec::new();
        let mut bare = true;
        let mut quote = None;
        while let [byte, tail @ ..] = self.rest {
            self.rest = tail;
            match (*byte, quote) {
                (b'\\', _) if syntax != Syntax::Unquote => {
                    bare = false;
                    if syntax == Syntax::Backslash {
                        let (next, rest) = tail.split_first().ok_or(Error::BadEscape)?;
                        word.push(*next);
                        self.rest = rest;
                    } else {
                        let before = word.len();
                        match escape(tail, &mut word) {
                            Ok(rest) => self.rest = rest,
                            Err(_) if syntax == Syntax::Relaxed => {
                                word.truncate(before);
                                word.push(b'\\');
                                if let Some((&next, rest)) = tail.split_first() {
                                    word.push(next);
                                    self.rest = rest;
                                }
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                (byte, Some(open)) if byte == open => quote = None,
                (b'"' | b'\'', None) if syntax != Syntax::Backslash => {
                    bare = false;
                    quote = Some(*byte);
                }
                (byte, None) if byte.is_ascii_whitespace() => break,
                (byte, _) => word.push(byte),
            }
        }
        if quote.is_some() {
            return Err(Error::UnbalancedQuotes);
        }
        let text = String::from_utf8(word).map_err(|_| Error::BadEscape)?;
        Ok(Some(Word { text, bare }))
    }
}

/// Decodes the escapes of a text and leaves its quotes and spaces.
pub fn unescape(text: &str) -> Result<String, Error> {
    let mut decoded = Vec::new();
    let mut rest = text.as_bytes();
    while let [byte, tail @ ..] = rest {
        rest = tail;
        match byte {
            b'\\' => rest = escape(tail, &mut decoded)?,
            byte => decoded.push(*byte),
        }
    }
    String::from_utf8(decoded).map_err(|_| Error::BadEscape)
}

/// Decodes the escape after a backslash into `word` and returns what follows
/// it. `\;` is a semicolon that separates nothing.
fn escape<'a>(text: &'a [u8], word: &mut Vec<u8>) -> Result<&'a [u8], Error> {
    let [kind, rest @ ..] = text else {
        return Err(Error::BadEscape);
    };
    let digits = |from: &'a [u8], count: usize, radix: u32| {
        from.get(..count)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_hexdigit()))
            .and_then(|digits| u32::from_str_radix(digits, radix).ok())
            .filter(|&value| value != 0)
            .ok_or(Error::BadEscape)
    };
    let byte = match kind {
        b'a' => 7,
        b'b' => 8,
        b'f' => 12,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 11,
        b's' => b' ',
        b'\\' | b'"' | b'\'' | b';' => *kind,
        b'x' => {
            word.push(digits(rest, 2, 16)? as u8);
            return Ok(&rest[2..]);
        }
        b'0'..=b'7' => {
            let value = digits(text, 3, 8)?;
            word.push(u8::try_from(value).map_err(|_| Error::BadEscape)?);
            return Ok(&text[3..]);
        }
        b'u' | b'U' => {
            let count = if *kind == b'u' { 4 } else { 8 };
            let point = char::from_u32(digits(rest, count, 16)?).ok_or(Error::BadEscape)?;
            word.extend_from_slice(point.encode_utf8(&mut [0; 4]).as_bytes());
            return Ok(&rest[count..]);
        }
        _ => return Err(Error::BadEscape),
    };
    word.push(byte);
    Ok(rest)
}

/// The environment of a process, in name order.
pub type Environment = BTreeMap<String, String>;

/// Expands the variables of a command line: `$NAME` as a word of its own
/// becomes the words of its value, `${NAME}` anywhere its value as it is, and
/// `$$` a dollar sign. Returns the names that were not set, which expand to
/// nothing.
pub fn expand_arguments(
    arguments: &[String],
    environment: &Environment,
) -> (Vec<String>, Vec<String>) {
    let mut expanded = Vec::new();
    let mut unset = Vec::new();
    for argument in arguments {
        let whole = argument.strip_prefix('$').filter(|name| is_variable(name));
        match whole {
            Some(name) => match environment.get(name) {
                Some(value) => match split(value) {
                    Ok(words) => expanded.extend(words),
                    Err(_) => expanded.extend(value.split_whitespace().map(str::to_string)),
                },
                None => unset.push(name.to_string()),
            },
            None => expanded.push(expand_braces(argument, environment, &mut unset)),
        }
    }
    (expanded, unset)
}

fn expand_braces(text: &str, environment: &Environment, unset: &mut Vec<String>) -> String {
    let mut expanded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        expanded.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        if let Some(tail) = rest.strip_prefix('$') {
            expanded.push('$');
            rest = tail;
            continue;
        }
        let braced = rest
            .strip_prefix('{')
            .and_then(|tail| tail.split_once('}'))
            .filter(|(name, _)| is_variable(name));
        match braced {
            Some((name, tail)) => {
                match environment.get(name) {
                    Some(value) => expanded.push_str(value),
                    None => unset.push(name.to_string()),
                }
                rest = tail;
            }
            None => expanded.push('$'),
        }
    }
    expanded.push_str(rest);
    expanded
}

/// Whether `name` can name an environment variable.
pub fn is_variable(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Splits `NAME=value`, checking the name.
pub fn variable(text: &str) -> Option<(&str, &str)> {
    text.split_once('=').filter(|(name, _)| is_variable(name))
}

/// The assignments of an `EnvironmentFile=`: `NAME=value` lines like a
/// shell's, without its expansions. Values may be quoted, a backslash quotes
/// the next character or joins lines, and lines that start with `#` or `;`
/// are comments.
pub fn environment_file(text: &str) -> Vec<(String, String)> {
    let mut variables = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_whitespace() {
            chars.next();
            continue;
        }
        if first == '#' || first == ';' {
            // A backslash continues a comment, too.
            while let Some(c) = chars.next() {
                match c {
                    '\\' => drop(chars.next()),
                    '\n' => break,
                    _ => {}
                }
            }
            continue;
        }
        let mut name = String::new();
        let mut assigned = false;
        for c in chars.by_ref() {
            match c {
                '=' => {
                    assigned = true;
                    break;
                }
                '\n' => break,
                _ => name.push(c),
            }
        }
        if !assigned {
            continue;
        }
        let value = file_value(&mut chars);
        let name = name.trim();
        if is_variable(name) {
            variables.push((name.to_string(), value));
        }
    }
    variables
}

fn file_value(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut value = String::new();
    // Trailing whitespace goes, unless it was quoted.
    let mut kept = 0;
    let mut quote = None;
    while chars.peek().is_some_and(|c| *c == ' ' || *c == '\t') {
        chars.next();
    }
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\n', None) => break,
            ('\'' | '"', None) => quote = Some(c),
            (c, Some(open)) if c == open => {
                quote = None;
                kept = value.len();
            }
            ('\\', None) => match chars.next() {
                Some('\n') | None => {}
                Some(next) => {
                    value.push(next);
                    kept = value.len();
                }
            },
            ('\\', Some('"')) => match chars.next() {
                Some('\n') | None => {}
                Some(next) => {
                    if !matches!(next, '"' | '\\' | '`' | '$') {
                        value.push('\\');
                    }
                    value.push(next);
                }
            },
            (c, Some(_)) => value.push(c),
            (c, None) => {
                value.push(c);
                if !c.is_whitespace() {
                    kept = value.len();
                }
            }
        }
    }
    value.truncate(kept.max(value.trim_end().len()));
    value
}
