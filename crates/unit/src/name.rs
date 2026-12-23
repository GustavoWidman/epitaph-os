//! Unit names: `prefix.type`, `prefix@instance.type` and the template
//! `prefix@.type`, and the escaping that turns a path or any other string
//! into part of one.

use std::fmt;
use std::rc::Rc;

/// The longest unit name, `UNIT_NAME_MAX`.
const MAX: usize = 255;

/// What a unit is, as the suffix of its name says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Service,
    Socket,
    Target,
    Device,
    Mount,
    Automount,
    Swap,
    Timer,
    Path,
    Slice,
    Scope,
}

impl Kind {
    pub const ALL: [Kind; 11] = [
        Kind::Service,
        Kind::Socket,
        Kind::Target,
        Kind::Device,
        Kind::Mount,
        Kind::Automount,
        Kind::Swap,
        Kind::Timer,
        Kind::Path,
        Kind::Slice,
        Kind::Scope,
    ];

    pub fn suffix(self) -> &'static str {
        match self {
            Kind::Service => "service",
            Kind::Socket => "socket",
            Kind::Target => "target",
            Kind::Device => "device",
            Kind::Mount => "mount",
            Kind::Automount => "automount",
            Kind::Swap => "swap",
            Kind::Timer => "timer",
            Kind::Path => "path",
            Kind::Slice => "slice",
            Kind::Scope => "scope",
        }
    }
}

/// A valid unit name. Cheap to clone.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(Rc<str>);

impl Name {
    pub fn parse(text: &str) -> Option<Name> {
        let (stem, suffix) = text.rsplit_once('.')?;
        let kind = Kind::ALL.iter().any(|kind| kind.suffix() == suffix);
        let prefix = stem.split_once('@').map_or(stem, |(prefix, _)| prefix);
        let valid = kind
            && text.len() <= MAX
            && !prefix.is_empty()
            && text
                .bytes()
                .all(|byte| plain(byte) || b"-\\@".contains(&byte));
        valid.then(|| Name(text.into()))
    }

    /// A name known to be valid, as a literal is.
    pub fn new(text: &str) -> Name {
        Name::parse(text).unwrap_or_else(|| panic!("{text} is not a unit name"))
    }

    /// The unit of `kind` for a path: `/var/log` and [`Kind::Mount`] give
    /// `var-log.mount`.
    pub fn from_path(path: &str, kind: Kind) -> Option<Name> {
        Name::parse(&format!("{}.{}", escape_path(path)?, kind.suffix()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn kind(&self) -> Kind {
        let suffix = self.0.rsplit_once('.').map_or("", |(_, suffix)| suffix);
        *Kind::ALL
            .iter()
            .find(|kind| kind.suffix() == suffix)
            .expect("checked when parsed")
    }

    /// Whether it names a unit that is there for as long as the system is.
    pub fn is_perpetual(&self) -> bool {
        matches!(self.as_str(), "-.slice" | "system.slice" | "-.mount")
    }

    /// The name without its type suffix.
    pub fn stem(&self) -> &str {
        self.0.rsplit_once('.').map_or("", |(stem, _)| stem)
    }

    /// What comes before the `@`, or the whole stem.
    pub fn prefix(&self) -> &str {
        let stem = self.stem();
        stem.split_once('@').map_or(stem, |(prefix, _)| prefix)
    }

    /// What comes after the `@`, if it is not empty.
    pub fn instance(&self) -> Option<&str> {
        self.stem()
            .split_once('@')
            .map(|(_, instance)| instance)
            .filter(|instance| !instance.is_empty())
    }

    pub fn is_template(&self) -> bool {
        self.stem()
            .split_once('@')
            .is_some_and(|(_, instance)| instance.is_empty())
    }

    /// The template an instance comes from.
    pub fn template(&self) -> Option<Name> {
        self.instance()?;
        Name::parse(&format!("{}@.{}", self.prefix(), self.kind().suffix()))
    }

    /// The instance `instance` of a template, or of the template an instance
    /// comes from. `None` for a name without an `@`.
    pub fn with_instance(&self, instance: &str) -> Option<Name> {
        self.stem().contains('@').then_some(())?;
        Name::parse(&format!(
            "{}@{instance}.{}",
            self.prefix(),
            self.kind().suffix()
        ))
    }

    /// The same name with another type, as a socket has for its service.
    pub fn with_kind(&self, kind: Kind) -> Name {
        Name(format!("{}.{}", self.stem(), kind.suffix()).into())
    }

    /// The path a mount, automount, swap or device unit stands for.
    pub fn path(&self) -> Option<String> {
        unescape_path(self.stem())
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b":_.".contains(&byte)
}

/// `systemd-escape`: `/` becomes `-`, and every byte a unit name cannot hold,
/// `-` and a leading `.` too, `\xNN`.
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for (index, byte) in text.bytes().enumerate() {
        match byte {
            b'/' => escaped.push('-'),
            b'.' if index == 0 => escaped.push_str("\\x2e"),
            _ if plain(byte) => escaped.push(byte as char),
            _ => escaped.push_str(&format!("\\x{byte:02x}")),
        }
    }
    escaped
}

/// Undoes [`escape`]. `None` if an escape is malformed.
pub fn unescape(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [byte, tail @ ..] = rest {
        rest = tail;
        match byte {
            b'-' => bytes.push(b'/'),
            b'\\' => {
                let hex = tail.strip_prefix(b"x")?.get(..2)?;
                bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
                rest = &tail[3..];
            }
            _ => bytes.push(*byte),
        }
    }
    String::from_utf8(bytes).ok()
}

/// `systemd-escape --path`. `None` for a relative path or one with `..`.
pub fn escape_path(path: &str) -> Option<String> {
    let path = normalize_path(path)?;
    Some(match path.trim_start_matches('/') {
        "" => "-".to_string(),
        inner => escape(inner),
    })
}

pub fn unescape_path(text: &str) -> Option<String> {
    if text == "-" {
        return Some("/".to_string());
    }
    Some(format!("/{}", unescape(text)?))
}

/// An absolute path without empty or `.` components or a trailing slash.
pub fn normalize_path(path: &str) -> Option<String> {
    path.strip_prefix('/')?;
    let mut normal = String::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            _ => {
                normal.push('/');
                normal.push_str(part);
            }
        }
    }
    Some(if normal.is_empty() {
        "/".to_string()
    } else {
        normal
    })
}

/// `/a/b` gives `/`, `/a` and `/a/b`: every directory on the way to a
/// normalized path, itself included.
pub fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    let root = std::iter::once("/");
    let inner = path
        .char_indices()
        .skip(1)
        .filter(|&(_, c)| c == '/')
        .map(|(index, _)| index)
        .chain((path.len() > 1).then_some(path.len()))
        .map(move |end| &path[..end]);
    root.chain(inner)
}
