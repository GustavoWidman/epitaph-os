//! `tmpfiles.d`: files and directories to make, adjust, clean and remove.

use std::collections::HashSet;

use crate::journal::matches;
use crate::name::{normalize_path, Name};
use crate::specifier::{self, Context, Host, User};
use crate::value::{span, Usec};
use crate::words::{self, Words};

/// The directories of the configuration, the first winning.
pub const DIRECTORIES: [&str; 4] = [
    "/etc/tmpfiles.d",
    "/run/tmpfiles.d",
    "/usr/local/lib/tmpfiles.d",
    "/usr/lib/tmpfiles.d",
];

/// What a line does to its path, named after its letter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub enum Kind {
    /// `f`: make a file, and write to it if it is new.
    File,
    /// `w`: write to a file that exists.
    Write,
    /// `d`, `q`, `Q` and `v`: make a directory. Subvolumes are directories.
    Directory,
    /// `D`: also empty it on `--remove`.
    EmptiedDirectory,
    /// `e`: adjust and clean directories that exist.
    ExistingDirectory,
    /// `p`.
    Pipe,
    /// `L`.
    Link,
    /// `c` and `b`.
    Device { block: bool },
    /// `C`: copy a file or a tree.
    Copy,
    /// `x`: leave out of cleaning, with what is below.
    Exclude,
    /// `X`: leave out of cleaning, but not what is below.
    ExcludeAlone,
    /// `r`: remove a file or an empty directory.
    Remove,
    /// `R`: remove with all below.
    RemoveTree,
    /// `z`: set mode and owner of what exists.
    Adjust,
    /// `Z`: also of all below.
    AdjustTree,
    /// `t`, `T`, `h`, `H`, `a` and `A`: extended attributes, file attributes
    /// and access control lists. Upper case descends into directories.
    Attributes(char),
}

impl Kind {
    /// Whether the path is a pattern for what exists.
    pub fn globs(self) -> bool {
        !matches!(
            self,
            Kind::File
                | Kind::Directory
                | Kind::EmptiedDirectory
                | Kind::Pipe
                | Kind::Link
                | Kind::Device { .. }
                | Kind::Copy
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Mode {
    pub bits: u32,
    /// `:`: only for what is new.
    pub if_new: bool,
    /// `~`: keep only the bits that make sense for what is there.
    pub masked: bool,
}

/// A user or group to own a path.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Owner {
    pub name: String,
    /// `:`: only for what is new.
    pub if_new: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(deny_unknown_fields)
)]
pub struct Item {
    pub kind: Kind,
    pub path: String,
    /// `+`: replace what is there, or append for `w`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub force: bool,
    /// `!`: only while booting.
    #[cfg_attr(feature = "serde", serde(default))]
    pub boot: bool,
    /// `-`: go on when it cannot be made.
    #[cfg_attr(feature = "serde", serde(default))]
    pub may_fail: bool,
    /// `=`: remove what is there if it is of another type.
    #[cfg_attr(feature = "serde", serde(default))]
    pub replace: bool,
    /// `?`: for `L`, only if the target exists.
    #[cfg_attr(feature = "serde", serde(default))]
    pub if_target: bool,
    /// `^`: the argument names a credential with the contents.
    #[cfg_attr(feature = "serde", serde(default))]
    pub credential: bool,
    pub mode: Option<Mode>,
    pub user: Option<Owner>,
    pub group: Option<Owner>,
    /// Remove what is older from the directory.
    pub age: Option<Usec>,
    /// `~`: but keep the files right in it.
    #[cfg_attr(feature = "serde", serde(default))]
    pub keep_first_level: bool,
    pub argument: Option<String>,
}

/// Reads the configuration files in the order they apply. Returns the items,
/// with each directory ahead of what is in it, and what was wrong.
pub fn parse(files: &[(String, String)], host: &Host) -> (Vec<Item>, Vec<String>) {
    parse_as(files, host, None)
}

/// In user mode a missing directory (for instance %t before login) skips
/// just the rules that need it.
pub fn parse_as(
    files: &[(String, String)],
    host: &Host,
    user: Option<&User>,
) -> (Vec<Item>, Vec<String>) {
    let name = Name::new("systemd-tmpfiles.service");
    let mut items: Vec<Item> = Vec::new();
    let mut made: HashSet<String> = HashSet::new();
    let mut problems = Vec::new();
    for (file, text) in files {
        let context = Context {
            host,
            name: &name,
            source: file,
        };
        for (number, line) in (1..).zip(text.lines()) {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            match item(line, &context, user) {
                // What makes a path makes it once: the first line wins.
                Ok(item) if !item.kind.globs() && !made.insert(item.path.clone()) => {
                    let same = items.contains(&item);
                    if !same {
                        let path = item.path;
                        problems.push(format!("{file}:{number}: {path} is already configured"));
                    }
                }
                Ok(item) => items.push(item),
                Err(ItemError::Unavailable) => {}
                Err(ItemError::Invalid(problem)) => {
                    problems.push(format!("{file}:{number}: {problem}"))
                }
            }
        }
    }
    // Makers go first, parents before children. The rest keeps its order.
    items.sort_by(|a, b| match (a.kind.globs(), b.kind.globs()) {
        (false, false) => a.path.cmp(&b.path),
        (a, b) => a.cmp(&b),
    });
    (items, problems)
}

enum ItemError {
    Invalid(String),
    Unavailable,
}

impl From<String> for ItemError {
    fn from(problem: String) -> Self {
        Self::Invalid(problem)
    }
}

impl From<&str> for ItemError {
    fn from(problem: &str) -> Self {
        Self::Invalid(problem.into())
    }
}

fn item(line: &str, context: &Context<'_>, account: Option<&User>) -> Result<Item, ItemError> {
    let mut words = Words::new(line);
    let mut next = || {
        let word = words.next_word().map_err(|error| error.to_string())?;
        let word = word.map(|word| word.text).filter(|word| word != "-");
        Ok::<_, String>(word)
    };
    let action = next()?.ok_or("an empty line")?;
    let path = next()?.ok_or("it has no path")?;
    let (mode, user, group, age) = (next()?, next()?, next()?, next()?);
    let argument = words.rest().trim();
    let expand = |text: &str| {
        context
            .expand_as(text, account)
            .map_err(|error| match error {
                specifier::Error::Unresolved(_) if account.is_some() => ItemError::Unavailable,
                _ => ItemError::Invalid(error.to_string()),
            })
    };

    let mut letters = action.chars();
    let letter = letters.next().ok_or("it has no type")?;
    let kind = match letter {
        'f' | 'F' => Kind::File,
        'w' => Kind::Write,
        'd' | 'v' | 'q' | 'Q' => Kind::Directory,
        'D' => Kind::EmptiedDirectory,
        'e' | 'm' => Kind::ExistingDirectory,
        'p' => Kind::Pipe,
        'L' => Kind::Link,
        'c' => Kind::Device { block: false },
        'b' => Kind::Device { block: true },
        'C' => Kind::Copy,
        'x' => Kind::Exclude,
        'X' => Kind::ExcludeAlone,
        'r' => Kind::Remove,
        'R' => Kind::RemoveTree,
        'z' => Kind::Adjust,
        'Z' => Kind::AdjustTree,
        't' | 'T' | 'h' | 'H' | 'a' | 'A' => Kind::Attributes(letter),
        _ => return Err(format!("no such type: {letter}").into()),
    };
    let path = expand(&path)?;
    let path = normalize_path(&path).ok_or_else(|| format!("not an absolute path: {path}"))?;
    let mut item = Item {
        kind,
        path,
        force: letter == 'F',
        boot: false,
        may_fail: false,
        replace: false,
        if_target: false,
        credential: false,
        mode: mode.as_deref().map(parse_mode).transpose()?,
        user: user.as_deref().map(owner),
        group: group.as_deref().map(owner),
        age: None,
        keep_first_level: false,
        argument: None,
    };
    for modifier in letters {
        match modifier {
            '+' => item.force = true,
            '!' => item.boot = true,
            '-' => item.may_fail = true,
            '=' => item.replace = true,
            '?' => item.if_target = true,
            '^' => item.credential = true,
            // Encoded contents would be written wrong.
            '~' => return Err("base64 contents are not supported".into()),
            // For `--purge`, which nothing here asks for.
            '$' => {}
            _ => return Err(format!("no such modifier: {modifier}").into()),
        }
    }
    if let Some(age) = age {
        let (age, keep) = match age.strip_prefix('~') {
            Some(age) => (age, true),
            None => (age.as_str(), false),
        };
        // `bmA:` says which timestamps count. All of them do here.
        let age = age.rsplit(':').next().unwrap_or(age);
        item.age = Some(span(age).ok_or_else(|| format!("not an age: {age}"))?);
        item.keep_first_level = keep;
    }
    if !argument.is_empty() && argument != "-" {
        let argument = match kind {
            Kind::File | Kind::Write => {
                words::unescape(argument).map_err(|error| error.to_string())?
            }
            _ => argument.to_string(),
        };
        item.argument = Some(expand(&argument)?);
    }
    match (kind, &item.argument) {
        (Kind::Write | Kind::Device { .. } | Kind::Attributes(_), None) => {
            Err("it needs an argument".into())
        }
        (Kind::Device { .. }, Some(numbers)) if device(numbers).is_none() => {
            Err(format!("not a device number: {numbers}").into())
        }
        _ => Ok(item),
    }
}

fn parse_mode(text: &str) -> Result<Mode, String> {
    let digits = text.trim_start_matches([':', '~']);
    let marks = &text[..text.len() - digits.len()];
    let bits = u32::from_str_radix(digits, 8).ok();
    Ok(Mode {
        bits: bits
            .filter(|bits| *bits <= 0o7777)
            .ok_or_else(|| format!("not a mode: {text}"))?,
        if_new: marks.contains(':'),
        masked: marks.contains('~'),
    })
}

// Only paths and arguments take specifiers. Owner fields are literal.
fn owner(text: &str) -> Owner {
    let name = text.strip_prefix(':');
    Owner {
        name: name.unwrap_or(text).into(),
        if_new: name.is_some(),
    }
}

/// The `major:minor` of a device.
pub fn device(numbers: &str) -> Option<(u32, u32)> {
    let (major, minor) = numbers.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Which items a run is about.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub boot: bool,
    /// Only paths below one of these, if there are any.
    pub prefixes: Vec<String>,
    pub excluded: Vec<String>,
}

impl Scope {
    pub fn admits(&self, item: &Item) -> bool {
        let below = |prefix: &String| {
            let prefix = prefix.trim_end_matches('/');
            item.path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        (self.boot || !item.boot)
            && (self.prefixes.is_empty() || self.prefixes.iter().any(below))
            && !self.excluded.iter().any(below)
    }
}

/// What the command line of `systemd-tmpfiles` asks for.
#[derive(Debug, Default)]
pub struct Request {
    pub create: bool,
    pub clean: bool,
    pub remove: bool,
    /// Forgive what the kernel does not let it do.
    pub graceful: bool,
    pub user: bool,
    /// Say what would be done and change nothing.
    pub dry_run: bool,
    /// Print the configuration and do nothing.
    pub cat_config: bool,
    pub help: bool,
    pub version: bool,
    pub scope: Scope,
    pub files: Vec<String>,
}

/// Reads the arguments of `systemd-tmpfiles`, without its own name.
pub fn request(arguments: &[String]) -> Result<Request, String> {
    let mut request = Request::default();
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        let (option, value) = match argument.split_once('=') {
            Some((option, value)) if option.starts_with("--") => (option, Some(value)),
            _ => (argument.as_str(), None),
        };
        match (option, value) {
            ("--prefix" | "--exclude-prefix", value) => {
                let path = value
                    .map(str::to_string)
                    .or_else(|| rest.next().cloned())
                    .ok_or_else(|| format!("{option} needs a value"))?;
                match option {
                    "--prefix" => request.scope.prefixes.push(path),
                    _ => request.scope.excluded.push(path),
                }
            }
            ("--create", None) => request.create = true,
            ("--clean", None) => request.clean = true,
            ("--remove", None) => request.remove = true,
            ("--user", None) => request.user = true,
            ("--boot", None) => request.scope.boot = true,
            ("--graceful", None) => request.graceful = true,
            ("--dry-run", None) => request.dry_run = true,
            ("--cat-config", None) => request.cat_config = true,
            ("-h" | "--help", None) => request.help = true,
            ("--version", None) => request.version = true,
            ("--no-pager", None) => {}
            ("--", None) => request.files.extend(rest.by_ref().cloned()),
            _ if argument.starts_with('-') => {
                return Err(format!("unrecognized option '{argument}'"));
            }
            _ => request.files.push(argument.clone()),
        }
    }
    let acts = request.create || request.clean || request.remove;
    match acts || request.cat_config || request.help || request.version {
        true => Ok(request),
        false => Err("give one of --create, --clean and --remove".to_string()),
    }
}

/// Whether a path matches a pattern of as many components, none of whose
/// wildcards stands for a `/` or for a leading dot.
pub fn path_matches(glob: &str, path: &str) -> bool {
    let (mut globs, mut parts) = (glob.split('/'), path.split('/'));
    loop {
        match (globs.next(), parts.next()) {
            (None, None) => return true,
            (Some(glob), Some(part)) => {
                let hidden = part.starts_with('.') && !glob.starts_with('.');
                if hidden || !matches(glob, part) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Numeric user and group IDs do not require an account database entry.
/// Both widths of the all-ones sentinel are reserved by systemd.
pub fn numeric_id(text: &str) -> Option<u32> {
    if (text.starts_with('0') && text.len() > 1) || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse()
        .ok()
        .filter(|id| !matches!(*id, 65535 | u32::MAX))
}
