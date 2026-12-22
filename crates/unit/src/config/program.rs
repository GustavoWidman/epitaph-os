//! A folded service wrapper. The file contains [version, fragment, line,
//! bindings, steps] with optional environment checks at the end. Matching the entire
//! fragment also checks the values used to expand variables and resolve
//! bare command names at build time.

mod filter;

use crate::json::{self, Value};
use crate::words::{self, Environment};

pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    encoded: String,
    required: Vec<(String, Condition)>,
    bindings: Vec<(String, String)>,
    steps: Vec<Step>,
}

/// What a program needs to find when it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Condition {
    /// The variable is set, or has this value.
    Set,
    Value(String),
    /// The variable is not set. A name with a slash is a path which does
    /// not exist.
    Absent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Run(Mode, Command<Word>, Vec<Redirect<Word>>),
    When(Vec<Step>, Vec<Step>, Vec<Step>),
    File(Test, Word),
    Compare(Comparison, Word, Word, bool),
    Status(i32),
    Set(String, Word, bool),
    /// Assign the elements of an array, by name and list slot. Everything
    /// else that names an array gives it in the same way.
    Elements(String, String, Vec<Word>),
    Element(String, String, String, usize),
    Count(String, String, String),
    ReadArray(String, String, bool, bool),
    ReadFields(String, String, bool, bool, Option<Word>),
    /// Start a process and take the path of a pipe from its output.
    Process(String, Vec<Step>),
    /// A command which closes the pipes of its processes at the end.
    Processes(Vec<Step>),
    Capture(String, Vec<Step>),
    Group(Vec<Step>),
    Assign(Vec<Step>),
    Check(Vec<Step>),
    Not(Vec<Step>),
    Sub(Vec<Step>),
    List(bool, Vec<Step>, Vec<Step>),
    For(String, Vec<Item>, Vec<Step>),
    While(bool, Vec<Step>, Vec<Step>),
    Jump(bool, u32),
    Return(Option<i32>),
    Function(Vec<Step>),
    /// A line of the script, the rest of which an arithmetic error skips.
    Line(Vec<Step>),
    Pipeline(bool, Vec<Vec<Step>>),
    /// Redirect a body. The first flag tells whether a target which does
    /// not open ends the shell, the second one whether it runs the ERR trap.
    Redirect(bool, bool, Vec<Redirect<Word>>, Vec<Step>),
    /// Redirects that last. A name takes the number the shell chooses, or
    /// has the number to close.
    Open(Vec<(Option<String>, Redirect<Word>)>),
    Read(bool, bool, Option<Word>, Vec<String>),
    Local(String, Option<Word>),
    Export(String, Option<Word>),
    Unset(String),
    Environment(Vec<(String, Word)>, Vec<Step>),
    Arithmetic(Option<String>, Word),
    /// The flag marks the pattern of a [[ test, not of a case.
    Match(Word, Word, String, bool),
    /// Whether the first word sorts before the second one, or after it.
    Order(bool, Word, Word, String),
    Regex(Word, Regex, String),
    LiteralPattern(String, Word),
    LiteralReplacement(String, Word),
    Parameter(Box<Parameter>),
    Fields(String, Vec<(Field, Word)>, String, u32),
    Values(String, String, Vec<Word>),
    Target(String, Vec<Word>),
    TestArgs(Vec<Word>),
    Nounset(bool),
    Trace(Trace, String, Vec<Word>, String),
    ReadFile(String, Word),
    RestoreStatus(String),
    Special(String, String, Vec<Word>),
    Print(String, Vec<Word>, String),
    Cd(String),
    Umask(u32),
    Exit(Option<i32>),
    /// exit, or else return, with arguments known only at run time.
    Leave(bool, Vec<Word>),
    /// Steps to run at the end of the shell, or none. The flag tells
    /// whether errexit is on from here.
    Trap(Option<Vec<Step>>, bool),
    /// The ERR trap from here on, or none.
    ErrorTrap(Option<Vec<Step>>),
    /// A command which runs the ERR trap if it fails.
    Caught(Vec<Step>),
    /// Fill missing tables of iptables. It succeeds if they were missing.
    Tables(Box<Tables>),
}

/// What iptables commands make together of tables which do not exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tables {
    /// The tables the commands make, in that order.
    pub created: Vec<Table>,
    /// Tables which they only find missing.
    pub missing: Vec<Table>,
    /// The path of an iptables-restore and what it reads.
    pub inputs: Vec<(String, String)>,
}

/// A protocol family of the kernel, `NFPROTO_IPV4` or `NFPROTO_IPV6`, and
/// a name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Table {
    pub family: u8,
    pub name: String,
}

impl Table {
    fn decode(value: &Value) -> Option<Self> {
        let Value::Array(fields) = value else {
            return None;
        };
        let [Value::Unsigned(version), name] = fields.as_slice() else {
            return None;
        };
        let family = match version {
            4 => 2,
            6 => 10,
            _ => return None,
        };
        let name = string(name)?;
        (!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase())).then(|| Self {
            family,
            name: name.into(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameter {
    pub slot: String,
    pub name: String,
    pub op: String,
    pub value: Word,
    pub replacement: Word,
    pub prepare: Vec<Step>,
    pub shell: String,
}

/// A regular expression made only of single characters and bracket
/// expressions which may repeat.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Regex {
    pub text: String,
    pub start: bool,
    pub end: bool,
    /// Each is a shell pattern for one character with the least number of
    /// times it occurs and whether it can occur more often than once.
    pub atoms: Vec<(String, bool, bool)>,
}

impl Regex {
    fn parse(text: &str) -> Option<Self> {
        let start = text.strip_prefix('^');
        let mut rest = start.unwrap_or(text);
        let end = rest.strip_suffix('$');
        rest = end.unwrap_or(rest);
        let mut atoms = Vec::new();
        while let Some(first) = rest.chars().next() {
            let size = match first {
                '[' => {
                    let members = rest[1..].strip_prefix('^').unwrap_or(&rest[1..]);
                    let size = members.find(']').filter(|n| *n > 0)?;
                    if members[..size].contains(['[', '\\', '!', '^']) {
                        return None;
                    }
                    rest.len() - members.len() + size + 1
                }
                '*' | '+' | '?' | '(' | ')' | '{' | '}' | '|' | '\\' | '^' | '$' | ']' => {
                    return None
                }
                first if first.is_ascii() => 1,
                _ => return None,
            };
            let (atom, tail) = rest.split_at(size);
            let atom = if atom == "." { "?" } else { atom };
            let (least, more) = match tail.chars().next() {
                Some('*') => (false, true),
                Some('+') => (true, true),
                Some('?') => (false, false),
                _ => (true, false),
            };
            atoms.push((atom.into(), least, more));
            rest = &tail[usize::from((least, more) != (true, false))..];
        }
        Some(Self {
            text: text.into(),
            start: start.is_some(),
            end: end.is_some(),
            atoms,
        })
    }
}

/// How a line of set -x shows its words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trace {
    /// The quoted words of a command.
    Words,
    /// The quoted value of an assignment. An empty one stays empty.
    Assign,
    /// The operands of a [[ test, which are not quoted.
    Condition,
    /// The text of a for, case or arithmetic command.
    Text,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Quoted,
    Literal,
    Split,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Word {
    Literal(String),
    Parts(Vec<Part>),
    Fields(String),
}

impl From<&str> for Word {
    fn from(text: &str) -> Self {
        Self::Literal(text.into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Text(String),
    Variable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Word(Word),
    Glob {
        pattern: String,
        shell: String,
        dot: bool,
        null: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comparison {
    Same,
    Different,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command<W = String> {
    External(String, Vec<W>),
    Echo(String),
    EchoArgs(Vec<W>),
    Noop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redirect<W = String> {
    Read(i32, W),
    Write(i32, W),
    Append(i32, W),
    ReadWrite(i32, W),
    Dup(i32, i32),
    /// A run-time number, or a dash to close. The flag marks `>&`, which
    /// also takes a file for both standard output and error.
    DupWord(i32, W, bool),
    Close(i32),
    Here(i32, W),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Run,
    Ignore,
    Try,
    Exec,
    TryExec,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Test {
    Exists,
    File,
    Directory,
    Link,
    Nonempty,
    Read,
    Write,
    Execute,
}

/// The file that a fragment's `X-Epitaph-Program=` names. A relative path
/// starts at the fragment's directory, so that the text of a unit does not
/// change with the store path of all units. A generation can also give the
/// store path itself.
pub(super) fn locate(path: &str, fragment: &str) -> Option<String> {
    if path.starts_with('/') {
        return store_path(path).then(|| path.to_string());
    }
    let (directory, _) = fragment.rsplit_once('/')?;
    executable(path, "").then(|| format!("{directory}/{path}"))
}

pub(super) fn store_path(path: &str) -> bool {
    executable(path, "/nix/store/")
}

fn executable(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.split('/').all(|s| !matches!(s, "" | "." | "..")))
}

fn string(value: &Value) -> Option<&str> {
    match value {
        Value::String(s) if !s.contains('\0') => Some(s),
        _ => None,
    }
}

fn descriptor(value: &Value) -> Option<i32> {
    let Value::Unsigned(fd) = value else {
        return None;
    };
    i32::try_from(*fd).ok()
}

fn variable(value: &Value) -> Option<String> {
    let name = string(value)?;
    (words::is_variable(name)
        || name
            .strip_prefix('@')
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())))
    .then(|| name.into())
}

fn word(value: &Value) -> Option<Word> {
    let Value::Array(parts) = value else {
        return Some(string(value)?.into());
    };
    let mut result = Vec::new();
    for part in parts {
        result.push(if let Value::Array(name) = part {
            let [key] = name.as_slice() else { return None };
            Part::Variable(variable(key)?)
        } else {
            Part::Text(string(part)?.into())
        });
    }
    (!result.is_empty()).then_some(Word::Parts(result))
}

fn optional(value: &Value) -> Option<Option<Word>> {
    match value {
        Value::Null => Some(None),
        value => word(value).map(Some),
    }
}

fn list_slot(value: &Value) -> Option<String> {
    let name = string(value)?;
    let digits = name.strip_prefix('%')?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then(|| name.into())
}

// A list reference can only stand alone in a vector of arguments.
fn argument(value: &Value) -> Option<Word> {
    if let Value::Array(parts) = value {
        if let [Value::Array(name)] = parts.as_slice() {
            if let [key] = name.as_slice() {
                if let Some(slot) = list_slot(key) {
                    return Some(Word::Fields(slot));
                }
            }
        }
    }
    word(value)
}

fn item(value: &Value, root: &str) -> Option<Item> {
    let Value::Object(fields) = value else {
        return Some(Item::Word(argument(value)?));
    };
    let [(key, pattern), (d, Value::Bool(dot)), (n, Value::Bool(null)), (b, shell)] =
        fields.as_slice()
    else {
        return None;
    };
    if key != "glob"
        || d != "dot"
        || n != "null"
        || b != "shell"
        || !executable(string(shell)?, root)
    {
        return None;
    }
    Some(Item::Glob {
        shell: string(shell)?.into(),
        pattern: string(pattern)?.into(),
        dot: *dot,
        null: *null,
    })
}

fn redirect(value: &Value) -> Option<Redirect<Word>> {
    let Value::Array(fields) = value else {
        return None;
    };
    let [op, fd, target] = fields.as_slice() else {
        return None;
    };
    let fd = descriptor(fd)?;
    Some(match string(op)? {
        "<" => Redirect::Read(fd, word(target)?),
        ">" => Redirect::Write(fd, word(target)?),
        ">>" => Redirect::Append(fd, word(target)?),
        "<>" => Redirect::ReadWrite(fd, word(target)?),
        ">&" if string(target) == Some("-") => Redirect::Close(fd),
        op @ (">&" | "<&") => match descriptor(target) {
            Some(from) => Redirect::Dup(fd, from),
            None => match word(target)? {
                word @ Word::Parts(_) => Redirect::DupWord(fd, word, op == ">&"),
                _ => return None,
            },
        },
        "here" => Redirect::Here(fd, word(target)?),
        _ => return None,
    })
}

// The fourth field extends version 1. Old readers reject these steps,
// and three-field runs still mean exactly the original external command.
fn command(fields: &[Value], last: bool, root: &str) -> Option<Step> {
    let (op, name, arg, redirects) = match fields {
        [op, name, arg] => (op, string(name)?, arg, Vec::new()),
        [op, name, arg, Value::Array(list)] => (
            op,
            string(name)?,
            arg,
            list.iter().map(redirect).collect::<Option<Vec<_>>>()?,
        ),
        _ => return None,
    };
    let mode = match string(op)? {
        "run" => Mode::Run,
        "ignore" => Mode::Ignore,
        "try" => Mode::Try,
        "exec" if last => Mode::Exec,
        "try-exec" => Mode::TryExec,
        _ => return None,
    };
    let command = match (name, arg) {
        ("echo", Value::Array(args))
            if fields.len() == 4 && !matches!(mode, Mode::Exec | Mode::TryExec) =>
        {
            Command::EchoArgs(args.iter().map(argument).collect::<Option<_>>()?)
        }
        ("echo", _) if fields.len() == 4 && !matches!(mode, Mode::Exec | Mode::TryExec) => {
            Command::Echo(string(arg)?.into())
        }
        (":", _)
            if !redirects.is_empty()
                && !matches!(mode, Mode::Exec | Mode::TryExec)
                && string(arg)?.is_empty() =>
        {
            Command::Noop
        }
        (_, Value::Array(argv))
            if executable(name, root)
                && !argv.is_empty()
                && (fields.len() == 3 || !redirects.is_empty()) =>
        {
            let args = argv.iter().map(argument).collect::<Option<_>>()?;
            Command::External(name.into(), args)
        }
        _ => return None,
    };
    Some(Step::Run(mode, command, redirects))
}

fn tables(created: &[Value], missing: &[Value], inputs: &[Value], root: &str) -> Option<Tables> {
    let input = |value: &Value| {
        let Value::Array(fields) = value else {
            return None;
        };
        let [path, text] = fields.as_slice() else {
            return None;
        };
        let path = string(path).filter(|path| executable(path, root))?;
        Some((path.into(), string(text)?.into()))
    };
    Some(Tables {
        created: created.iter().map(Table::decode).collect::<Option<_>>()?,
        missing: missing.iter().map(Table::decode).collect::<Option<_>>()?,
        inputs: inputs.iter().map(input).collect::<Option<_>>()?,
    })
}

fn decode_steps(value: &Value, depth: usize, root: &str) -> Option<Vec<Step>> {
    let Value::Array(steps) = value else {
        return None;
    };
    if depth > 16 {
        return None;
    }
    let mut result = Vec::new();
    for step in steps {
        let Value::Array(fields) = step else {
            return None;
        };
        let nested = |v| decode_steps(v, depth + 1, root);
        let file = |op: &Value, path: &Value| {
            Some(Step::File(
                match string(op)? {
                    "-e" => Test::Exists,
                    "-f" => Test::File,
                    "-d" => Test::Directory,
                    "-h" | "-L" => Test::Link,
                    "-s" => Test::Nonempty,
                    "-r" => Test::Read,
                    "-w" => Test::Write,
                    "-x" => Test::Execute,
                    _ => return None,
                },
                word(path)?,
            ))
        };
        let shell = |v| {
            let path = string(v)?;
            executable(path, root).then(|| path.to_string())
        };
        let slot = |v| variable(v).filter(|name| name.starts_with('@'));
        let argv = |args: &[Value]| args.iter().map(argument).collect::<Option<Vec<_>>>();
        let code = |v| descriptor(v).filter(|n| *n <= 255);
        let op = string(fields.first()?)?;
        result.push(match (op, &fields[1..]) {
            ("if", [test, path, yes, no]) => {
                Step::When(vec![file(test, path)?], nested(yes)?, nested(no)?)
            }
            ("when", [cond, yes, no]) => Step::When(nested(cond)?, nested(yes)?, nested(no)?),
            ("test", [test, path]) => match string(test)? {
                "-n" => Step::Compare(Comparison::Different, word(path)?, "".into(), false),
                "-z" => Step::Compare(Comparison::Same, word(path)?, "".into(), false),
                _ => file(test, path)?,
            },
            ("test" | "compare", [test, left, right]) => Step::Compare(
                match string(test)? {
                    "=" | "==" => Comparison::Same,
                    "!=" => Comparison::Different,
                    "-eq" => Comparison::Eq,
                    "-ne" => Comparison::Ne,
                    "-gt" => Comparison::Gt,
                    "-ge" => Comparison::Ge,
                    "-lt" => Comparison::Lt,
                    "-le" => Comparison::Le,
                    _ => return None,
                },
                word(left)?,
                word(right)?,
                op == "compare",
            ),
            ("status", [v]) => Step::Status(code(v)?),
            ("set", [name, value, mode]) => Step::Set(
                variable(name)?,
                word(value)?,
                match string(mode)? {
                    "last" => true,
                    "ok" => false,
                    _ => return None,
                },
            ),
            ("array", [name, list, Value::Array(args)]) => {
                Step::Elements(variable(name)?, list_slot(list)?, argv(args)?)
            }
            ("element", [dest, name, list, Value::Unsigned(index)]) => Step::Element(
                slot(dest)?,
                variable(name)?,
                list_slot(list)?,
                usize::try_from(*index).ok()?,
            ),
            ("count", [dest, name, list]) => {
                Step::Count(slot(dest)?, variable(name)?, list_slot(list)?)
            }
            ("read-array", [name, list, Value::Bool(nul), Value::Bool(strip)]) => {
                Step::ReadArray(variable(name)?, list_slot(list)?, *nul, *strip)
            }
            ("read-fields", [name, list, Value::Bool(raw), Value::Bool(nul), ifs]) => {
                Step::ReadFields(
                    variable(name)?,
                    list_slot(list)?,
                    *raw,
                    *nul,
                    optional(ifs)?,
                )
            }
            ("process", [dest, body]) => Step::Process(slot(dest)?, nested(body)?),
            ("processes", [body]) => Step::Processes(nested(body)?),
            ("capture", [name, body]) if string(name)?.starts_with('@') => {
                Step::Capture(variable(name)?, nested(body)?)
            }
            ("group", [body]) => Step::Group(nested(body)?),
            ("assign", [body]) => Step::Assign(nested(body)?),
            ("check", [body]) => Step::Check(nested(body)?),
            ("not", [body]) => Step::Not(nested(body)?),
            ("sub", [body]) => Step::Sub(nested(body)?),
            ("&&" | "||", [left, right]) => Step::List(op == "&&", nested(left)?, nested(right)?),
            ("for", [name, Value::Array(items), body]) => Step::For(
                variable(name)?,
                items.iter().map(|i| item(i, root)).collect::<Option<_>>()?,
                nested(body)?,
            ),
            ("while" | "until", [cond, body]) => {
                Step::While(op == "until", nested(cond)?, nested(body)?)
            }
            ("break" | "continue", [Value::Unsigned(n)]) if *n > 0 => {
                Step::Jump(op == "continue", u32::try_from(*n).ok()?)
            }
            ("return", []) => Step::Return(None),
            ("return", [n]) => Step::Return(Some(code(n)?)),
            ("function", [body]) => Step::Function(nested(body)?),
            ("line", [body]) => Step::Line(nested(body)?),
            ("pipe", [Value::Bool(fail), Value::Array(parts)]) if parts.len() >= 2 => {
                Step::Pipeline(*fail, parts.iter().map(nested).collect::<Option<_>>()?)
            }
            ("open", [Value::Array(list)]) => Step::Open(
                list.iter()
                    .map(|entry| match entry {
                        Value::Array(fields) => match fields.as_slice() {
                            [Value::Null, r] => Some((None, redirect(r)?)),
                            [name, r] => Some((Some(variable(name)?), redirect(r)?)),
                            _ => None,
                        },
                        _ => None,
                    })
                    .collect::<Option<_>>()?,
            ),
            ("redirect" | "redirect-caught", [Value::Bool(checked), Value::Array(list), body]) => {
                Step::Redirect(
                    *checked,
                    op == "redirect-caught",
                    list.iter().map(redirect).collect::<Option<_>>()?,
                    nested(body)?,
                )
            }
            ("read", [Value::Bool(raw), Value::Bool(nul), ifs, Value::Array(names)]) => Step::Read(
                *raw,
                *nul,
                optional(ifs)?,
                names.iter().map(variable).collect::<Option<_>>()?,
            ),
            ("local" | "export", [name, value]) => {
                let value = optional(value)?;
                if op == "local" {
                    Step::Local(variable(name)?, value)
                } else {
                    Step::Export(variable(name)?, value)
                }
            }
            ("unset", [name]) => Step::Unset(variable(name)?),
            ("environment", [Value::Array(bindings), body]) => {
                let mut pairs = Vec::new();
                for pair in bindings {
                    let Value::Array(entry) = pair else {
                        return None;
                    };
                    let [name, value] = entry.as_slice() else {
                        return None;
                    };
                    pairs.push((variable(name)?, word(value)?));
                }
                Step::Environment(pairs, nested(body)?)
            }
            ("arith", [dest, expr]) => Step::Arithmetic(
                if *dest == Value::Null {
                    None
                } else {
                    Some(slot(dest)?)
                },
                word(expr)?,
            ),
            ("match", [value, pattern, path]) => {
                Step::Match(word(value)?, word(pattern)?, shell(path)?, false)
            }
            ("match", [value, pattern, path, Value::Bool(true)]) => {
                Step::Match(word(value)?, word(pattern)?, shell(path)?, true)
            }
            ("order", [op, left, right, path]) => Step::Order(
                match string(op)? {
                    "<" => true,
                    ">" => false,
                    _ => return None,
                },
                word(left)?,
                word(right)?,
                shell(path)?,
            ),
            ("regex", [value, text, path]) => {
                Step::Regex(word(value)?, Regex::parse(string(text)?)?, shell(path)?)
            }
            ("literal-replacement", [dest, value]) => {
                Step::LiteralReplacement(slot(dest)?, word(value)?)
            }
            ("literal-pattern", [dest, value]) => Step::LiteralPattern(slot(dest)?, word(value)?),
            ("param", [dest, name, operator, value, replacement, prepare, path]) => {
                let op = string(operator)?;
                if !matches!(
                    op,
                    ":-" | "-"
                        | "="
                        | "?"
                        | ":="
                        | ":+"
                        | "+"
                        | ":?"
                        | "length"
                        | "#"
                        | "##"
                        | "%"
                        | "%%"
                        | "/"
                        | "//"
                        | "^"
                        | "^^"
                        | ","
                        | ",,"
                        | ":"
                        | "::"
                ) {
                    return None;
                }
                Step::Parameter(Box::new(Parameter {
                    slot: slot(dest)?,
                    name: variable(name)?,
                    op: op.into(),
                    value: word(value)?,
                    replacement: word(replacement)?,
                    prepare: nested(prepare)?,
                    shell: shell(path)?,
                }))
            }
            ("fields", [dest, Value::Array(parts), path, Value::Unsigned(flags)])
                if *flags <= 7 =>
            {
                let mut pieces = Vec::new();
                for part in parts {
                    let Value::Array(pair) = part else {
                        return None;
                    };
                    let [kind, value] = pair.as_slice() else {
                        return None;
                    };
                    let kind = match string(kind)? {
                        "q" => Field::Quoted,
                        "lit" => Field::Literal,
                        "split" => Field::Split,
                        _ => return None,
                    };
                    pieces.push((kind, word(value)?));
                }
                Step::Fields(list_slot(dest)?, pieces, shell(path)?, *flags as u32)
            }
            ("values", [dest, length, Value::Array(args)]) => {
                Step::Values(list_slot(dest)?, slot(length)?, argv(args)?)
            }
            ("target", [dest, Value::Array(args)]) => Step::Target(slot(dest)?, argv(args)?),
            ("test-argv", [Value::Array(args)]) => Step::TestArgs(argv(args)?),
            ("nounset", []) => Step::Nounset(true),
            ("nounset", [Value::Bool(on)]) => Step::Nounset(*on),
            ("trace", [kind, head, Value::Array(words), path]) => Step::Trace(
                match string(kind)? {
                    "words" => Trace::Words,
                    "assign" => Trace::Assign,
                    "cond" => Trace::Condition,
                    "text" => Trace::Text,
                    _ => return None,
                },
                string(head)?.into(),
                argv(words)?,
                shell(path)?,
            ),
            ("read-file", [dest, path]) => Step::ReadFile(slot(dest)?, word(path)?),
            ("restore-status", [name]) => Step::RestoreStatus(slot(name)?),
            ("special", [dest, kind, Value::Array(args)])
                if matches!(string(kind)?, "?" | "$" | "0" | "*") =>
            {
                Step::Special(slot(dest)?, string(kind)?.into(), argv(args)?)
            }
            ("printf", [fmt, Value::Array(args), path]) => {
                let text = string(fmt)?;
                let mut bytes = text.bytes();
                while let Some(b) = bytes.next() {
                    if b == b'%' && !matches!(bytes.next(), Some(b'%' | b's' | b'q' | b'd')) {
                        return None;
                    }
                }
                Step::Print(text.into(), argv(args)?, shell(path)?)
            }
            ("cd", [path]) => Step::Cd(string(path)?.into()),
            ("umask", [Value::Unsigned(mask)]) if *mask <= 0o777 => Step::Umask(*mask as u32),
            ("leave", [kind, Value::Array(args)]) => Step::Leave(
                match string(kind)? {
                    "exit" => true,
                    "return" => false,
                    _ => return None,
                },
                argv(args)?,
            ),
            ("trap", [Value::Null, Value::Bool(errexit)]) => Step::Trap(None, *errexit),
            ("trap", [body, Value::Bool(errexit)]) => Step::Trap(Some(nested(body)?), *errexit),
            ("error-trap", [Value::Null]) => Step::ErrorTrap(None),
            ("error-trap", [body]) => Step::ErrorTrap(Some(nested(body)?)),
            ("caught", [body]) => Step::Caught(nested(body)?),
            ("iptables", [Value::Array(created), Value::Array(missing), Value::Array(inputs)]) => {
                Step::Tables(Box::new(tables(created, missing, inputs, root)?))
            }
            ("exit", []) => Step::Exit(None),
            ("exit", [v]) => Step::Exit(Some(code(v)?)),
            _ => command(fields, result.len() + 1 == steps.len(), root)?,
        });
    }
    Some(result)
}

impl Program {
    pub fn decode(data: &str, fragment: &str, line: usize) -> Option<Self> {
        Self::decode_in(data, fragment, line, "/nix/store/")
    }

    /// The host differential runner uses executables in a temporary store.
    pub fn decode_in(data: &str, fragment: &str, line: usize, root: &str) -> Option<Self> {
        Self::parse(data, Some((fragment, line)), root)
    }

    /// The loader already matched the fragment before handing these bytes
    /// to the interpreter. Still validate every instruction in the new image.
    pub fn from_handoff(data: &str) -> Option<Self> {
        Self::parse(data, None, "/nix/store/")
    }

    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    /// Check the final search path for resolved commands, and the
    /// presence of late-bound variables in a nounset script.
    pub fn accepts(&self, environment: &Environment) -> bool {
        self.required.iter().all(|(name, condition)| {
            let value = environment.get(name);
            match condition {
                Condition::Set => value.is_some(),
                Condition::Value(expected) => value == Some(expected),
                Condition::Absent if name.starts_with('/') => {
                    std::fs::symlink_metadata(name).is_err()
                }
                Condition::Absent => value.is_none(),
            }
        })
    }

    fn parse(data: &str, origin: Option<(&str, usize)>, root: &str) -> Option<Self> {
        if data.len() > MAX_BYTES {
            return None;
        }
        let Value::Array(fields) = json::parse(data).ok()? else {
            return None;
        };
        let [Value::Unsigned(1), source, Value::Unsigned(position), Value::Object(values), steps, checks @ ..] =
            fields.as_slice()
        else {
            return None;
        };
        let source = string(source)?;
        if origin.is_some_and(|(fragment, line)| source != fragment || *position != line as u64) {
            return None;
        }
        let mut required = Vec::new();
        match checks {
            [] => {}
            [Value::Object(checks)] => {
                for (key, value) in checks {
                    let absent = *value == Value::Bool(false);
                    if !(words::is_variable(key) || absent && key.starts_with('/')) {
                        return None;
                    }
                    let condition = match value {
                        Value::Null => Condition::Set,
                        _ if absent => Condition::Absent,
                        _ => Condition::Value(string(value)?.into()),
                    };
                    required.push((key.clone(), condition));
                }
            }
            _ => return None,
        }
        let mut bindings = Vec::new();
        for (name, value) in values {
            if !words::is_variable(name) {
                return None;
            }
            bindings.push((name.clone(), string(value)?.to_string()));
        }
        Some(Self {
            encoded: data.into(),
            required,
            bindings,
            steps: decode_steps(steps, 0, root)?,
        })
    }

    /// A long-lived main process must not keep a fork of the manager
    /// waiting for its last command. An empty path needs no process.
    pub(super) fn may_wait(&self) -> bool {
        // None means exec consumed all paths. An explicit exit after a
        // wait is unsafe even if a later instruction would replace us.
        fn endings(steps: &[Step], mut ran: bool) -> Result<Option<bool>, ()> {
            for step in steps {
                let next = match step {
                    Step::Fields(..)
                    | Step::Parameter(_)
                    | Step::Match(..)
                    | Step::Order(..)
                    | Step::Regex(..)
                    | Step::Print(..)
                    | Step::Trace(..)
                    | Step::Trap(..)
                    | Step::ErrorTrap(_)
                    | Step::Open(_) => Some(true),
                    Step::Run(Mode::Exec, ..) => None,
                    // A redirect may fail before replacement.
                    Step::Run(Mode::TryExec, ..) => Some(ran),
                    Step::Exit(_) | Step::Leave(true, _) if ran => return Err(()),
                    Step::Exit(_) => None,
                    Step::Run(..)
                    | Step::Capture(..)
                    | Step::Sub(_)
                    | Step::Pipeline(..)
                    | Step::Read(..)
                    | Step::ReadArray(..)
                    | Step::ReadFields(..)
                    | Step::Process(..)
                    | Step::Processes(_)
                    | Step::Tables(_) => Some(true),
                    // An exit in there ends the script, and not a return.
                    Step::Function(body) => {
                        endings(body, ran)?;
                        Some(true)
                    }
                    Step::While(_, cond, body) => {
                        endings(cond, true)?;
                        endings(body, true)?;
                        Some(true)
                    }
                    Step::Redirect(_, _, _, body) | Step::Environment(_, body) => {
                        Some(ran).max(endings(body, ran)?)
                    }
                    Step::When(cond, yes, no) => {
                        let Some(before) = endings(cond, ran)? else {
                            return Ok(None);
                        };
                        endings(yes, before)?.max(endings(no, before)?)
                    }
                    Step::Group(body)
                    | Step::Assign(body)
                    | Step::Line(body)
                    | Step::Not(body)
                    | Step::Caught(body)
                    | Step::Check(body) => endings(body, ran)?,
                    Step::List(_, left, right) => {
                        let Some(before) = endings(left, ran)? else {
                            return Ok(None);
                        };
                        Some(before).max(endings(right, before)?)
                    }
                    Step::For(_, items, body) => {
                        let ran = ran || items.iter().any(|i| matches!(i, Item::Glob { .. }));
                        let after = Some(ran).max(endings(body, ran)?);
                        if after == Some(true) {
                            endings(body, true)?;
                        }
                        after
                    }
                    _ => Some(ran),
                };
                let Some(value) = next else { return Ok(None) };
                ran = value;
            }
            Ok(Some(ran))
        }
        !matches!(endings(&self.steps, false), Ok(None | Some(false)))
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn bindings(&self) -> &[(String, String)] {
        &self.bindings
    }

    /// Shell builtins can also see unexported assignments.
    pub fn binding(&self, name: &str) -> Option<&str> {
        self.bindings
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Bash retains the export attribute on assignment to an imported name.
    pub fn assign(&self, environment: &mut Environment) {
        for (name, value) in &self.bindings {
            if let Some(old) = environment.get_mut(name) {
                old.clone_from(value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_handoff() {
        let data = r#"[1,"unit",3,{},[],{"PATH":"/bin","VALUE":null}]"#;
        let program = Program::decode(data, "unit", 3).unwrap();
        assert_eq!(Program::from_handoff(program.encoded()).unwrap(), program);
        let mut env = Environment::new();
        env.insert("PATH".into(), "/bin".into());
        assert!(!program.accepts(&env));
        env.insert("VALUE".into(), String::new());
        assert!(program.accepts(&env));
        env.insert("PATH".into(), "/elsewhere".into());
        assert!(!program.accepts(&env));
        for (check, accepted) in [
            (r#"{"VALUE":false}"#, false),
            (r#"{"OTHER":false}"#, true),
            (r#"{"/":false}"#, false),
            (r#"{"/nonexistent":false}"#, true),
        ] {
            let program = Program::from_handoff(&format!(r#"[1,"unit",3,{{}},[],{check}]"#));
            assert_eq!(program.unwrap().accepts(&env), accepted, "{check}");
        }
        for checks in [
            "true",
            r#"{"PATH":true}"#,
            r#"{"!":null}"#,
            r#"{"/":null}"#,
            "{},{}",
        ] {
            assert!(Program::from_handoff(&format!(r#"[1,"unit",3,{{}},[],{checks}]"#)).is_none());
        }
    }

    #[test]
    fn iptables_encoding() {
        let step = |created: &str, missing: &str, inputs: &str| {
            decode(&format!(r#"[["iptables",{created},{missing},{inputs}]]"#))
        };
        let restore = format!("/nix/store/{}-x/bin/iptables-restore", "a".repeat(32));
        let program = step(
            r#"[[4,"filter"],[6,"raw"]]"#,
            r#"[[6,"nat"]]"#,
            &format!(r#"[["{restore}","*filter\nCOMMIT\n"]]"#),
        )
        .unwrap();
        assert!(program.may_wait());
        let table = |family, name: &str| Table {
            family,
            name: name.into(),
        };
        assert_eq!(
            program.steps,
            [Step::Tables(Box::new(Tables {
                created: vec![table(2, "filter"), table(10, "raw")],
                missing: vec![table(10, "nat")],
                inputs: vec![(restore, "*filter\nCOMMIT\n".into())],
            }))]
        );
        for (created, missing, inputs) in [
            ("null", "[]", "[]"),
            (r#"[[2,"filter"]]"#, "[]", "[]"),
            (r#"[["4","filter"]]"#, "[]", "[]"),
            (r#"[[4,""]]"#, "[]", "[]"),
            ("[]", r#"[[4,"Filter"]]"#, "[]"),
            ("[]", r#"[[4,"nat",1]]"#, "[]"),
            ("[]", "[]", r#"[["iptables-restore",""]]"#),
            ("[]", "[]", r#"[["/nix/store/x"]]"#),
        ] {
            assert!(
                step(created, missing, inputs).is_none(),
                "{created} {missing} {inputs}"
            );
        }
    }

    #[test]
    fn pipeline_and_loop_encoding() {
        let data = r#"[["pipe",true,[[["status",0]],[["while",[["read",true,false,null,["x"]]],[["break",1]]]]]]]"#;
        assert!(decode(data).unwrap().may_wait());
        for invalid in [
            r#"[["pipe",false,[[]]]]"#,
            r#"[["pipe",1,[[],[]]]]"#,
            r#"[["while",null,[]]]"#,
            r#"[["break",0]]"#,
            r#"[["return",256]]"#,
            r#"[["read",false,true,null,["x=y"]]]"#,
            r#"[["redirect",true,[["<",0]],[]]]"#,
            r#"[["redirect",true,[[">&",3,null]],[]]]"#,
            r#"[["redirect",true,[["<",-1,"x"]],[]]]"#,
            r#"[["open",[["-",[">",1,"x"]]]]]"#,
            r#"[["open",[[null,["<&"]]]]]"#,
            r#"[["open",[[">",1,"x"]]]]"#,
            r#"[["environment",[["bad?","x"]],[]]]"#,
            r#"[["error-trap",true]]"#,
            r#"[["error-trap",[["caught",null]]]]"#,
            r#"[["redirect-caught",null,[],[]]]"#,
        ] {
            assert!(decode(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn decodes_descriptors() {
        let program = decode(
            r#"[["open",[["A",[">",1,"x"]],[null,[">&",3,"-"]],[null,["<&",0,[["A"]]]],
                [null,[">&",1,[["A"]]]],[null,["<>",5,"x"]],["A",[">&",1,"-"]]]]]"#,
        )
        .unwrap();
        let name = Word::Parts(vec![Part::Variable("A".into())]);
        let expected = Step::Open(vec![
            (Some("A".into()), Redirect::Write(1, "x".into())),
            (None, Redirect::Close(3)),
            (None, Redirect::DupWord(0, name.clone(), false)),
            (None, Redirect::DupWord(1, name, true)),
            (None, Redirect::ReadWrite(5, "x".into())),
            (Some("A".into()), Redirect::Close(1)),
        ]);
        assert_eq!(program.steps(), [expected]);
    }

    #[test]
    fn parses_regular_expressions() {
        let regex = Regex::parse("^a[^b-d]+.*x?$").unwrap();
        assert!(regex.start && regex.end);
        let atom = |text: &str, least, more| (text.to_string(), least, more);
        assert_eq!(
            regex.atoms,
            [
                atom("a", true, false),
                atom("[^b-d]", true, true),
                atom("?", false, true),
                atom("x", false, false),
            ]
        );
        for bad in [
            "*a",
            "a**",
            "a+?",
            "(a)",
            "a|b",
            "a{2}",
            "[a",
            "[]",
            "[]a]",
            "[[:alpha:]]",
            "\\.",
            "a^",
            "é",
        ] {
            assert!(Regex::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn validates_expansion_steps() {
        assert!(decode(r#"[["test-argv",[[["%1"]],"=","x"]]]"#).is_some());
        assert!(decode(
            r#"[["array","a","%1",[[["%1"]],"x"]],["element","@2","a","%1",0],["count","@3","a","%1"],
                ["read-array","a","%1",true,false],["read-fields","a","%1",true,false,","],
                ["processes",[["process","@4",[["status",0]]]]]]"#
        )
        .is_some());
        for bad in [
            r#"[["set","x",[["%1"]],"ok"]]"#,
            r#"[["run","echo",[["prefix",["%1"]]],[]]]"#,
            r#"[["fields","@1",[["split","a"]],"/nix/store/bash",0]]"#,
            r#"[["values","%1","%2",[]]]"#,
            r#"[["test","-d",[["%1"]]]]"#,
            r#"[["fields","@1",[["split","a"]],"/other/bash",0]]"#,
            r#"[["fields","@1",[["other","a"]],"/nix/store/bash",0]]"#,
            r#"[["match","x","?","/other/bash"]]"#,
            r#"[["array","a","@1",[]]]"#,
            r#"[["element","@1","a","%1",-1]]"#,
            r#"[["count","a","a","%1"]]"#,
            r#"[["read-array","a","%1",false]]"#,
            r#"[["read-fields","%1","%1",true,false,null]]"#,
            r#"[["process","fd",[]]]"#,
            r#"[["order","=","a","b","/nix/store/bash"]]"#,
            r#"[["order","<","a","b","/other/bash"]]"#,
            r#"[["regex","a","(b)","/nix/store/bash"]]"#,
            r#"[["arith","ordinary","2+2"]]"#,
            r#"[["nounset",1]]"#,
            r#"[["trace","other","+ ",["a"],"/nix/store/bash"]]"#,
            r#"[["trace","words","+ ","a","/nix/store/bash"]]"#,
            r#"[["trace","words","+ ",["a"],"/other/bash"]]"#,
            r#"[["special","@2","PS1",[]]]"#,
            r#"[["printf","%f",["abc"],"/nix/store/bash"]]"#,
            r#"[["param","@1","x","@Q","","",[],"/nix/store/bash"]]"#,
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }

    fn decode(steps: &str) -> Option<Program> {
        let data = format!(r#"[1,"unit",3,{{"args":"new","local":"one"}},{steps}]"#);
        Program::decode(&data, "unit", 3)
    }

    #[test]
    fn validates_before_running_any_steps() {
        // A writeShellScript derivation is itself an executable store file.
        assert!(decode(r#"[["run","/nix/store/pkg-script",["script"]]]"#).is_some());
        let data = r#"[1,"unit",3,{},[]]"#;
        assert!(Program::decode(data, "unit", 3).is_some());
        assert!(Program::decode(data, "edited", 3).is_none());
        assert!(Program::decode(data, "unit", 4).is_none());
        assert!(Program::decode(&data.replace("[1", "[2"), "unit", 3).is_none());
        assert!(Program::decode(&format!("{data}{}", " ".repeat(MAX_BYTES)), "unit", 3).is_none());
        for bad in [
            r#"[["run","/bin/tool",["tool"]]]"#,
            r#"[["run","/nix/store/pkg/tool",[]]]"#,
            r#"[["exec","/nix/store/pkg/tool",["a\u0000"]]]"#,
            r#"[["if","-a","file",[],[]]]"#,
            r#"[["if","-e","file",[],[["unknown"]]]]"#,
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn redirects_are_ordered_and_typed() {
        let program = decode(
            r#"[["run","echo","hi\n",[[">",3,"log"],[">&",1,3]]],
            ["ignore",":","",[[">>",1,"out"]]],
            ["exec","/nix/store/x",["x"],[["<",0,"in"],["here",0,"text"]]]]"#,
        )
        .unwrap();
        assert_eq!(
            program.steps[0],
            Step::Run(
                Mode::Run,
                Command::Echo("hi\n".into()),
                vec![Redirect::Write(3, "log".into()), Redirect::Dup(1, 3)]
            )
        );
        for bad in [
            r#"[["exec","echo","hello",[]]]"#,
            r#"[["run",":","",[]]]"#,
            r#"[["run","echo","hello"]]"#,
            r#"[["run","echo","hello",[["<",-1,"in"]]]]"#,
            r#"[["run","echo","hello",[[">&",1,"2"]]]]"#,
            r#"[["run","echo","hello",[[">&",1,2147483648]]]]"#,
            r#"[["run","echo","hello",[["here",0,"x\u0000"]]]]"#,
            r#"[["run","echo","hello",[["bad",0,"a"]]]]"#,
            r#"[["run","echo","hello",[[">",1,"a",0]]]]"#,
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn program_endings() {
        let waiting = r#"[["for","i",[{"glob":"*","dot":false,"null":false,"shell":"/nix/store/bash"}],[["run","/nix/store/x",["x"]]]]]"#;
        let program = decode(waiting).unwrap();
        assert!(program.may_wait());
        for (steps, unsafe_path) in [
            (r#"[["when",[["try","/nix/store/x",["x"]]],[],[]]]"#, true),
            (
                r#"[["not",[["group",[["try","/nix/store/x",["x"]]]]]],["exec","/nix/store/x",["x"]]]"#,
                false,
            ),
            (
                r#"[["sub",[]],["exit",0],["exec","/nix/store/x",["x"]]]"#,
                true,
            ),
            (
                r#"[["capture","@1",[]],["exec","/nix/store/x",["x"]]]"#,
                false,
            ),
            (
                r#"[["function",[["run","/nix/store/x",["x"]],["exit",0]]],["exec","/nix/store/x",["x"]]]"#,
                true,
            ),
            (
                r#"[["function",[["run","/nix/store/x",["x"]],["return",0]]],["exec","/nix/store/x",["x"]]]"#,
                false,
            ),
            (
                r#"[["while",[["status",0]],[["run","/nix/store/x",["x"]],["exit",0]]],["exec","/nix/store/x",["x"]]]"#,
                true,
            ),
            (
                r#"[["||",[["try","/nix/store/x",["x"]]],[["exec","/nix/store/x",["x"]]]]]"#,
                true,
            ),
        ] {
            assert_eq!(decode(steps).unwrap().may_wait(), unsafe_path, "{steps}");
        }
    }

    #[test]
    fn runtime_programs() {
        let data = r#"[["capture","@1",[["try","/nix/store/x",["x"]]]],["set","x",[["@1"]],"last"],["for","i",[{"glob":"*","dot":true,"null":false,"shell":"/nix/store/bash"}],[["test","=",["prefix",["i"]],[["x"]]]]]]"#;
        assert!(decode(data).unwrap().may_wait());
        for bad in [
            r#"[["capture","x",[]]]"#,
            r#"[["set","x",[["1bad"]],"ok"]]"#,
            r#"[["set","x",[["x","y"]],"last"]]"#,
            r#"[["test","-bad","x"]]"#,
            r#"[["for","i",[{"glob":"*"}],[]]]"#,
            r#"[["for","i",[{"glob":"*","dot":true,"null":false,"shell":"/bin/sh"}],[]]]"#,
            r#"[["try-exec","echo","x",[]]]"#,
            r#"[["when",[],[],[["bad"]]]]"#,
            r#"[["umask",512]]"#,
            r#"[["exit",256]]"#,
            r#"[["not","false"]]"#,
        ] {
            assert!(decode(bad).is_none(), "{bad}");
        }
    }
}
