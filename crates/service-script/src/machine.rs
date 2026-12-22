//! Status is separate from leaving the current shell. The compiler marks
//! each errexit site after inlining functions in their calling context.
mod arrays;
mod ending;
mod parameter;

use super::expand::{self, glob, locale};
use super::{sys, Expanded, Failure, Step as _, Variables, EXEC};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};

use super::process::{child, pipeline, Substitution};
use super::redirect::{duplicate, Access, Redirect, Saved};
use ending::{Kind, Trap};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use unit::config::program::{self, Command, Comparison, Item, Mode, Part, Program, Step, Word};
use unit::value::Exit;

pub(super) fn status(exit: Exit) -> i32 {
    match exit {
        Exit::Status(code) => code,
        Exit::Signal { signal, .. } => 128 + signal,
    }
}

type Frame = BTreeMap<String, (Option<OsString>, bool)>;

struct Shell<F, L> {
    fields: BTreeMap<String, Vec<OsString>>,
    processes: Vec<Substitution>,
    /// Children of finished commands which have not been reaped yet.
    finished: Vec<unit::manager::Pid>,
    name: OsString,
    pid: u32,
    frames: Vec<Frame>,
    nounset: bool,
    ambiguous: BTreeSet<String>,
    exported: BTreeSet<OsString>,
    jump: Option<(bool, u32)>,
    returning: bool,
    /// The shell has run its trap, if any, and only has to unwind.
    ended: bool,
    kind: Kind,
    /// Whether a substitution encloses the shell, at any distance.
    substituted: bool,
    trap: Option<Trap>,
    error_trap: Option<Vec<Step>>,
    /// The current steps share the environment of a single command, which
    /// a trap must not see.
    held: bool,
    /// The pending error ends only the current line of the script.
    discard: bool,
    env: Variables,
    variables: Variables,
    status: i32,
    last_capture: Option<i32>,
    stopped: bool,
    test: F,
    launch: L,
}

/// The path of a file to open. Bash gives some paths another meaning and
/// connects to a host. The compiler leaves those it can see to Bash, and one
/// that only the running script puts together must not turn into a file.
fn file(path: OsString) -> Result<OsString, Failure> {
    let bytes = path.as_bytes();
    let host = [b"/dev/tcp/", b"/dev/udp/"]
        .into_iter()
        .find_map(|start| bytes.strip_prefix(start));
    if host.is_some_and(|host| host.contains(&b'/')) {
        return Err(Failure {
            status: EXEC,
            problem: format!("{}: only Bash can connect", path.to_string_lossy()),
        });
    }
    Ok(path)
}

pub(super) fn run(
    program: &Program,
    env: Variables,
    name: &str,
    test: impl Fn(unit::config::program::Test, &OsStr) -> bool,
    launch: impl FnMut(Mode, &Expanded, &[Redirect], &mut Variables, &OsStr) -> Result<Exit, Failure>,
) -> Result<i32, Failure> {
    let mut shell = Shell {
        env,
        fields: BTreeMap::new(),
        processes: Vec::new(),
        finished: Vec::new(),
        name: name.into(),
        pid: std::process::id(),
        jump: None,
        returning: false,
        ended: false,
        kind: Kind::Script,
        substituted: false,
        trap: None,
        error_trap: None,
        held: false,
        discard: false,
        frames: Vec::new(),
        nounset: false,
        ambiguous: BTreeSet::new(),
        exported: BTreeSet::new(),
        variables: Variables::new(),
        status: 0,
        last_capture: None,
        stopped: false,
        test,
        launch,
    };
    shell.set("IFS", " \t\n".into());
    for (name, value) in program.bindings() {
        shell.set(name, value.into());
    }
    let result = shell.sequence(program.steps());
    shell.finish(result)
}

impl<F, L> Shell<F, L>
where
    F: Fn(unit::config::program::Test, &OsStr) -> bool,
    L: FnMut(Mode, &Expanded, &[Redirect], &mut Variables, &OsStr) -> Result<Exit, Failure>,
{
    fn value(&self, name: &str) -> Option<&OsStr> {
        self.variables
            .get(OsStr::new(name))
            .or_else(|| {
                if self
                    .frames
                    .iter()
                    .rev()
                    .any(|frame| frame.contains_key(name))
                {
                    None
                } else {
                    self.env.get(OsStr::new(name))
                }
            })
            .map(OsString::as_os_str)
    }

    fn set(&mut self, name: &str, value: OsString) {
        if !name.starts_with('@')
            && (self.env.contains_key(OsStr::new(name)) || self.exported.contains(OsStr::new(name)))
        {
            self.env.insert(name.into(), value.clone());
        }
        self.variables.insert(name.into(), value);
    }

    fn unbound(name: &str) -> Failure {
        Failure {
            status: 1,
            problem: format!("{name}: unbound variable"),
        }
    }

    fn expand(&self, word: &Word) -> Result<OsString, Failure> {
        match word {
            Word::Literal(text) => Ok(text.into()),
            Word::Fields(_) => Err(Failure {
                status: EXEC,
                problem: "list used as a scalar".into(),
            }),
            Word::Parts(parts) => parts
                .iter()
                .map(|part| match part {
                    Part::Text(text) => Ok(OsStr::new(text)),
                    Part::Variable(name) => match self.value(name) {
                        Some(value) => Ok(value),
                        None if self.nounset || name.starts_with('@') => Err(Self::unbound(name)),
                        None => Ok(OsStr::new("")),
                    },
                })
                .collect(),
        }
    }

    fn arguments(&self, words: &[Word]) -> Result<Vec<OsString>, Failure> {
        let mut result = Vec::new();
        for word in words {
            if let Word::Fields(name) = word {
                // An array without an assignment has no elements.
                result.extend(self.fields.get(name).into_iter().flatten().cloned());
            } else {
                result.push(self.expand(word)?);
            }
        }
        Ok(result)
    }

    fn number(&mut self, expr: &OsStr) -> Result<i64, Failure> {
        let missing = std::cell::OnceCell::new();
        let lookup = |key: &str| match self.value(key) {
            Some(value) => value.to_string_lossy().into_owned(),
            None => {
                if self.nounset {
                    let _ = missing.set(key.to_string());
                }
                String::new()
            }
        };
        let mut changes = Vec::new();
        let result = super::arithmetic::evaluate(&expr.to_string_lossy(), &lookup, &mut changes);
        if let Some(name) = missing.get() {
            self.stopped = true;
            return Err(Self::unbound(name));
        }
        for (key, value) in changes {
            self.set(&key, value.to_string().into());
        }
        self.discard = result.is_err();
        result.step(1, || "arithmetic expression".into())
    }

    // An error in ((...)) or [[...]] fails the command. The enclosing
    // list decides whether errexit applies. Expansion errors still abort.
    fn test_number(&mut self, expr: &OsStr) -> Option<i64> {
        self.number(expr)
            .map_err(|mut error| {
                self.discard = false;
                error.report();
            })
            .ok()
    }

    fn command(
        &mut self,
        mode: Mode,
        command: &Command<Word>,
        redirects: &[program::Redirect<Word>],
        tail: bool,
    ) -> Result<i32, Failure> {
        let command = match command {
            Command::Noop => Expanded::Noop,
            Command::Echo(text) => Expanded::Echo(text.as_bytes().to_vec()),
            Command::EchoArgs(args) => {
                let words: Vec<_> = self.arguments(args)?;
                Expanded::Echo(super::echo::render(&words, locale(&self.env, "LC_CTYPE")))
            }
            Command::External(path, args) => Expanded::External {
                path: path.clone(),
                argv: self.arguments(args)?,
                tail,
                counted: !tail || self.kind == Kind::Member,
            },
        };
        let tmp = self.tmp();
        let forked = matches!(command, Expanded::External { tail: false, .. })
            && !matches!(mode, Mode::Exec | Mode::TryExec);
        let (redirects, saved) = if forked {
            (self.child_redirects(redirects)?, Saved::default())
        } else {
            match self.open(redirects.iter().map(|r| (None, r)))? {
                Some(saved) => (Vec::new(), saved),
                None => {
                    self.stopped = matches!(mode, Mode::Run | Mode::Exec);
                    return Ok(i32::from(mode != Mode::Ignore));
                }
            }
        };
        let result = (self.launch)(mode, &command, &redirects, &mut self.env, &tmp);
        if result.is_err() && matches!(mode, Mode::Exec | Mode::TryExec) {
            // Bash has given up its traps when it finds that exec fails.
            self.trap = None;
        }
        saved
            .restore()
            .step(EXEC, || "restore descriptors".into())?;
        let result = result?;
        if matches!(mode, Mode::Run | Mode::Exec) && result != Exit::SUCCESS {
            self.stopped = true;
        }
        Ok(if mode == Mode::Ignore {
            0
        } else {
            status(result)
        })
    }

    fn tmp(&self) -> OsString {
        self.value("TMPDIR")
            .unwrap_or(OsStr::new("/tmp"))
            .to_owned()
    }

    fn redirect(&self, redirect: &program::Redirect<Word>) -> Result<Vec<Redirect>, Failure> {
        use program::Redirect as Source;
        let ambiguous = |text: &OsStr| {
            Redirect::Fail(format!("{}: ambiguous redirect", text.to_string_lossy()))
        };
        let target = |word: &Word| match word {
            Word::Parts(parts) if matches!(parts.as_slice(), [Part::Variable(key)] if self.ambiguous.contains(key)) => {
                Ok(None)
            }
            word => self.expand(word).map(Some),
        };
        let open = |fd: &i32, access, word: &Word| {
            Ok(match target(word)? {
                Some(path) => Redirect::Open(*fd, access, file(path)?),
                None => ambiguous(OsStr::new("")),
            })
        };
        Ok(vec![match redirect {
            Source::Read(fd, w) => open(fd, Access::Read, w)?,
            Source::Write(fd, w) => open(fd, Access::Write, w)?,
            Source::Append(fd, w) => open(fd, Access::Append, w)?,
            Source::ReadWrite(fd, w) => open(fd, Access::ReadWrite, w)?,
            Source::Here(fd, w) => Redirect::Here(*fd, self.expand(w)?),
            Source::Dup(to, from) => Redirect::Dup(*to, *from),
            Source::Close(fd) => Redirect::Close(*fd),
            Source::DupWord(to, w, output) => {
                let text = target(w)?.unwrap_or_default();
                let digits = text
                    .to_str()
                    .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()));
                match digits {
                    Some(digits) => Redirect::Dup(*to, digits.parse().unwrap_or(-1)),
                    None if text == "-" => Redirect::Close(*to),
                    // Without a number, >&word is another way to write &>word.
                    None if *output && *to == 1 && !text.is_empty() => {
                        return Ok(vec![
                            Redirect::Open(1, Access::Write, file(text)?),
                            Redirect::Dup(2, 1),
                        ]);
                    }
                    None => ambiguous(&text),
                }
            }
        }])
    }

    /// The child of an external command expands its own redirects, so an
    /// unset variable in them does not end this shell.
    fn child_redirects(
        &self,
        redirects: &[program::Redirect<Word>],
    ) -> Result<Vec<Redirect>, Failure> {
        let mut result = Vec::new();
        for redirect in redirects {
            match self.redirect(redirect) {
                Ok(redirects) => result.extend(redirects),
                Err(error) if error.status == EXEC => return Err(error),
                Err(error) => {
                    result.push(Redirect::Fail(error.problem));
                    break;
                }
            }
        }
        Ok(result)
    }

    /// Redirect this shell. None if a target does not open, with the
    /// redirects in front of it undone.
    fn open<'a>(
        &mut self,
        redirects: impl Iterator<Item = (Option<&'a str>, &'a program::Redirect<Word>)>,
    ) -> Result<Option<Saved>, Failure> {
        let tmp = self.tmp();
        let mut saved = Saved::default();
        for (name, redirect) in redirects {
            let redirects = match self.redirect(redirect) {
                Ok(redirects) => redirects,
                Err(error) => {
                    saved
                        .restore()
                        .step(EXEC, || "restore descriptors".into())?;
                    return Err(error);
                }
            };
            for mut redirect in redirects {
                let result = match (name, &redirect) {
                    (Some(name), Redirect::Close(_)) => {
                        let fd = self
                            .value(name)
                            .and_then(OsStr::to_str)
                            .and_then(|v| v.trim().parse().ok())
                            .filter(|fd| *fd >= 0);
                        redirect = match fd {
                            Some(fd) => Redirect::Close(fd),
                            None => Redirect::Fail(format!("{name}: ambiguous redirect")),
                        };
                        saved.apply(&redirect, &tmp)
                    }
                    (Some(name), _) => super::redirect::allocate(&redirect, &tmp)
                        .map(|fd| self.set(name, fd.to_string().into())),
                    (None, _) => saved.apply(&redirect, &tmp),
                };
                if let Err(error) = result {
                    // The message goes where the redirects so far send it.
                    let _ = writeln!(io::stderr(), "redirection: {error}");
                    saved
                        .restore()
                        .step(EXEC, || "restore descriptors".into())?;
                    return Ok(None);
                }
            }
        }
        Ok(Some(saved))
    }

    fn leave_loop(&mut self) -> bool {
        if let Some((again, levels)) = self.jump {
            if levels == 1 {
                self.jump = None;
                self.stopped = false;
                return !again;
            }
            self.jump = Some((again, levels - 1));
        }
        self.stopped
    }

    fn unset(&mut self, name: &str) {
        let key = OsStr::new(name);
        self.variables.remove(key);
        self.env.remove(key);
        self.exported.remove(key);
    }

    fn separators(&self, ifs: Option<&Word>) -> Result<OsString, Failure> {
        Ok(ifs
            .map(|w| self.expand(w))
            .transpose()?
            .or_else(|| self.value("IFS").map(OsStr::to_owned))
            .unwrap_or_else(|| " \t\n".into()))
    }

    fn leave_function(&mut self) {
        for (name, (value, export)) in self.frames.pop().unwrap_or_default() {
            self.unset(&name);
            if export {
                self.exported.insert(name.clone().into());
            }
            if let Some(value) = value {
                self.set(&name, value);
            }
        }
    }

    fn sequence(&mut self, steps: &[Step]) -> Result<i32, Failure> {
        if steps.is_empty() {
            return Ok(0);
        }
        for step in steps {
            let before = self.status;
            let result = self.step(step);
            self.status = self.settle(result, before)?;
            if self.stopped {
                break;
            }
        }
        Ok(self.status)
    }

    fn step(&mut self, step: &Step) -> Result<i32, Failure> {
        Ok(match step {
            Step::Status(n) => *n,
            Step::Fields(slot, parts, shell, flags) => {
                let parts = parts
                    .iter()
                    .map(|(kind, w)| Ok((*kind, self.expand(w)?)))
                    .collect::<Result<_, Failure>>()?;
                let ifs = self.value("IFS").unwrap_or(OsStr::new(" \t\n"));
                let fields = expand::fields(&self.env, shell, parts, ifs.as_bytes(), *flags)?;
                self.fields.insert(slot.clone(), fields);
                self.status
            }
            Step::Nounset(on) => {
                self.nounset = *on;
                self.status
            }
            Step::Trace(kind, head, words, shell) => {
                super::trace::print(*kind, head, &self.arguments(words)?, &self.env, shell)?;
                self.status
            }
            Step::RestoreStatus(slot) => self
                .value(slot)
                .and_then(OsStr::to_str)
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| Self::unbound(slot))?,
            Step::TestArgs(args) => super::test_args::run(&self.arguments(args)?, &self.test),
            Step::Target(slot, args) => {
                let fields = self.arguments(args)?;
                if let [path] = fields.as_slice() {
                    self.ambiguous.remove(slot);
                    self.set(slot, path.clone());
                } else {
                    self.ambiguous.insert(slot.clone());
                }
                self.status
            }
            Step::ReadFile(slot, path) => {
                let path = file(self.expand(path)?)?;
                let (status, bytes) = match std::fs::read(&path) {
                    Ok(bytes) => (0, bytes),
                    Err(error) => {
                        let path = path.to_string_lossy();
                        let _ = writeln!(io::stderr(), "redirection: {path}: {error}");
                        (1, Vec::new())
                    }
                };
                self.captured(slot, status, bytes)
            }
            Step::Values(slot, length, args) => {
                let fields = self.arguments(args)?;
                self.set(length, fields.len().to_string().into());
                self.fields.insert(slot.clone(), fields);
                0
            }
            Step::Special(slot, kind, args) => {
                let value = match kind.as_str() {
                    "?" => self.status.to_string().into(),
                    "$" => self.pid.to_string().into(),
                    "0" => self.name.clone(),
                    _ => {
                        let ifs = self.value("IFS").unwrap_or(OsStr::new(" ")).as_bytes();
                        let sep = OsStr::from_bytes(&ifs[..ifs.len().min(1)]);
                        self.arguments(args)?.join(sep)
                    }
                };
                self.set(slot, value);
                self.status
            }
            Step::Parameter(p) => self.parameter(p)?,
            Step::LiteralReplacement(slot, value) => {
                self.set(slot, expand::literal_replacement(&self.expand(value)?));
                self.status
            }
            Step::LiteralPattern(slot, value) => {
                self.set(slot, expand::literal_pattern(&self.expand(value)?));
                self.status
            }
            Step::Match(value, pattern, shell, test) => i32::from(!expand::matches(
                &self.env,
                shell,
                &self.expand(value)?,
                &self.expand(pattern)?,
                *test,
            )?),
            Step::Order(before, left, right, shell) => i32::from(!super::compare::ordered(
                &self.env,
                shell,
                *before,
                &self.expand(left)?,
                &self.expand(right)?,
            )?),
            Step::Regex(value, regex, shell) => i32::from(!super::compare::regex(
                &self.env,
                shell,
                &self.expand(value)?,
                regex,
            )?),
            Step::Arithmetic(dest, expr) => {
                let text = self.expand(expr)?;
                if let Some(slot) = dest {
                    let n = self.number(&text)?;
                    self.set(slot, n.to_string().into());
                    self.status
                } else {
                    i32::from(self.test_number(&text).unwrap_or(0) == 0)
                }
            }
            Step::Print(fmt, words, shell) => {
                super::printf::print(fmt, &self.arguments(words)?, &self.env, shell)?
            }
            Step::Jump(again, n) => {
                self.jump = Some((*again, *n));
                self.stopped = true;
                0
            }
            Step::Return(code) => {
                self.returning = true;
                self.stopped = true;
                code.unwrap_or(self.status)
            }
            Step::Function(body) => {
                self.frames.push(Frame::new());
                let result = self.sequence(body);
                self.leave_function();
                let result = result?;
                if self.returning {
                    self.returning = false;
                    self.stopped = false;
                }
                result
            }
            Step::Line(body) => match self.sequence(body) {
                Err(mut error) if self.discard => {
                    error.report();
                    self.discard = false;
                    error.status
                }
                result => result?,
            },
            Step::Local(name, word) | Step::Export(name, word) => {
                let local = matches!(step, Step::Local(..));
                let key = OsStr::new(name);
                let previous = self.value(name).map(OsStr::to_owned);
                let export = self.env.contains_key(key) || self.exported.contains(key);
                let value = word.as_ref().map(|w| self.expand(w)).transpose()?;
                if local {
                    let Some(frame) = self.frames.last_mut() else {
                        return Ok(1);
                    };
                    if !frame.contains_key(name) {
                        frame.insert(name.clone(), (previous, export));
                        // A valueless local hides the shell variable, but the
                        // exported outer value remains visible to commands.
                        self.variables.remove(key);
                        if export {
                            self.exported.insert(key.into());
                        }
                    }
                } else {
                    self.exported.insert(key.into());
                    if let Some(old) = previous {
                        self.env.insert(key.into(), old);
                    }
                }
                if let Some(value) = value {
                    self.set(name, value);
                }
                0
            }
            Step::Unset(name) => {
                self.unset(name);
                0
            }
            Step::Environment(bindings, body) => {
                let old = self.env.clone();
                for (name, value) in bindings {
                    self.env.insert(name.into(), self.expand(value)?);
                }
                let held = std::mem::replace(&mut self.held, true);
                let result = self.sequence(body);
                self.held = held;
                self.env = old;
                result?
            }
            Step::Read(raw, nul, ifs, names) => {
                let ifs = self.separators(ifs.as_ref())?;
                let (code, line) = match super::input::line(*raw, *nul) {
                    Ok(read) => read,
                    Err(error) => {
                        super::input::report(&error);
                        return Ok(1);
                    }
                };
                if names.is_empty() {
                    self.set("REPLY", line.whole());
                } else {
                    let values = line.split(ifs.as_bytes(), names.len());
                    for (name, value) in names.iter().zip(values) {
                        self.set(name, value);
                    }
                }
                code
            }
            Step::Redirect(checked, caught, redirects, body) => {
                let Some(saved) = self.open(redirects.iter().map(|r| (None, r)))? else {
                    let code = if *caught { self.catch(1)? } else { 1 };
                    self.stopped |= *checked;
                    return Ok(code);
                };
                let mut result = self.sequence(body);
                if let Err(error) = &mut result {
                    error.report();
                }
                saved
                    .restore()
                    .step(EXEC, || "restore descriptors".into())?;
                result?
            }
            Step::Open(redirects) => {
                let redirects = redirects.iter().map(|(name, r)| (name.as_deref(), r));
                i32::from(self.open(redirects)?.is_none())
            }
            Step::Pipeline(fail, members) => pipeline(*fail, members, |member| {
                self.child_shell(Kind::Member, member)
            })?,
            Step::While(until, cond, body) => {
                let mut last = 0;
                loop {
                    let code = self.sequence(cond)?;
                    if self.stopped {
                        if self.leave_loop() {
                            last = code;
                            break;
                        }
                        continue;
                    }
                    if (code == 0) == *until {
                        break;
                    }
                    last = self.sequence(body)?;
                    if self.leave_loop() {
                        break;
                    }
                }
                last
            }
            Step::Exit(n) => self.exit(n.unwrap_or(self.status)),
            Step::Leave(exit, args) => self.leave(*exit, args)?,
            Step::Trap(body, errexit) => {
                self.set_trap(body.as_deref(), *errexit)?;
                0
            }
            Step::ErrorTrap(body) => {
                self.error_trap.clone_from(body);
                0
            }
            Step::Caught(body) => {
                let result = self.sequence(body)?;
                if self.stopped {
                    result
                } else {
                    self.catch(result)?
                }
            }
            Step::Run(mode, command, redirects) => {
                self.command(*mode, command, redirects, false)?
            }
            Step::When(cond, yes, no) => {
                let result = self.sequence(cond)?;
                if self.stopped {
                    result
                } else {
                    self.sequence(if result == 0 { yes } else { no })?
                }
            }
            Step::Check(body) => {
                let result = self.sequence(body)?;
                self.stopped |= result != 0;
                result
            }
            Step::Group(body) => self.sequence(body)?,
            Step::Assign(body) => {
                self.last_capture = None;
                self.sequence(body)?;
                self.last_capture.take().unwrap_or(0)
            }
            Step::Not(body) => {
                let result = self.sequence(body)?;
                if self.stopped && self.jump.is_none() {
                    result
                } else {
                    i32::from(result == 0)
                }
            }
            Step::List(and, left, right) => {
                let result = self.sequence(left)?;
                if !self.stopped && (result == 0) == *and {
                    self.sequence(right)?
                } else {
                    result
                }
            }
            Step::Set(name, value, last) => {
                self.set(name, self.expand(value)?);
                if *last {
                    self.status
                } else {
                    0
                }
            }
            Step::Elements(name, slot, words) => {
                let values = self.arguments(words)?;
                self.elements(name, slot, values);
                0
            }
            Step::Element(dest, name, slot, index) => {
                self.element(dest, name, slot, *index)?;
                self.status
            }
            Step::Count(dest, name, slot) => {
                self.count(dest, name, slot)?;
                self.status
            }
            Step::ReadArray(name, slot, nul, strip) => {
                self.elements(name, slot, super::input::lines(*nul, *strip));
                0
            }
            Step::ReadFields(name, slot, raw, nul, ifs) => {
                self.read_fields(name, slot, *raw, *nul, ifs.as_ref())?
            }
            Step::Process(slot, body) => {
                let process = Substitution::start(|| self.child_shell(Kind::Substitution, body))?;
                self.set(slot, process.path());
                self.processes.push(process);
                self.status
            }
            Step::Processes(body) => {
                let before = self.processes.len();
                let result = self.sequence(body);
                let closed = self.processes.drain(before..).map(Substitution::close);
                self.finished.extend(closed);
                self.finished.retain(|pid| !sys::reap(*pid));
                result?
            }
            Step::File(op, path) => i32::from(!(self.test)(*op, &self.expand(path)?)),
            Step::Compare(op, a, b, double) => {
                let (mut a, mut b) = (self.expand(a)?, self.expand(b)?);
                if *double && !matches!(op, Comparison::Same | Comparison::Different) {
                    let Some(left) = self.test_number(&a) else {
                        return Ok(1);
                    };
                    let Some(right) = self.test_number(&b) else {
                        return Ok(1);
                    };
                    a = left.to_string().into();
                    b = right.to_string().into();
                }
                super::compare::compare(*op, &a, &b, *double)
            }
            Step::For(name, items, body) => {
                // Bash expands the complete list before the first iteration.
                let mut words = Vec::new();
                for item in items {
                    match item {
                        Item::Word(w) => words.extend(self.arguments(std::slice::from_ref(w))?),
                        Item::Glob {
                            pattern,
                            dot,
                            null,
                            shell,
                        } => glob(&self.env, shell, pattern, *dot, *null, &mut words)?,
                    }
                }
                let mut result = 0;
                for value in words {
                    self.set(name, value);
                    result = self.sequence(body)?;
                    if self.leave_loop() {
                        break;
                    }
                }
                result
            }
            Step::Cd(path) => match std::env::set_current_dir(path) {
                Ok(()) => {
                    let mut cwd = std::path::PathBuf::from(self.value("PWD").unwrap_or_default());
                    cwd.push(path);
                    let logical = cwd.components().collect::<std::path::PathBuf>();
                    if let Some(old) = self.env.insert("PWD".into(), logical.into_os_string()) {
                        self.env.insert("OLDPWD".into(), old);
                    }
                    0
                }
                Err(error) => {
                    let _ = writeln!(io::stderr(), "cd: {path}: {error}");
                    1
                }
            },
            Step::Tables(tables) => i32::from(!self.fill(tables)?),
            Step::Umask(mask) => {
                // SAFETY: the service process is single-threaded.
                unsafe { libc::umask(*mask as _) };
                0
            }
            Step::Sub(body) => child(false, || self.child_shell(Kind::Subshell, body))?.0,
            Step::Capture(name, body) => {
                let (status, bytes) = child(true, || self.child_shell(Kind::Substitution, body))?;
                self.captured(name, status, bytes)
            }
        })
    }

    /// Whether the tables were missing and have their rules now. If not,
    /// everything is like before.
    fn fill(&self, tables: &program::Tables) -> Result<bool, Failure> {
        let tmp = self.tmp();
        super::tables::fill(tables, || {
            let (status, output) = child(true, || {
                duplicate(1, 2).step(EXEC, || "capture stderr".into())?;
                pipeline(true, &tables.inputs, |(path, text)| {
                    duplicate(2, 1).step(EXEC, || "capture stdout".into())?;
                    super::redirect::apply(&[Redirect::Here(0, text.into())], &tmp)
                        .step(EXEC, || "restore input".into())?;
                    Err(super::execute(
                        path,
                        &[OsStr::new(path).into(), OsString::from("--noflush")],
                        &self.env,
                    ))
                })
            })?;
            // The commands have to write what they have to tell.
            Ok(status == 0 && output.is_empty())
        })
    }

    fn captured(&mut self, name: &str, status: i32, mut bytes: Vec<u8>) -> i32 {
        self.last_capture = Some(status);
        let length = bytes.len();
        bytes.retain(|b| *b != 0);
        if bytes.len() < length {
            let _ = writeln!(
                io::stderr(),
                "warning: command substitution: ignored null byte in input"
            );
        }
        while bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        self.set(name, OsString::from_vec(bytes));
        status
    }

    /// Run a new process, which does not inherit the traps.
    fn child_shell(&mut self, kind: Kind, body: &[Step]) -> Result<i32, Failure> {
        self.kind = kind;
        self.substituted |= kind == Kind::Substitution;
        self.trap = None;
        self.error_trap = None;
        self.held = false;
        self.finished.clear();
        let result = self.child_body(body);
        self.finish(result)
    }

    fn child_body(&mut self, body: &[Step]) -> Result<i32, Failure> {
        // A pipeline member is already isolated. A final group or
        // subshell has no continuation that needs another process.
        if let [Step::Check(inner) | Step::Group(inner) | Step::Sub(inner)] = body {
            if matches!(body, [Step::Sub(_)]) {
                self.kind = Kind::Subshell;
            }
            return self.child_body(inner);
        }
        if let Some((Step::Environment(bindings, inner), prefix)) = body.split_last() {
            self.sequence(prefix)?;
            if self.stopped {
                return Ok(self.status);
            }
            if self.trap.is_some() {
                return self.sequence(&body[prefix.len()..]);
            }
            for (name, value) in bindings {
                self.env.insert(name.into(), self.expand(value)?);
            }
            return self.child_body(inner);
        }
        // No shell needs to wait for a final ordinary external command.
        if let Some((
            Step::Run(mode @ (Mode::Try | Mode::Run), command @ Command::External(..), redirects),
            prefix,
        )) = body.split_last()
        {
            self.sequence(prefix)?;
            if self.stopped {
                return Ok(self.status);
            }
            if self.trap.is_some() {
                return self.sequence(&body[prefix.len()..]);
            }
            return self.command(*mode, command, redirects, true);
        }
        self.sequence(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_assignments_and_errexit() {
        let fork = || Failure {
            status: EXEC,
            problem: "fork".into(),
        };
        let decode = |steps: &str| {
            Program::decode_in(
                &format!(r#"[1,"unit",3,{{"args":"new","local":"one"}},{steps}]"#),
                "unit",
                3,
                "/nix/store/",
            )
        };
        let program = decode(
            r#"[
            ["ignore","/nix/store/pkg/tool",["one"]],
            ["if","-e","marker",[["run","/nix/store/pkg/tool",["two"]]],[]],
            ["exec","/nix/store/pkg/tool",["three"]]
        ]"#,
        )
        .unwrap();
        let env = Variables::from([("args".into(), "old".into())]);

        assert_eq!(program.binding("local"), Some("one"));

        for (exit, expected) in [
            (Exit::Status(7), 7),
            (
                Exit::Signal {
                    signal: 15,
                    core: false,
                },
                143,
            ),
        ] {
            let mut log = Vec::new();
            let status = run(
                &program,
                env.clone(),
                "bash",
                |_, _| true,
                |_, command, _, exported, _| {
                    assert_eq!(exported, &Variables::from([("args".into(), "new".into())]));
                    let Expanded::External { argv, .. } = command else {
                        panic!()
                    };
                    log.push(argv[0].clone());
                    Ok(exit)
                },
            );
            assert_eq!(status, Ok(expected));
            assert_eq!(log, ["one", "two"]);
        }
        let mut log = Vec::new();
        assert_eq!(
            run(
                &program,
                Variables::new(),
                "bash",
                |_, _| false,
                |mode, _, _, _, _| {
                    log.push(mode);
                    Ok(Exit::SUCCESS)
                }
            ),
            Ok(0)
        );
        assert_eq!(log, [Mode::Ignore, Mode::Exec]);
        assert_eq!(
            run(
                &program,
                Variables::new(),
                "bash",
                |_, _| false,
                |_, _, _, _, _| Err(fork())
            ),
            Err(fork())
        );
    }
}
