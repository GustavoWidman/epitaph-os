//! Status is separate from leaving the current shell. The compiler marks
//! each errexit site after inlining functions in their calling context.
use super::expand::{self, glob, locale};
use super::{Expanded, Failure, Step as _, Variables, EXEC};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};

use super::process::{child, pipeline};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use unit::config::program::{Command, Comparison, Item, Mode, Part, Program, Redirect, Step, Word};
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
    name: OsString,
    pid: u32,
    frames: Vec<Frame>,
    exported: BTreeSet<OsString>,
    jump: Option<(bool, u32)>,
    returning: bool,
    env: Variables,
    variables: Variables,
    status: i32,
    last_capture: Option<i32>,
    stopped: bool,
    test: F,
    launch: L,
}

pub(super) fn run(
    program: &Program,
    env: Variables,
    name: &str,
    test: impl Fn(unit::config::program::Test, &OsStr) -> bool,
    launch: impl FnMut(
        Mode,
        &Expanded,
        &[Redirect<OsString>],
        &mut Variables,
        &OsStr,
    ) -> Result<Exit, Failure>,
) -> Result<i32, Failure> {
    let mut shell = Shell {
        env,
        fields: BTreeMap::new(),
        name: name.into(),
        pid: std::process::id(),
        jump: None,
        returning: false,
        frames: Vec::new(),
        exported: BTreeSet::new(),
        variables: Variables::new(),
        status: 0,
        last_capture: None,
        stopped: false,
        test,
        launch,
    };
    for (name, value) in program.bindings() {
        shell.set(name, value.into());
    }
    shell.sequence(program.steps())
}

impl<F, L> Shell<F, L>
where
    F: Fn(unit::config::program::Test, &OsStr) -> bool,
    L: FnMut(
        Mode,
        &Expanded,
        &[Redirect<OsString>],
        &mut Variables,
        &OsStr,
    ) -> Result<Exit, Failure>,
{
    fn value(&self, name: &str) -> Option<&OsStr> {
        self.variables
            .get(OsStr::new(name))
            .or_else(|| self.env.get(OsStr::new(name)))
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

    fn expand(&self, word: &Word) -> OsString {
        match word {
            Word::Literal(text) => text.into(),
            Word::Parts(parts) => parts
                .iter()
                .map(|part| match part {
                    Part::Text(text) => OsStr::new(text),
                    Part::Variable(name) => self.value(name).unwrap_or_default(),
                })
                .collect(),
        }
    }

    fn arguments(&self, words: &[Word]) -> Vec<OsString> {
        let mut result = Vec::new();
        for word in words {
            if let Word::Parts(parts) = word {
                if let [Part::Variable(name)] = parts.as_slice() {
                    if let Some(fields) = self.fields.get(name) {
                        result.extend(fields.iter().cloned());
                        continue;
                    }
                }
            }
            result.push(self.expand(word));
        }
        result
    }

    fn number(&mut self, expr: &OsStr) -> Result<i64, Failure> {
        let mut values = self.env.clone();
        values.extend(self.variables.clone());
        let mut changes = Vec::new();
        let result =
            super::arithmetic::evaluate(&expr.to_string_lossy(), &mut values, &mut changes);
        for (key, value) in changes {
            self.set(&key, value.to_string().into());
        }
        result.step(1, || "arithmetic expression".into())
    }

    // An error in ((...)) or [[...]] fails the command. The enclosing
    // list decides whether errexit applies. Expansion errors still abort.
    fn test_number(&mut self, expr: &OsStr) -> Option<i64> {
        self.number(expr)
            .inspect_err(|error| {
                let _ = writeln!(io::stderr(), "{}", error.problem);
            })
            .ok()
    }

    fn command(
        &mut self,
        mode: Mode,
        command: &Command<Word>,
        redirects: &[Redirect<Word>],
        tail: bool,
    ) -> Result<i32, Failure> {
        let command = match command {
            Command::Noop => Expanded::Noop,
            Command::Echo(text) => Expanded::Echo(text.as_bytes().to_vec()),
            Command::EchoArgs(args) => {
                let words: Vec<_> = self.arguments(args);
                Expanded::Echo(super::echo::render(&words, locale(&self.env, "LC_CTYPE")))
            }
            Command::External(path, args) => Expanded::External {
                path: path.clone(),
                argv: self.arguments(args),
                tail,
            },
        };
        let redirects = self.redirects(redirects);
        let tmp = self
            .value("TMPDIR")
            .unwrap_or(OsStr::new("/tmp"))
            .to_owned();
        let result = (self.launch)(mode, &command, &redirects, &mut self.env, &tmp)?;
        if matches!(mode, Mode::Run | Mode::Exec) && result != Exit::SUCCESS {
            self.stopped = true;
        }
        Ok(if mode == Mode::Ignore {
            0
        } else {
            status(result)
        })
    }

    fn redirects(&self, redirects: &[Redirect<Word>]) -> Vec<Redirect<OsString>> {
        redirects
            .iter()
            .map(|r| match r {
                Redirect::Dup(to, from) => Redirect::Dup(*to, *from),
                Redirect::Read(fd, w) => Redirect::Read(*fd, self.expand(w)),
                Redirect::Write(fd, w) => Redirect::Write(*fd, self.expand(w)),
                Redirect::Append(fd, w) => Redirect::Append(*fd, self.expand(w)),
                Redirect::Here(fd, w) => Redirect::Here(*fd, self.expand(w)),
            })
            .collect()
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

    fn sequence(&mut self, steps: &[Step]) -> Result<i32, Failure> {
        if steps.is_empty() {
            return Ok(0);
        }
        for step in steps {
            self.status = self.step(step)?;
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
                    .map(|(kind, w)| (*kind, self.expand(w)))
                    .collect();
                let ifs = self.value("IFS").unwrap_or(OsStr::new(" \t\n"));
                let fields = expand::fields(&self.env, shell, parts, ifs.as_bytes(), *flags)?;
                self.fields.insert(slot.clone(), fields);
                self.status
            }
            Step::Values(slot, args) => {
                let fields = self.arguments(args);
                self.set(slot, fields.len().to_string().into());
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
                        self.arguments(args).join(sep)
                    }
                };
                self.set(slot, value);
                self.status
            }
            Step::Parameter(p) => {
                let previous = self.value(&p.name).map(OsStr::to_owned);
                let missing = previous.is_none()
                    || p.op.starts_with(':') && previous.as_ref().is_some_and(|s| s.is_empty());
                let mut value = previous.unwrap_or_default();
                let mut status = self.status;
                let op = p.op.as_str();
                let alternative = matches!(op, ":+" | "+");
                let modify = matches!(op, "length" | "#" | "##" | "%" | "%%" | "/" | "//");
                if modify || missing != alternative {
                    if !p.prepare.is_empty() {
                        status = self.sequence(&p.prepare)?;
                    }
                    let word = self.expand(&p.value);
                    if modify {
                        value = expand::modify(
                            &self.env,
                            &p.shell,
                            op,
                            &value,
                            &word,
                            &self.expand(&p.replacement),
                        )?;
                    } else if op == ":?" {
                        return Err(Failure {
                            status: 1,
                            problem: format!(
                                "{}: {}",
                                p.name,
                                if word.is_empty() {
                                    "parameter null or not set".into()
                                } else {
                                    word.to_string_lossy()
                                }
                            ),
                        });
                    } else {
                        if op == ":=" {
                            self.set(&p.name, word.clone());
                        }
                        value = word;
                    }
                } else if alternative {
                    value = OsString::new();
                }
                self.set(&p.slot, value);
                status
            }
            Step::LiteralPattern(slot, value) => {
                self.set(slot, expand::literal_pattern(&self.expand(value)));
                self.status
            }
            Step::Match(value, pattern, shell) => i32::from(!expand::matches(
                &self.env,
                shell,
                &self.expand(value),
                &self.expand(pattern),
            )?),
            Step::Arithmetic(dest, expr) => {
                let text = self.expand(expr);
                if let Some(slot) = dest {
                    let n = self.number(&text)?;
                    self.set(slot, n.to_string().into());
                    self.status
                } else {
                    i32::from(self.test_number(&text).unwrap_or(0) == 0)
                }
            }
            Step::Print(fmt, words, shell) => {
                super::printf::print(fmt, &self.arguments(words), &self.env, shell)?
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
                let result = self.sequence(body)?;
                for (name, (value, export)) in self.frames.pop().unwrap() {
                    self.unset(&name);
                    if export {
                        self.exported.insert(name.clone().into());
                    }
                    if let Some(value) = value {
                        self.set(&name, value);
                    }
                }
                if self.returning {
                    self.returning = false;
                    self.stopped = false;
                }
                result
            }
            Step::Local(name, word) | Step::Export(name, word) => {
                let local = matches!(step, Step::Local(..));
                let key = OsStr::new(name);
                let previous = self.value(name).map(OsStr::to_owned);
                let export = self.env.contains_key(key) || self.exported.contains(key);
                let value = word.as_ref().map(|w| self.expand(w));
                if local {
                    let Some(frame) = self.frames.last_mut() else {
                        return Ok(1);
                    };
                    if !frame.contains_key(name) {
                        frame.insert(name.clone(), (previous, export));
                        self.unset(name);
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
                    self.env.insert(name.into(), self.expand(value));
                }
                let result = self.sequence(body);
                self.env = old;
                result?
            }
            Step::Read(raw, nul, ifs, names) => {
                let ifs = ifs
                    .as_ref()
                    .map(|w| self.expand(w))
                    .or_else(|| self.value("IFS").map(OsStr::to_owned))
                    .unwrap_or_else(|| " \t\n".into());
                let (code, values) = super::input::read(*raw, *nul, ifs.as_bytes(), names.len());
                if names.is_empty() {
                    self.set("REPLY", values.into_iter().next().unwrap_or_default());
                } else {
                    for (name, value) in names.iter().zip(values) {
                        self.set(name, value);
                    }
                }
                code
            }
            Step::Redirect(checked, redirects, body) => {
                let redirects = self.redirects(redirects);
                let tmp = self.value("TMPDIR").unwrap_or(OsStr::new("/tmp"));
                match super::redirect::save(&redirects, tmp) {
                    Ok(saved) => {
                        let result = self.sequence(body);
                        saved
                            .restore()
                            .step(EXEC, || "restore descriptors".into())?;
                        result?
                    }
                    Err(error) => {
                        let _ = writeln!(io::stderr(), "redirection: {error}");
                        self.stopped = *checked;
                        1
                    }
                }
            }
            Step::Pipeline(fail, members) => {
                pipeline(*fail, members, |member| self.child_body(member))?
            }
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
            Step::Exit(n) => {
                self.stopped = true;
                n.unwrap_or(self.status)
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
                if self.stopped {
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
                self.set(name, self.expand(value));
                if *last {
                    self.status
                } else {
                    0
                }
            }
            Step::Array(name) => {
                self.env.remove(OsStr::new(name));
                0
            }
            Step::File(op, path) => i32::from(!(self.test)(*op, &self.expand(path))),
            Step::Compare(op, a, b, double) => {
                let (mut a, mut b) = (self.expand(a), self.expand(b));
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
                compare(*op, &a, &b, *double)
            }
            Step::For(name, items, body) => {
                // Bash expands the complete list before the first iteration.
                let mut words = Vec::new();
                for item in items {
                    match item {
                        Item::Word(w) => words.extend(self.arguments(std::slice::from_ref(w))),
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
            Step::Umask(mask) => {
                // SAFETY: the service process is single-threaded.
                unsafe { libc::umask(*mask as _) };
                0
            }
            Step::Sub(body) => child(false, || self.child_body(body))?.0,
            Step::Capture(name, body) => {
                let (status, mut bytes) = child(true, || self.child_body(body))?;
                self.last_capture = Some(status);
                bytes.retain(|b| *b != 0);
                while bytes.last() == Some(&b'\n') {
                    bytes.pop();
                }
                self.set(name, OsString::from_vec(bytes));
                status
            }
        })
    }

    fn child_body(&mut self, body: &[Step]) -> Result<i32, Failure> {
        // A pipeline member is already isolated. A final group or
        // subshell has no continuation that needs another process.
        if let [Step::Check(inner) | Step::Group(inner) | Step::Sub(inner)] = body {
            return self.child_body(inner);
        }
        if let [Step::Environment(bindings, body)] = body {
            for (name, value) in bindings {
                self.env.insert(name.into(), self.expand(value));
            }
            return self.child_body(body);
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
            return self.command(*mode, command, redirects, true);
        }
        self.sequence(body)
    }
}

fn compare(op: Comparison, a: &OsStr, b: &OsStr, double: bool) -> i32 {
    use Comparison::*;
    let number = |text: &OsStr| {
        text.to_str()?
            .trim_matches([' ', '\t', '\n'])
            .parse::<i64>()
            .ok()
    };
    let result = match op {
        Same => a == b,
        Different => a != b,
        _ => {
            let (Some(a), Some(b)) = (number(a), number(b)) else {
                let bad = if number(a).is_none() { a } else { b };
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
