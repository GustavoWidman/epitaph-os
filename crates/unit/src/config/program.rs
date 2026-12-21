//! A folded service wrapper. The file contains [version, fragment, line,
//! bindings, steps]. Matching the entire fragment also checks the values
//! used to expand variables and resolve bare command names at build time.

mod filter;

use crate::json::{self, Value};
use crate::value::Exit;
use crate::words::{self, Environment};

pub const MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    bindings: Vec<(String, String)>,
    steps: Vec<Step>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Run(Mode, Command, Vec<Redirect>),
    If(Test, String, Vec<Step>, Vec<Step>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    External(String, Vec<String>),
    Echo(String),
    Noop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redirect {
    Read(i32, String),
    Write(i32, String),
    Append(i32, String),
    Dup(i32, i32),
    Here(i32, String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Run,
    Ignore,
    Exec,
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

pub(super) fn store_path(path: &str) -> bool {
    path.strip_prefix("/nix/store/")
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

fn redirect(value: &Value) -> Option<Redirect> {
    let Value::Array(fields) = value else {
        return None;
    };
    let [op, fd, target] = fields.as_slice() else {
        return None;
    };
    let fd = descriptor(fd)?;
    Some(match string(op)? {
        "<" => Redirect::Read(fd, string(target)?.into()),
        ">" => Redirect::Write(fd, string(target)?.into()),
        ">>" => Redirect::Append(fd, string(target)?.into()),
        ">&" => Redirect::Dup(fd, descriptor(target)?),
        "here" => Redirect::Here(fd, string(target)?.into()),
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
        "exec" if last => Mode::Exec,
        _ => return None,
    };
    let command = match (name, arg) {
        ("echo", _) if fields.len() == 4 && mode != Mode::Exec => {
            Command::Echo(string(arg)?.into())
        }
        (":", _) if !redirects.is_empty() && mode != Mode::Exec && string(arg)?.is_empty() => {
            Command::Noop
        }
        (_, Value::Array(argv))
            if name.starts_with(root)
                && !name
                    .split('/')
                    .skip(1)
                    .any(|s| matches!(s, "" | "." | ".."))
                && !argv.is_empty()
                && (fields.len() == 3 || !redirects.is_empty()) =>
        {
            let args = argv
                .iter()
                .map(|v| Some(string(v)?.to_owned()))
                .collect::<Option<_>>()?;
            Command::External(name.into(), args)
        }
        _ => return None,
    };
    Some(Step::Run(mode, command, redirects))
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
        result.push(match fields.as_slice() {
            [op, test, path, yes, no] if string(op)? == "if" => {
                let test = match string(test)? {
                    "-e" => Test::Exists,
                    "-f" => Test::File,
                    "-d" => Test::Directory,
                    "-h" | "-L" => Test::Link,
                    "-s" => Test::Nonempty,
                    "-r" => Test::Read,
                    "-w" => Test::Write,
                    "-x" => Test::Execute,
                    _ => return None,
                };
                Step::If(
                    test,
                    string(path)?.to_string(),
                    decode_steps(yes, depth + 1, root)?,
                    decode_steps(no, depth + 1, root)?,
                )
            }
            _ => command(fields, result.len() + 1 == steps.len(), root)?,
        });
    }
    Some(result)
}

impl Program {
    pub(super) fn decode(data: &str, fragment: &str, line: usize) -> Option<Self> {
        Self::decode_in(data, fragment, line, "/nix/store/")
    }

    /// The host differential runner uses executables in a temporary store.
    pub fn decode_in(data: &str, fragment: &str, line: usize, root: &str) -> Option<Self> {
        if data.len() > MAX_BYTES {
            return None;
        }
        let Value::Array(fields) = json::parse(data).ok()? else {
            return None;
        };
        let [Value::Unsigned(1), source, Value::Unsigned(position), Value::Object(values), steps] =
            fields.as_slice()
        else {
            return None;
        };
        if string(source)? != fragment || *position != line as u64 {
            return None;
        }
        let mut bindings = Vec::new();
        for (name, value) in values {
            if !words::is_variable(name) {
                return None;
            }
            bindings.push((name.clone(), string(value)?.to_string()));
        }
        Some(Self {
            bindings,
            steps: decode_steps(steps, 0, root)?,
        })
    }

    /// A long-lived main process must not keep a fork of the manager
    /// waiting for its last command. An empty path needs no process.
    pub(super) fn may_wait(&self) -> bool {
        // None for paths replaced by exec, Some(false) for paths that ran
        // nothing and Some(true) if any surviving path ran a command.
        fn endings(steps: &[Step], mut ran: bool) -> Option<bool> {
            for step in steps {
                ran = match step {
                    Step::Run(Mode::Exec, ..) => return None,
                    Step::Run(..) => true,
                    Step::If(_, _, yes, no) => endings(yes, ran).max(endings(no, ran))?,
                };
            }
            Some(ran)
        }
        endings(&self.steps, false) == Some(true)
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

    /// A successful exec never returns. An error setting up a run is fatal
    /// even where the shell would ignore the program's exit status.
    pub fn run<E>(
        &self,
        test: impl Fn(Test, &str) -> bool,
        mut launch: impl FnMut(Mode, &Command, &[Redirect]) -> Result<Exit, E>,
    ) -> Result<i32, E> {
        let mut pending = vec![self.steps.iter()];
        while let Some(steps) = pending.last_mut() {
            match steps.next() {
                None => {
                    pending.pop();
                }
                Some(Step::If(op, path, yes, no)) => {
                    pending.push(if test(*op, path) { yes } else { no }.iter());
                }
                Some(Step::Run(mode, command, redirects)) => {
                    let exit = launch(*mode, command, redirects)?;
                    if *mode != Mode::Ignore && exit != Exit::SUCCESS {
                        return Ok(match exit {
                            Exit::Status(code) => code,
                            Exit::Signal { signal, .. } => 128 + signal,
                        });
                    }
                }
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn inherited_assignments_and_errexit() {
        let program = decode(
            r#"[
            ["ignore","/nix/store/pkg/tool",["one"]],
            ["if","-e","marker",[["run","/nix/store/pkg/tool",["two"]]],[]],
            ["exec","/nix/store/pkg/tool",["three"]]
        ]"#,
        )
        .unwrap();
        let mut env = Environment::from([("args".into(), "old".into())]);
        program.assign(&mut env);
        assert_eq!(program.binding("local"), Some("one"));
        assert_eq!(env, Environment::from([("args".into(), "new".into())]));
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
            let status = program.run(
                |_, _| true,
                |_, command, _| {
                    let Command::External(_, argv) = command else {
                        panic!()
                    };
                    log.push(argv[0].clone());
                    Ok::<_, ()>(exit)
                },
            );
            assert_eq!(status, Ok(expected));
            assert_eq!(log, ["one", "two"]);
        }
        let mut log = Vec::new();
        assert_eq!(
            program.run(
                |_, _| false,
                |mode, _, _| {
                    log.push(mode);
                    Ok::<_, ()>(Exit::SUCCESS)
                }
            ),
            Ok(0)
        );
        assert_eq!(log, [Mode::Ignore, Mode::Exec]);
        assert_eq!(
            program.run(|_, _| false, |_, _, _| Err("fork")),
            Err("fork")
        );
    }
}
