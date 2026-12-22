//! Calls made between the simulated exec of the wrapper and exit or
//! the real exec. Keep these in sync with init's musl-linked child.

use super::{Command, Item, Mode, Program, Redirect, Step, Test, Word};
use abi::{Personality, Sysno};

impl Program {
    /// Check the same native BPF program the service will inherit. No
    /// interpreter operation requests a namespace, executable mapping
    /// or set-ID mode, so the bits tested by the sandbox are all clear.
    pub fn allowed_by(&self, arch: Personality, instructions: &[bpf::Instruction]) -> bool {
        self.check_calls(arch, instructions, false)
    }

    pub fn standalone_allowed_by(
        &self,
        arch: Personality,
        instructions: &[bpf::Instruction],
    ) -> bool {
        self.check_calls(arch, instructions, true)
    }

    fn check_calls(
        &self,
        arch: Personality,
        instructions: &[bpf::Instruction],
        standalone: bool,
    ) -> bool {
        let Ok(filter) = ::bpf::Program::for_seccomp(instructions) else {
            return false;
        };
        let allowed = |call| {
            let Some(number) = arch.syscall_number(call) else {
                return false;
            };
            let mut data = [0; 16];
            data[0] = number;
            data[1] = arch.audit_arch();
            filter.run(&data) == crate::seccomp::ALLOW
        };
        let all = |calls: &[Sysno]| calls.iter().copied().all(allowed);
        // Descriptor cleanup, PWD, allocation (including large bindings
        // and argv), diagnostics and _exit, including error paths.
        use Sysno::*;
        all(&[
            getpid, fcntl, close, getcwd, brk, mmap, mremap, munmap, madvise, mprotect, write,
            writev, exit_group, exit,
        ]) && (!standalone
            || (all(&[
                execveat,
                read,
                set_tid_address,
                rt_sigaction,
                rt_sigprocmask,
                sigaltstack,
                prctl,
            ]) && if arch == Personality::LinuxX86_64 {
                all(&[arch_prctl, poll])
            } else {
                all(&[ppoll])
            }))
            && steps(&self.steps, arch, &all)
    }
}

fn here(text: &str) -> Redirect<Word> {
    Redirect::Here(0, text.into())
}

fn steps(list: &[Step], arch: Personality, all: &impl Fn(&[Sysno]) -> bool) -> bool {
    use Sysno::*;
    let x86 = arch == Personality::LinuxX86_64;
    let open_file = if x86 { open } else { openat };
    let duplicate = if x86 { dup2 } else { dup3 };
    let in_child = || {
        all(&[
            rt_sigaction,
            rt_sigprocmask,
            rt_sigreturn,
            if x86 { fork } else { clone },
            set_tid_address,
            wait4,
            getpid,
            kill,
        ])
    };
    let capture = || in_child() && all(&[pipe2, fstat, lseek, read, duplicate]);
    // A question to Bash, which gets long values in a file in memory.
    let ask = || capture() && all(&[execve, memfd_create]);
    let nested = |body: &[Step]| steps(body, arch, all);
    let redirects_allowed = |redirects: &[&Redirect<Word>]| {
        redirects.iter().all(|r| {
            if !all(&[duplicate]) {
                return false;
            }
            match r {
                Redirect::Dup(..) | Redirect::Close(_) => true,
                Redirect::Here(_, Word::Literal(text)) if text.is_empty() => all(&[open_file]),
                Redirect::Here(..) => {
                    // A pipe with reduced capacity may require a
                    // temporary file even for a short document.
                    all(&[
                        pipe2,
                        clock_gettime,
                        if x86 { stat } else { newfstatat },
                        faccessat2,
                        open_file,
                        fchmod,
                        if x86 { unlink } else { unlinkat },
                    ])
                }
                _ => all(&[open_file]),
            }
        })
    };
    list.iter().all(|step| match step {
        Step::Fields(_, _, _, flags) => {
            flags & 4 != 0
                || (all(&[open_file, getdents64, if x86 { stat } else { newfstatat }]) && ask())
        }
        Step::Match(..) | Step::Order(..) | Step::Regex(..) | Step::Trace(..) => ask(),
        Step::Parameter(p) => {
            nested(&p.prepare)
                && (!matches!(
                    p.op.as_str(),
                    "#" | "##"
                        | "%"
                        | "%%"
                        | "/"
                        | "//"
                        | "length"
                        | "^"
                        | "^^"
                        | ","
                        | ",,"
                        | ":"
                        | "::"
                ) || ask())
        }
        Step::Special(_, kind, _) => kind != "$" || all(&[getpid]),
        Step::Print(fmt, ..) => !(fmt.contains("%q") || fmt.contains("%d")) || ask(),
        Step::Arithmetic(..)
        | Step::Values(..)
        | Step::LiteralPattern(..)
        | Step::LiteralReplacement(..) => true,
        Step::While(_, cond, body) => nested(cond) && nested(body),
        Step::Redirect(_, _, redirects, body) => {
            redirects_allowed(&redirects.iter().collect::<Vec<_>>()) && nested(body)
        }
        Step::Open(redirects) => {
            redirects_allowed(&redirects.iter().map(|(_, r)| r).collect::<Vec<_>>())
        }
        Step::Function(body)
        | Step::Environment(_, body)
        | Step::Assign(body)
        | Step::Line(body) => nested(body),
        Step::Pipeline(_, members) => {
            in_child() && all(&[pipe2, duplicate]) && members.iter().all(|m| nested(m))
        }
        Step::Read(..) | Step::ReadArray(..) | Step::ReadFields(..) => all(&[read]),
        Step::Elements(..) | Step::Element(..) | Step::Count(..) => true,
        Step::Process(_, body) => in_child() && all(&[pipe2, duplicate, prlimit64]) && nested(body),
        Step::Processes(body) => all(&[wait4]) && nested(body),
        Step::ReadFile(..) => all(&[open_file, read, fstat, lseek]),
        Step::TestArgs(_) => all(&[
            faccessat2,
            if x86 { stat } else { newfstatat },
            if x86 { lstat } else { newfstatat },
            geteuid,
            getegid,
        ]),
        Step::Target(..) | Step::Nounset(_) | Step::RestoreStatus(_) => true,
        Step::Jump(..) | Step::Return(_) | Step::Local(..) | Step::Export(..) | Step::Unset(_) => {
            true
        }
        Step::When(cond, yes, no) => nested(cond) && nested(yes) && nested(no),
        Step::List(_, left, right) => nested(left) && nested(right),
        Step::Check(body)
        | Step::Group(body)
        | Step::Not(body)
        | Step::Caught(body)
        | Step::ErrorTrap(Some(body)) => nested(body),
        Step::ErrorTrap(None) => true,
        // File::read_to_end probes the pipe size and current position
        // before reading, even though lseek returns ESPIPE.
        Step::Capture(_, body) => capture() && nested(body),
        Step::Sub(body) => in_child() && nested(body),
        Step::For(_, items, body) => {
            let glob = items.iter().any(|item| matches!(item, Item::Glob { .. }));
            nested(body) && (!glob || (all(&[open_file, getdents64]) && ask()))
        }
        Step::Tables(tables) => {
            let inputs: Vec<_> = tables.inputs.iter().map(|(_, text)| here(text)).collect();
            all(&[socket, sendto, recvfrom, execve])
                && capture()
                && redirects_allowed(&inputs.iter().collect::<Vec<_>>())
        }
        Step::Cd(_) => all(&[chdir]),
        Step::Umask(_) => all(&[umask]),
        Step::Set(..) | Step::Exit(_) | Step::Compare(..) | Step::Status(_) => true,
        Step::Leave(..) => true,
        Step::Trap(None, _) => true,
        Step::Trap(Some(body), _) => {
            all(&[rt_sigaction, rt_sigprocmask, rt_sigreturn, getpid, kill]) && nested(body)
        }
        Step::File(test, _) => match test {
            Test::Read | Test::Write | Test::Execute => all(&[faccessat2]),
            Test::Link if x86 => all(&[lstat]),
            _ if x86 => all(&[stat]),
            _ => all(&[newfstatat]),
        },
        Step::Run(mode, command, redirects) => {
            // The status pipe and signal handler surround fork/wait.
            // musl's _Fork uses clone on arm64 and resets the TID address.
            let builtin = !matches!(command, Command::External(..));
            let launch = matches!(mode, Mode::Exec | Mode::TryExec)
                || builtin
                || (in_child() && all(&[pipe2, read]));
            launch
                && (!matches!(command, Command::External(..)) || all(&[execve]))
                && redirects_allowed(&redirects.iter().collect::<Vec<_>>())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::exec::{CallFilter, Exec, FilterEntry};

    #[test]
    fn checks_each_operation_and_both_branches() {
        for arch in Personality::ALL {
            let checked = |steps: &str, name: &str, standalone: bool| {
                let data = format!(r#"[1,"unit",1,{{"v":"constant"}},{steps}]"#);
                let script = Program::decode(&data, "unit", 1).unwrap();
                let exec = Exec {
                    call_filter: Some(CallFilter {
                        deny_list: true,
                        entries: vec![FilterEntry {
                            name: name.into(),
                            inverted: false,
                            error: Some("EPERM".into()),
                        }],
                    }),
                    ..Exec::default()
                };
                let code = crate::seccomp::compile(&exec, arch, false).unwrap();
                script.check_calls(arch, &code, standalone)
            };
            let permits = |steps: &str, name: &str| checked(steps, name, false);
            for name in [
                "execveat",
                "set_tid_address",
                "prctl",
                "read",
                "sigaltstack",
            ] {
                assert!(permits("[]", name));
                assert!(!checked("[]", name, true));
            }
            let replace = r#"[["exec","/nix/store/x",["x"]]]"#;
            let run = r#"[["if","-f","file",[],[["run","/nix/store/x",["x"]]]]]"#;
            let file = r#"[["exec","/nix/store/x",["x"],[["<",0,"file"]]]]"#;
            let here = r#"[["exec","/nix/store/x",["x"],[["here",0,"hello"]]]]"#;
            for name in [
                "pipe2",
                "@process",
                "wait4",
                if arch == Personality::LinuxX86_64 {
                    "fork"
                } else {
                    "clone"
                },
            ] {
                assert!(!permits(run, name), "{arch:?} {name}");
                assert!(permits(replace, name), "{arch:?} {name}");
            }
            let echo = r#"[["run","echo","hello",[]],["exec","/nix/store/x",["x"]]]"#;
            assert!(permits(echo, "pipe2"));
            assert!(!permits(echo, "write"));
            assert!(permits(run, "@mount"));
            assert!(!permits(replace, "getcwd"));
            assert!(!permits(replace, "fcntl"));
            let (open, stat, dup) = if arch == Personality::LinuxX86_64 {
                ("open", "stat", "dup2")
            } else {
                ("openat", "newfstatat", "dup3")
            };
            let pipe = r#"[["pipe",true,[[["status",0]],[["read",true,false,null,["x"]]]]]]"#;
            for call in ["pipe2", "wait4", "read", dup] {
                assert!(!permits(pipe, call));
            }
            let redirected = r#"[["redirect",true,[[">",1,"out"]],[["status",0]]]]"#;
            assert!(!permits(redirected, open));
            assert!(permits(redirected, "pipe2"));
            let process = r#"[["processes",[["process","@1",[["status",0]]]]]]"#;
            for call in ["pipe2", "wait4", dup] {
                assert!(!permits(process, call));
            }
            for step in [
                r#"[["read-array","a","%1",false,true]]"#,
                r#"[["read-fields","a","%1",false,false,null]]"#,
            ] {
                assert!(!permits(step, "read"));
            }
            let opened = r#"[["open",[["fd",["<>",0,"file"]]]]]"#;
            let closed = r#"[["open",[[null,[">&",3,"-"]]]]]"#;
            for call in [open, dup] {
                assert!(!permits(opened, call));
            }
            assert!(permits(closed, open));
            let trap = r#"[["trap",[["cd","here"]],true]]"#;
            for call in ["rt_sigaction", "kill", "chdir"] {
                assert!(!permits(trap, call));
            }
            assert!(!permits(r#"[["error-trap",[["cd","here"]]]]"#, "chdir"));
            assert!(permits(
                r#"[["trap",null,true],["leave","exit",[[["v"]]]]]"#,
                "kill"
            ));
            let glob = r#"[["fields","%1",[["split",[["v"]]]],"/nix/store/bash",0]]"#;
            for call in [open, stat, "getdents64", "execve", "pipe2"] {
                assert!(!permits(glob, call));
            }
            for step in [
                r#"[["printf","%q",["v"],"/nix/store/bash"]]"#,
                r#"[["match","x","?","/nix/store/bash"]]"#,
                r#"[["order","<","x","y","/nix/store/bash"]]"#,
                r#"[["regex","x","^x$","/nix/store/bash"]]"#,
                r#"[["trace","words","+ ",["x"],"/nix/store/bash"]]"#,
            ] {
                for call in ["pipe2", "execve", "memfd_create"] {
                    assert!(!permits(step, call));
                }
            }
            let assign = r#"[["assign",[["param","@1","x","-",[["@2"]],"",[["capture","@2",[]]],"/nix/store/bash"]]]]"#;
            assert!(!permits(assign, "pipe2"));
            assert!(permits(assign, "memfd_create"));
            let tables =
                r#"[["iptables",[[4,"filter"]],[],[["/nix/store/x","*filter\nCOMMIT\n"]]]]"#;
            for call in ["socket", "sendto", "recvfrom", "execve", "pipe2", dup] {
                assert!(!permits(tables, call));
            }
            assert!(!permits(file, open));
            assert!(!permits(file, dup));
            assert!(permits(replace, open));
            assert!(permits(file, "pipe2"));
            assert!(!permits(here, "pipe2"));
            assert!(!permits(run, stat));
            let flow = r#"[["when",[["status",0]],[],[["sub",[["cd","here"],["umask",63]]]]],
                ["for","i",[{"glob":"*","dot":true,"null":true,"shell":"/nix/store/bash"}],[["capture","@1",[["status",0]]]]]]"#;
            for call in [
                "getdents64",
                "execve",
                "fstat",
                "lseek",
                "chdir",
                "umask",
                "pipe2",
                dup,
                open,
                "wait4",
                "read",
            ] {
                assert!(!permits(flow, call), "{arch:?} {call}");
            }
        }
    }
}
