//! Calls made between the simulated exec of the wrapper and exit or
//! the real exec. Keep these in sync with init's musl-linked child.

use super::{Command, Mode, Program, Redirect, Step, Test};
use abi::{Personality, Sysno};

impl Program {
    /// Check the same native BPF program the service will inherit. No
    /// interpreter operation requests a namespace, executable mapping
    /// or set-ID mode, so the bits tested by the sandbox are all clear.
    pub fn allowed_by(&self, arch: Personality, instructions: &[bpf::Instruction]) -> bool {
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
            fcntl, close, getcwd, brk, mmap, mremap, munmap, madvise, mprotect, write, writev,
            exit_group, exit,
        ]) && steps(&self.steps, arch, &all)
    }
}

fn steps(list: &[Step], arch: Personality, all: &impl Fn(&[Sysno]) -> bool) -> bool {
    use Sysno::*;
    let x86 = arch == Personality::LinuxX86_64;
    let open_file = if x86 { open } else { openat };
    list.iter().all(|step| match step {
        Step::If(test, _, yes, no) => {
            let metadata = match test {
                Test::Read | Test::Write | Test::Execute => all(&[faccessat2]),
                Test::Link if x86 => all(&[lstat]),
                _ if x86 => all(&[stat]),
                _ => all(&[newfstatat]),
            };
            metadata && steps(yes, arch, all) && steps(no, arch, all)
        }
        Step::Run(mode, command, redirects) => {
            // The status pipe and signal handler surround fork/wait.
            // musl's _Fork uses clone on arm64 and resets the TID address.
            let launch = *mode == Mode::Exec
                || (matches!(command, Command::Echo(_)) && redirects.is_empty())
                || all(&[
                    pipe2,
                    read,
                    rt_sigaction,
                    rt_sigprocmask,
                    rt_sigreturn,
                    if x86 { fork } else { clone },
                    set_tid_address,
                    wait4,
                    getpid,
                    kill,
                ]);
            launch
                && (!matches!(command, Command::External(..)) || all(&[execve]))
                && redirects.iter().all(|r| {
                    let duplicate = if x86 { dup2 } else { dup3 };
                    if !all(&[duplicate]) {
                        return false;
                    }
                    match r {
                        Redirect::Dup(..) => true,
                        Redirect::Here(_, data) if !data.is_empty() => {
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
            let permits = |steps: &str, name: &str| {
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
                script.allowed_by(arch, &code)
            };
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
            assert!(!permits(file, open));
            assert!(!permits(file, dup));
            assert!(permits(replace, open));
            assert!(permits(file, "pipe2"));
            assert!(!permits(here, "pipe2"));
            assert!(!permits(run, stat));
        }
    }
}
