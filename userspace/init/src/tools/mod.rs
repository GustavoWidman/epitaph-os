//! The command-line tools, by the names systemd gives them, and one of our own.

mod growfs;
pub(crate) mod kexec;
mod next_kernel;
mod notify;
pub(crate) mod tmpfiles;

use std::os::unix::process::CommandExt;
use std::process::Command;

use unit::config::EmergencyAction;

use crate::{sys, wire};

/// What `--version` of each tool says.
const VERSION: &str = "systemd 262 (262.2)\n+EPITAPH +SECCOMP default-hierarchy=unified";

/// Runs a tool: its name and arguments in, its exit status out.
pub type Tool = fn(&str, &[String]) -> i32;

pub fn find(name: &str) -> Option<Tool> {
    Some(match name {
        "systemctl" | "journalctl" => ask,
        "poweroff" | "reboot" | "halt" => power,
        "epitaph-next-kernel" => next_kernel::run,
        "systemd-growfs" => growfs::run,
        "systemd-notify" => notify::run,
        "systemd-tmpfiles" => tmpfiles::run,
        _ => return None,
    })
}

/// `systemctl` and `journalctl`, which the manager answers itself.
fn ask(name: &str, arguments: &[String]) -> i32 {
    // Version probes work before the manager socket is available and
    // without permission to read the journal.
    if matches!(arguments, [flag] if flag == "--version") {
        println!("{VERSION}");
        return 0;
    }
    if name == "journalctl" && matches!(arguments, [arg] if arg == "--smart-relinquish-var") {
        // Smart relinquish is a client decision. Only a separate journal mount
        // needs to be released before the root filesystem goes away.
        let root = sys::mount_id(c"/");
        if root.is_some() && root == sys::mount_id(c"/var/log/journal") {
            return 0;
        }
        return ask(name, &["--relinquish-var".into()]);
    }
    // A file-backed query runs with the caller's credentials. A missing
    // historical record must never be replaced by the manager's ring.
    if name == "journalctl" {
        let control = matches!(arguments, [flag] if matches!(flag.as_str(),
            "--flush" | "--sync" | "--rotate" | "--relinquish-var" | "--writer-state"));
        let installed = std::path::Path::new("/etc/epitaph").is_dir();
        let enabled = std::path::Path::new("/run/systemd/journal/io.systemd.journal").exists();
        // The files of a writer that failed lack what the manager still has.
        let failed = std::path::Path::new(wire::WRITER_FAILED).exists();
        let external = arguments.iter().any(|arg| {
            arg.starts_with("--directory=")
                || arg == "--directory"
                || arg.starts_with("-D")
                || arg.starts_with("--file=")
                || arg == "--file"
                || arg == "--verify"
                || arg
                    .strip_prefix("--namespace=")
                    .is_some_and(|ns| !matches!(ns, "" | "*") && !ns.starts_with('+'))
        });
        if !control && (external || (installed && enabled && !failed)) {
            let mut reader = Command::new("/etc/epitaph/journalctl");
            let error = sys::pass_on_pipe(&mut reader).args(arguments).exec();
            eprintln!("journalctl: cannot open an external journal: {error}");
            return 1;
        }
    }
    let mut loaded = false;
    if name == "systemctl" {
        if unit::systemctl::needs_kernel(arguments) && !kexec::is_loaded() {
            if let Err(problem) = kexec::load_default(kexec::Programs::End) {
                eprintln!("{problem}");
                return 1;
            }
            loaded = true;
        }
        if let Some(action) = unit::systemctl::immediate(arguments) {
            let status = end(action, false);
            if loaded {
                kexec::unload();
            }
            return status;
        }
        if let Some(status) = systemd(arguments) {
            return status;
        }
    }
    let request: Vec<String> = std::iter::once(name.to_string())
        .chain(arguments.iter().cloned())
        .collect();
    let answer = wire::ask(&request);
    // A later `systemctl reboot` would start what is still loaded. Without an
    // answer the manager may have begun to stop the system for it.
    if loaded && matches!(answer, Ok(status) if status != 0) {
        kexec::unload();
    }
    status(name, answer)
}

/// Ends the system at once: what is in memory is written out, unless that is
/// not to be, and nothing is stopped or unmounted.
fn end(action: EmergencyAction, no_sync: bool) -> i32 {
    if sys::ids().0 != 0 {
        eprintln!("systemctl: Need to be root.");
        return 1;
    }
    // SAFETY: neither call takes pointers. The kernel does not return from a
    // shutdown unless it cannot do what it is asked.
    unsafe {
        if !no_sync {
            libc::sync();
        }
        // Ctrl-Alt-Del is the kernel's once the manager may not hear of it.
        let _ = sys::hear_ctrl_alt_del(false);
        match action {
            EmergencyAction::RebootForce => sys::restart(),
            EmergencyAction::HaltForce => {
                libc::reboot(libc::RB_HALT_SYSTEM);
            }
            EmergencyAction::KexecForce => {
                libc::reboot(libc::LINUX_REBOOT_CMD_KEXEC);
            }
            _ => {
                libc::reboot(libc::RB_POWER_OFF);
            }
        }
    }
    let problem = std::io::Error::last_os_error();
    eprintln!("systemctl: cannot end the system: {problem}");
    1
}

fn send(name: &str, request: &[String]) -> i32 {
    status(name, wire::ask(request))
}

fn status(name: &str, answer: std::io::Result<i32>) -> i32 {
    match answer {
        Ok(status) => status,
        Err(error) => {
            eprintln!("{name}: cannot ask the service manager: {error}");
            1
        }
    }
}

/// Lets systemd's `systemctl` do what the manager does not: it works on the
/// unit files itself, and asks about the rest over the manager's D-Bus socket.
/// `None` if the manager is to be asked.
fn systemd(arguments: &[String]) -> Option<i32> {
    const SYSTEMD: &str = "/etc/epitaph/systemctl";
    let elsewhere = unit::systemctl::other_manager(arguments);
    if !elsewhere && !(unit::systemctl::lacks(arguments) && std::path::Path::new(SYSTEMD).exists())
    {
        return None;
    }
    let mut command = Command::new(SYSTEMD);
    sys::pass_on_pipe(&mut command);
    // The unit files are this machine's to read: there is no systemd to ask
    // about them. A user's manager and a container's have one.
    if !elsewhere {
        command.env("SYSTEMCTL_INSTALL_CLIENT_SIDE", "1");
    }
    let now = unit::systemctl::now(arguments).filter(|_| !elsewhere);
    let reloads = !elsewhere && unit::systemctl::reloads(arguments);
    if now.is_none() && !reloads {
        let error = command.args(arguments).exec();
        eprintln!("systemctl: cannot run systemd's systemctl: {error}");
        return Some(1);
    }
    let (files, job) = match now {
        Some((files, job)) => (files, Some(job)),
        None => (arguments.to_vec(), None),
    };
    match command.args(files).status() {
        Ok(status) if status.success() => {}
        Ok(status) => return Some(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("systemctl: cannot run systemd's systemctl: {error}");
            return Some(1);
        }
    }
    let ask = |words: Vec<String>| {
        let request: Vec<String> = std::iter::once("systemctl".into()).chain(words).collect();
        send("systemctl", &request)
    };
    // A client that asks a manager has it read the changed files. This one
    // asks nobody, so it is done here, before the job of `--now`.
    if reloads {
        let status = ask(vec!["daemon-reload".into()]);
        if status != 0 {
            return Some(status);
        }
    }
    Some(job.map_or(0, ask))
}

/// `poweroff` is `systemctl poweroff`, with options of its own.
fn power(name: &str, arguments: &[String]) -> i32 {
    if arguments.iter().any(|argument| argument == "--help") {
        return ask("systemctl", &["--help".into()]);
    }
    let asked = match unit::systemctl::compat(name, arguments) {
        Ok(asked) => asked,
        Err(problem) => {
            eprintln!("{name}: {problem}");
            return 1;
        }
    };
    if asked.wtmp_only {
        return 0;
    }
    if asked.verb == "reboot" {
        leave_parameter(name, asked.parameter.as_deref());
    }
    if asked.force {
        let action = match asked.verb {
            "halt" => EmergencyAction::HaltForce,
            "poweroff" => EmergencyAction::PoweroffForce,
            _ => EmergencyAction::RebootForce,
        };
        return end(action, asked.no_sync);
    }
    ask("systemctl", &[asked.verb.to_string()])
}

/// Leaves the word for the kernel, or takes away what an earlier `reboot` that
/// came to nothing left.
fn leave_parameter(name: &str, parameter: Option<&str>) {
    let done = match parameter {
        Some(parameter) => std::fs::write(sys::REBOOT_PARAMETER, format!("{parameter}\n")),
        None => match std::fs::remove_file(sys::REBOOT_PARAMETER) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            done => done,
        },
    };
    if let (Err(error), Some(_)) = (done, parameter) {
        eprintln!("{name}: cannot leave the reboot argument: {error}");
    }
}
