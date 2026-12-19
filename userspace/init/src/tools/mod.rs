//! The command-line tools, by the names systemd gives them.

mod notify;
mod tmpfiles;

use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::wire;

/// Runs a tool: its name and arguments in, its exit status out.
pub type Tool = fn(&str, &[String]) -> i32;

pub fn find(name: &str) -> Option<Tool> {
    Some(match name {
        "systemctl" | "journalctl" => ask,
        "poweroff" | "reboot" | "halt" => systemctl,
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
        println!("systemd 262 (262.2)\n+EPITAPH +SECCOMP default-hierarchy=unified");
        return 0;
    }
    // Only the default journal lives in PID 1. Let the packaged reader
    // open journal files with the caller's own credentials.
    if name == "journalctl"
        && arguments.iter().any(|arg| {
            arg.starts_with("--directory=")
                || arg == "--directory"
                || arg.starts_with("-D")
                || arg
                    .strip_prefix("--namespace=")
                    .is_some_and(|ns| !matches!(ns, "" | "*") && !ns.starts_with('+'))
        })
    {
        let error = Command::new("/etc/epitaph/journalctl")
            .args(arguments)
            .exec();
        eprintln!("journalctl: cannot open an external journal: {error}");
        return 1;
    }
    if name == "systemctl" && unit::systemctl::other_manager(arguments) {
        let error = Command::new("/etc/epitaph/systemctl")
            .args(arguments)
            .exec();
        eprintln!("systemctl: cannot run systemd's systemctl: {error}");
        return 1;
    }
    let request: Vec<String> = std::iter::once(name.to_string())
        .chain(arguments.iter().cloned())
        .collect();
    match wire::ask(&request) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("{name}: cannot ask the service manager: {error}");
            1
        }
    }
}

/// `poweroff` is `systemctl poweroff`.
fn systemctl(name: &str, arguments: &[String]) -> i32 {
    let arguments: Vec<String> = std::iter::once(name.to_string())
        .chain(arguments.iter().cloned())
        .collect();
    ask("systemctl", &arguments)
}
