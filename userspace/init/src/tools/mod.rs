//! The command-line tools, by the names systemd gives them.

mod notify;
mod tmpfiles;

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
