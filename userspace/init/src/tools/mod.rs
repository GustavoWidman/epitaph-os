//! The command-line tools, by the names systemd gives them.

mod notify;
pub(crate) mod tmpfiles;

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
    if name == "journalctl" && matches!(arguments, [arg] if arg == "--smart-relinquish-var") {
        if let (Some(root), Some(journal)) = (mount_id(c"/"), mount_id(c"/var/log/journal")) {
            if root == journal {
                return 0;
            }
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
        if !control && (external || (installed && enabled)) {
            let error = Command::new("/etc/epitaph/journalctl")
                .args(arguments)
                .exec();
            eprintln!("journalctl: cannot open an external journal: {error}");
            return 1;
        }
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

/// Smart relinquish is a client decision. Only a separate journal mount
/// needs to be released before the root filesystem goes away.
fn mount_id(path: &std::ffi::CStr) -> Option<u64> {
    const MOUNT: u32 = 0x1000;
    let mut stat = std::mem::MaybeUninit::<abi::Statx>::zeroed();
    // SAFETY: statx writes a complete fixed-size struct on success.
    unsafe {
        if libc::syscall(
            libc::SYS_statx,
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            MOUNT,
            stat.as_mut_ptr(),
        ) != 0
        {
            return None;
        }
        let stat = stat.assume_init();
        (stat.stx_mask & MOUNT != 0).then_some(stat.stx_mnt_id)
    }
}
