//! Test disks only. Keep the kernel's open events across switch_root and
//! both execs. Even an interpreter which has already exited leaves an event.

use crate::sys;
use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

pub fn arm() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() != Some("--watch-activation".as_ref()) {
        return Ok(());
    }
    // SAFETY: no pointers. Deliberately inherited across exec.
    let fd = sys::check(unsafe { libc::inotify_init1(libc::IN_NONBLOCK) })?;
    for name in fs::read_to_string("/newroot/activation-interpreters")?.lines() {
        let path = sys::c_string(&format!("/newroot/{name}"));
        // SAFETY: path lives through the call.
        sys::check(unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_OPEN) })?;
    }
    Err(Command::new("switch_root")
        .args(std::env::args_os().skip(2))
        .env("EPITAPH_ACTIVATION_WATCH", fd.to_string())
        .exec())
}

pub fn before_spawn() {
    static FIRST: std::sync::Once = std::sync::Once::new();
    FIRST.call_once(|| check().expect("check activation interpreter watch"));
}

/// Query the kernel before handing the manager its first event.
pub fn before_units() -> io::Result<()> {
    if std::env::var_os("EPITAPH_ACTIVATION_WATCH").is_some() {
        let chain = Command::new("/run/current-system/epitaph-firewall/nft")
            .args(["list", "chain", "inet", "nixos-fw", "input"])
            .output()?;
        if chain.status.success() {
            fs::write("/run/activation-firewall", chain.stdout)?;
        }
    }
    Ok(())
}

fn check() -> io::Result<()> {
    let Ok(number) = std::env::var("EPITAPH_ACTIVATION_WATCH") else {
        return Ok(());
    };
    std::env::remove_var("EPITAPH_ACTIVATION_WATCH");
    let fd = number.parse().map_err(io::Error::other)?;
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: poll describes one writable entry. The descriptor was
    // inherited from arm and has no other owner.
    let ready = sys::check(unsafe { libc::poll(&mut poll, 1, 0) })?;
    // Positive control. Opening /bin/sh through both symlinks must
    // reach a watched Bash inode even after the store bind mount.
    drop(fs::File::open("/bin/sh")?);
    // SAFETY: the same writable entry.
    let control = sys::check(unsafe { libc::poll(&mut poll, 1, 0) })?;
    // SAFETY: the watch is no longer used.
    sys::check(unsafe { libc::close(fd) })?;
    // Overflow, a dropped watch or a bad descriptor also fail the test.
    if ready == 0 && control == 1 && poll.revents == libc::POLLIN {
        fs::write("/run/activation-checked", "clean\n")?;
    }
    Ok(())
}
