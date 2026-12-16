//! The host side of `cargo xtask run --ssh`: the port the host reaches the
//! machine's sshd at, and the key the machine is known by. `/init` of
//! `userspace/rootfs` starts sshd.

use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::Command;

use crate::utils::{run_command, workspace_root};

/// The package sshd is in.
pub(crate) const PACKAGE: &str = "openssh";
/// The port sshd listens on in the machine.
pub(crate) const GUEST_PORT: u16 = 22;
/// The port of 127.0.0.1 that leads there, or the first one after it that
/// is free.
const HOST_PORT: u16 = 2222;

pub(crate) fn host_port() -> Result<u16, String> {
    (HOST_PORT..=u16::MAX)
        .find(|&port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok())
        .ok_or_else(|| format!("127.0.0.1 has no free port from {HOST_PORT} on"))
}

/// The key every machine shows the host's ssh, which remembers one for each
/// port. It is made once, by the host's own ssh-keygen.
pub(crate) fn host_key() -> Result<PathBuf, String> {
    let key = workspace_root().join("build").join("ssh_host_ed25519_key");
    if !key.exists() {
        run_command(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", "epitaph", "-f"])
                .arg(&key),
            "make the ssh host key",
        )?;
    }
    Ok(key)
}
