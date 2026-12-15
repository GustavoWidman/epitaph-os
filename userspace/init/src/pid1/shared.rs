//! What the processes of a unit share with each other, and with those of the
//! units that join it, for as long as any of these runs: the private `/tmp`
//! and `/var/tmp`, and the network and IPC namespaces.

use std::cell::RefCell;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::rc::Rc;

use unit::config::exec::Exec;
use unit::config::sandbox::{Place, PrivateTmp};
use unit::mounts::EMPTY;

use super::setup::start_loopback;
use crate::namespaces as ns;
use crate::sys::{c_string, check};

#[derive(Default)]
pub struct Shared {
    tmp: Option<String>,
    var_tmp: Option<String>,
    network: Option<OwnedFd>,
    ipc: Option<OwnedFd>,
}

pub type Handle = Rc<RefCell<Shared>>;

impl Shared {
    /// Whether the processes `exec` is for share anything.
    pub fn is_wanted(exec: &Exec) -> bool {
        let sandbox = &exec.sandbox;
        sandbox.private_tmp == PrivateTmp::Connected
            || sandbox.private_var_tmp == PrivateTmp::Connected
            || wants_network(exec)
            || wants_ipc(exec)
    }

    /// Makes what `exec` asks for and is not there yet. Returns what cannot
    /// be had where that is no reason not to run.
    pub fn fill(&mut self, unit: &str, boot_id: &str, exec: &Exec) -> io::Result<Vec<String>> {
        let mut missing = Vec::new();
        let sandbox = &exec.sandbox;
        let is_hidden = |path: &str| {
            let covers = |place: &Place| place.path == path;
            sandbox.inaccessible.iter().any(covers)
        };
        if sandbox.private_tmp == PrivateTmp::Connected && self.tmp.is_none() && !is_hidden("/tmp")
        {
            self.tmp = Some(private_directory("/tmp", unit, boot_id)?);
        }
        if sandbox.private_var_tmp == PrivateTmp::Connected
            && self.var_tmp.is_none()
            && !is_hidden("/var")
            && !is_hidden("/var/tmp")
        {
            self.var_tmp = Some(private_directory("/var/tmp", unit, boot_id)?);
        }
        let mut settle = |made: io::Result<OwnedFd>, what: &str| match made {
            Ok(namespace) => Ok(Some(namespace)),
            Err(error) if ns::is_unavailable(&error) => {
                missing.push(format!("runs without its own {what}: {error}"));
                Ok(None)
            }
            Err(error) => Err(io::Error::new(error.kind(), format!("{what}: {error}"))),
        };
        if wants_network(exec) && self.network.is_none() {
            let made = ns::make(libc::CLONE_NEWNET, "net", start_loopback);
            self.network = settle(made, "network namespace")?;
        }
        if wants_ipc(exec) && self.ipc.is_none() {
            let made = ns::make(libc::CLONE_NEWIPC, "ipc", || Ok(()));
            self.ipc = settle(made, "IPC namespace")?;
        }
        Ok(missing)
    }

    /// The host's directories that the unit has as `/tmp` and `/var/tmp`.
    pub fn directories(&self) -> [Option<String>; 2] {
        [&self.tmp, &self.var_tmp].map(|made| {
            let made = made.as_deref()?;
            Some(match made {
                EMPTY => EMPTY.to_string(),
                _ => format!("{made}/tmp"),
            })
        })
    }

    pub fn network(&self) -> Option<&OwnedFd> {
        self.network.as_ref()
    }

    pub fn ipc(&self) -> Option<&OwnedFd> {
        self.ipc.as_ref()
    }

    /// What to remove once nobody uses it.
    pub fn leftovers(self) -> Vec<String> {
        let made = self.tmp.into_iter().chain(self.var_tmp);
        made.filter(|path| path != EMPTY).collect()
    }
}

fn wants_network(exec: &Exec) -> bool {
    exec.sandbox.private_network && exec.sandbox.network_namespace.is_none()
}

fn wants_ipc(exec: &Exec) -> bool {
    exec.sandbox.private_ipc && exec.sandbox.ipc_namespace.is_none()
}

/// Makes a directory below `parent` that only root can enter, and in it the
/// `tmp` that the unit sees. A filesystem that takes no more files gives it
/// one it cannot write to.
fn private_directory(parent: &str, unit: &str, boot_id: &str) -> io::Result<String> {
    if fs::metadata(parent).is_err() {
        // SAFETY: no pointers. The mode is exact.
        let umask = unsafe { libc::umask(0) };
        let made = DirBuilder::new()
            .recursive(true)
            .mode(0o1777)
            .create(parent);
        // SAFETY: no pointers.
        unsafe { libc::umask(umask) };
        made?;
    }
    let template = format!("{parent}/systemd-private-{boot_id}-{unit}-XXXXXX");
    let template = c_string(&template).into_raw();
    // SAFETY: the template is a string of this process's own, which the call
    // changes in place and which is taken back after it.
    let (made, path) = unsafe {
        let made = libc::mkdtemp(template);
        let made = if made.is_null() { -1 } else { 0 };
        let made = check(made);
        (made, std::ffi::CString::from_raw(template))
    };
    let full = [libc::EROFS, libc::ENOSPC, libc::EDQUOT];
    let path = match made {
        Err(error) if error.raw_os_error().is_some_and(|it| full.contains(&it)) => {
            return Ok(EMPTY.to_string())
        }
        made => made.map(|_| path.to_string_lossy().into_owned())?,
    };
    // SAFETY: no pointers. The mode is exact.
    let umask = unsafe { libc::umask(0) };
    let made = DirBuilder::new().mode(0o1777).create(format!("{path}/tmp"));
    // SAFETY: no pointers.
    unsafe { libc::umask(umask) };
    made.map(|()| path)
}

/// The namespace at `path`, or the one of the unit's own.
pub fn namespace(path: Option<&String>, own: Option<&OwnedFd>) -> io::Result<Option<OwnedFd>> {
    match path {
        Some(path) => File::open(path).map(|file| Some(file.into())),
        None => own.map(OwnedFd::try_clone).transpose(),
    }
}
