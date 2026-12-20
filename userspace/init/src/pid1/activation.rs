//! On a compiled disk /init names this executable directly. The profile
//! selects both the manifest and the generation the /run links point at.

use super::Init;
use crate::sys;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use unit::mount;
use unit::name::Name;

const STORE: &str = "/nix/store";

const DELETIONS: &str = "/run/nftables/deletions.nft";

pub(super) struct Pending {
    pub tmpfiles: Option<activation::Tmpfiles>,
    directory: PathBuf,
    child: io::Result<Child>,
}

/// Apply the manifest and load the firewall from the same generation.
/// A failed installation is retried on the next boot. Still attempt the
/// firewall, since it decides whether it is safe to start units.
pub(super) fn activate(problems: &mut Vec<String>) -> io::Result<Option<Pending>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some("--epitaph-activation".as_ref()) {
        return Ok(None);
    }
    let path = args
        .next()
        .ok_or_else(|| io::Error::other("missing activation manifest"))?;
    let profile = Path::new(&path)
        .parent()
        .ok_or_else(|| io::Error::other("missing system profile"))?;
    let system = fs::canonicalize(profile)?;
    let tmpfiles = match apply(&system, Path::new(&path), problems) {
        Ok(tmpfiles) => tmpfiles,
        Err(error) => {
            problems.push(format!("cannot activate the system: {error}"));
            None
        }
    };
    let directory = system.join("epitaph-firewall");
    let child = load(&directory, "ruleset.nft");
    // Preserve the current generation's cleanup for the first reload.
    if let Err(error) = save_deletions(&directory) {
        problems.push(format!("cannot save nftables deletions: {error}"));
    }
    Ok(Some(Pending {
        directory,
        child,
        tmpfiles,
    }))
}

fn load(directory: &Path, file: &str) -> io::Result<Child> {
    Command::new(directory.join("nft"))
        .arg("-f")
        .arg(directory.join(file))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

impl Init {
    /// Called before the event loop can reap any children. wait_with_output
    /// drains both pipes even when one fills before the other.
    fn wait_firewall(&mut self, name: &Name, child: io::Result<Child>) -> io::Result<()> {
        let output = child?.wait_with_output()?;
        for (priority, bytes) in [(6, output.stdout), (3, output.stderr)] {
            for line in String::from_utf8_lossy(&bytes).lines() {
                self.log.say(Some(name), priority, line);
            }
        }
        if !output.status.success() {
            return Err(io::Error::other(format!("nft: {}", output.status)));
        }
        Ok(())
    }

    pub(super) fn record_firewall(&mut self, pending: Pending) -> io::Result<()> {
        let name = Name::new("nftables.service");
        let result = self.wait_firewall(&name, pending.child);
        if !self.manager.completed_oneshot(&name, result.is_ok()) {
            self.log
                .say(Some(&name), 3, "expected a persistent oneshot service");
        }
        if let Err(error) = result {
            self.log.say(
                Some(&name),
                3,
                format!("cannot load the configured rules: {error}. Loading the fallback firewall"),
            );
            self.wait_firewall(&name, load(&pending.directory, "fallback.nft"))?;
            // NixOS includes these deletions in the same transaction as
            // replacement rules. A failed retry keeps the fallback intact.
            if let Err(error) = save_fallback() {
                self.log.say(
                    Some(&name),
                    3,
                    format!("cannot save fallback deletions: {error}"),
                );
            }
        }
        Ok(())
    }
}

fn save_deletions(directory: &Path) -> io::Result<()> {
    fs::create_dir_all("/run/nftables")?;
    fs::write(DELETIONS, fs::read(directory.join("deletions.nft"))?)
}

fn save_fallback() -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(DELETIONS)?;
    file.write_all(b"\ntable inet epitaph-fallback\ndelete table inet epitaph-fallback\n")
}

fn apply(
    system: &Path,
    path: &Path,
    problems: &mut Vec<String>,
) -> io::Result<Option<activation::Tmpfiles>> {
    let manifest = fs::read_to_string(path)?;
    let (digest, mut plan) = activation::parse(&manifest)?;
    // A direct boot starts with devtmpfs alone. Mount proc first so we
    // can remount /dev in place and keep the console and device nodes.
    let mut info = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    if info.is_empty() {
        plan.mounts.sort_by_key(|fs| fs.mount_point != "/proc");
    }
    for fs in &plan.mounts {
        let path = &fs.mount_point;
        let mut options = options(&fs.options)?;
        if info
            .lines()
            .any(|line| line.split_whitespace().nth(4) == Some(path))
        {
            options.flags |= libc::MS_REMOUNT;
        } else {
            fs::create_dir_all(path)?;
        }
        sys::mount(&fs.device, path, &fs.fs_type, options.flags, &options.data)
            .map_err(|e| io::Error::new(e.kind(), format!("mount {path}: {e}")))?;
        if path == "/proc" && info.is_empty() {
            info = fs::read_to_string("/proc/self/mountinfo")?;
        }
    }
    // Shell process substitution and scripts use these devtmpfs links.
    for (target, link) in [
        ("/proc/self/fd", "/dev/fd"),
        ("fd/0", "/dev/stdin"),
        ("fd/1", "/dev/stdout"),
        ("fd/2", "/dev/stderr"),
    ] {
        if let Err(error) = symlink(target, link) {
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }
    for (path, value) in &plan.parameters {
        if Path::new(path).try_exists()? {
            fs::write(path, value)?;
        }
    }
    let capabilities = |path: &Path, caps: &[u8]| {
        sys::set_xattr(path.to_str().unwrap(), "security.capability", caps)
    };
    plan.apply(Path::new("/"), system, digest, &capabilities, problems)?;
    let store = options(&plan.store)?;
    sys::mount(STORE, STORE, "", libc::MS_BIND, "")?;
    sys::mount(
        STORE,
        STORE,
        "",
        libc::MS_REMOUNT | libc::MS_BIND | store.flags,
        &store.data,
    )?;
    Ok(plan.tmpfiles)
}

fn options(list: &[String]) -> io::Result<mount::Options> {
    mount::options(&list.join(","))
        .filter(|o| o.propagation == 0)
        .ok_or_else(|| io::Error::other(format!("unsupported activation mount options {list:?}")))
}
