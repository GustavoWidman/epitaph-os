//! On a compiled disk /init names this executable directly. The profile
//! selects both the manifest and the generation the /run links point at.

use crate::sys;
use std::fs;
use std::io;
use std::path::Path;
use unit::mount;

const STORE: &str = "/nix/store";

/// Applies the manifest named on the command line, if one is. What went
/// wrong is told, not fatal: the manager still mounts what it needs and
/// starts the services, and the next boot tries again without a stamp.
pub fn activate() -> Vec<String> {
    let mut problems = Vec::new();
    if let Err(error) = apply(&mut problems) {
        problems.push(format!("cannot activate the system: {error}"));
    }
    problems
}

fn apply(problems: &mut Vec<String>) -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some("--epitaph-activation".as_ref()) {
        return Ok(());
    }
    let path = args
        .next()
        .ok_or_else(|| io::Error::other("missing activation manifest"))?;
    let profile = Path::new(&path)
        .parent()
        .ok_or_else(|| io::Error::other("missing system profile"))?;
    let system = fs::canonicalize(profile)?;
    let manifest = fs::read_to_string(path)?;
    let (digest, plan) = activation::parse(&manifest)?;
    // The disk initramfs mounts the root read-write and moves the early
    // filesystems here. Remount those in place so their contents survive.
    let info = fs::read_to_string("/proc/self/mountinfo")?;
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
    }
    for (path, value) in &plan.parameters {
        if Path::new(path).try_exists()? {
            fs::write(path, value)?;
        }
    }
    let capabilities = |path: &Path, caps: &[u8]| {
        sys::set_xattr(path.to_str().unwrap(), "security.capability", caps)
    };
    plan.apply(Path::new("/"), &system, digest, &capabilities, problems)?;
    let store = options(&plan.store)?;
    sys::mount(STORE, STORE, "", libc::MS_BIND, "")?;
    sys::mount(
        STORE,
        STORE,
        "",
        libc::MS_REMOUNT | libc::MS_BIND | store.flags,
        &store.data,
    )
}

fn options(list: &[String]) -> io::Result<mount::Options> {
    mount::options(&list.join(","))
        .filter(|o| o.propagation == 0)
        .ok_or_else(|| io::Error::other(format!("unsupported activation mount options {list:?}")))
}
