use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::targets::Target;

pub(crate) fn run_command(command: &mut Command, action: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|err| format!("failed to start {action}: {err}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("{action} failed with {status}"))
    }
}

pub(crate) fn build_dir(target: Target) -> PathBuf {
    PathBuf::from("build").join(target.as_str())
}

pub(crate) fn path_as_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

pub(crate) fn image_path_as_str(path: &Path) -> Result<&str, String> {
    path_as_str(path)
}

pub(crate) fn required_env(name: &str) -> Result<PathBuf, String> {
    env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing ${name}; enter the Nix dev shell"))
}

#[cfg(unix)]
pub(crate) fn make_writable(path: &Path) -> Result<(), String> {
    let mut permissions = fs::metadata(path)
        .map_err(|err| format!("failed to read {} metadata: {err}", path.display()))?
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)
        .map_err(|err| format!("failed to update {} permissions: {err}", path.display()))
}

#[cfg(not(unix))]
pub(crate) fn make_writable(path: &Path) -> Result<(), String> {
    let mut permissions = fs::metadata(path)
        .map_err(|err| format!("failed to read {} metadata: {err}", path.display()))?
        .permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
        .map_err(|err| format!("failed to update {} permissions: {err}", path.display()))
}
