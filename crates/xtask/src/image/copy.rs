use std::path::{Path, PathBuf};
use std::process::Command;

use super::config::mtools_image_arg;
use crate::platform::Target;
use crate::utils::{path_as_str, required_env, run_command};

pub(crate) fn copy_into_image(
    image_path: &Path,
    source: &Path,
    destination: &str,
) -> Result<(), String> {
    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mcopy").args(["-i", &mtools_image, "-o", path_as_str(source)?, destination]),
        &format!("copy {} to {}", source.display(), destination),
    )
}

pub(crate) fn systemd_boot_path(target: Target) -> Result<PathBuf, String> {
    required_env(target.systemd_boot_env())
}
