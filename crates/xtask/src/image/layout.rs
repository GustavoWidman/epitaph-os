use std::fs;
use std::path::Path;
use std::process::Command;

use super::config::mtools_image_arg;
use crate::platform::Target;
use crate::utils::{run_command, workspace_root};

pub(crate) fn create_esp_layout(image_path: &Path) -> Result<(), String> {
    let mtools_image = mtools_image_arg(image_path)?;
    for directory in [
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/epitaph",
        "::/loader",
        "::/loader/entries",
    ] {
        run_command(
            Command::new("mmd").args(["-i", &mtools_image, directory]),
            &format!("create {directory} in {}", image_path.display()),
        )?;
    }

    Ok(())
}

pub(crate) fn write_loader_configs(
    target: Target,
    loader_conf_path: &Path,
    entry_conf_path: &Path,
) -> Result<(), String> {
    let loader_conf = fs::read_to_string(workspace_root().join("loader").join("loader.conf"))
        .map_err(|err| format!("failed to read loader/loader.conf: {err}"))?;
    let entry_template = fs::read_to_string(
        workspace_root()
            .join("loader")
            .join("entries")
            .join("epitaph.conf"),
    )
    .map_err(|err| format!("failed to read loader/entries/epitaph.conf: {err}"))?;
    let entry_conf = entry_template.replace("$arch", target.as_str());

    fs::write(loader_conf_path, loader_conf)
        .map_err(|err| format!("failed to write {}: {err}", loader_conf_path.display()))?;
    fs::write(entry_conf_path, entry_conf)
        .map_err(|err| format!("failed to write {}: {err}", entry_conf_path.display()))?;
    Ok(())
}
