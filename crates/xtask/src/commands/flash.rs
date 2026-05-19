use std::fs;
use std::path::PathBuf;

use crate::platform::Target;

pub(crate) fn flash(target: Target, destination: &str, force: bool) -> Result<(), String> {
    let image_path = target.image_path();
    if !image_path.exists() {
        return Err(format!(
            "missing boot image: {}; run image {} first",
            image_path.display(),
            target.as_str()
        ));
    }

    if destination.starts_with("/dev/") && !force {
        return Err(format!(
            "refusing to write {} without --force; flash to a regular file or rerun with explicit approval",
            destination
        ));
    }

    let destination_path = PathBuf::from(destination);
    if destination_path.is_dir() {
        return Err(format!(
            "destination is a directory: {}",
            destination_path.display()
        ));
    }

    if let Some(parent) = destination_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
        }
    }

    if destination.starts_with("/dev/") {
        eprintln!(
            "warning: writing {} to {}",
            image_path.display(),
            destination
        );
    }

    fs::copy(&image_path, &destination_path).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            image_path.display(),
            destination_path.display()
        )
    })?;

    println!(
        "copied {} to {}",
        image_path.display(),
        destination_path.display()
    );
    Ok(())
}
