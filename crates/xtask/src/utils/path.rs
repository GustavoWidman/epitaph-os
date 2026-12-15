use std::path::{Path, PathBuf};

use crate::platform::Target;

pub(crate) fn workspace_root() -> PathBuf {
    let this_crate = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = this_crate.ancestors().nth(2);
    root.expect("xtask is two directories deep").to_path_buf()
}

pub(crate) fn build_dir(target: Target) -> PathBuf {
    workspace_root().join("build").join(target.as_str())
}

pub(crate) fn path_as_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

pub(crate) fn image_path_as_str(path: &Path) -> Result<&str, String> {
    path_as_str(path)
}
