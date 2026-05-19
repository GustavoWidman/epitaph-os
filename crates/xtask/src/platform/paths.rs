use std::path::PathBuf;

use super::Target;
use crate::utils::build_dir;

impl Target {
    pub(crate) fn image_path(self) -> PathBuf {
        build_dir(self).join("epitaph.img")
    }

    pub(crate) fn loader_output_path(self) -> PathBuf {
        PathBuf::from("target")
            .join(self.loader_target())
            .join("release")
            .join("loader.efi")
    }
}
