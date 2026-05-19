use std::path::Path;

use crate::utils::image_path_as_str;

pub(crate) const ESP_OFFSET_BYTES: u64 = 1024 * 1024;
pub(crate) const IMAGE_SIZE_BYTES: u64 = 72 * 1024 * 1024;

pub(crate) fn mtools_image_arg(image_path: &Path) -> Result<String, String> {
    Ok(format!(
        "{}@@{}",
        image_path_as_str(image_path)?,
        ESP_OFFSET_BYTES
    ))
}
