use std::path::Path;

use crate::utils::image_path_as_str;

pub(crate) const ESP_OFFSET_BYTES: u64 = 1024 * 1024;
const MIB: u64 = 1024 * 1024;
/// The smallest ESP, which the default images fit in.
const MIN_ESP_BYTES: u64 = 64 * MIB;
/// Room in the ESP beyond its files, for the FAT and the directories.
const ESP_SLACK_BYTES: u64 = 16 * MIB;
/// Space after the ESP, which holds the backup GPT.
const TAIL_BYTES: u64 = 7 * MIB;

/// Where the ESP ends and the image ends, for files of `content_bytes` in
/// all, in whole MiB.
pub(crate) fn layout(content_bytes: u64) -> (u64, u64) {
    let esp = (content_bytes + ESP_SLACK_BYTES)
        .next_multiple_of(MIB)
        .max(MIN_ESP_BYTES);
    let esp_end = ESP_OFFSET_BYTES + esp;
    (esp_end, esp_end + TAIL_BYTES)
}

pub(crate) fn mtools_image_arg(image_path: &Path) -> Result<String, String> {
    Ok(format!(
        "{}@@{}",
        image_path_as_str(image_path)?,
        ESP_OFFSET_BYTES
    ))
}
