use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Has the file at `path` hold `data`. Most runs make the same files as the last
/// one, and those are not written again.
pub(crate) fn hold(path: &Path, data: &[u8]) -> Result<(), String> {
    if fs::read(path).is_ok_and(|held| held == data) {
        return Ok(());
    }
    fs::write(path, data).map_err(|err| format!("failed to write {}: {err}", path.display()))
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

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    #[test]
    fn a_file_is_written_only_if_it_holds_something_else() {
        let path = std::env::temp_dir().join(format!("xtask-hold-{}", std::process::id()));
        let is_written = |data: &[u8]| {
            if let Ok(file) = fs::File::options().write(true).open(&path) {
                file.set_modified(UNIX_EPOCH).unwrap();
            }
            hold(&path, data).unwrap();
            assert_eq!(fs::read(&path).unwrap(), data);
            path.metadata().unwrap().modified().unwrap() != UNIX_EPOCH
        };
        assert!(is_written(b"some"));
        assert!(!is_written(b"some"));
        assert!(is_written(b"more than some"));
        assert!(is_written(b"some"));
        fs::remove_file(&path).unwrap();
    }
}
