//! Copies of disk images, whose files are mostly holes.

use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

const CHUNK: usize = 1 << 20;

/// Copies the file `from` to `to`. A host filesystem that lets two files
/// share their blocks copies nothing, and another only what is no hole.
pub(crate) fn copy_file(from: &Path, to: &Path) -> Result<(), String> {
    copy(from, to).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            from.display(),
            to.display()
        )
    })
}

/// As [`copy_file`], with the mode of the file, which lets it run.
pub(crate) fn copy_program(from: &Path, to: &Path) -> Result<(), String> {
    copy_file(from, to)?;
    std::fs::metadata(from)
        .and_then(|from| std::fs::set_permissions(to, from.permissions()))
        .map_err(|err| format!("failed to set the mode of {}: {err}", to.display()))
}

/// `std::fs::copy` clones a file here.
#[cfg(target_os = "macos")]
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::copy(from, to).map(drop)
}

#[cfg(target_os = "linux")]
fn copy(from: &Path, to: &Path) -> io::Result<()> {
    let from = File::open(from)?;
    let to = File::create(to)?;
    // SAFETY: no pointers.
    if unsafe { libc::ioctl(to.as_raw_fd(), libc::FICLONE, from.as_raw_fd()) } == 0 {
        return Ok(());
    }
    let len = from.metadata()?.len();
    copy_data(&from, 0..len, &to)
}

/// Makes `to`, an empty file, hold the bytes of `from` in `range`, with
/// holes where `from` has them.
pub(crate) fn copy_data(from: &File, range: Range<u64>, to: &File) -> io::Result<()> {
    to.set_len(range.end - range.start)?;
    let mut chunk = vec![0; CHUNK];
    let mut at = range.start;
    while let Some(data) = next_data(from, at)?.filter(|data| data.start < range.end) {
        at = data.start.max(range.start);
        let end = data.end.min(range.end);
        while at < end {
            let len = CHUNK.min((end - at) as usize);
            from.read_exact_at(&mut chunk[..len], at)?;
            to.write_all_at(&chunk[..len], at - range.start)?;
            at += len as u64;
        }
    }
    Ok(())
}

/// The first run of data in `file` at or after `at`; none past the last.
fn next_data(file: &File, at: u64) -> io::Result<Option<Range<u64>>> {
    let seek = |at: u64, whence| {
        // SAFETY: no pointers.
        match unsafe { libc::lseek(file.as_raw_fd(), at as libc::off_t, whence) } {
            -1 => Err(io::Error::last_os_error()),
            at => Ok(at as u64),
        }
    };
    match seek(at, libc::SEEK_DATA) {
        Ok(start) => Ok(Some(start..seek(start, libc::SEEK_HOLE)?)),
        Err(err) if err.raw_os_error() == Some(libc::ENXIO) => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    const HOLE: u64 = 64 << 20;

    /// A file of data, a hole, data and a hole, in a directory of its own.
    fn sparse(name: &str) -> (std::path::PathBuf, File) {
        let dir = std::env::temp_dir().join(format!("xtask-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("from");
        let file = File::create_new(&path).unwrap();
        file.set_len(2 * HOLE + 5).unwrap();
        file.write_all_at(&vec![1; 3 * CHUNK + 7], 0).unwrap();
        file.write_all_at(&[2; 4096], HOLE).unwrap();
        (dir, File::open(path).unwrap())
    }

    #[test]
    fn a_copy_has_the_data_and_the_holes() {
        let (dir, from) = sparse("copy");
        let path = dir.join("to");
        copy_file(&dir.join("from"), &path).unwrap();
        assert!(std::fs::read(&path).unwrap() == std::fs::read(dir.join("from")).unwrap());
        let held = |file: &std::fs::Metadata| file.blocks() * 512;
        let (copied, original) = (path.metadata().unwrap(), from.metadata().unwrap());
        assert!(held(&copied) <= held(&original) + (1 << 20));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn part_of_a_file_copies_from_any_offset() {
        let (dir, from) = sparse("part");
        let all = std::fs::read(dir.join("from")).unwrap();
        for range in [
            5..CHUNK as u64 + 9,
            HOLE - 3..HOLE + 5,
            HOLE + 100..2 * HOLE,
            4 * CHUNK as u64..HOLE / 2,
            2 * HOLE..2 * HOLE + 5,
        ] {
            let path = dir.join("to");
            copy_data(&from, range.clone(), &File::create(&path).unwrap()).unwrap();
            let part = &all[range.start as usize..range.end as usize];
            assert!(std::fs::read(&path).unwrap() == part, "{range:?}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
