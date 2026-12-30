//! Copies of disk images, whose files are mostly holes.

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::Path;

const CHUNK: usize = 1 << 20;

/// Copies the file `from` to `to`. A host filesystem that lets two files
/// share their blocks copies nothing, and another only what is neither a hole
/// nor zeros.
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

/// Has the file `to` hold what `from` does, with its mode, and writes nothing
/// for it where the host's filesystem allows that. Both names may be of one file
/// then, so nobody may write into either. Whoever has another file for one of the
/// names puts it in place of the old, as compilers and this function do.
pub(crate) fn share_file(from: &Path, to: &Path) -> Result<(), String> {
    share(from, to).or_else(|_| copy_program(from, to))
}

/// ext4 has no clones. Elsewhere a clone is as cheap.
#[cfg(target_os = "linux")]
fn share(from: &Path, to: &Path) -> io::Result<()> {
    match std::fs::remove_file(to) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => std::fs::hard_link(from, to),
    }
}

#[cfg(not(target_os = "linux"))]
fn share(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    // Whoever has the old file open keeps it, and macOS clones only to where
    // there is none.
    match std::fs::remove_file(to) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    if clone(from, to).is_ok() {
        return Ok(());
    }
    let from = File::open(from)?;
    let len = from.metadata()?.len();
    copy_data(&from, 0..len, &File::create(to)?)
}

/// Fails where the two files would be on different filesystems too.
#[cfg(target_os = "macos")]
fn clone(from: &Path, to: &Path) -> io::Result<()> {
    let path = |path: &Path| CString::new(path.as_os_str().as_bytes());
    let (from, to) = (path(from)?, path(to)?);
    // SAFETY: both are strings that end with a zero.
    match unsafe { libc::clonefile(from.as_ptr(), to.as_ptr(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(target_os = "linux")]
fn clone(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (File::open(from)?, File::create(to)?);
    // SAFETY: no pointers.
    match unsafe { libc::ioctl(to.as_raw_fd(), libc::FICLONE, from.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Makes `to`, an empty file, hold the bytes of `from` in `range`, with
/// holes where `from` has them or long runs of zeros.
pub(crate) fn copy_data(from: &File, range: Range<u64>, to: &File) -> io::Result<()> {
    to.set_len(range.end - range.start)?;
    let (mut chunk, zeros) = (vec![0; CHUNK], vec![0; CHUNK]);
    let mut at = range.start;
    while let Some(data) = next_data(from, at)?.filter(|data| data.start < range.end) {
        at = data.start.max(range.start);
        let end = data.end.min(range.end);
        while at < end {
            let len = CHUNK.min((end - at) as usize);
            from.read_exact_at(&mut chunk[..len], at)?;
            if chunk[..len] != zeros[..len] {
                to.write_all_at(&chunk[..len], at - range.start)?;
            }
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

    /// Where the host's disk has the first byte of the file at `path`.
    #[cfg(target_os = "macos")]
    fn place(path: &Path) -> i64 {
        let file = File::open(path).unwrap();
        file.sync_all().unwrap();
        // SAFETY: a structure of numbers.
        let mut place: libc::log2phys = unsafe { std::mem::zeroed() };
        place.l2p_contigbytes = 1;
        // SAFETY: the structure is the one that this command takes.
        let found = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_LOG2PHYS_EXT, &raw mut place) };
        assert_eq!(found, 0, "{}", io::Error::last_os_error());
        place.l2p_devoffset
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_copy_shares_its_blocks_also_where_a_file_was() {
        let (dir, _) = sparse("clone");
        let (from, to) = (dir.join("from"), dir.join("to"));
        std::fs::write(&to, vec![3; 2 * CHUNK]).unwrap();
        assert_ne!(place(&from), place(&to));
        copy_file(&from, &to).unwrap();
        assert_eq!(place(&from), place(&to));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_shared_file_stays_when_another_takes_the_place_of_the_first() {
        let dir = std::env::temp_dir().join(format!("xtask-share-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (from, to, next) = (dir.join("from"), dir.join("to"), dir.join("next"));
        std::fs::write(&from, "first").unwrap();
        std::fs::write(&to, "older").unwrap();
        share_file(&from, &to).unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(from.metadata().unwrap().ino(), to.metadata().unwrap().ino());
        std::fs::write(&next, "second").unwrap();
        std::fs::rename(&next, &from).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"first");
        share_file(&from, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"second");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn zeros_become_holes() {
        let (dir, _) = sparse("zeros");
        let (from, to) = (dir.join("zeros"), dir.join("to"));
        // APFS has no holes in files of up to 16 MiB.
        let mut data = vec![0; 20 * CHUNK + 5];
        data[9] = 1;
        std::fs::write(&from, &data).unwrap();
        let file = File::create(&to).unwrap();
        copy_data(&File::open(&from).unwrap(), 0..data.len() as u64, &file).unwrap();
        file.sync_all().unwrap();
        assert!(std::fs::read(&to).unwrap() == data);
        assert!(file.metadata().unwrap().blocks() * 512 <= 2 * CHUNK as u64);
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
