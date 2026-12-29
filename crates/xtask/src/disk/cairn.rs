//! The disk of the Cairn boots: the files of the disk boot in a Cairn
//! volume. The host makes, fills and reads it with the crates that the
//! kernel and `mkfs.cairn` use, and judges it with `cairn-check`, which
//! shares no code with them.

use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use cairn::{Format, Kind, New, Volume, ROOT};
use cairn_tools::{explain, fill, Image};

use super::{
    write_table, Size, GPT_BYTES, KNOWN_GID, KNOWN_MTIME, KNOWN_UID, MIB, ROOT_LABEL, ROOT_UUID,
};
use crate::platform::Target;
use crate::tree::{write_archive, Tree};
use crate::utils::build_dir;

/// The log of a volume, beside what `Size` counts.
const LOG_BYTES: u64 = 256 * MIB;

pub(crate) fn image_path(target: Target) -> PathBuf {
    build_dir(target).join("cairn.img")
}

/// The volume on the disk at `image`. As with
/// [`unsynced`](crate::utils::unsynced), no change waits for the host's disk.
fn open(image: &Path, writes: bool) -> Result<Image, String> {
    let failed = |err| format!("failed to open {}: {err}", image.display());
    let len = fs::metadata(image).map_err(failed)?.len() - 2 * GPT_BYTES;
    let image = Image::open(image, GPT_BYTES, Some(len), writes).map_err(failed)?;
    Ok(image.unsynced())
}

fn mount(image: &Path) -> Result<Volume<Image>, String> {
    mounted(image, open(image, false)?)
}

/// Mounts the copy of an image that a boot gets, to change it.
fn mount_copy(image: &Path) -> Result<Volume<Image>, String> {
    mounted(image, open(image, true)?)
}

fn mounted(path: &Path, image: Image) -> Result<Volume<Image>, String> {
    Volume::mount(image).map_err(|err| format!("{}: {}", path.display(), explain(err)))
}

/// Makes the disk at `image`, a GPT whose one partition holds a volume with
/// `tree` in it and what the archive of the tree does not have of the
/// fixtures.
pub(super) fn write_disk(image: &Path, tree: &Tree, size: &Size) -> Result<(), String> {
    let failed = |err| format!("failed to create {}: {err}", image.display());
    let _ = fs::remove_file(image);
    let bytes = size.disk_bytes() + LOG_BYTES;
    File::create(image)
        .and_then(|file| file.set_len(bytes))
        .map_err(failed)?;
    write_table(image, 512)?;
    let uuid = u128::from_str_radix(&ROOT_UUID.replace('-', ""), 16).expect("a UUID");
    let archive = write_archive(tree, Vec::new()).map_err(failed)?;
    let format = Format {
        uuid: uuid.to_be_bytes(),
        label: ROOT_LABEL.as_bytes(),
        // An image is the same each time.
        secret: [0; 16],
        now: 0,
    };
    let mut volume = Volume::format(open(image, true)?, &format)
        .map_err(|err| format!("{}: {}", image.display(), explain(err)))?;
    fill(&mut volume, &archive)?;
    let finish = |volume: &mut Volume<Image>| {
        let known = find(volume, "/fixtures/stat/known")?;
        volume.update(known, |inode| {
            (inode.uid, inode.gid) = (KNOWN_UID, KNOWN_GID);
            inode.mtime = KNOWN_MTIME.as_nanos() as i64;
        })?;
        let long = "0123456789".repeat(30);
        for (path, name, value) in [
            ("/fixtures/xattr/file", "user.color", "blue"),
            ("/fixtures/xattr/file", "user.empty", ""),
            ("/fixtures/xattr/file", "user.long", long.as_str()),
            ("/fixtures/xattr/dir", "user.kind", "directory"),
        ] {
            let id = find(volume, path)?;
            volume.set_attribute(id, name.as_bytes(), Some(value.as_bytes()))?;
        }
        volume.checkpoint()
    };
    finish(&mut volume).map_err(|err| format!("{}: {}", image.display(), explain(err)))?;
    drop(volume);
    fsck(image)
}

/// Makes an empty volume of all of the disk at `image`, with room for `bytes`
/// beside its log.
pub(super) fn make_empty(image: &Path, bytes: u64) -> Result<(), String> {
    let failed = |err| format!("failed to create {}: {err}", image.display());
    let _ = fs::remove_file(image);
    File::create(image)
        .and_then(|file| file.set_len(bytes + LOG_BYTES))
        .map_err(failed)?;
    let format = Format {
        uuid: [1; 16],
        label: b"empty",
        secret: [0; 16],
        now: 0,
    };
    let whole = Image::open(image, 0, None, true).map_err(failed)?;
    Volume::format(whole.unsynced(), &format)
        .and_then(|mut volume| volume.checkpoint())
        .map_err(|err| format!("{}: {}", image.display(), explain(err)))
}

fn find(volume: &mut Volume<Image>, path: &str) -> cairn::Result<u64> {
    path.split('/')
        .filter(|name| !name.is_empty())
        .try_fold(ROOT, |id, name| {
            volume.look(|volume| volume.lookup(id, name.as_bytes()))
        })
}

/// Puts `files`, `(name, contents)`, in `/etc`, in place of any there.
pub(super) fn set_etc(image: &Path, files: &[(&str, &[u8])]) -> Result<(), String> {
    let mut volume = mount_copy(image)?;
    let mut set = || {
        let etc = find(&mut volume, "/etc")?;
        for (name, contents) in files {
            match volume.remove(etc, name.as_bytes()) {
                Ok(()) | Err(cairn::Error::Missing) => {}
                Err(err) => return Err(err),
            }
            let id = volume.create(etc, name.as_bytes(), &New::of(Kind::File, 0o644), &[])?;
            volume.append(id, contents)?;
        }
        volume.checkpoint()
    };
    set().map_err(|err| format!("{}: {}", image.display(), explain(err)))
}

/// Checks the volume that a machine left, which an unmount has to have
/// written out whole.
pub(super) fn fsck(image: &Path) -> Result<(), String> {
    let report = cairn_check::check(&mut open(image, false)?);
    let interrupted = report
        .interrupted
        .into_iter()
        .map(|part| format!("a write was cut off: {part}"));
    let errors: Vec<String> = report.errors.into_iter().chain(interrupted).collect();
    if !errors.is_empty() {
        return Err(damage(image, &errors));
    }
    match mount(image)?.is_saved() {
        true => Ok(()),
        false => Err(format!("{}: the log was not emptied", image.display())),
    }
}

fn damage(image: &Path, errors: &[String]) -> String {
    let shown = &errors[..errors.len().min(12)];
    format!("cairn-check of {}: {}", image.display(), shown.join("; "))
}

/// Checks the volume that a killed machine left, whose log may end in a
/// record that is not whole, then recovers a copy in `scratch` as a mount
/// does and checks that too.
pub(super) fn recover_copy(image: &Path, scratch: &Path) -> Result<(), String> {
    let report = cairn_check::check(&mut open(image, false)?);
    if !report.errors.is_empty() {
        return Err(damage(image, &report.errors));
    }
    let copy = scratch.join("recovered.img");
    crate::utils::copy_file(image, &copy)?;
    let recovered = mount_copy(&copy)
        .and_then(|mut volume| {
            volume
                .release_orphans()
                .and_then(|_| volume.checkpoint())
                .map_err(|err| format!("recovery failed: {}", explain(err)))
        })
        .and_then(|()| fsck(&copy));
    let _ = fs::remove_file(&copy);
    recovered
}

/// Copies the files, directories and links under `dir` to where they are
/// under `scratch`.
pub(super) fn extract(image: &Path, dir: &str, scratch: &Path) -> Result<(), String> {
    let mut volume = mount(image)?;
    let failed = |path: &str, err: String| format!("{path} of {}: {err}", image.display());
    let mut waiting = vec![dir.to_string()];
    while let Some(path) = waiting.pop() {
        let of_volume = |err| failed(&path, explain(err));
        let of_host = |err: std::io::Error| failed(&path, err.to_string());
        let id = find(&mut volume, &path).map_err(of_volume)?;
        let inode = volume.look(|volume| volume.inode(id)).map_err(of_volume)?;
        let to = scratch.join(path.trim_start_matches('/'));
        let mut data = Vec::new();
        if matches!(inode.kind, Kind::File | Kind::Symlink) {
            data.resize(inode.size, 0);
            volume.read(id, 0, &mut data).map_err(of_volume)?;
        }
        match inode.kind {
            Kind::Directory => {
                fs::create_dir_all(&to).map_err(of_host)?;
                let names = volume.look(|volume| {
                    let entries = volume.list(id, 0)?;
                    entries.map(|entry| Ok(entry?.name.to_vec())).collect()
                });
                let names: Vec<Vec<u8>> = names.map_err(of_volume)?;
                for name in names {
                    waiting.push(format!("{path}/{}", String::from_utf8_lossy(&name)));
                }
            }
            Kind::File => fs::write(&to, &data).map_err(of_host)?,
            Kind::Symlink => {
                symlink(String::from_utf8_lossy(&data).as_ref(), &to).map_err(of_host)?;
            }
            _ => {}
        }
    }
    Ok(())
}
