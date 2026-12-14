//! Builds the initramfs: static busybox with its applet links, a skeleton of
//! empty directories and `/dev/console`, and the files under
//! `userspace/rootfs/` on top. The test initramfs adds the test runner as
//! `/init`, the userspace tests under `/tests` and the name of their suite in
//! `/etc/test-suite`; the nix image's adds a nix store under `/nix/store`,
//! with the programs' commands linked from `/nix/profile/bin`. The disk boot
//! keeps the test files on its disk instead, written out as a directory tree
//! for `mke2fs`, and boots an initramfs whose `/init` mounts that disk and
//! switches to it.
//!
//! Every entry has uid and gid 0, mtime 0 and an inode number given by its
//! position in path order, so the archive depends only on its inputs.

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cpio::{Device, Entry, FileType, Writer};

use crate::commands::scaled;
use crate::nix_store::Store;
use crate::platform::Target;
use crate::utils::{build_dir, required_env, workspace_root};

const SKELETON: [(&str, u32); 8] = [
    ("bin", 0o755),
    ("dev", 0o755),
    ("etc", 0o755),
    ("home", 0o755),
    ("proc", 0o555),
    ("root", 0o700),
    ("sys", 0o555),
    ("tmp", 0o1777),
];

/// The busybox package directories that hold applet links, as nixpkgs lays
/// them out.
const APPLET_DIRS: [&str; 2] = ["bin", "sbin"];

/// Linux opens it for the first process before any devtmpfs is mounted.
const CONSOLE: Device = Device { major: 5, minor: 1 };

enum Node {
    Directory { permissions: u32 },
    File { permissions: u32, data: Vec<u8> },
    Symlink { target: String },
    CharDevice { permissions: u32, device: Device },
}

/// Archive path, relative to the root, to node. Path order puts every
/// directory before its contents.
type Tree = BTreeMap<String, Node>;

pub(crate) fn build_initramfs(target: Target) -> Result<PathBuf, String> {
    let archive = archive(
        &required_env(target.busybox_env())?,
        &overlay_dir(),
        Tree::new(),
    )?;
    write(target, target.initramfs_path(), archive)
}

/// How long the runner gives one userspace test before it kills it, before
/// `EPITAPH_TIMEOUT_SCALE`.
const TEST_DEADLINE: Duration = Duration::from_secs(10);

/// The initramfs of the test suite `suite`: its `/init` is `runner`, each
/// `(name, file)` of `tests` is at `/tests/<name>`, and `store`, if any, is
/// under `/nix/store`. `/etc/test-deadline-ms` holds the scaled time each
/// test may take, and `/etc/test-shared-host` exists when
/// `EPITAPH_SHARED_HOST` is set.
pub(crate) fn build_test_initramfs(
    target: Target,
    suite: &str,
    runner: &Path,
    tests: &[(String, PathBuf)],
    store: Option<&Store>,
) -> Result<PathBuf, String> {
    let extra = test_files(suite, runner, tests, store)?;
    let archive = archive(&required_env(target.busybox_env())?, &overlay_dir(), extra)?;
    write(target, test_initramfs_path(target, suite), archive)
}

/// Writes the files of the test initramfs of `suite` as a directory tree
/// under `dir`, which must not exist. `/dev` is left empty: an unprivileged
/// host cannot make device nodes, and the guest mounts devtmpfs there.
pub(crate) fn write_test_root(
    target: Target,
    suite: &str,
    runner: &Path,
    tests: &[(String, PathBuf)],
    store: Option<&Store>,
    dir: &Path,
) -> Result<(), String> {
    let extra = test_files(suite, runner, tests, store)?;
    let tree = tree(&required_env(target.busybox_env())?, &overlay_dir(), extra)?;
    write_dir(&tree, dir)
}

/// The initramfs of the disk boot: busybox and the `/init` of
/// `userspace/disk-initramfs`, which mounts the disk at `/newroot` and
/// switches to it, with `modules` as `(file name, contents)` under
/// `/lib/modules`, where `/init` loads them in name order. It is written as
/// `initramfs-<name>.cpio`.
pub(crate) fn build_disk_initramfs(
    target: Target,
    name: &str,
    modules: &[(String, Vec<u8>)],
) -> Result<PathBuf, String> {
    let mut extra = Tree::new();
    for dir in ["newroot", "lib", "lib/modules"] {
        extra.insert(dir.to_string(), Node::Directory { permissions: 0o755 });
    }
    for (file, data) in modules {
        extra.insert(
            format!("lib/modules/{file}"),
            Node::File {
                permissions: 0o644,
                data: data.clone(),
            },
        );
    }
    let overlay = workspace_root().join("userspace").join("disk-initramfs");
    let archive = archive(&required_env(target.busybox_env())?, &overlay, extra)?;
    write(target, test_initramfs_path(target, name), archive)
}

/// What the test initramfs of `suite` adds to the default one.
fn test_files(
    suite: &str,
    runner: &Path,
    tests: &[(String, PathBuf)],
    store: Option<&Store>,
) -> Result<Tree, String> {
    let mut extra = Tree::new();
    extra.insert(
        "init".to_string(),
        Node::File {
            permissions: 0o755,
            data: read(runner)?,
        },
    );
    extra.insert(
        "etc/test-suite".to_string(),
        Node::File {
            permissions: 0o644,
            data: format!("{suite}\n").into_bytes(),
        },
    );
    extra.insert(
        "etc/test-deadline-ms".to_string(),
        Node::File {
            permissions: 0o644,
            data: format!("{}\n", scaled(TEST_DEADLINE).as_millis()).into_bytes(),
        },
    );
    if shared_host() {
        extra.insert(
            "etc/test-shared-host".to_string(),
            Node::File {
                permissions: 0o644,
                data: Vec::new(),
            },
        );
    }
    extra.insert("tests".to_string(), Node::Directory { permissions: 0o755 });
    for (name, file) in tests {
        extra.insert(
            format!("tests/{name}"),
            Node::File {
                permissions: 0o755,
                data: read(file)?,
            },
        );
    }
    if let Some(store) = store {
        add_store(&mut extra, store)?;
    }
    Ok(extra)
}

/// Whether `EPITAPH_SHARED_HOST` says other work shares this host's cores,
/// so that tests comparing wall-clock times cannot judge the kernel.
fn shared_host() -> bool {
    std::env::var("EPITAPH_SHARED_HOST").is_ok_and(|value| !value.is_empty() && value != "0")
}

pub(crate) fn test_initramfs_path(target: Target, suite: &str) -> PathBuf {
    build_dir(target).join(format!("initramfs-{suite}.cpio"))
}

fn write(target: Target, path: PathBuf, archive: Vec<u8>) -> Result<PathBuf, String> {
    fs::create_dir_all(build_dir(target))
        .map_err(|err| format!("failed to create {}: {err}", build_dir(target).display()))?;
    fs::write(&path, archive)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(path)
}

fn overlay_dir() -> PathBuf {
    workspace_root().join("userspace").join("rootfs")
}

fn archive(busybox_root: &Path, overlay: &Path, extra: Tree) -> Result<Vec<u8>, String> {
    let tree = tree(busybox_root, overlay, extra)?;
    write_archive(&tree).map_err(|err| format!("failed to encode initramfs: {err}"))
}

fn tree(busybox_root: &Path, overlay: &Path, extra: Tree) -> Result<Tree, String> {
    let mut tree = Tree::new();
    for (path, permissions) in SKELETON {
        tree.insert(path.to_string(), Node::Directory { permissions });
    }
    tree.insert(
        "dev/console".to_string(),
        Node::CharDevice {
            permissions: 0o600,
            device: CONSOLE,
        },
    );
    add_busybox(&mut tree, busybox_root)?;
    add_overlay(&mut tree, overlay, "")?;
    tree.extend(extra);
    check_parents(&tree)?;
    Ok(tree)
}

fn add_busybox(tree: &mut Tree, root: &Path) -> Result<(), String> {
    let binary = root.join("bin").join("busybox");
    let data = read(&binary)?;
    tree.insert(
        "bin/busybox".to_string(),
        Node::File {
            permissions: 0o755,
            data,
        },
    );
    let binary = canonical(&binary)?;

    for dir in APPLET_DIRS {
        let source = root.join(dir);
        let Ok(metadata) = fs::symlink_metadata(&source) else {
            continue;
        };
        if metadata.is_symlink() {
            tree.insert(
                dir.to_string(),
                Node::Symlink {
                    target: link_target(&source)?,
                },
            );
            continue;
        }
        tree.entry(dir.to_string())
            .or_insert(Node::Directory { permissions: 0o755 });
        let target = if dir == "bin" {
            "busybox"
        } else {
            "../bin/busybox"
        };
        for applet in read_dir(&source)? {
            let applet_path = source.join(&applet);
            if applet != "busybox"
                && is_symlink(&applet_path)?
                && canonical(&applet_path)? == binary
            {
                tree.insert(
                    format!("{dir}/{applet}"),
                    Node::Symlink {
                        target: target.to_string(),
                    },
                );
            }
        }
    }
    Ok(())
}

fn add_overlay(tree: &mut Tree, dir: &Path, prefix: &str) -> Result<(), String> {
    for name in read_dir(dir)? {
        let source = dir.join(&name);
        let path = format!("{prefix}{name}");
        let metadata = fs::symlink_metadata(&source)
            .map_err(|err| format!("failed to stat {}: {err}", source.display()))?;
        if metadata.is_symlink() {
            tree.insert(
                path,
                Node::Symlink {
                    target: link_target(&source)?,
                },
            );
        } else if metadata.is_dir() {
            tree.entry(path.clone())
                .or_insert(Node::Directory { permissions: 0o755 });
            add_overlay(tree, &source, &format!("{path}/"))?;
        } else {
            let permissions = if is_executable(&metadata) {
                0o755
            } else {
                0o644
            };
            tree.insert(
                path,
                Node::File {
                    permissions,
                    data: read(&source)?,
                },
            );
        }
    }
    Ok(())
}

/// Copies every path of the store's closure as it is, modes and links
/// included, and links each command of its programs from `/nix/profile/bin`.
fn add_store(tree: &mut Tree, store: &Store) -> Result<(), String> {
    for dir in ["nix", "nix/store", "nix/profile", "nix/profile/bin"] {
        tree.insert(dir.to_string(), Node::Directory { permissions: 0o755 });
    }
    for path in &store.closure {
        let name = path
            .strip_prefix("/")
            .ok()
            .and_then(Path::to_str)
            .filter(|name| name.starts_with("nix/store/"))
            .ok_or_else(|| format!("not a store path: {}", path.display()))?;
        add_verbatim(tree, path, name)?;
    }
    for program in &store.programs {
        let bin = program.join("bin");
        for command in read_dir(&bin)? {
            let target = bin.join(&command);
            let target = target
                .to_str()
                .ok_or_else(|| format!("path is not UTF-8: {}", target.display()))?;
            tree.entry(format!("nix/profile/bin/{command}"))
                .or_insert(Node::Symlink {
                    target: target.to_string(),
                });
        }
    }
    Ok(())
}

/// Adds `source` at archive path `path`, with its own modes and links.
fn add_verbatim(tree: &mut Tree, source: &Path, path: &str) -> Result<(), String> {
    let metadata = fs::symlink_metadata(source)
        .map_err(|err| format!("failed to stat {}: {err}", source.display()))?;
    let permissions = permissions(&metadata);
    if metadata.is_symlink() {
        tree.insert(
            path.to_string(),
            Node::Symlink {
                target: link_target(source)?,
            },
        );
    } else if metadata.is_dir() {
        tree.insert(path.to_string(), Node::Directory { permissions });
        for name in read_dir(source)? {
            add_verbatim(tree, &source.join(&name), &format!("{path}/{name}"))?;
        }
    } else {
        tree.insert(
            path.to_string(),
            Node::File {
                permissions,
                data: read(source)?,
            },
        );
    }
    Ok(())
}

fn check_parents(tree: &Tree) -> Result<(), String> {
    for path in tree.keys() {
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !matches!(tree.get(parent), Some(Node::Directory { .. })) {
                return Err(format!(
                    "initramfs entry /{path} has no parent directory /{parent}"
                ));
            }
        }
    }
    Ok(())
}

/// Writes `tree` under `root`, leaving out device nodes. Directory modes are
/// set last, deepest first, so that a read-only directory is filled before it
/// closes.
fn write_dir(tree: &Tree, root: &Path) -> Result<(), String> {
    fs::create_dir(root).map_err(|err| format!("failed to create {}: {err}", root.display()))?;
    for (path, node) in tree {
        let path = root.join(path);
        let written = match node {
            Node::Directory { .. } => fs::create_dir(&path),
            Node::File { permissions, data } => {
                fs::write(&path, data).and_then(|()| set_mode(&path, *permissions))
            }
            Node::Symlink { target } => symlink(target, &path),
            Node::CharDevice { .. } => Ok(()),
        };
        written.map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    }
    for (path, node) in tree.iter().rev() {
        if let Node::Directory { permissions } = node {
            let path = root.join(path);
            set_mode(&path, *permissions)
                .map_err(|err| format!("failed to set the mode of {}: {err}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, permissions: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(permissions))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &str, path: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, path)
}

#[cfg(not(unix))]
fn symlink(_: &str, _: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("symbolic links need a Unix host"))
}

fn write_archive(tree: &Tree) -> std::io::Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::new());
    for (ino, (path, node)) in (1..).zip(tree) {
        let (file_type, permissions, nlink, data) = match node {
            Node::Directory { permissions } => (FileType::Directory, *permissions, 2, &[][..]),
            Node::File { permissions, data } => (FileType::Regular, *permissions, 1, &data[..]),
            Node::Symlink { target } => (FileType::Symlink, 0o777, 1, target.as_bytes()),
            Node::CharDevice { permissions, .. } => {
                (FileType::CharDevice, *permissions, 1, &[][..])
            }
        };
        let rdev = match node {
            Node::CharDevice { device, .. } => *device,
            _ => Device::default(),
        };
        writer.append(&Entry {
            name: path.as_bytes(),
            file_type,
            permissions,
            ino,
            uid: 0,
            gid: 0,
            nlink,
            mtime: 0,
            dev: Device::default(),
            rdev,
            data,
        })?;
    }
    writer.finish()
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))
}

fn read_dir(dir: &Path) -> Result<Vec<String>, String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to list {}: {err}", dir.display()))?;
    entries
        .map(|entry| {
            let entry = entry.map_err(|err| format!("failed to list {}: {err}", dir.display()))?;
            entry
                .file_name()
                .into_string()
                .map_err(|name| format!("file name is not UTF-8: {name:?}"))
        })
        .collect()
}

fn is_symlink(path: &Path) -> Result<bool, String> {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.is_symlink())
        .map_err(|err| format!("failed to stat {}: {err}", path.display()))
}

fn canonical(path: &Path) -> Result<PathBuf, String> {
    fs::canonicalize(path).map_err(|err| format!("failed to resolve {}: {err}", path.display()))
}

fn link_target(path: &Path) -> Result<String, String> {
    let target = fs::read_link(path)
        .map_err(|err| format!("failed to read link {}: {err}", path.display()))?;
    target
        .into_os_string()
        .into_string()
        .map_err(|target| format!("link target is not UTF-8: {target:?}"))
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn permissions(metadata: &fs::Metadata) -> u32 {
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn permissions(metadata: &fs::Metadata) -> u32 {
    if metadata.is_dir() {
        0o555
    } else {
        0o444
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpio::Reader;

    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;

    fn build(target: Target) -> Vec<u8> {
        let busybox = required_env(target.busybox_env()).unwrap();
        archive(&busybox, &overlay_dir(), Tree::new()).unwrap()
    }

    fn check_archive(target: Target, machine: u16) {
        let archive = build(target);
        let entries: Vec<Entry<'_>> = Reader::new(&archive).collect::<Result<_, _>>().unwrap();
        let find = |name: &str| {
            entries
                .iter()
                .find(|entry| entry.name == name.as_bytes())
                .unwrap_or_else(|| panic!("/{name} is missing"))
        };

        let init = find("init");
        assert_eq!(init.file_type, FileType::Regular);
        assert_eq!(init.permissions, 0o755);
        assert!(init.data.starts_with(b"#!/bin/sh\n"));

        let busybox = find("bin/busybox");
        assert_eq!(busybox.file_type, FileType::Regular);
        assert_eq!(&busybox.data[..4], b"\x7fELF");
        assert_eq!(
            u16::from_le_bytes([busybox.data[18], busybox.data[19]]),
            machine
        );

        assert_eq!(find("bin/sh").symlink_target(), Some(&b"busybox"[..]));
        assert_eq!(find("etc/hostname").data, b"epitaph\n");
        let hosts = String::from_utf8_lossy(find("etc/hosts").data);
        for address in ["127.0.0.1", "::1"] {
            assert!(
                hosts
                    .lines()
                    .any(|line| line.split_whitespace().take(2).eq([address, "localhost"])),
                "/etc/hosts does not name {address} localhost"
            );
        }
        let console = find("dev/console");
        assert_eq!(console.file_type, FileType::CharDevice);
        assert_eq!(console.rdev, CONSOLE);
        for (dir, permissions) in SKELETON {
            let entry = find(dir);
            assert_eq!(
                (entry.file_type, entry.permissions),
                (FileType::Directory, permissions)
            );
        }

        let names: Vec<_> = entries.iter().map(|entry| entry.name).collect();
        assert!(names.is_sorted(), "entries are not in path order");
        assert!(entries
            .iter()
            .all(|entry| entry.uid == 0 && entry.gid == 0 && entry.mtime == 0));
        assert_eq!(build(target), archive, "two builds differ");
    }

    #[test]
    fn x86_64_archive_holds_init_and_busybox() {
        check_archive(Target::X86_64, EM_X86_64);
    }

    #[test]
    fn aarch64_archive_holds_init_and_busybox() {
        check_archive(Target::Aarch64, EM_AARCH64);
    }
}
