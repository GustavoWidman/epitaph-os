//! The disk of the `nixos` boots: the NixOS system that `nixos/` describes,
//! as the flake evaluates it, on an ext4 root laid out as NixOS expects it.
//! See docs/nixos.md.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::disk::{write_disk, Size, MIB};
use crate::initramfs::add_tests;
use crate::nix_store::closure;
use crate::platform::Target;
use crate::tree::{add_store_path, read, Node, Tree};
use crate::utils::{build_dir, path_as_str, workspace_root};

/// The service manager a system boots with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Manager {
    Epitaph,
    Systemd,
}

impl Manager {
    /// The suite the tests report, and the name of the disk image.
    pub(crate) fn suite(self) -> &'static str {
        match self {
            Self::Epitaph => "nixos",
            Self::Systemd => "nixos-systemd",
        }
    }

    /// The flake's package of the system for `target`.
    fn package(self, target: Target) -> String {
        let suffix = match self {
            Self::Epitaph => "",
            Self::Systemd => "-systemd",
        };
        format!("nixos-{}{suffix}", target.as_str())
    }
}

/// Free space beyond what the system takes, for what it writes.
const ROOM: u64 = 128 * MIB;

/// What a NixOS system expects of a disk that its activation does not make.
const DIRECTORIES: [(&str, u32); 15] = [
    ("dev", 0o755),
    ("etc", 0o755),
    ("nix", 0o755),
    ("nix/store", 0o1775),
    ("nix/var", 0o755),
    ("nix/var/nix", 0o755),
    ("nix/var/nix/profiles", 0o755),
    ("proc", 0o555),
    ("run", 0o755),
    ("sys", 0o555),
    ("tmp", 0o1777),
    ("usr", 0o755),
    ("usr/lib", 0o755),
    (PROGRAMS, 0o755),
    ("var", 0o755),
];

/// The profile NixOS boots.
const PROFILE: &str = "nix/var/nix/profiles/system";
/// Where the image keeps what is not of the NixOS system.
const PROGRAMS: &str = "usr/lib/epitaph";

pub(crate) fn disk_path(target: Target, manager: Manager) -> PathBuf {
    build_dir(target).join(format!("{}.img", manager.suite()))
}

/// The NixOS system of `target`, built if the store has it not. Its
/// packages come from the binary cache and the rest is put together here,
/// so no builder is asked for.
pub(crate) fn system(target: Target, manager: Manager) -> Result<PathBuf, String> {
    let package = manager.package(target);
    let output = Command::new("nix")
        .current_dir(workspace_root())
        .args(["build", "--no-link", "--print-out-paths", "--builders", ""])
        .arg(format!(".#{package}"))
        .stderr(Stdio::inherit())
        .output()
        .map_err(|err| format!("failed to start nix build: {err}"))?;
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || path.is_empty() {
        return Err(format!("nix build .#{package} failed: {}", output.status));
    }
    Ok(PathBuf::from(path))
}

/// Builds the disk of `target` that boots under `manager`: each `(name,
/// file)` of `programs` is at `/usr/lib/epitaph/<name>` and each of `tests`
/// likewise at `/tests/<name>`.
pub(crate) fn build_disk(
    target: Target,
    manager: Manager,
    deadline: Duration,
    programs: &[(String, PathBuf)],
    tests: &[(String, PathBuf)],
) -> Result<(), String> {
    let system = system(target, manager)?;
    let mut tree = Tree::new();
    for (name, permissions) in DIRECTORIES {
        tree.insert(name.to_string(), Node::directory(permissions));
    }
    tree.insert(PROFILE.to_string(), Node::symlink(path_as_str(&system)?));
    tree.insert("init".into(), Node::symlink(format!("/{PROFILE}/init")));
    add_tests(&mut tree, manager.suite(), deadline, tests)?;
    for (name, file) in programs {
        tree.insert(format!("{PROGRAMS}/{name}"), Node::file(0o755, read(file)?));
    }
    for path in closure(&[system])? {
        add_store_path(
            &mut tree,
            &path,
            path_as_str(&path)?.trim_start_matches('/'),
        )?;
    }
    write_disk(&disk_path(target, manager), &tree, &Size::of(&tree, ROOM)).map(drop)
}
