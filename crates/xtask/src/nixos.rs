//! The disk of the `nixos` boots: the NixOS system that `nixos/` describes,
//! as the flake evaluates it, on an ext4 root laid out as NixOS expects it.
//! See docs/nixos.md.

use std::path::PathBuf;
use std::time::Duration;

use crate::commands::build::build_translator;
use crate::disk::{write_disk, Size, MIB};
use crate::initramfs::{add_tests, TestFile};
use crate::nix_store::{self, closure};
use crate::platform::Target;
use crate::tree::{add_store_path, read, Node, Tree};
use crate::utils::{build_dir, path_as_str};

/// A system of `nixos/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum System {
    /// The small machine under Epitaph's service manager.
    Epitaph,
    /// The small machine under systemd.
    Systemd,
    /// The server, under systemd.
    Server,
}

impl System {
    pub(crate) const ALL: [Self; 3] = [Self::Epitaph, Self::Systemd, Self::Server];

    /// The suite the tests report, and the name of the disk image.
    pub(crate) fn suite(self) -> &'static str {
        match self {
            Self::Epitaph => "nixos",
            Self::Systemd => "nixos-systemd",
            Self::Server => "server",
        }
    }

    /// The flake's package of the system for `target`.
    fn package(self, target: Target) -> String {
        let suffix = match self {
            Self::Epitaph => "",
            Self::Systemd => "-systemd",
            Self::Server => "-server",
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

pub(crate) fn disk_path(target: Target, system: System) -> PathBuf {
    build_dir(target).join(format!("{}.img", system.suite()))
}

/// Builds the disk of `target` that `system` boots from: each `(name,
/// file)` of `programs` is at `/usr/lib/epitaph/<name>` and each of `tests`
/// likewise at `/tests/<name>`.
pub(crate) fn build_disk(
    target: Target,
    system: System,
    deadline: Duration,
    programs: &[(String, PathBuf)],
    tests: &[TestFile],
) -> Result<(), String> {
    // Its packages come from the binary cache and the rest is put together
    // here, so no builder is asked for.
    let profile = nix_store::build(&system.package(target))?;
    let mut tree = Tree::new();
    for (name, permissions) in DIRECTORIES {
        tree.insert(name.to_string(), Node::directory(permissions));
    }
    tree.insert(PROFILE.to_string(), Node::symlink(path_as_str(&profile)?));
    tree.insert("init".into(), Node::symlink(format!("/{PROFILE}/init")));
    add_tests(&mut tree, system.suite(), deadline, tests)?;
    for (name, file) in programs {
        tree.insert(format!("{PROGRAMS}/{name}"), Node::file(0o755, read(file)?));
    }
    if profile.join("epitaph-translator").is_file() {
        let translator = build_translator(target)?;
        tree.insert(
            format!("{PROGRAMS}/translator"),
            Node::file(0o755, read(&translator)?),
        );
    }
    for path in closure(&[profile])? {
        add_store_path(
            &mut tree,
            &path,
            path_as_str(&path)?.trim_start_matches('/'),
        )?;
    }
    write_disk(&disk_path(target, system), &tree, &Size::of(&tree, ROOM)).map(drop)
}
