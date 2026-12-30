//! The disk of the `nixos` boots: the NixOS system that `nixos/` describes,
//! as the flake evaluates it, on an ext4 root laid out as NixOS expects it.
//! See docs/nixos.md.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::commands::build::{build_service_manager, build_translator, helpers, Compilers};
use crate::disk::{add_swap, make_once, write_disk, Size, MIB};
use crate::initramfs::{add_tests, TestFile};
use crate::nix_store::{self, closure};
use crate::platform::Target;
use crate::tree::{add_store_path, read, Node, Tree};
use crate::utils::{build_dir, path_as_str, required_env};

/// A system of `nixos/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum System {
    /// The small machine under Epitaph's service manager.
    Epitaph,
    /// A mixture of native and shell activation.
    Mixed,
    /// The same machine with a modified users snippet.
    MixedBash,
    /// The small machine under systemd.
    Systemd,
    /// The server, under systemd.
    Server,
    /// The server, under Epitaph's service manager.
    ServerEpitaph,
    /// The mail servers, under systemd.
    Mail,
    /// The mail servers, under Epitaph's service manager.
    MailEpitaph,
    /// A machine of containers, under Epitaph's service manager.
    Containers,
}

impl System {
    pub(crate) const ALL: [Self; 9] = [
        Self::Epitaph,
        Self::Mixed,
        Self::MixedBash,
        Self::Systemd,
        Self::Server,
        Self::ServerEpitaph,
        Self::Mail,
        Self::MailEpitaph,
        Self::Containers,
    ];

    /// The suite the tests report, and the name of the disk image.
    pub(crate) fn suite(self) -> &'static str {
        match self {
            Self::Epitaph => "nixos",
            Self::Mixed => "nixos-mixed",
            Self::MixedBash => "nixos-mixed-bash",
            Self::Systemd => "nixos-systemd",
            Self::Server => "server",
            Self::ServerEpitaph => "server-epitaph",
            Self::Mail => "mail",
            Self::MailEpitaph => "mail-epitaph",
            Self::Containers => "containers",
        }
    }

    /// The flake's package of the system for `target`.
    fn package(self, target: Target) -> String {
        let suffix = match self {
            Self::Epitaph => "",
            Self::Mixed => "-mixed",
            Self::MixedBash => "-mixed-bash",
            Self::Systemd => "-systemd",
            Self::Server => "-server",
            Self::ServerEpitaph => "-server-epitaph",
            Self::Mail => "-mail",
            Self::MailEpitaph => "-mail-epitaph",
            Self::Containers => "-containers",
        };
        format!("nixos-{}{suffix}", target.as_str())
    }
}

/// Free space beyond what the system takes, for what it writes.
const ROOM: u64 = 128 * MIB;

/// What a NixOS system expects of a disk that its activation does not make.
pub(crate) const DIRECTORIES: [(&str, u32); 15] = [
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
pub(crate) const PROGRAMS: &str = "usr/lib/epitaph";

pub(crate) fn disk_path(target: Target, system: System) -> PathBuf {
    build_dir(target).join(format!("{}.img", system.suite()))
}

/// The store paths of `systems`, in that order. Their packages come from the
/// binary cache and the rest is put together here, so no builder is asked for.
pub(crate) fn profiles(target: Target, systems: &[System]) -> Result<Vec<PathBuf>, String> {
    if systems.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<String> = systems.iter().map(|s| s.package(target)).collect();
    nix_store::build_all(&names)
}

/// Builds the disk that `system` boots from, whose store path is `profile`: each
/// `(name, file)` of `programs` is at `/usr/lib/epitaph/<name>` and each of
/// `tests` likewise at `/tests/<name>`.
pub(crate) fn build_test_disk(
    compilers: &Compilers,
    system: System,
    profile: PathBuf,
    deadline: Duration,
    programs: &[(String, PathBuf)],
    tests: &[TestFile],
) -> Result<(), String> {
    let target = compilers.target;
    let mut tree = Tree::new();
    if matches!(system, System::Epitaph | System::Systemd) {
        tree.insert("home".into(), Node::directory(0o755));
        tree.insert("home/reader".into(), Node::directory(0o700));
        tree.insert("home/reader/note".into(), Node::file(0o644, "original"));
    }
    if system == System::Epitaph {
        // The beside boot takes a separate copy of this same test disk.
        let busybox = required_env(target.busybox_env())?.join("bin/busybox");
        tree.insert(
            format!("{PROGRAMS}/busybox"),
            Node::file(0o755, read(&busybox)?),
        );
        for applet in ["sh", "mount", "mkdir", "readlink", "chroot"] {
            tree.insert(format!("{PROGRAMS}/{applet}"), Node::symlink("busybox"));
        }
        for (name, script) in [
            ("boot", include_str!("../../../nixos/beside/boot")),
            ("confirm", include_str!("../../../nixos/beside/confirm")),
        ] {
            tree.insert(format!("{PROGRAMS}/{name}"), Node::file(0o755, script));
        }
        tree.insert("srv".into(), Node::directory(0o755));
        tree.insert("srv/beside".into(), Node::directory(0o755));
        tree.insert(
            format!("{PROGRAMS}/share"),
            Node::file(0o444, "/srv/beside\n"),
        );
    }
    let suite = if matches!(system, System::Mixed | System::MixedBash) {
        System::Epitaph
    } else {
        system
    };
    add_tests(&mut tree, suite.suite(), deadline, tests)?;
    let image = disk_path(target, system);
    // For the images and layers of its containers, each of which it has in
    // several places.
    let disk_size = (system == System::Containers).then_some(8 << 30);
    let (tree, size) = root_of(compilers, profile, programs, tree, disk_size)?;
    make_once(&image, tree, size, &[], |tree, size| {
        write_disk(&image, &tree, &size)?;
        match system {
            // The server only has the file that its configuration names.
            System::Server | System::ServerEpitaph => Ok(()),
            _ => add_swap(&image),
        }
    })
}

/// Build a fresh system without the test service or its programs. Resolve
/// the modules before nix changes to the workspace to read the flake.
pub(crate) fn build_profile(
    target: Target,
    modules: &[PathBuf],
    network: bool,
) -> Result<PathBuf, String> {
    let mut files = Vec::new();
    for module in modules {
        let file = module
            .canonicalize()
            .map_err(|err| format!("cannot resolve {}: {err}", module.display()))?;
        let path = path_as_str(&file)?;
        if !file.is_file() || path.contains('\n') {
            return Err(format!(
                "expected a NixOS module file: {}",
                module.display()
            ));
        }
        files.push(path.to_owned());
    }
    nix_store::build_with(&[
        "--impure",
        "--file",
        "nixos/run.nix",
        "--argstr",
        "target",
        &format!("{}-linux", target.as_str()),
        "--argstr",
        "modules",
        &files.join("\n"),
        "--arg",
        "network",
        if network { "true" } else { "false" },
    ])
}

/// Resolve a result link on the host so the guest profile names the store path.
pub(crate) fn prebuilt(path: &Path) -> Result<PathBuf, String> {
    let profile = path
        .canonicalize()
        .map_err(|err| format!("cannot resolve {}: {err}", path.display()))?;
    if !profile.join("init").is_file() {
        return Err(format!(
            "expected a NixOS system with init: {}",
            path.display()
        ));
    }
    Ok(profile)
}

/// Builds the disk of a machine whose store path is `profile`. One that ran
/// wrote to its disk and gets a new one.
pub(crate) fn build_machine(
    compilers: &Compilers,
    profile: PathBuf,
    image: &Path,
    disk_size: Option<u64>,
) -> Result<(), String> {
    let init = build_service_manager(compilers, &[])?;
    let mut programs = helpers(&init);
    programs.push(("init".into(), init));
    let (tree, size) = root_of(compilers, profile, &programs, Tree::new(), disk_size)?;
    make_once(image, tree, size, &[], |tree, size| {
        write_disk(image, &tree, &size).map(drop)
    })
}

/// The files of a machine whose store path is `profile`, beside those in `tree`,
/// and the size of its disk.
fn root_of(
    compilers: &Compilers,
    profile: PathBuf,
    programs: &[(String, PathBuf)],
    mut tree: Tree,
    disk_size: Option<u64>,
) -> Result<(Tree, Size), String> {
    for (name, permissions) in DIRECTORIES {
        tree.insert(name.to_string(), Node::directory(permissions));
    }
    tree.insert(PROFILE.to_string(), Node::symlink(path_as_str(&profile)?));
    let compiled = profile.join("epitaph-activation").is_file();
    let init = if compiled {
        format!("/{PROGRAMS}/init")
    } else {
        format!("/{PROFILE}/init")
    };
    tree.insert("init".into(), Node::symlink(init));
    for (name, file) in programs {
        tree.insert(format!("{PROGRAMS}/{name}"), Node::file(0o755, read(file)?));
    }
    if profile.join("epitaph-translator").is_file() {
        let translator = build_translator(compilers)?;
        tree.insert(
            format!("{PROGRAMS}/translator"),
            Node::file(0o755, read(&translator)?),
        );
    }
    let register = profile
        .join("etc/systemd/system/register-nix-paths.service")
        .is_file();
    let paths = closure(&[profile])?;
    if register {
        tree.insert(
            "nix-path-registration".into(),
            Node::file(0o444, nix_store::registration(&paths)?),
        );
    }
    for path in paths {
        add_store_path(
            &mut tree,
            &path,
            path_as_str(&path)?.trim_start_matches('/'),
        )?;
    }
    if compiled && tree.contains_key("tests/activation.sh") {
        // Watch the actual interpreter inodes, including versioned copies.
        // A shebang or a symlink to one opens the same inode.
        let mut paths = String::new();
        for (name, node) in &tree {
            let base = name.rsplit('/').next().unwrap();
            if matches!(node, Node::File { data, .. } if data.starts_with(b"\x7fELF"))
                && (matches!(base, "bash" | "sh" | "perl") || base.starts_with("perl5"))
            {
                paths.push_str(name);
                paths.push('\n');
            }
        }
        tree.insert("activation-interpreters".into(), Node::file(0o444, paths));
    }
    // Leave room for the 256 MiB file, the journal and deferred frees.
    let room = if tree.contains_key("tests/fs_ops") {
        512 * MIB
    } else {
        ROOM
    };
    let size = Size::of(&tree, room, disk_size)?;
    Ok((tree, size))
}

#[cfg(test)]
mod tests {
    /// Against a simulated systemd-boot.
    #[test]
    fn boot_entries_of_an_installed_machine() {
        let root = crate::utils::workspace_root();
        let status = std::process::Command::new("python3")
            .current_dir(root.join("tests/nixos"))
            .env("PYTHONPATH", root.join("nixos/installed"))
            .args(["-B", "-m", "unittest", "test_entries"])
            .status()
            .expect("python3 is in the dev shell");
        assert!(status.success());
    }
}
