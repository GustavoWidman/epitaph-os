//! The disks of the `nixos-installed` and `nixos-secure-boot` boots: a machine
//! with systemd-boot on an ESP and NixOS on ext4, whose store also has the
//! generations that `tests/nixos/installed.nix` describes. See docs/installed.md.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{env, fs};

use crate::commands::{package, Compilers, Part};
use crate::disk::{add_esp, make_once, write_disk, write_file, Size, MIB};
use crate::elf::change_build_id;
use crate::initramfs::build_disk_initramfs;
use crate::linux_modules;
use crate::nix_store::{self, closure, registration};
use crate::nixos::{DIRECTORIES, PROGRAMS};
use crate::platform::{Board, Target};
use crate::tree::{add_store_path, Node, Tree};
use crate::utils::{
    build_dir, path_as_str, required_env, run_command, side_by_side, workspace_root,
};

/// What it writes: profiles, journals and Nix's database.
const ROOM: u64 = 512 * MIB;
const TEST: &str = "var/lib/installed-test";

/// The generations that do not evaluate, with what the message has.
const REFUSED: [(&str, &str); 3] = [
    ("limited", "configurationLimit"),
    ("luks-needed", "cannot mount fileSystems.\"/data\""),
    ("luks-unnamed", "cannot open the LUKS device data"),
];

/// What becomes of a machine.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Installation {
    /// It gets Epitaph, and then other releases of it.
    Upgrades,
    /// It runs Epitaph, and gets keys of its own for Secure Boot.
    SecureBoot,
}

impl Installation {
    pub(crate) fn of(target: Target) -> &'static [Self] {
        match target {
            Target::X86_64 => &[Self::Upgrades, Self::SecureBoot],
            // QEMU has no firmware with Secure Boot for it.
            Target::Aarch64 => &[Self::Upgrades],
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Upgrades => "nixos-installed",
            Self::SecureBoot => "nixos-secure-boot",
        }
    }

    pub(crate) fn board(self) -> Option<Board> {
        (self == Self::SecureBoot).then_some(Board::SecureBoot)
    }

    pub(crate) fn disk_path(self, target: Target) -> PathBuf {
        build_dir(target).join(format!("{}.img", self.name()))
    }

    /// The generations in `tests/nixos/installed.nix`, that of the first boot
    /// and the first step of `tests/nixos/installed.sh`.
    fn start(self) -> [&'static str; 3] {
        match self {
            Self::Upgrades => ["systems", "plain", "install"],
            Self::SecureBoot => ["secureBoot", "unsigned", "enroll"],
        }
    }
}

/// Builds the disks. Also fails if the module takes or refuses another machine
/// than it should.
pub(crate) fn build(compilers: &Compilers, which: &[Installation]) -> Result<(), String> {
    let target = compilers.target;
    let dir = build_dir(target).join("installed");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|err| format!("failed to make {}: {err}", dir.display()))?;
    // The boot menu shows the version in this name.
    let programs = dir.join("epitaph-1.2.3");
    match env::var_os("EPITAPH_PACKAGE") {
        Some(given) => copy(Path::new(&given), &programs)?,
        None => side_by_side(vec![
            Box::new(|| package(compilers, &[Part::Kernel], &programs)),
            Box::new(|| package(compilers, &[Part::Init], &programs)),
        ])?,
    }
    let mut modules = linux_modules::disk(target);
    // The second has what a kernel that failed left in the first.
    modules.extend(["efivarfs", "efi_pstore"]);
    let modules = linux_modules::modules(target, &modules)?;
    let initramfs = build_disk_initramfs(target, "installed-linux", &modules)?;
    let initrd = dir.join("initrd");
    fs::create_dir(&initrd)
        .and_then(|()| fs::copy(&initramfs, initrd.join("initrd")))
        .map_err(|err| format!("failed to make {}: {err}", initrd.display()))?;
    // Another release, which works the same: nothing reads the last byte, and
    // the build ID only tells one kernel from another.
    let release = dir.join("release");
    copy(&programs, &release)?;
    for name in ["kernel", "lib/epitaph/init"] {
        let file = release.join(name);
        let mut bytes =
            fs::read(&file).map_err(|err| format!("failed to read {}: {err}", file.display()))?;
        bytes.push(0);
        if name == "kernel" {
            change_build_id(&mut bytes)?;
        }
        fs::write(&file, bytes)
            .map_err(|err| format!("failed to change {}: {err}", file.display()))?;
    }
    let (programs, release, initrd) = (add(&programs)?, add(&release)?, add(&initrd)?);

    let arguments = [
        "--impure",
        "--file",
        "tests/nixos/installed.nix",
        "--argstr",
        "target",
        &format!("{}-linux", target.as_str()),
        "--argstr",
        "package",
        &programs,
        "--argstr",
        "release",
        &release,
        "--argstr",
        "initrd",
        &initrd,
    ];
    for &which in which {
        build_disk(target, which, &dir, &arguments, &initramfs)?;
    }
    if !which.contains(&Installation::Upgrades) {
        return Ok(());
    }
    for (generation, reason) in REFUSED {
        refuses(&arguments, generation, reason)?;
    }
    names_the_unsupported(&arguments)
}

/// Builds the disk of one machine, whose files for the ESP go to `dir`.
/// `linux_initramfs` is for a first boot of Linux.
fn build_disk(
    target: Target,
    which: Installation,
    dir: &Path,
    arguments: &[&str],
    linux_initramfs: &Path,
) -> Result<(), String> {
    let [systems, first_name, step] = which.start();
    let systems = nix_store::build_with(&[arguments, &[systems]].concat())?;
    let mut tree = Tree::new();
    for (name, permissions) in DIRECTORIES {
        tree.insert(name.to_string(), Node::directory(permissions));
    }
    // The initramfs makes a link to the generation's programs here.
    tree.remove(PROGRAMS);
    for name in ["boot", "var/lib", TEST, &format!("{TEST}/systems")] {
        tree.insert(name.to_string(), Node::directory(0o755));
    }
    let paths = closure(std::slice::from_ref(&systems))?;
    for path in &paths {
        let name = path_as_str(path)?.trim_start_matches('/');
        add_store_path(&mut tree, path, name)?;
    }
    let mut first = None;
    for entry in fs::read_dir(&systems).map_err(|err| format!("{}: {err}", systems.display()))? {
        let entry = entry.map_err(|err| err.to_string())?;
        let system = fs::read_link(entry.path()).map_err(|err| err.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let link = Node::symlink(path_as_str(&system)?);
        tree.insert(format!("{TEST}/systems/{name}"), link);
        if name == first_name {
            first = Some(system);
        }
    }
    let first = first.ok_or("the test has no first generation")?;
    let profiles = "nix/var/nix/profiles/system";
    tree.insert(profiles.into(), Node::symlink("system-1-link"));
    tree.insert(
        format!("{profiles}-1-link"),
        Node::symlink(path_as_str(&first)?),
    );
    for (name, text) in [("step", step), ("history", ""), ("history.copy", "")] {
        tree.insert(format!("{TEST}/{name}"), Node::file(0o644, text));
    }
    tree.insert(
        "nix-path-registration".into(),
        Node::file(0o444, registration(&paths)?),
    );

    let image = which.disk_path(target);
    let size = Size::of(&tree, ROOM, None)?;
    let params = fs::read_to_string(first.join("kernel-params"))
        .map_err(|err| format!("failed to read the kernel's parameters: {err}"))?;
    let entry = dir.join("first.conf");
    let text = format!(
        "title NixOS\nlinux /EFI/first/linux\ninitrd /EFI/first/initrd\noptions init={}/init {params}\n",
        path_as_str(&first)?
    );
    write_file(&entry, text.as_bytes())?;
    let loader = dir.join("loader.conf");
    write_file(&loader, b"default first.conf\ntimeout 0\n")?;
    let (kernel, initramfs) = match which {
        Installation::Upgrades => (
            required_env(target.linux_kernel_env())?,
            linux_initramfs.to_path_buf(),
        ),
        Installation::SecureBoot => (first.join("kernel"), first.join("initrd")),
    };
    let program = target.boot_binary_name();
    let systemd_boot = first.join(format!(
        "systemd/lib/systemd/boot/efi/systemd-{}",
        program.to_lowercase()
    ));
    let esp: [(&Path, &str); 5] = [
        (&systemd_boot, &format!("/EFI/BOOT/{program}")),
        (&kernel, "/EFI/first/linux"),
        (&initramfs, "/EFI/first/initrd"),
        (&entry, "/loader/entries/first.conf"),
        (&loader, "/loader/loader.conf"),
    ];
    make_once(&image, tree, size, &esp, |tree, size| {
        write_disk(&image, &tree, &size)?;
        drop(tree);
        add_esp(&image, &esp)
    })
}

/// Copies `from` with the files that links in it name, writable also if they
/// are from the store.
fn copy(from: &Path, to: &Path) -> Result<(), String> {
    let action = format!("copy of {}", from.display());
    run_command(Command::new("cp").arg("-RL").args([from, to]), &action)?;
    run_command(Command::new("chmod").args(["-R", "u+w"]).arg(to), &action)
}

/// The store path of a copy of `dir`.
fn add(dir: &Path) -> Result<String, String> {
    let output = Command::new("nix-store")
        .args(["--add", path_as_str(dir)?])
        .output()
        .map_err(|err| format!("failed to start nix-store: {err}"))?;
    match output.status.success() {
        true => Ok(String::from_utf8_lossy(&output.stdout).trim().to_string()),
        false => Err(format!(
            "nix-store --add {} failed: {}",
            dir.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )),
    }
}

/// A generation that does not evaluate is none at all: nixos-rebuild ends
/// before it changes the machine.
fn refuses(arguments: &[&str], generation: &str, reason: &str) -> Result<(), String> {
    let output = eval(arguments, &[&format!("{generation}.drvPath")])?;
    let said = String::from_utf8_lossy(&output.stderr);
    if output.status.success() || !said.contains(reason) {
        return Err(format!(
            "the generation {generation} was not refused with `{reason}`: {said}"
        ));
    }
    Ok(())
}

/// The module says of each machine of `tests/nixos/unsupported.nix` what
/// Epitaph has not, and nothing of one that has nothing of the kind.
fn names_the_unsupported(arguments: &[&str]) -> Result<(), String> {
    let output = eval(arguments, &["unsupported", "--json"])?;
    let wrong = String::from_utf8_lossy(&output.stdout);
    match output.status.success() && wrong.trim() == "[]" {
        true => Ok(()),
        false => Err(format!(
            "the module says something else of some machines: {wrong}{}",
            String::from_utf8_lossy(&output.stderr)
        )),
    }
}

fn eval(arguments: &[&str], what: &[&str]) -> Result<Output, String> {
    Command::new("nix")
        .current_dir(workspace_root())
        .arg("eval")
        .args(arguments)
        .args(what)
        .output()
        .map_err(|err| format!("failed to start nix eval: {err}"))
}
