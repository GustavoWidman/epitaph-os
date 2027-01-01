//! The disk of the `nixos-installed` boots: a machine with surtr on an
//! ESP and NixOS on ext4, whose store also has the generations that
//! `tests/nixos/installed.nix` describes. See docs/installed.md.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{env, fs};

use crate::commands::{package, unite, Compilers, Part};
use crate::disk::{add_esp, make_once, write_disk, write_file, Size, MIB};
use crate::elf::change_build_id;
use crate::image::surtr_path;
use crate::initramfs::build_disk_initramfs;
use crate::linux_modules;
use crate::nix_store::{self, closure, registration};
use crate::nixos::{DIRECTORIES, PROGRAMS};
use crate::platform::Target;
use crate::tree::{add_store_path, Node, Tree};
use crate::utils::{
    build_dir, path_as_str, required_env, run_command, side_by_side, workspace_root,
};

/// What it writes: profiles, journals and Nix's database.
const ROOM: u64 = 512 * MIB;
const TEST: &str = "var/lib/installed-test";
/// The generation of the first boot.
const FIRST: &str = "plain";
/// Fails to build, as a generation with a broken half for Epitaph does.
const BROKEN: &str = r#"derivation {
  name = "broken";
  system = builtins.currentSystem;
  builder = "/bin/sh";
  args = [ "-c" "exit 1" ];
}
"#;

/// The generations that do not evaluate, with what the message has.
const REFUSED: [(&str, &str); 4] = [
    ("unusable", "Epitaph's half is unusable"),
    ("limited", "configurationLimit"),
    ("luks-needed", "cannot mount fileSystems.\"/data\""),
    ("luks-unnamed", "cannot open the LUKS device data"),
];

pub(crate) fn disk_path(target: Target) -> PathBuf {
    build_dir(target).join("nixos-installed.img")
}

/// The systemd-boot of the first generation, for a boot that starts through it.
pub(crate) fn systemd_boot_path(target: Target) -> PathBuf {
    build_dir(target).join("installed/systemd-boot.efi")
}

/// What the firmware starts from the ESP.
pub(crate) fn removable(target: Target) -> String {
    format!("/EFI/BOOT/{}", target.boot_binary_name())
}

/// Builds the disk. With `checks_all`, also fails if the module takes or refuses
/// another machine than it should, which takes Nix half a minute to evaluate and
/// is the same for every boot.
pub(crate) fn build(compilers: &Compilers, checks_all: bool) -> Result<(), String> {
    let target = compilers.target;
    let dir = build_dir(target).join("installed");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|err| format!("failed to make {}: {err}", dir.display()))?;
    // The boot menu shows the version in this name.
    let programs = dir.join("epitaph-1.2.3");
    match env::var_os("EPITAPH_PACKAGE") {
        Some(given) => copy(Path::new(&given), &programs)?,
        None => side_by_side(vec![
            Box::new(|| package(compilers, &[Part::Kernel, Part::Loader], &programs)),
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
    for name in ["kernel.elf", "loader.efi", "lib/epitaph/init"] {
        let file = release.join(name);
        let mut bytes =
            fs::read(&file).map_err(|err| format!("failed to read {}: {err}", file.display()))?;
        bytes.push(0);
        if name == "kernel.elf" {
            change_build_id(&mut bytes)?;
        }
        fs::write(&file, bytes)
            .map_err(|err| format!("failed to change {}: {err}", file.display()))?;
    }
    unite(&release.join("loader.efi"), &release)?;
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
    let systems = nix_store::build_with(&[&arguments[..], &["systems"]].concat())?;
    if checks_all {
        for (generation, reason) in REFUSED {
            refuses(&arguments, generation, reason)?;
        }
        names_the_unsupported(&arguments)?;
        for claim in ["packages", "restarts", "luks"] {
            evaluates(&arguments, claim)?;
        }
    }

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
        if name == FIRST {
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
    for (name, text) in [
        ("step", "install\n"),
        ("history", ""),
        ("history.copy", ""),
        ("broken.nix", BROKEN),
    ] {
        tree.insert(format!("{TEST}/{name}"), Node::file(0o644, text));
    }
    tree.insert(
        "nix-path-registration".into(),
        Node::file(0o444, registration(&paths)?),
    );

    let image = disk_path(target);
    let size = Size::of(&tree, ROOM, None)?;
    let params = fs::read_to_string(first.join("kernel-params"))
        .map_err(|err| format!("failed to read the kernel's parameters: {err}"))?;
    let entry = dir.join("plain.conf");
    let text = format!(
        "title NixOS\nlinux /EFI/plain/linux\ninitrd /EFI/plain/initrd\noptions init={}/init {params}\n",
        path_as_str(&first)?
    );
    write_file(&entry, text.as_bytes())?;
    let loader = dir.join("loader.conf");
    write_file(&loader, b"default plain.conf\ntimeout 0\n")?;
    let kernel = required_env(target.linux_kernel_env())?;
    let program = target.boot_binary_name().to_lowercase();
    let systemd_boot = first.join(format!("systemd/lib/systemd/boot/efi/systemd-{program}"));
    copy(&systemd_boot, &systemd_boot_path(target))?;
    let (surtr, removable) = (surtr_path(target)?, removable(target));
    let esp: [(&Path, &str); 5] = [
        (&surtr, &removable),
        (&kernel, "/EFI/plain/linux"),
        (&initramfs, "/EFI/plain/initrd"),
        (&entry, "/loader/entries/plain.conf"),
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

/// Some values of `tests/nixos/installed.nix` evaluate only if what the file
/// says of them is so.
fn evaluates(arguments: &[&str], claim: &str) -> Result<(), String> {
    let output = eval(arguments, &[claim, "--json"])?;
    match output.status.success() {
        true => Ok(()),
        false => Err(String::from_utf8_lossy(&output.stderr).into_owned()),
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
