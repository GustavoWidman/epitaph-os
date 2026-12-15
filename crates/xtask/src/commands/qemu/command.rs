use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::disk::{drive_args, DiskDevice, Drive};
use crate::net::Card;
use crate::platform::Target;
use crate::utils::{build_dir, image_path_as_str, make_writable, path_as_str, required_env};

/// The memory of a machine, as QEMU's `-m` takes it, unless its image needs
/// more.
pub(crate) const DEFAULT_MEMORY: &str = "512M";

/// The CPUs of a machine, as QEMU's `-smp` takes it, unless a boot asks for
/// another count.
pub(crate) const DEFAULT_CPUS: u32 = 4;

/// The x86_64 CPU of both kernels' machines. RDRAND lets Linux seed its
/// random pool at boot; without it, getrandom blocks for seconds after boot.
/// SMEP and SMAP keep each kernel from running or touching user pages
/// outside its user-access routines.
const X86_64_CPU: &str = "qemu64,+rdrand,+smep,+smap";
/// The aarch64 CPU of both kernels' machines: an Armv8.2 core, which has
/// Privileged Access Never.
const AARCH64_CPU: &str = "neoverse-n1";

/// No window, the serial console on this terminal and QEMU's monitor behind
/// Ctrl-A: `x` quits, `b` sends a break and `c` switches to the monitor.
/// Every other key, Ctrl-C too, goes to the machine.
const INTERACTIVE: [&str; 4] = ["-display", "none", "-serial", "mon:stdio"];

/// No window, the serial console on QEMU's stdin and stdout, and a machine
/// that exits instead of rebooting.
pub(crate) const HEADLESS: [&str; 5] = ["-display", "none", "-serial", "stdio", "-no-reboot"];

/// Builds the boot image from the current tree, then boots it with the
/// serial console on this terminal, from a disk on `device` if given, and
/// with a network card on QEMU's user network if `net` is set.
pub(super) fn run_qemu(
    target: Target,
    cpus: u32,
    device: Option<DiskDevice>,
    net: bool,
) -> Result<(), String> {
    crate::commands::image(target)?;
    let image_path = target.image_path();

    let firmware_vars = prepare_firmware_vars(target, &build_dir(target))?;
    let runtime_image = prepare_runtime_image(&build_dir(target), &image_path)?;
    let disks = match device {
        None => boot_disk_args(target, &runtime_image)?,
        Some(device) => {
            let boot = Drive {
                id: "boot",
                image: &runtime_image,
                faults: None,
                boots: true,
            };
            drive_args(device, &[boot])?
        }
    };
    let mut command = qemu_command(target, &firmware_vars, &disks, DEFAULT_MEMORY, cpus)?;
    if net {
        command.args(Card::default().args());
    }
    let status = command
        .args(INTERACTIVE)
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

/// Copies `source` into `dir`, since QEMU writes to the image it boots.
pub(crate) fn prepare_runtime_image(dir: &Path, source: &Path) -> Result<PathBuf, String> {
    let destination = dir.join("qemu-epitaph.img");
    if destination.exists() {
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }
    fs::copy(source, &destination).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

pub(crate) fn prepare_firmware_vars(target: Target, dir: &Path) -> Result<PathBuf, String> {
    let destination = dir.join(target.firmware_vars_name());
    let source = required_env(target.firmware_vars_env())?;
    fs::create_dir_all(dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))?;

    if destination.exists() {
        make_writable(&destination)?;
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }

    fs::copy(&source, &destination).map_err(|err| {
        format!(
            "failed to copy firmware vars from {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    make_writable(&destination)?;

    Ok(destination)
}

/// QEMU booting through the firmware from one of the disks that `disks`
/// attaches, with `memory` as `-m` takes it and `cpus` CPUs.
pub(crate) fn qemu_command(
    target: Target,
    firmware_vars: &Path,
    disks: &[String],
    memory: &str,
    cpus: u32,
) -> Result<Command, String> {
    let mut command = match target {
        Target::X86_64 => {
            let mut command = Command::new("qemu-system-x86_64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "q35",
                "-cpu",
                X86_64_CPU,
                "-m",
                memory,
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
            ]);
            command
        }
        Target::Aarch64 => {
            let mut command = Command::new("qemu-system-aarch64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "virt,gic-version=3",
                "-cpu",
                AARCH64_CPU,
                "-m",
                memory,
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
            ]);
            command
        }
    };
    command.args(disks);
    command.args(cpu_args(cpus));
    command.args(EXIT_WITH_XTASK);
    command.args(NO_BOOT_MENU);
    Ok(command)
}

/// The boot image at `image_path` on the machine's own virtio device: on
/// aarch64 one that is not on PCI, which Epitaph does not see.
pub(crate) fn boot_disk_args(target: Target, image_path: &Path) -> Result<Vec<String>, String> {
    let model = match target {
        Target::X86_64 => "virtio-blk-pci",
        Target::Aarch64 => "virtio-blk-device",
    };
    Ok(vec![
        "-drive".into(),
        format!(
            "if=none,format=raw,file={},id=esp",
            image_path_as_str(image_path)?
        ),
        "-device".into(),
        format!("{model},drive=esp,bootindex=0"),
    ])
}

/// QEMU exits when xtask does, however it dies: a killed xtask runs none of
/// its own cleanup.
const EXIT_WITH_XTASK: [&str; 2] = ["-run-with", "exit-with-parent=on"];

/// The aarch64 firmware otherwise waits five seconds for a key that opens its
/// menu.
const NO_BOOT_MENU: [&str; 2] = ["-boot", "menu=on,splash-time=0"];

/// `cpus` vCPUs, each on its own host thread, so that guest threads on
/// different CPUs run in parallel.
fn cpu_args(cpus: u32) -> [String; 4] {
    [
        "-smp".into(),
        cpus.to_string(),
        "-accel".into(),
        "tcg,thread=multi".into(),
    ]
}

/// Every test timeout is multiplied by `EPITAPH_TIMEOUT_SCALE`, for hosts
/// whose QEMU runs slower.
pub(crate) fn scaled(duration: Duration) -> Duration {
    let scale = env::var("EPITAPH_TIMEOUT_SCALE")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|scale| *scale > 0.0)
        .unwrap_or(1.0);
    duration.mul_f64(scale)
}

/// QEMU booting Linux directly, with `initramfs` as its root, `options`
/// added to its command line, the disks that `disks` attaches, `memory` as
/// `-m` takes it and `cpus` CPUs.
pub(crate) fn linux_command(
    target: Target,
    initramfs: &Path,
    options: &str,
    disks: &[String],
    memory: &str,
    cpus: u32,
) -> Result<Command, String> {
    let kernel = required_env(target.linux_kernel_env())?;
    let (mut command, console) = match target {
        Target::X86_64 => {
            let mut command = Command::new("qemu-system-x86_64");
            command.args(["-machine", "q35", "-cpu", X86_64_CPU]);
            (command, "ttyS0")
        }
        Target::Aarch64 => {
            let mut command = Command::new("qemu-system-aarch64");
            command.args(["-machine", "virt,gic-version=3", "-cpu", AARCH64_CPU]);
            (command, "ttyAMA0")
        }
    };
    command.args([
        "-m",
        memory,
        "-kernel",
        path_as_str(&kernel)?,
        "-initrd",
        path_as_str(initramfs)?,
        "-append",
        // A panic reboots at once, which `-no-reboot` turns into an exit.
        &format!("console={console} panic=-1 quiet {options}"),
    ]);
    command.args(disks);
    command.args(cpu_args(cpus));
    command.args(EXIT_WITH_XTASK);
    Ok(command)
}
