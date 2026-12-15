use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::disk::{drive_args, DiskDevice, Drive, RNG_ARGS};
use crate::net::Card;
use crate::platform::{Accel, AccelChoice, Target};
use crate::utils::{build_dir, image_path_as_str, make_writable, path_as_str, required_env};

/// The memory of a machine, as QEMU's `-m` takes it, unless its image needs
/// more.
pub(crate) const DEFAULT_MEMORY: &str = "512M";

/// The CPUs of a machine, as QEMU's `-smp` takes it, unless a boot asks for
/// another count.
pub(crate) const DEFAULT_CPUS: u32 = 4;

/// A machine for either kernel, but for its devices.
#[derive(Clone, Copy)]
pub(crate) struct Machine<'a> {
    pub(crate) target: Target,
    pub(crate) accel: Accel,
    pub(crate) cpus: u32,
    /// As QEMU's `-m` takes it.
    pub(crate) memory: &'a str,
}

impl Machine<'_> {
    /// QEMU with the machine's board, CPUs and memory.
    fn command(self) -> Command {
        let (program, board, emulated) = match self.target {
            Target::X86_64 => ("qemu-system-x86_64", "q35", X86_64_CPU),
            Target::Aarch64 => ("qemu-system-aarch64", "virt,gic-version=3", AARCH64_CPU),
        };
        let cpu = match self.accel {
            Accel::Tcg => emulated,
            Accel::Kvm | Accel::Hvf => "host",
        };
        let mut command = Command::new(program);
        command
            .args(["-machine", board, "-accel", self.accel.qemu_option()])
            .args(["-cpu", cpu, "-smp", &self.cpus.to_string()])
            .args(["-m", self.memory])
            .args(EXIT_WITH_XTASK);
        command
    }
}

/// The emulated x86_64 CPU of both kernels' machines. RDRAND lets Linux seed its
/// random pool at boot; without it, getrandom blocks for seconds after boot.
/// Epitaph reads its clock with RDTSCP. SMEP and SMAP keep each kernel from running or touching user pages
/// outside its user-access routines.
const X86_64_CPU: &str = "qemu64,+rdrand,+rdtscp,+smep,+smap";
/// The emulated aarch64 CPU of both kernels' machines: an Armv8.2 core, which has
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
    accel: AccelChoice,
    cpus: u32,
    device: Option<DiskDevice>,
    net: bool,
) -> Result<(), String> {
    let machine = Machine {
        target,
        accel: accel.of(target)?,
        cpus,
        memory: DEFAULT_MEMORY,
    };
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
                flushes: true,
            };
            drive_args(device, &[boot])?
        }
    };
    let mut command = qemu_command(machine, &firmware_vars, &disks)?;
    if net {
        command.args(Card::default().args());
    }
    let status = command
        .args(RNG_ARGS)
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

/// QEMU booting `machine` through the firmware from one of the disks that
/// `disks` attaches.
pub(crate) fn qemu_command(
    machine: Machine,
    firmware_vars: &Path,
    disks: &[String],
) -> Result<Command, String> {
    let firmware_code = required_env(machine.target.firmware_code_env())?;
    let mut command = machine.command();
    command.args([
        "-drive",
        &format!(
            "if=pflash,format=raw,readonly=on,file={}",
            path_as_str(&firmware_code)?
        ),
        "-drive",
        &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
    ]);
    command.args(disks);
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

/// QEMU booting Linux directly on `machine`, with `initramfs` as its root,
/// `options` added to its command line and the disks that `disks` attaches.
pub(crate) fn linux_command(
    machine: Machine,
    initramfs: &Path,
    options: &str,
    disks: &[String],
) -> Result<Command, String> {
    let kernel = required_env(machine.target.linux_kernel_env())?;
    let console = match machine.target {
        Target::X86_64 => "ttyS0",
        Target::Aarch64 => "ttyAMA0",
    };
    let mut command = machine.command();
    command.args([
        "-kernel",
        path_as_str(&kernel)?,
        "-initrd",
        path_as_str(initramfs)?,
        "-append",
        // A panic reboots at once, which `-no-reboot` turns into an exit.
        &format!("console={console} panic=-1 quiet {options}"),
    ]);
    command.args(disks);
    Ok(command)
}
