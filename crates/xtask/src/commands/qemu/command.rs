use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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
const X86_64_CPU: &str = "qemu64,+rdrand";

pub(super) fn run_qemu(target: Target, cpus: u32) -> Result<(), String> {
    let image_path = target.image_path();
    ensure_image_exists(&image_path, target)?;

    let firmware_vars = prepare_firmware_vars(target, &build_dir(target))?;
    let runtime_image = prepare_runtime_image(&build_dir(target), &image_path)?;
    let status = qemu_command(target, &firmware_vars, &runtime_image, DEFAULT_MEMORY, cpus)?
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

/// QEMU booting `image_path` through the firmware, with `memory` as `-m`
/// takes it and `cpus` CPUs.
pub(crate) fn qemu_command(
    target: Target,
    firmware_vars: &Path,
    image_path: &Path,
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
                "-serial",
                "stdio",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
                "-drive",
                &format!(
                    "if=none,format=raw,file={},id=esp",
                    image_path_as_str(image_path)?
                ),
                "-device",
                "virtio-blk-pci,drive=esp,bootindex=0",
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
                "cortex-a72",
                "-m",
                memory,
                "-serial",
                "stdio",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
                "-drive",
                &format!(
                    "if=none,format=raw,file={},id=esp",
                    image_path_as_str(image_path)?
                ),
                "-device",
                "virtio-blk-device,drive=esp,bootindex=0",
            ]);
            command
        }
    };
    command.args(cpu_args(cpus));
    Ok(command)
}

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

/// QEMU booting Linux directly, with `initramfs` as its root, `memory` as
/// `-m` takes it and `cpus` CPUs.
pub(crate) fn linux_command(
    target: Target,
    initramfs: &Path,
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
            command.args(["-machine", "virt,gic-version=3", "-cpu", "cortex-a72"]);
            (command, "ttyAMA0")
        }
    };
    command.args([
        "-m",
        memory,
        "-serial",
        "stdio",
        "-kernel",
        path_as_str(&kernel)?,
        "-initrd",
        path_as_str(initramfs)?,
        "-append",
        // A panic reboots at once, which `-no-reboot` turns into an exit.
        &format!("console={console} panic=-1 quiet"),
    ]);
    command.args(cpu_args(cpus));
    Ok(command)
}

fn ensure_image_exists(image_path: &Path, target: Target) -> Result<(), String> {
    if image_path.exists() {
        Ok(())
    } else {
        Err(format!(
            "missing boot image: {}; run image {} first",
            image_path.display(),
            target.as_str()
        ))
    }
}
