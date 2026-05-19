use std::env;
use std::fs;
use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };

    match command {
        "build" => {
            let target = parse_target(args.get(1).map(String::as_str))?;
            build(target)
        }
        "image" => {
            let target = parse_target(args.get(1).map(String::as_str))?;
            image(target)
        }
        "flash" => {
            let target = parse_target(args.get(1).map(String::as_str))?;
            let destination = args
                .get(2)
                .ok_or_else(|| "missing destination path for flash".to_string())?;
            let force = parse_force_flag(args.get(3).map(String::as_str))?;
            flash(target, destination, force)
        }
        "run" => {
            let target = parse_target(args.get(1).map(String::as_str))?;
            run_qemu(target)
        }
        "test-boot" => {
            let target = parse_target(args.get(1).map(String::as_str))?;
            test_boot(target)
        }
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown command: {other}")),
    }
}

#[derive(Clone, Copy)]
enum Target {
    X86_64,
    Aarch64,
}

impl Target {
    fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    fn kernel_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-none",
            Self::Aarch64 => "aarch64-unknown-none",
        }
    }

    fn loader_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-uefi",
            Self::Aarch64 => "aarch64-unknown-uefi",
        }
    }

    fn image_path(self) -> PathBuf {
        build_dir(self).join("epitaph.img")
    }

    fn loader_output_path(self) -> PathBuf {
        PathBuf::from("target")
            .join(self.loader_target())
            .join("release")
            .join("loader.efi")
    }

    fn loader_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "loader-x86_64.efi",
            Self::Aarch64 => "loader-aarch64.efi",
        }
    }

    fn boot_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }

    fn systemd_boot_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_SYSTEMD_BOOT_X64",
            Self::Aarch64 => "EPITAPH_SYSTEMD_BOOT_AA64",
        }
    }

    fn firmware_code_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_OVMF_CODE",
            Self::Aarch64 => "EPITAPH_AAVMF_CODE",
        }
    }

    fn firmware_vars_env(self) -> &'static str {
        match self {
            Self::X86_64 => "EPITAPH_OVMF_VARS",
            Self::Aarch64 => "EPITAPH_AAVMF_VARS",
        }
    }

    fn firmware_vars_name(self) -> &'static str {
        match self {
            Self::X86_64 => "OVMF_VARS.fd",
            Self::Aarch64 => "AAVMF_VARS.fd",
        }
    }
}

fn parse_target(value: Option<&str>) -> Result<Target, String> {
    match value {
        Some("x86_64") => Ok(Target::X86_64),
        Some("aarch64") => Ok(Target::Aarch64),
        Some(other) => Err(format!("unsupported target: {other}")),
        None => Err("missing target: use x86_64 or aarch64".to_string()),
    }
}

fn parse_force_flag(value: Option<&str>) -> Result<bool, String> {
    match value {
        None => Ok(false),
        Some("--force") => Ok(true),
        Some(other) => Err(format!(
            "unsupported flag: {other}; only --force is accepted"
        )),
    }
}

fn build(target: Target) -> Result<(), String> {
    run_command(
        Command::new("cargo").args(["build", "-p", "kernel", "--target", target.kernel_target()]),
        &format!("build kernel for {}", target.as_str()),
    )
}

fn image(target: Target) -> Result<(), String> {
    build_loader(target)?;

    let build_dir = build_dir(target);
    fs::create_dir_all(&build_dir)
        .map_err(|err| format!("failed to create {}: {err}", build_dir.display()))?;

    let image_path = target.image_path();
    create_fat_image(&image_path)?;
    create_esp_layout(&image_path)?;

    let systemd_boot = required_env(target.systemd_boot_env())?;
    copy_into_image(
        &image_path,
        &systemd_boot,
        &format!("::/EFI/BOOT/{}", target.boot_binary_name()),
    )?;
    copy_into_image(
        &image_path,
        &target.loader_output_path(),
        &format!("::/EFI/epitaph/{}", target.loader_binary_name()),
    )?;

    let generated_loader_conf = build_dir.join("loader.conf");
    let generated_entry_conf = build_dir.join("epitaph.conf");
    write_loader_configs(target, &generated_loader_conf, &generated_entry_conf)?;

    copy_into_image(&image_path, &generated_loader_conf, "::/loader/loader.conf")?;
    copy_into_image(
        &image_path,
        &generated_entry_conf,
        "::/loader/entries/epitaph.conf",
    )?;

    println!("wrote {}", image_path.display());
    Ok(())
}

fn flash(target: Target, destination: &str, force: bool) -> Result<(), String> {
    let image_path = target.image_path();
    if !image_path.exists() {
        return Err(format!(
            "missing boot image: {}; run image {} first",
            image_path.display(),
            target.as_str()
        ));
    }

    if destination.starts_with("/dev/") && !force {
        return Err(format!(
            "refusing to write {} without --force; flash to a regular file or rerun with explicit approval",
            destination
        ));
    }

    let destination_path = PathBuf::from(destination);
    if destination_path.is_dir() {
        return Err(format!(
            "destination is a directory: {}",
            destination_path.display()
        ));
    }

    if let Some(parent) = destination_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
        }
    }

    if destination.starts_with("/dev/") {
        eprintln!(
            "warning: writing {} to {}",
            image_path.display(),
            destination
        );
    }

    fs::copy(&image_path, &destination_path).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            image_path.display(),
            destination_path.display()
        )
    })?;

    println!(
        "copied {} to {}",
        image_path.display(),
        destination_path.display()
    );
    Ok(())
}

fn run_qemu(target: Target) -> Result<(), String> {
    ensure_image_exists(target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target)?;
    let status = qemu_command(target, &firmware_vars, &runtime_image)?
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

fn test_boot(target: Target) -> Result<(), String> {
    ensure_image_exists(target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu boot test for {}: {err}",
            target.as_str()
        )
    })?;

    wait_for_boot_message(child, Duration::from_secs(8))
}

fn build_loader(target: Target) -> Result<(), String> {
    run_command(
        Command::new("cargo").args([
            "build",
            "-p",
            "loader",
            "--release",
            "--target",
            target.loader_target(),
        ]),
        &format!("build loader for {}", target.as_str()),
    )
}

const ESP_OFFSET_BYTES: u64 = 1024 * 1024;
const IMAGE_SIZE_BYTES: u64 = 72 * 1024 * 1024;

fn create_fat_image(image_path: &Path) -> Result<(), String> {
    if let Some(parent) = image_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }

    let image = File::create(image_path)
        .map_err(|err| format!("failed to create {}: {err}", image_path.display()))?;
    image
        .set_len(IMAGE_SIZE_BYTES)
        .map_err(|err| format!("failed to size {}: {err}", image_path.display()))?;

    run_command(
        Command::new("parted").args([
            "-s",
            image_path_as_str(image_path)?,
            "mklabel",
            "gpt",
            "mkpart",
            "ESP",
            "fat32",
            "1MiB",
            "65MiB",
            "set",
            "1",
            "esp",
            "on",
        ]),
        &format!("partition {} with an ESP", image_path.display()),
    )?;

    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mformat").args(["-i", &mtools_image, "-F", "::"]),
        &format!("format {} ESP as FAT", image_path.display()),
    )
}

fn create_esp_layout(image_path: &Path) -> Result<(), String> {
    let mtools_image = mtools_image_arg(image_path)?;
    for directory in [
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/epitaph",
        "::/loader",
        "::/loader/entries",
    ] {
        run_command(
            Command::new("mmd").args(["-i", &mtools_image, directory]),
            &format!("create {directory} in {}", image_path.display()),
        )?;
    }

    Ok(())
}

fn write_loader_configs(
    target: Target,
    loader_conf_path: &Path,
    entry_conf_path: &Path,
) -> Result<(), String> {
    let loader_conf = fs::read_to_string("loader/loader.conf")
        .map_err(|err| format!("failed to read loader/loader.conf: {err}"))?;
    let entry_template = fs::read_to_string("loader/entries/epitaph.conf")
        .map_err(|err| format!("failed to read loader/entries/epitaph.conf: {err}"))?;
    let entry_conf = entry_template.replace("$arch", target.as_str());

    fs::write(loader_conf_path, loader_conf)
        .map_err(|err| format!("failed to write {}: {err}", loader_conf_path.display()))?;
    fs::write(entry_conf_path, entry_conf)
        .map_err(|err| format!("failed to write {}: {err}", entry_conf_path.display()))?;
    Ok(())
}

fn copy_into_image(image_path: &Path, source: &Path, destination: &str) -> Result<(), String> {
    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mcopy").args(["-i", &mtools_image, "-o", path_as_str(source)?, destination]),
        &format!("copy {} to {}", source.display(), destination),
    )
}

fn ensure_image_exists(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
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

fn prepare_runtime_image(target: Target) -> Result<PathBuf, String> {
    let source = target.image_path();
    let destination = build_dir(target).join("qemu-epitaph.img");
    if destination.exists() {
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }
    fs::copy(&source, &destination).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

fn prepare_firmware_vars(target: Target) -> Result<PathBuf, String> {
    let destination = build_dir(target).join(target.firmware_vars_name());
    let source = required_env(target.firmware_vars_env())?;
    fs::create_dir_all(build_dir(target))
        .map_err(|err| format!("failed to create {}: {err}", build_dir(target).display()))?;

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

#[cfg(unix)]
fn make_writable(path: &Path) -> Result<(), String> {
    let mut permissions = fs::metadata(path)
        .map_err(|err| format!("failed to read {} metadata: {err}", path.display()))?
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions)
        .map_err(|err| format!("failed to update {} permissions: {err}", path.display()))
}

#[cfg(not(unix))]
fn make_writable(path: &Path) -> Result<(), String> {
    let mut permissions = fs::metadata(path)
        .map_err(|err| format!("failed to read {} metadata: {err}", path.display()))?
        .permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions)
        .map_err(|err| format!("failed to update {} permissions: {err}", path.display()))
}

fn qemu_command(
    target: Target,
    firmware_vars: &Path,
    image_path: &Path,
) -> Result<Command, String> {
    match target {
        Target::X86_64 => {
            let mut command = Command::new("qemu-system-x86_64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "q35",
                "-cpu",
                "qemu64",
                "-m",
                "512M",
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
                "virtio-blk-pci,drive=esp",
            ]);
            Ok(command)
        }
        Target::Aarch64 => {
            let mut command = Command::new("qemu-system-aarch64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "virt",
                "-cpu",
                "cortex-a72",
                "-m",
                "512M",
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
            Ok(command)
        }
    }
}

fn wait_for_boot_message(mut child: Child, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;

    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to poll qemu process: {err}"))?
        {
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            let text = qemu_output_text(&output.stdout, &output.stderr);
            return if text.contains("Epitaph loader hello from UEFI") {
                Ok(())
            } else {
                Err(format!(
                    "qemu exited with {status} before loader hello\n{text}"
                ))
            };
        }

        if Instant::now() >= deadline {
            child
                .kill()
                .map_err(|err| format!("failed to stop qemu after timeout: {err}"))?;
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            let text = qemu_output_text(&output.stdout, &output.stderr);
            return if text.contains("Epitaph loader hello from UEFI") {
                println!("qemu boot test observed loader hello");
                Ok(())
            } else {
                Err(format!(
                    "qemu boot test timed out before loader hello\n{text}"
                ))
            };
        }

        thread::sleep(Duration::from_millis(100));
    }
}

fn qemu_output_text(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(stderr));
    text
}

fn run_command(command: &mut Command, action: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|err| format!("failed to start {action}: {err}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("{action} failed with {status}"))
    }
}

fn build_dir(target: Target) -> PathBuf {
    PathBuf::from("build").join(target.as_str())
}

fn path_as_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn image_path_as_str(path: &Path) -> Result<&str, String> {
    path_as_str(path)
}

fn mtools_image_arg(image_path: &Path) -> Result<String, String> {
    Ok(format!(
        "{}@@{}",
        image_path_as_str(image_path)?,
        ESP_OFFSET_BYTES
    ))
}

fn required_env(name: &str) -> Result<PathBuf, String> {
    env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing ${name}; enter the Nix dev shell"))
}

fn print_usage() {
    eprintln!("usage: cargo run -p xtask -- <build|image|flash|run|test-boot> <x86_64|aarch64> [dest] [--force]");
}
