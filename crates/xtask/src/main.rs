use std::env;
use std::process::{Command, ExitCode};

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

    fn rust_target(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-none",
            Self::Aarch64 => "aarch64-unknown-none",
        }
    }

    fn image_path(self) -> &'static str {
        match self {
            Self::X86_64 => "build/x86_64/epitaph.iso",
            Self::Aarch64 => "build/aarch64/epitaph.img",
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

fn build(target: Target) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(["build", "-p", "kernel", "--target", target.rust_target()])
        .status()
        .map_err(|err| format!("failed to start cargo build: {err}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("cargo build failed for {}", target.as_str()))
    }
}

fn run_qemu(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    if !std::path::Path::new(image_path).exists() {
        return Err(format!(
            "missing boot image: {image_path}; run image generation after the boot path exists"
        ));
    }

    let mut command = qemu_command(target)?;
    let status = command
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

fn test_boot(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    if !std::path::Path::new(image_path).exists() {
        return Err(format!(
            "missing boot image: {image_path}; run image generation after the boot path exists"
        ));
    }

    let mut command = qemu_command(target)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);

    let status = command.status().map_err(|err| {
        format!(
            "failed to start qemu boot test for {}: {err}",
            target.as_str()
        )
    })?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu boot test exited with {status}"))
    }
}

fn qemu_command(target: Target) -> Result<Command, String> {
    match target {
        Target::X86_64 => {
            let mut command = Command::new("qemu-system-x86_64");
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
                    required_env("EPITAPH_OVMF_CODE")?
                ),
                "-drive",
                &format!(
                    "if=pflash,format=raw,file={}",
                    required_env("EPITAPH_OVMF_VARS")?
                ),
                "-cdrom",
                target.image_path(),
            ]);
            Ok(command)
        }
        Target::Aarch64 => {
            let mut command = Command::new("qemu-system-aarch64");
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
                    required_env("EPITAPH_AAVMF_CODE")?
                ),
                "-drive",
                &format!(
                    "if=pflash,format=raw,file={}",
                    required_env("EPITAPH_AAVMF_VARS")?
                ),
                "-drive",
                &format!("if=none,format=raw,file={},id=vdisk", target.image_path()),
                "-device",
                "virtio-blk-device,drive=vdisk",
            ]);
            Ok(command)
        }
    }
}

fn required_env(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("missing ${name}; enter the Nix dev shell"))
}

fn print_usage() {
    eprintln!("usage: cargo run -p xtask -- <build|run|test-boot> <x86_64|aarch64>");
}
