use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::image::image_with_features;
use crate::platform::Target;
use crate::utils::{build_dir, image_path_as_str, make_writable, path_as_str, required_env};

pub(crate) fn run_qemu(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    ensure_image_exists(&image_path, target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, &image_path)?;
    let status = qemu_command(target, &firmware_vars, &runtime_image)?
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

pub(crate) fn test_boot(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    ensure_image_exists(&image_path, target)?;
    test_qemu_marker(target, &image_path, expected_boot_marker(target))
}

pub(crate) fn test_exception(target: Target) -> Result<(), String> {
    let image_path = target.exception_image_path();
    image_with_features(target, image_path.clone(), &["exception-test"])?;
    test_qemu_marker(target, &image_path, "Epitaph exception kind=breakpoint")
}

pub(crate) fn test_zombie(target: Target) -> Result<(), String> {
    if !matches!(target, Target::X86_64) {
        return Err(format!(
            "zombie handshake is unsupported for {}",
            target.as_str()
        ));
    }

    let image_path = target.zombie_image_path();
    image_with_features(target, image_path.clone(), &["zombie-test"])?;
    test_qemu_zombie(target, &image_path)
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

fn prepare_runtime_image(target: Target, source: &Path) -> Result<PathBuf, String> {
    let destination = build_dir(target).join("qemu-epitaph.img");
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
                "virtio-blk-pci,drive=esp,bootindex=0",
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

fn boot_timeout() -> Duration {
    env::var("EPITAPH_BOOT_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(30))
}

fn test_qemu_marker(
    target: Target,
    image_path: &Path,
    expected: &'static str,
) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, image_path)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu boot test for {}: {err}",
            target.as_str()
        )
    })?;

    wait_for_marker(child, boot_timeout(), expected)
}

fn wait_for_marker(
    mut child: Child,
    timeout: Duration,
    expected: &'static str,
) -> Result<(), String> {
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
            return if text.contains(expected) {
                Ok(())
            } else {
                Err(format!(
                    "qemu exited with {status} before marker {expected:?}\n{text}"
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
            return if text.contains(expected) {
                println!("qemu boot test observed {expected}");
                Ok(())
            } else {
                Err(format!(
                    "qemu boot test timed out before marker {expected:?}\n{text}"
                ))
            };
        }

        thread::sleep(Duration::from_millis(100));
    }
}

fn test_qemu_zombie(target: Target, image_path: &Path) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, image_path)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu zombie test for {}: {err}",
            target.as_str()
        )
    })?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to capture qemu stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture qemu stdout".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "failed to capture qemu stderr".to_string())?;

    let (tx, rx) = mpsc::channel();
    spawn_output_reader(stdout, tx.clone());
    spawn_output_reader(stderr, tx);

    let deadline = Instant::now() + boot_timeout();
    let mut text = String::new();
    let mut sent_ping = false;

    loop {
        while let Ok(chunk) = rx.try_recv() {
            text.push_str(&chunk);
            if !sent_ping && text.contains("EPITAPH TEST/1 ready") {
                stdin
                    .write_all(b"PING")
                    .and_then(|()| stdin.flush())
                    .map_err(|err| format!("failed to write zombie handshake to qemu: {err}"))?;
                sent_ping = true;
            }
            if sent_ping && text.contains("OK pong") {
                println!("OK pong");
                child
                    .kill()
                    .map_err(|err| format!("failed to stop qemu after handshake: {err}"))?;
                let output = child
                    .wait_with_output()
                    .map_err(|err| format!("failed to collect qemu output: {err}"))?;
                text.push_str(&qemu_output_text(&output.stdout, &output.stderr));
                return Ok(());
            }
        }

        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to poll qemu process: {err}"))?
        {
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            text.push_str(&qemu_output_text(&output.stdout, &output.stderr));
            return Err(format!(
                "qemu zombie test exited with {status} before handshake completed\n{text}"
            ));
        }

        if Instant::now() >= deadline {
            child
                .kill()
                .map_err(|err| format!("failed to stop qemu after timeout: {err}"))?;
            let output = child
                .wait_with_output()
                .map_err(|err| format!("failed to collect qemu output: {err}"))?;
            text.push_str(&qemu_output_text(&output.stdout, &output.stderr));
            return Err(format!(
                "qemu zombie test timed out before handshake completed\n{text}"
            ));
        }

        thread::sleep(Duration::from_millis(50));
    }
}

fn spawn_output_reader<R>(mut reader: R, tx: mpsc::Sender<String>)
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => {
                    let _ = tx.send(String::from_utf8_lossy(&buffer[..len]).into_owned());
                }
                Err(_) => break,
            }
        }
    });
}

fn expected_boot_marker(target: Target) -> &'static str {
    match target {
        Target::X86_64 => "Epitaph kernel entered",
        Target::Aarch64 => "Epitaph loader hello from UEFI",
    }
}

fn qemu_output_text(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(stderr));
    text
}
