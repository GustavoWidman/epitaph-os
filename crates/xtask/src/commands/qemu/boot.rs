use std::path::Path;
use std::process::{Child, Stdio};
use std::thread;
use std::time::Instant;

use super::command::{boot_timeout, prepare_firmware_vars, prepare_runtime_image, qemu_command};
use crate::commands::image::image_with_features;
use crate::platform::Target;

pub(super) fn test_boot(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    image_with_features(target, image_path.clone(), &[])?;
    test_qemu_image_marker(target, &image_path, boot_marker())
}

pub(super) fn test_memory(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    image_with_features(target, image_path.clone(), &[])?;
    test_qemu_image_marker(target, &image_path, memory_marker())
}

pub(super) fn test_mmu(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    image_with_features(target, image_path.clone(), &[])?;
    test_qemu_image_marker(target, &image_path, mmu_marker())
}

fn test_qemu_image_marker(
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
            "failed to start qemu marker test for {}: {err}",
            target.as_str()
        )
    })?;

    wait_for_marker(child, boot_timeout(), expected)
}

fn wait_for_marker(
    mut child: Child,
    timeout: std::time::Duration,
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
                println!("qemu marker test observed {expected}");
                Ok(())
            } else {
                Err(format!(
                    "qemu marker test timed out before marker {expected:?}\n{text}"
                ))
            };
        }

        thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn boot_marker() -> &'static str {
    "Epitaph kernel entered"
}

fn memory_marker() -> &'static str {
    "Epitaph pmm smoke free=ok"
}

fn mmu_marker() -> &'static str {
    "Epitaph mmu smoke introspect=ok"
}

fn qemu_output_text(stdout: &[u8], stderr: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(stderr));
    text
}
