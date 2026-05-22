use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::command::{boot_timeout, prepare_firmware_vars, prepare_runtime_image, qemu_command};
use super::output::{
    spawn_stderr_reader, spawn_stdout_reader, stop_qemu, stop_spawned_qemu,
    wait_for_serial_contains,
};
use super::symbol::resolve_kernel_symbol_for_target;
use crate::commands::image::image_with_features;
use crate::gdbstub::GdbClient;
use crate::platform::Target;

pub(super) fn test_exception_breakpoint(target: Target) -> Result<(), String> {
    let image_path = target.gdbstub_breakpoint_image_path();
    image_with_features(target, image_path.clone(), &["gdbstub-breakpoint-test"])?;
    test_qemu_gdbstub_breakpoint(target, &image_path)
}

fn test_qemu_gdbstub_breakpoint(target: Target, image_path: &Path) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, image_path)?;
    let gdbstub_addr = reserve_local_addr()?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args([
        "-display",
        "none",
        "-no-reboot",
        "-no-shutdown",
        "-gdb",
        &format!("tcp:127.0.0.1:{}", gdbstub_addr.port()),
    ]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu breakpoint test for {}: {err}",
            target.as_str()
        )
    })?;

    let stdout = child.stdout.take().ok_or_else(|| {
        stop_spawned_qemu(&mut child);
        "failed to capture qemu stdout".to_string()
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        stop_spawned_qemu(&mut child);
        "failed to capture qemu stderr".to_string()
    })?;

    let (tx, rx) = mpsc::channel();
    spawn_stdout_reader(stdout, tx.clone());
    spawn_stderr_reader(stderr, tx);

    let deadline = Instant::now() + boot_timeout();
    let mut stdout_bytes = Vec::new();
    let mut stderr_text = String::new();

    let result = (|| {
        wait_for_serial_contains(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
            b"Epitaph kernel entered",
            "kernel entry",
        )?;

        let patch_point = resolve_patch_point(target)?;
        let mut client = GdbClient::connect(gdbstub_addr, Duration::from_secs(5))?;
        let stop_reply = client.interrupt()?;
        if !stop_reply.starts_with('T') && !stop_reply.starts_with('S') {
            return Err(format!(
                "gdbstub returned unexpected stop reply: {stop_reply}"
            ));
        }
        client.write_memory(patch_point, breakpoint_patch_bytes(target))?;
        client.continue_exec()?;

        let expected_report =
            format!("Epitaph exception kind=breakpoint ip=0x{patch_point:016x}\r\n");
        wait_for_serial_contains(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
            expected_report.as_bytes(),
            "breakpoint exception report",
        )?;

        Ok(())
    })();

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    result
}

fn resolve_patch_point(target: Target) -> Result<u64, String> {
    resolve_kernel_symbol_for_target(target, "gdbstub_breakpoint_patch_point")
}

fn breakpoint_patch_bytes(target: Target) -> &'static [u8] {
    match target {
        Target::X86_64 => &[0xcc],
        Target::Aarch64 => &[0x00, 0x00, 0x20, 0xd4],
    }
}

fn reserve_local_addr() -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|err| format!("failed to reserve local gdbstub port: {err}"))?;
    let addr = listener
        .local_addr()
        .map_err(|err| format!("failed to read reserved gdbstub port: {err}"))?;
    drop(listener);
    Ok(addr)
}
