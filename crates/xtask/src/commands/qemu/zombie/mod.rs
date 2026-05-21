mod protocol;

use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::Instant;

use super::command::{boot_timeout, prepare_firmware_vars, prepare_runtime_image, qemu_command};
use super::output::{
    qemu_output_text, spawn_stderr_reader, spawn_stdout_reader, stop_qemu, stop_spawned_qemu,
    wait_for_output, wait_for_serial_contains, QemuOutput,
};
use super::symbol::resolve_kernel_symbol_for_target;
use crate::commands::image::image_with_features;
use crate::platform::Target;

use self::protocol::{
    ExpectedTrap, TrapKind, ZombieCall, ZombieCallReply, ZombieRequest, ZombieTrapReply,
    CALL_REPLY_LEN, TRAP_REPLY_LEN,
};

pub(super) fn test_zombie_named_call(target: Target) -> Result<(), String> {
    let image_path = target.zombie_image_path();
    image_with_features(target, image_path.clone(), &["zombie-test"])?;
    test_qemu_zombie(target, &image_path, zombie_named_call_request(target)?)
}

pub(super) fn test_zombie_exec_breakpoint(target: Target) -> Result<(), String> {
    if !matches!(target, Target::X86_64) {
        return Err(format!(
            "zombie exec test is unsupported for {}",
            target.as_str()
        ));
    }

    let image_path = target.zombie_image_path();
    image_with_features(target, image_path.clone(), &["zombie-test"])?;
    test_qemu_zombie(
        target,
        &image_path,
        ZombieRequest::Exec {
            bytes: vec![0xcc],
            expected: ExpectedTrap {
                status: 0,
                kind: TrapKind::Breakpoint,
                trapped: true,
            },
        },
    )
}

fn test_qemu_zombie(
    target: Target,
    image_path: &Path,
    request: ZombieRequest,
) -> Result<(), String> {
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

    let mut stdin = child.stdin.take().ok_or_else(|| {
        stop_spawned_qemu(&mut child);
        "failed to capture qemu stdin".to_string()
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
        wait_for_ready(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
        )?;

        stdin
            .write_all(&request.encode())
            .and_then(|()| stdin.flush())
            .map_err(|err| format!("failed to write zombie request frame to qemu: {err}"))?;

        match request {
            ZombieRequest::Call(call) => {
                let reply = read_call_reply(
                    &mut child,
                    &rx,
                    deadline,
                    &mut stdout_bytes,
                    &mut stderr_text,
                )?;
                if reply.status != 0 {
                    return Err(format!(
                        "qemu zombie test returned status {}\n{}",
                        reply.status,
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.result != call.expected_result {
                    return Err(format!(
                        "qemu zombie test returned {}, expected {}\n{}",
                        reply.result,
                        call.expected_result,
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }

                println!("OK {} -> {}", call.symbol, reply.result);
            }
            ZombieRequest::Exec { expected, .. } => {
                let reply = read_trap_reply(
                    &mut child,
                    &rx,
                    deadline,
                    &mut stdout_bytes,
                    &mut stderr_text,
                )?;
                if reply.status != expected.status {
                    return Err(format!(
                        "qemu zombie exec status {} did not match {}\n{}",
                        reply.status,
                        expected.status,
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.kind != expected.kind {
                    return Err(format!(
                        "qemu zombie exec kind {:?} did not match {:?}\n{}",
                        reply.kind,
                        expected.kind,
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.trapped != expected.trapped {
                    return Err(format!(
                        "qemu zombie exec trapped={} did not match {}\n{}",
                        reply.trapped,
                        expected.trapped,
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if matches!(reply.kind, TrapKind::Breakpoint) && reply.ip == 0 {
                    return Err(format!(
                        "qemu zombie exec reply reported breakpoint with zero ip\n{}",
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }
                if reply.fault_addr != 0 {
                    return Err(format!(
                        "qemu zombie exec reply reported unexpected fault address 0x{:016x}\n{}",
                        reply.fault_addr,
                        qemu_output_text(&stdout_bytes, &stderr_text)
                    ));
                }

                println!("OK exec {:?} ip=0x{:016x}", reply.kind, reply.ip);
            }
        }

        Ok(())
    })();

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    result
}

fn zombie_named_call_request(target: Target) -> Result<ZombieRequest, String> {
    let symbol = "zombie_named_call_probe_add_u64";
    let args = [20, 22, 0, 0];
    let address = resolve_kernel_symbol_for_target(target, symbol)?;

    Ok(ZombieRequest::Call(ZombieCall {
        symbol,
        address,
        argc: 2,
        args,
        expected_result: 42,
    }))
}

fn wait_for_ready(
    child: &mut std::process::Child,
    rx: &mpsc::Receiver<QemuOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<(), String> {
    wait_for_serial_contains(
        child,
        rx,
        deadline,
        stdout_bytes,
        stderr_text,
        b"EPITAPH TEST/1 ready\r\n",
        "zombie ready marker",
    )
}

fn read_call_reply(
    child: &mut std::process::Child,
    rx: &mpsc::Receiver<QemuOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<ZombieCallReply, String> {
    let start = stdout_bytes.len();
    while stdout_bytes.len() - start < CALL_REPLY_LEN {
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }

    let reply = &stdout_bytes[start..start + CALL_REPLY_LEN];
    if &reply[..4] != b"RET " {
        return Err(format!(
            "qemu zombie test returned invalid call reply header\n{}",
            qemu_output_text(stdout_bytes, stderr_text)
        ));
    }

    Ok(protocol::parse_call_reply(reply))
}

fn read_trap_reply(
    child: &mut std::process::Child,
    rx: &mpsc::Receiver<QemuOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
) -> Result<ZombieTrapReply, String> {
    let start = stdout_bytes.len();
    while stdout_bytes.len() - start < TRAP_REPLY_LEN {
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }

    let reply = &stdout_bytes[start..start + TRAP_REPLY_LEN];
    if &reply[..4] != b"TRP " {
        return Err(format!(
            "qemu zombie test returned invalid trap reply header\n{}",
            qemu_output_text(stdout_bytes, stderr_text)
        ));
    }

    protocol::parse_trap_reply(reply)
}
