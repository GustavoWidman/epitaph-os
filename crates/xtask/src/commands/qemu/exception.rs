use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::command::{
    prepare_firmware_vars, prepare_runtime_image, qemu_command, scaled, DEFAULT_MEMORY,
};
use super::output::{
    qemu_output_text, spawn_stderr_reader, spawn_stdout_reader, stop_qemu, stop_spawned_qemu,
    wait_for_serial_contains,
};
use crate::elf::resolve_kernel_symbol;
use crate::gdbstub::GdbClient;
use crate::platform::{ExceptionKind, Target};

/// Boots the `probe` kernel in `image`, patches a faulting instruction in
/// through the gdbstub and waits for the kernel's exception report. Returns
/// the outcome and the console output.
pub(crate) fn run_exception_test(
    target: Target,
    kind: ExceptionKind,
    image: &Path,
    kernel: &Path,
    work_dir: &Path,
    cpus: u32,
) -> (Result<(), String>, String) {
    let case = ExceptionCase { target, kind, cpus };
    let mut output = String::new();
    let result = (|| {
        let firmware_vars = prepare_firmware_vars(target, work_dir)?;
        let runtime_image = prepare_runtime_image(work_dir, image)?;
        test_qemu_gdbstub_exception(case, kernel, &firmware_vars, &runtime_image, &mut output)
    })();
    // The QEMU helpers append the whole console to their errors; the log
    // keeps it, the reason needs only the first line.
    let result = result.map_err(|err| err.lines().next().unwrap_or_default().to_string());
    (result, output)
}

#[derive(Clone, Copy)]
struct ExceptionCase {
    target: Target,
    kind: ExceptionKind,
    cpus: u32,
}

impl ExceptionCase {
    fn patch_bytes(self) -> Vec<u8> {
        self.kind.patch_bytes_for_target(self.target)
    }

    fn expected_report(self, patch_point: u64) -> String {
        let mut report = format!("Epitaph exception kind={}", self.kind.as_str());
        if let Some(fault_address) = self.expected_fault_address() {
            report.push_str(&format!(" fault_addr=0x{fault_address:016x}"));
        }
        report.push_str(&format!(" ip=0x{patch_point:016x}"));
        report.push_str(self.expected_raw_metadata());
        report.push_str("\r\n");
        report
    }

    fn expected_fault_address(self) -> Option<u64> {
        match (self.kind, self.target) {
            (ExceptionKind::PageFault, Target::X86_64) => Some(0x10_0000),
            (ExceptionKind::PageFault, Target::Aarch64) => Some(0x4000_0000),
            _ => None,
        }
    }

    fn expected_raw_metadata(self) -> &'static str {
        match (self.kind, self.target) {
            (ExceptionKind::Breakpoint, Target::X86_64) => " x86_vector=0x03",
            (ExceptionKind::PageFault, Target::X86_64) => {
                " x86_vector=0x0e x86_error_code=0x0000000000000000"
            }
            (ExceptionKind::UndefinedInstruction, Target::X86_64) => " x86_vector=0x06",
            (ExceptionKind::Breakpoint, Target::Aarch64) => {
                " aarch64_esr_el1=0x00000000f2000000 aarch64_ec=0x3c aarch64_iss=0x0000000"
            }
            (ExceptionKind::PageFault, Target::Aarch64) => {
                " aarch64_esr_el1=0x0000000096000004 aarch64_ec=0x25 aarch64_iss=0x0000004"
            }
            (ExceptionKind::UndefinedInstruction, Target::Aarch64) => {
                " aarch64_esr_el1=0x0000000002000000 aarch64_ec=0x00 aarch64_iss=0x0000000"
            }
        }
    }
}

fn test_qemu_gdbstub_exception(
    case: ExceptionCase,
    kernel: &Path,
    firmware_vars: &Path,
    runtime_image: &Path,
    output: &mut String,
) -> Result<(), String> {
    let gdbstub_addr = reserve_local_addr()?;
    let mut command = qemu_command(
        case.target,
        firmware_vars,
        runtime_image,
        None,
        DEFAULT_MEMORY,
        case.cpus,
    )?;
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
            "failed to start qemu exception test for {}: {err}",
            case.target.as_str()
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

    let deadline = Instant::now() + scaled(Duration::from_secs(60));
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
        )?;

        let patch_point = resolve_patch_point(kernel)?;
        let mut client = GdbClient::connect(gdbstub_addr, Duration::from_secs(5))?;
        let stop_reply = client.interrupt()?;
        if !stop_reply.starts_with('T') && !stop_reply.starts_with('S') {
            return Err(format!(
                "gdbstub returned unexpected stop reply: {stop_reply}"
            ));
        }
        client.write_memory(patch_point, &case.patch_bytes())?;
        client.continue_exec()?;

        let expected_report = case.expected_report(patch_point);
        wait_for_serial_contains(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
            expected_report.as_bytes(),
        )?;

        Ok(())
    })();

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    *output = qemu_output_text(&stdout_bytes, &stderr_text);
    result
}

fn resolve_patch_point(kernel: &Path) -> Result<u64, String> {
    let bytes =
        fs::read(kernel).map_err(|err| format!("failed to read {}: {err}", kernel.display()))?;
    resolve_kernel_symbol(&bytes, "gdbstub_exception_patch_point")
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
