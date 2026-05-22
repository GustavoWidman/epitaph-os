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
use crate::platform::{ExceptionKind, Target};

pub(crate) const CASES: &[ExceptionCase] = &[
    ExceptionCase::BREAKPOINT_X86_64,
    ExceptionCase::BREAKPOINT_AARCH64,
    ExceptionCase::PAGE_FAULT_X86_64,
    ExceptionCase::PAGE_FAULT_AARCH64,
    ExceptionCase::UNDEFINED_INSTRUCTION_X86_64,
    ExceptionCase::UNDEFINED_INSTRUCTION_AARCH64,
];

pub(super) fn test_exception_case(case: ExceptionCase) -> Result<(), String> {
    let image_path = case.image_path();
    image_with_features(case.target, image_path.clone(), &["gdbstub-exception-test"])?;
    test_qemu_gdbstub_exception(case, &image_path)
}

#[derive(Clone, Copy)]
pub(crate) struct ExceptionCase {
    pub id: &'static str,
    pub target: Target,
    pub kind: ExceptionKind,
}

impl ExceptionCase {
    pub(crate) const BREAKPOINT_X86_64: Self = Self {
        id: "exception::breakpoint::x86_64",
        target: Target::X86_64,
        kind: ExceptionKind::Breakpoint,
    };

    pub(crate) const BREAKPOINT_AARCH64: Self = Self {
        id: "exception::breakpoint::aarch64",
        target: Target::Aarch64,
        kind: ExceptionKind::Breakpoint,
    };

    pub(crate) const PAGE_FAULT_X86_64: Self = Self {
        id: "exception::page_fault::x86_64",
        target: Target::X86_64,
        kind: ExceptionKind::PageFault,
    };

    pub(crate) const PAGE_FAULT_AARCH64: Self = Self {
        id: "exception::page_fault::aarch64",
        target: Target::Aarch64,
        kind: ExceptionKind::PageFault,
    };

    pub(crate) const UNDEFINED_INSTRUCTION_X86_64: Self = Self {
        id: "exception::undefined_instruction::x86_64",
        target: Target::X86_64,
        kind: ExceptionKind::UndefinedInstruction,
    };

    pub(crate) const UNDEFINED_INSTRUCTION_AARCH64: Self = Self {
        id: "exception::undefined_instruction::aarch64",
        target: Target::Aarch64,
        kind: ExceptionKind::UndefinedInstruction,
    };

    fn image_path(self) -> std::path::PathBuf {
        self.target.gdbstub_exception_image_path(self.kind)
    }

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
            (ExceptionKind::PageFault, Target::X86_64) => Some(0xffff_8000_0000_0000),
            (ExceptionKind::PageFault, Target::Aarch64) => Some(0),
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
                " aarch64_esr_el1=0x0000000096000007 aarch64_ec=0x25 aarch64_iss=0x0000007"
            }
            (ExceptionKind::UndefinedInstruction, Target::Aarch64) => {
                " aarch64_esr_el1=0x0000000002000000 aarch64_ec=0x00 aarch64_iss=0x0000000"
            }
        }
    }
}

fn test_qemu_gdbstub_exception(case: ExceptionCase, image_path: &Path) -> Result<(), String> {
    let firmware_vars = prepare_firmware_vars(case.target)?;
    let runtime_image = prepare_runtime_image(case.target, image_path)?;
    let gdbstub_addr = reserve_local_addr()?;
    let mut command = qemu_command(case.target, &firmware_vars, &runtime_image)?;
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

        let patch_point = resolve_patch_point(case.target)?;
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
            &expected_report,
        )?;

        Ok(())
    })();

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    result
}

fn resolve_patch_point(target: Target) -> Result<u64, String> {
    resolve_kernel_symbol_for_target(target, "gdbstub_exception_patch_point")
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
