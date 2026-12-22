use std::fs;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::command::{
    boot_disk_args, prepare_firmware_vars, prepare_runtime_image, qemu_command, scaled,
    screen_args, Machine, HEADLESS,
};
use super::output::{
    qemu_output_text, spawn_stderr_reader, spawn_stdout_reader, stop_qemu, stop_spawned_qemu,
    wait_for_output, wait_for_serial_contains, QemuOutput,
};
use crate::elf::resolve_kernel_symbol;
use crate::gdbstub::{GdbClient, GdbSocket};
use crate::image::set_kernel_options;
use crate::monitor::Monitor;
use crate::picture::read_text;
use crate::platform::{ExceptionKind, Target};
use crate::stop::{failure, STOPPED};

/// Boots the `ktest` kernel in `image` to wait, patches a faulting instruction in
/// through the gdbstub and waits for the kernel's exception report, on the
/// console and on the screen. Returns the outcome and the console output.
pub(crate) fn run_exception_test(
    machine: Machine,
    kind: ExceptionKind,
    image: &Path,
    kernel: &Path,
    work_dir: &Path,
) -> (Result<(), String>, String) {
    let case = ExceptionCase { machine, kind };
    let mut output = String::new();
    let result = (|| {
        let firmware_vars = prepare_firmware_vars(machine.target, work_dir)?;
        let runtime_image = prepare_runtime_image(work_dir, image)?;
        let options = format!("{} probe", machine.target.serial_console());
        set_kernel_options(machine.target, &runtime_image, &options, work_dir)?;
        let picture = work_dir.join("screen.ppm");
        test_qemu_gdbstub_exception(
            case,
            kernel,
            &firmware_vars,
            &runtime_image,
            &picture,
            &mut output,
        )
    })();
    // The QEMU helpers append the whole console to their errors; the log
    // keeps it, the reason needs only the first line.
    let result = result.map_err(|err| err.lines().next().unwrap_or_default().to_string());
    (result, output)
}

#[derive(Clone, Copy)]
struct ExceptionCase<'a> {
    machine: Machine<'a>,
    kind: ExceptionKind,
}

impl ExceptionCase<'_> {
    fn patch_bytes(self) -> Vec<u8> {
        self.kind.patch_bytes_for_target(self.machine.target)
    }

    /// The report of the exception, up to the address for an overflow, whose
    /// stack may be anywhere.
    fn expected_report(self, patch_point: u64) -> String {
        let mut report = format!("Epitaph exception kind={}", self.kind.as_str());
        if self.kind == ExceptionKind::StackOverflow {
            report.push_str(" fault_addr=0xffff");
            return report;
        }
        if let Some(fault_address) = self.expected_fault_address() {
            report.push_str(&format!(" fault_addr=0x{fault_address:016x}"));
        }
        report.push_str(&format!(" ip=0x{patch_point:016x}"));
        report.push_str(self.expected_raw_metadata());
        report.push_str("\r\n");
        report
    }

    fn expected_fault_address(self) -> Option<u64> {
        match (self.kind, self.machine.target) {
            (ExceptionKind::PageFault, Target::X86_64) => Some(0x10_0000),
            (ExceptionKind::PageFault, Target::Aarch64) => Some(0x4000_0000),
            _ => None,
        }
    }

    fn expected_raw_metadata(self) -> &'static str {
        match (self.kind, self.machine.target) {
            (ExceptionKind::StackOverflow, _) => "",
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
    picture: &Path,
    output: &mut String,
) -> Result<(), String> {
    let gdb = GdbSocket::new();
    let mut command = qemu_command(
        case.machine,
        firmware_vars,
        &boot_disk_args(case.machine.target, None, runtime_image)?,
    )?;
    command.args(HEADLESS).arg("-no-shutdown");
    command.args(gdb.args()?);
    let monitor = Monitor::new();
    command.args(monitor.args()?);
    command.args(screen_args(case.machine.target));
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu exception test for {}: {err}",
            case.machine.target.as_str()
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
        wait_for_console(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
            "Epitaph kernel entered",
        )?;

        let ProbeSymbols { patch_point, armed } = resolve_probe_symbols(kernel)?;
        let mut client = GdbClient::connect(&gdb, Duration::from_secs(5))?;
        let stop_reply = client.interrupt()?;
        if !stop_reply.starts_with('T') && !stop_reply.starts_with('S') {
            return Err(format!(
                "gdbstub returned unexpected stop reply: {stop_reply}"
            ));
        }
        // The probe loop calls the patch point only once armed, so no CPU
        // stands between two of the instructions the patch replaces.
        client.write_memory(patch_point, &case.patch_bytes())?;
        client.write_memory(armed, &[1])?;
        client.continue_exec()?;

        // The second line has the calls: at least the probe's loop.
        let stopped = format!("Epitaph stopped at {patch_point:#x} in 0x");
        let report = case.expected_report(patch_point);
        wait_for_console(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
            &report,
        )?;
        wait_for_serial_contains(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
            stopped.as_bytes(),
        )?;
        wait_for_screen(&monitor, deadline, picture, &[report.trim_end(), &stopped])
    })();

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    *output = qemu_output_text(&stdout_bytes, &stderr_text);
    result
}

/// Waits until the console shows `expected`. A report of any other panic or
/// exception fails at once, as the kernel stands still after it and nothing
/// more comes: the line of its calls gets [`STOP_GRACE`] to arrive for the
/// log.
fn wait_for_console(
    child: &mut Child,
    rx: &mpsc::Receiver<QemuOutput>,
    deadline: Instant,
    stdout_bytes: &mut Vec<u8>,
    stderr_text: &mut String,
    expected: &str,
) -> Result<(), String> {
    loop {
        let console = String::from_utf8_lossy(stdout_bytes);
        if console.contains(expected) {
            return Ok(());
        }
        if let Some(failed) = failure(&console) {
            let reason = format!(
                "the kernel reported {failed:?} while the test waited for {:?}",
                expected.trim_end()
            );
            let grace = deadline.min(Instant::now() + scaled(STOP_GRACE));
            while !has_stop_line(stdout_bytes) {
                if wait_for_output(child, rx, grace, stdout_bytes, stderr_text).is_err() {
                    break;
                }
            }
            return Err(reason);
        }
        wait_for_output(child, rx, deadline, stdout_bytes, stderr_text)?;
    }
}

/// Whether the console holds the whole line of the calls behind a stop.
fn has_stop_line(stdout_bytes: &[u8]) -> bool {
    let console = String::from_utf8_lossy(stdout_bytes);
    console
        .split_once(STOPPED)
        .is_some_and(|(_, rest)| rest.contains('\n'))
}

/// How long the kernel has to print the calls behind an exception it was
/// not meant to raise.
const STOP_GRACE: Duration = Duration::from_secs(3);

/// Waits until the machine's screen shows every part of `expected`, whose
/// spaces do not count, as a line may go on in the next row. `picture` is the
/// last look at the screen.
fn wait_for_screen(
    monitor: &Monitor,
    deadline: Instant,
    picture: &Path,
    expected: &[&str],
) -> Result<(), String> {
    let dense = |text: &str| text.split_whitespace().collect::<String>();
    let mut commands = monitor.connect()?;
    loop {
        commands.take_picture(picture)?;
        let text = dense(&read_text(picture)?);
        let Some(missing) = expected.iter().find(|part| !text.contains(&dense(part))) else {
            return Ok(());
        };
        if Instant::now() >= deadline {
            return Err(format!("the screen does not show {missing:?}"));
        }
        thread::sleep(SCREEN_POLL);
    }
}

/// How often the screen is looked at.
const SCREEN_POLL: Duration = Duration::from_millis(100);

/// Where the kernel's probe loop has the instructions a test replaces, and
/// the byte that lets the loop run them.
struct ProbeSymbols {
    patch_point: u64,
    armed: u64,
}

fn resolve_probe_symbols(kernel: &Path) -> Result<ProbeSymbols, String> {
    let bytes =
        fs::read(kernel).map_err(|err| format!("failed to read {}: {err}", kernel.display()))?;
    Ok(ProbeSymbols {
        patch_point: resolve_kernel_symbol(&bytes, "gdbstub_exception_patch_point")?,
        armed: resolve_kernel_symbol(&bytes, "gdbstub_exception_armed")?,
    })
}
