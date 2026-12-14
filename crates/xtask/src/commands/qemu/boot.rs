use std::io::Write;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::Instant;

use super::command::{boot_timeout, prepare_firmware_vars, prepare_runtime_image, qemu_command};
use super::output::{
    qemu_output_text, spawn_stderr_reader, spawn_stdout_reader, stop_qemu, wait_for_output,
};
use crate::commands::image::image_with_features;
use crate::platform::Target;

pub(crate) const MARKER_CASES: &[BootMarkerCase] = &[
    BootMarkerCase::new("boot::x86_64", Target::X86_64, &[], Marker::BootLine),
    BootMarkerCase::new("boot::aarch64", Target::Aarch64, &[], Marker::BootLine),
    BootMarkerCase::new("mm::x86_64", Target::X86_64, &["ktest"], Marker::MM_PASSED),
    BootMarkerCase::new(
        "mm::aarch64",
        Target::Aarch64,
        &["ktest"],
        Marker::MM_PASSED,
    ),
    BootMarkerCase::new(
        "user_mm::x86_64",
        Target::X86_64,
        &["ktest"],
        Marker::USER_MM_PASSED,
    ),
    BootMarkerCase::new(
        "user_mm::aarch64",
        Target::Aarch64,
        &["ktest"],
        Marker::USER_MM_PASSED,
    ),
    BootMarkerCase::new(
        "exec::x86_64",
        Target::X86_64,
        &["ktest"],
        Marker::EXEC_PASSED,
    ),
    BootMarkerCase::new(
        "exec::aarch64",
        Target::Aarch64,
        &["ktest"],
        Marker::EXEC_PASSED,
    ),
    BootMarkerCase::new(
        "sched::x86_64",
        Target::X86_64,
        &["ktest"],
        Marker::SCHED_PASSED,
    ),
    BootMarkerCase::new(
        "sched::aarch64",
        Target::Aarch64,
        &["ktest"],
        Marker::SCHED_PASSED,
    ),
    BootMarkerCase::new(
        "console_input::x86_64",
        Target::X86_64,
        &["ktest"],
        Marker::CONSOLE_ECHO,
    )
    .with_input(CONSOLE_INPUT),
    BootMarkerCase::new(
        "console_input::aarch64",
        Target::Aarch64,
        &["ktest"],
        Marker::CONSOLE_ECHO,
    )
    .with_input(CONSOLE_INPUT),
];

const CONSOLE_INPUT: SerialInput = SerialInput {
    after: "Epitaph ktest console ready",
    send: "hello from xtask\n",
};

/// Serial output that ends a test early as a failure.
const FAILURE_LINES: &[&str] = &[
    "Epitaph panic:",
    "Epitaph boot failed:",
    "Epitaph exception kind=",
    "Epitaph ktest mm failed:",
    "Epitaph ktest user_mm failed:",
    "Epitaph ktest exec failed:",
    "Epitaph ktest sched failed:",
    "Epitaph ktest console failed:",
];

#[derive(Clone, Copy)]
pub(crate) struct BootMarkerCase {
    pub id: &'static str,
    pub target: Target,
    features: &'static [&'static str],
    marker: Marker,
    input: Option<SerialInput>,
}

/// Bytes written to the serial console once the kernel prints a line.
#[derive(Clone, Copy)]
struct SerialInput {
    after: &'static str,
    send: &'static str,
}

impl BootMarkerCase {
    const fn new(
        id: &'static str,
        target: Target,
        features: &'static [&'static str],
        marker: Marker,
    ) -> Self {
        Self {
            id,
            target,
            features,
            marker,
            input: None,
        }
    }

    const fn with_input(self, input: SerialInput) -> Self {
        Self {
            input: Some(input),
            ..self
        }
    }
}

#[derive(Clone, Copy)]
enum Marker {
    /// `Epitaph kernel entered entry=0x.. memory_total_kib=N memory_free_kib=N
    /// initrd_bytes=N` with the entry in the kernel image half, plausible
    /// memory figures and the initramfs the image carries.
    BootLine,
    Line(&'static str),
}

impl Marker {
    const MM_PASSED: Self = Self::Line("Epitaph ktest mm passed");
    const USER_MM_PASSED: Self = Self::Line("Epitaph ktest user_mm passed");
    const EXEC_PASSED: Self = Self::Line("Epitaph ktest exec passed");
    const SCHED_PASSED: Self = Self::Line("Epitaph ktest sched passed");
    const CONSOLE_ECHO: Self = Self::Line("Epitaph console echo: hello from xtask");

    fn matches(self, line: &str) -> bool {
        match self {
            Self::BootLine => boot_line_matches(line),
            Self::Line(expected) => line == expected,
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::BootLine => {
                "Epitaph kernel entered entry=0xffffffff8... memory_total_kib=N memory_free_kib=N initrd_bytes=N"
            }
            Self::Line(expected) => expected,
        }
    }
}

fn boot_line_matches(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("Epitaph kernel entered ") else {
        return false;
    };
    let mut entry = None;
    let mut total = None;
    let mut free = None;
    let mut initrd = None;
    for field in rest.split(' ') {
        match field.split_once('=') {
            Some(("entry", value)) => {
                entry = value
                    .strip_prefix("0x")
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            }
            Some(("memory_total_kib", value)) => total = value.parse::<u64>().ok(),
            Some(("memory_free_kib", value)) => free = value.parse::<u64>().ok(),
            Some(("initrd_bytes", value)) => initrd = value.parse::<u64>().ok(),
            _ => return false,
        }
    }
    matches!(
        (entry, total, free, initrd),
        (Some(entry), Some(total), Some(free), Some(initrd))
            if entry >= 0xffff_ffff_8000_0000 && free > 0 && free <= total && initrd > 0
    )
}

pub(super) fn test_marker_case(case: BootMarkerCase) -> Result<(), String> {
    let image_path = case.target.image_path();
    image_with_features(case.target, image_path.clone(), case.features)?;

    let firmware_vars = prepare_firmware_vars(case.target)?;
    let runtime_image = prepare_runtime_image(case.target, &image_path)?;
    let mut command = qemu_command(case.target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if case.input.is_some() {
        command.stdin(Stdio::piped());
    }

    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to start qemu for {}: {err}", case.target.as_str()))?;
    let mut pending_input = case.input.zip(child.stdin.take());
    let (tx, rx) = mpsc::channel();
    spawn_stdout_reader(child.stdout.take().expect("piped stdout"), tx.clone());
    spawn_stderr_reader(child.stderr.take().expect("piped stderr"), tx);

    let deadline = Instant::now() + boot_timeout();
    let mut stdout_bytes = Vec::new();
    let mut stderr_text = String::new();
    let result = loop {
        let text = String::from_utf8_lossy(&stdout_bytes);
        let complete = &text[..text.rfind('\n').map_or(0, |end| end + 1)];
        let mut lines = complete.lines().map(|line| line.trim_end_matches('\r'));
        if let Some(failure) = lines
            .clone()
            .find(|line| FAILURE_LINES.iter().any(|prefix| line.starts_with(prefix)))
        {
            break Err(format!("kernel reported failure: {failure}"));
        }
        if lines.clone().any(|line| case.marker.matches(line)) {
            println!("OK observed {}", case.marker.description());
            break Ok(());
        }
        if let Some((input, stdin)) = &mut pending_input {
            if lines.any(|line| line == input.after) {
                if let Err(err) = stdin.write_all(input.send.as_bytes()).and(stdin.flush()) {
                    break Err(format!("failed to write to the serial console: {err}"));
                }
                println!("OK sent {:?} after {}", input.send, input.after);
                pending_input = None;
            }
        }
        if let Err(err) = wait_for_output(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
        ) {
            break Err(format!("{err}\nexpected {}", case.marker.description()));
        }
    };

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    result.map_err(|err| format!("{err}\n{}", qemu_output_text(&stdout_bytes, &stderr_text)))
}
