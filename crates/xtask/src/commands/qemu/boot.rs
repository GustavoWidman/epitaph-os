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
    BootMarkerCase::new("boot::x86_64", Target::X86_64, &[], BOOT),
    BootMarkerCase::new("boot::aarch64", Target::Aarch64, &[], BOOT),
    BootMarkerCase::new("mm::x86_64", Target::X86_64, &["ktest"], MM),
    BootMarkerCase::new("mm::aarch64", Target::Aarch64, &["ktest"], MM),
    BootMarkerCase::new("user_mm::x86_64", Target::X86_64, &["ktest"], USER_MM),
    BootMarkerCase::new("user_mm::aarch64", Target::Aarch64, &["ktest"], USER_MM),
    BootMarkerCase::new("exec::x86_64", Target::X86_64, &["ktest"], EXEC),
    BootMarkerCase::new("exec::aarch64", Target::Aarch64, &["ktest"], EXEC),
    BootMarkerCase::new("sched::x86_64", Target::X86_64, &["ktest"], SCHED),
    BootMarkerCase::new("sched::aarch64", Target::Aarch64, &["ktest"], SCHED),
    BootMarkerCase::new(
        "console_input::x86_64",
        Target::X86_64,
        &["ktest"],
        CONSOLE_INPUT,
    ),
    BootMarkerCase::new(
        "console_input::aarch64",
        Target::Aarch64,
        &["ktest"],
        CONSOLE_INPUT,
    ),
    BootMarkerCase::new("init::x86_64", Target::X86_64, &[], INIT),
    BootMarkerCase::new("init::aarch64", Target::Aarch64, &[], INIT),
    BootMarkerCase::new("shell::x86_64", Target::X86_64, &[], SHELL),
    BootMarkerCase::new("shell::aarch64", Target::Aarch64, &[], SHELL),
];

const BOOT: &[Step] = &[Step::Expect(Marker::BootLine)];
const MM: &[Step] = &[Step::Expect(Marker::Line("Epitaph ktest mm passed"))];
const USER_MM: &[Step] = &[Step::Expect(Marker::Line("Epitaph ktest user_mm passed"))];
const EXEC: &[Step] = &[Step::Expect(Marker::Line("Epitaph ktest exec passed"))];
const SCHED: &[Step] = &[Step::Expect(Marker::Line("Epitaph ktest sched passed"))];
const CONSOLE_INPUT: &[Step] = &[
    Step::Expect(Marker::Line("Epitaph ktest console ready")),
    Step::Send("hello from xtask\n"),
    Step::Expect(Marker::Line("Epitaph console echo: hello from xtask")),
];
const INIT: &[Step] = &[Step::Expect(Marker::Line("epitaph init started"))];
/// Builtins only: the shell evaluates arithmetic and changes directory
/// without starting another program.
const SHELL: &[Step] = &[
    Step::Expect(Marker::Prompt),
    Step::Send("echo hello-$((6*7))\n"),
    Step::Expect(Marker::Line("hello-42")),
    Step::Expect(Marker::Prompt),
    Step::Send("cd /etc; pwd\n"),
    Step::Expect(Marker::Line("/etc")),
];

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
    "Epitaph init failed:",
    "Epitaph init exited",
    "Epitaph process killed",
];

#[derive(Clone, Copy)]
pub(crate) struct BootMarkerCase {
    pub id: &'static str,
    pub target: Target,
    features: &'static [&'static str],
    script: &'static [Step],
}

/// One step of a test: wait for output past what earlier steps matched,
/// or write to the serial console.
#[derive(Clone, Copy)]
enum Step {
    Expect(Marker),
    Send(&'static str),
}

impl BootMarkerCase {
    const fn new(
        id: &'static str,
        target: Target,
        features: &'static [&'static str],
        script: &'static [Step],
    ) -> Self {
        Self {
            id,
            target,
            features,
            script,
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
    /// A shell prompt: output that ends in `# ` with no newline after it.
    Prompt,
}

impl Marker {
    /// Where the match ends in `output`, which starts where the last step
    /// stopped.
    fn find(self, output: &str) -> Option<usize> {
        if let Self::Prompt = self {
            let line_start = output.rfind('\n').map_or(0, |newline| newline + 1);
            return output[line_start..].ends_with("# ").then_some(output.len());
        }
        let mut offset = 0;
        for line in output.split_inclusive('\n') {
            offset += line.len();
            let Some(line) = line.strip_suffix('\n') else {
                break;
            };
            let line = line.trim_end_matches('\r');
            let matched = match self {
                Self::BootLine => boot_line_matches(line),
                Self::Line(expected) => line == expected,
                Self::Prompt => false,
            };
            if matched {
                return Some(offset);
            }
        }
        None
    }

    fn description(self) -> &'static str {
        match self {
            Self::BootLine => {
                "Epitaph kernel entered entry=0xffffffff8... memory_total_kib=N memory_free_kib=N initrd_bytes=N"
            }
            Self::Line(expected) => expected,
            Self::Prompt => "a shell prompt ending in '# '",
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
    let sends = case.script.iter().any(|step| matches!(step, Step::Send(_)));
    if sends {
        command.stdin(Stdio::piped());
    }

    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to start qemu for {}: {err}", case.target.as_str()))?;
    let mut stdin = child.stdin.take();
    let (tx, rx) = mpsc::channel();
    spawn_stdout_reader(child.stdout.take().expect("piped stdout"), tx.clone());
    spawn_stderr_reader(child.stderr.take().expect("piped stderr"), tx);

    let deadline = Instant::now() + boot_timeout();
    let mut stdout_bytes = Vec::new();
    let mut stderr_text = String::new();
    let mut steps = case.script.iter();
    let mut step = steps.next();
    let mut matched = 0;
    let result = loop {
        let text = String::from_utf8_lossy(&stdout_bytes);
        let complete = &text[..text.rfind('\n').map_or(0, |end| end + 1)];
        if let Some(failure) = complete
            .lines()
            .map(|line| line.trim_end_matches('\r'))
            .find(|line| FAILURE_LINES.iter().any(|prefix| line.starts_with(prefix)))
        {
            break Err(format!("kernel reported failure: {failure}"));
        }
        match step {
            None => break Ok(()),
            Some(Step::Send(input)) => {
                let stdin = stdin.as_mut().expect("piped stdin");
                if let Err(err) = stdin.write_all(input.as_bytes()).and(stdin.flush()) {
                    break Err(format!("failed to write to the serial console: {err}"));
                }
                println!("OK sent {input:?}");
                step = steps.next();
                continue;
            }
            Some(Step::Expect(marker)) => {
                if let Some(end) = marker.find(&text[matched.min(text.len())..]) {
                    println!("OK observed {}", marker.description());
                    matched += end;
                    step = steps.next();
                    continue;
                }
            }
        }
        if let Err(err) = wait_for_output(
            &mut child,
            &rx,
            deadline,
            &mut stdout_bytes,
            &mut stderr_text,
        ) {
            let expected = match step {
                Some(Step::Expect(marker)) => marker.description(),
                _ => "more output",
            };
            break Err(format!("{err}\nexpected {expected}"));
        }
    };

    stop_qemu(&mut child, &rx, &mut stdout_bytes, &mut stderr_text);
    result.map_err(|err| format!("{err}\n{}", qemu_output_text(&stdout_bytes, &stderr_text)))
}
