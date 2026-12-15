//! What a machine is doing, for a boot that hangs: the calls each CPU is
//! in, read from outside through QEMU's gdbstub, and the calls each
//! sleeping task is in, which the kernel lists on its console when asked
//! with a break and `t`. Between them they show a CPU that spins with
//! interrupts masked and a task whose wakeup never came.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use backtrace::{Machine, Text};
use rustc_demangle::demangle;

use crate::elf::kernel_text;
use crate::gdbstub::{GdbClient, GdbSocket, MAX_MEMORY};
use crate::utils::path_as_str;

/// The key that has the kernel list its tasks after a break.
pub(super) const TASKS_KEY: &[u8] = b"t";
/// The first and last lines of the kernel's list.
const TASKS_START: &str = "Epitaph tasks at ";
const TASKS_END: &str = "Epitaph tasks end";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of a CPU's stack that is read: what a task's has, and more than
/// any other.
const MAX_STACK: usize = 64 << 10;
/// The lowest address of the kernel's half.
const KERNEL_HALF: u64 = 1 << 63;

/// Where a CPU was when the machine was stopped.
pub(super) struct Cpu {
    pc: u64,
    masked: bool,
    /// The return addresses on its stack, innermost first; none in user
    /// code.
    calls: Vec<u64>,
}

/// The CPUs and QEMU's print of all their registers.
pub(super) struct Snapshot {
    cpus: Vec<Cpu>,
    registers: String,
}

/// Stops the machine, reads its CPUs, sends a break down its serial line
/// and lets it run on.
pub(super) fn snapshot(socket: &GdbSocket, kernel: &Path) -> Result<Snapshot, String> {
    let elf =
        fs::read(kernel).map_err(|err| format!("failed to read {}: {err}", kernel.display()))?;
    let text = kernel_text(&elf)?;
    let mut client = GdbClient::connect(socket, CONNECT_TIMEOUT)?;
    client.interrupt()?;
    let cpus = client
        .cpus()?
        .iter()
        .map(|cpu| {
            client.select(cpu)?;
            read_cpu(&mut client, &text)
        })
        .collect::<Result<_, String>>()?;
    let registers = client.monitor("info registers -a")?;
    client.monitor("chardev-send-break serial0")?;
    client.detach()?;
    Ok(Snapshot { cpus, registers })
}

/// Reads the selected CPU.
fn read_cpu(client: &mut GdbClient, text: &Text) -> Result<Cpu, String> {
    let registers = client.registers()?;
    let register = |at: usize, len: usize| {
        let mut value = [0; 8];
        let bytes = registers
            .get(at..at + len)
            .ok_or("gdbstub sent fewer registers than the CPU has")?;
        value[..len].copy_from_slice(bytes);
        Ok::<u64, String>(u64::from_le_bytes(value))
    };
    // The general registers, 8 bytes each, then the program counter and 4
    // bytes of flags.
    let (sp, pc, masked) = match text.machine {
        Machine::X86_64 => {
            let interrupts = register(17 * 8, 4)? & 1 << 9;
            (register(7 * 8, 8)?, register(16 * 8, 8)?, interrupts == 0)
        }
        Machine::Aarch64 => {
            let mask = register(33 * 8, 4)? & 1 << 7;
            (register(31 * 8, 8)?, register(32 * 8, 8)?, mask != 0)
        }
    };
    let words = match pc >= KERNEL_HALF {
        true => read_stack(client, sp)?,
        false => Vec::new(),
    };
    Ok(Cpu {
        pc,
        masked,
        calls: text.calls(words).collect(),
    })
}

/// The words from `sp` up to where the stack's mapping ends.
fn read_stack(client: &mut GdbClient, sp: u64) -> Result<Vec<u64>, String> {
    let mut words = Vec::new();
    let start = sp & !7;
    let mut at = start;
    while at - start < MAX_STACK as u64 {
        // No read crosses into a page that may not be there.
        let len = MAX_MEMORY - at as usize % MAX_MEMORY;
        let Some(bytes) = client.read_memory(at, len)? else {
            break;
        };
        words.extend(bytes.as_chunks().0.iter().copied().map(u64::from_le_bytes));
        at += len as u64;
    }
    Ok(words)
}

/// Whether `console` holds the kernel's whole list of tasks.
pub(super) fn has_tasks(console: &str) -> bool {
    console.contains(TASKS_END)
}

/// What [`describe`] makes of a machine.
pub(super) struct Description {
    /// A line for each CPU.
    pub(super) summary: String,
    pub(super) report: String,
}

/// The report: where each CPU was, then what the kernel listed on
/// `console`, with addresses named from the symbols of `kernel`, and the
/// registers last.
pub(super) fn describe(
    snapshot: Result<Snapshot, String>,
    console: &str,
    kernel: &Path,
) -> Description {
    let tasks = tasks(console);
    let addresses = snapshot
        .iter()
        .flat_map(|snapshot| &snapshot.cpus)
        .flat_map(|cpu| std::iter::once(cpu.pc).chain(cpu.calls.iter().map(|call| call - 1)))
        .chain(
            tasks
                .iter()
                .flat_map(|(_, calls)| calls.iter().map(|call| call - 1)),
        )
        .collect();
    let names = match symbolize(kernel, &addresses) {
        Ok(names) => names,
        Err(err) => {
            eprintln!("cannot name the kernel's functions: {err}");
            BTreeMap::new()
        }
    };
    let mut summary = String::new();
    let mut report = String::new();
    let frames = |report: &mut String, address: u64| match names.get(&address) {
        Some(names) => names.iter().for_each(|name| {
            let _ = writeln!(report, "    {name}");
        }),
        None => {
            let _ = writeln!(report, "    {address:#x}");
        }
    };
    match &snapshot {
        Ok(snapshot) => {
            for (index, cpu) in snapshot.cpus.iter().enumerate() {
                let place = if cpu.pc < KERNEL_HALF {
                    "in user code"
                } else if cpu.masked {
                    "in the kernel with interrupts masked"
                } else {
                    "in the kernel"
                };
                let _ = writeln!(report, "CPU {index} {place}:");
                frames(&mut report, cpu.pc);
                // What is inlined into a function says less than its name.
                let function = names.get(&cpu.pc).and_then(|names| names.last());
                let _ = match function {
                    Some(function) => writeln!(summary, "CPU {index} {place}: {function}"),
                    None => writeln!(summary, "CPU {index} {place}: {:#x}", cpu.pc),
                };
                cpu.calls
                    .iter()
                    .for_each(|call| frames(&mut report, call - 1));
            }
        }
        Err(err) => {
            summary = format!("The CPUs could not be read: {err}\n");
            report.push_str(&summary);
        }
    }
    if tasks.is_empty() {
        report.push_str("The kernel did not list its tasks.\n");
    }
    for (task, calls) in &tasks {
        let _ = writeln!(report, "{task}");
        calls.iter().for_each(|call| frames(&mut report, call - 1));
    }
    if let Ok(snapshot) = &snapshot {
        report.push_str(&snapshot.registers.replace('\r', ""));
    }
    Description { summary, report }
}

/// Each line of the last list of tasks on `console`, without its calls, and
/// those.
fn tasks(console: &str) -> Vec<(String, Vec<u64>)> {
    let Some(start) = console.rfind(TASKS_START) else {
        return Vec::new();
    };
    console[start..]
        .lines()
        .take_while(|line| !line.starts_with(TASKS_END))
        .filter_map(|line| line.trim_end().strip_prefix("Epitaph "))
        .map(|line| match line.split_once(" in 0x") {
            Some((task, calls)) => (
                task.to_string(),
                calls
                    .split(" 0x")
                    .filter_map(|call| u64::from_str_radix(call, 16).ok())
                    .collect(),
            ),
            None => (line.to_string(), Vec::new()),
        })
        .collect()
}

/// The functions `addresses` of `kernel` lie in, with the place in the
/// source: for each, the function inlined deepest first.
fn symbolize(
    kernel: &Path,
    addresses: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, Vec<String>>, String> {
    let mut child = Command::new("llvm-symbolizer")
        .args(["--obj", path_as_str(kernel)?, "--no-demangle", "--inlines"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to start llvm-symbolizer: {err}"))?;
    let asked: String = addresses.iter().map(|at| format!("{at:#x}\n")).collect();
    let mut stdin = child.stdin.take().expect("piped stdin");
    // It answers while it reads, so its output is drained meanwhile.
    let writer = std::thread::spawn(move || stdin.write_all(asked.as_bytes()));
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to run llvm-symbolizer: {err}"))?;
    let _ = writer.join();
    let output = String::from_utf8_lossy(&output.stdout);
    Ok(addresses
        .iter()
        .zip(output.split("\n\n"))
        .map(|(&address, found)| {
            let lines: Vec<&str> = found.lines().collect();
            let names = lines
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[function, place]| {
                    let function = demangle(function);
                    match source_line(place) {
                        Some(place) => format!("{function:#} at {place}"),
                        None => format!("{function:#}"),
                    }
                })
                .collect();
            (address, names)
        })
        .collect())
}

/// The place `<path>:<line>:<column>` with a short path. None for code that
/// belongs to no line, like what the compiler merged from several.
fn source_line(place: &str) -> Option<&str> {
    let line = place.rsplit(':').nth(1)?;
    (line != "0").then(|| short_path(place))
}

/// The path of a source file from the workspace or the standard library's
/// sources on, wherever the compiler saw those.
fn short_path(path: &str) -> &str {
    ["/crates/", "/library/"]
        .iter()
        .find_map(|root| path.rfind(root))
        .map_or(path, |at| &path[at + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_last_list_of_tasks() {
        let console = "/ # Epitaph tasks at 1.000 s:\r\nEpitaph task 9 \"old\" blocked on cpu 0\r\nEpitaph tasks end\r\n\
            Epitaph tasks at 2.000 s:\r\nEpitaph cpu 0 runs task 1, 0 queued, 2 sleeping\r\n\
            Epitaph task 4 pid 1 tid 1 \"sh\" blocked on cpu 0 in 0xffffffff80001234 0xffffffff80005678\r\n\
            Epitaph tasks end\r\n/ # ";
        assert!(has_tasks(console));
        assert_eq!(
            tasks(console),
            [
                ("tasks at 2.000 s:".to_string(), vec![]),
                (
                    "cpu 0 runs task 1, 0 queued, 2 sleeping".to_string(),
                    vec![]
                ),
                (
                    "task 4 pid 1 tid 1 \"sh\" blocked on cpu 0".to_string(),
                    vec![0xffff_ffff_8000_1234, 0xffff_ffff_8000_5678]
                ),
            ]
        );
        assert!(tasks("no list here").is_empty());
    }

    #[test]
    fn code_of_no_line_has_no_place() {
        assert_eq!(
            source_line("/home/me/epitaph/crates/kernel/src/lib.rs:114:5"),
            Some("crates/kernel/src/lib.rs:114:5")
        );
        assert_eq!(
            source_line("/home/me/epitaph/crates/kernel/src/lib.rs:0:0"),
            None
        );
        assert_eq!(source_line("??:0:0"), None);
    }

    #[test]
    fn paths_start_at_the_workspace_or_the_library() {
        assert_eq!(
            short_path("/home/me/crates/epitaph/crates/kernel/src/lib.rs:3:5"),
            "crates/kernel/src/lib.rs:3:5"
        );
        assert_eq!(
            short_path("/rustc/59807616e1fa/library/core/src/hint.rs:1:2"),
            "library/core/src/hint.rs:1:2"
        );
        assert_eq!(
            short_path("/registry/spin/src/lib.rs"),
            "/registry/spin/src/lib.rs"
        );
    }
}
