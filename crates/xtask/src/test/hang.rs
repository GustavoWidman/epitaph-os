//! What a kernel was doing when its boot came to nothing.
//!
//! When it hangs: the calls each CPU is in, read from outside through
//! QEMU's gdbstub, and the calls each sleeping task is in, which the kernel
//! lists on its console when asked with a break and `t`. Between them they
//! show a CPU that spins with interrupts masked and a task whose wakeup
//! never came. When it stops on a panic or an exception: the calls that led
//! there, which it prints itself.

use std::fmt::Write as _;
use std::fs;
use std::iter;
use std::path::Path;
use std::time::Duration;

use backtrace::{Machine, Text};

use super::names::Names;
use crate::elf::kernel_text;
use crate::gdbstub::{GdbClient, GdbSocket, MAX_MEMORY};

/// The key that has the kernel list its tasks after a break.
pub(super) const TASKS_KEY: &[u8] = b"t";
/// The first and last lines of the kernel's list.
const TASKS_START: &str = "Epitaph tasks at ";
const TASKS_END: &str = "Epitaph tasks end";
/// The line with the calls behind a panic or an exception.
pub(super) const STOPPED: &str = "Epitaph stopped";
/// The most of those calls that the summary shows.
const SUMMARY_CALLS: usize = 12;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The most of a CPU's stack that is read: what a task's has, and more than
/// any other.
const MAX_STACK: usize = 64 << 10;
/// The lowest address of the kernel's half.
const KERNEL_HALF: u64 = 1 << 63;

/// Where a CPU was when the machine was stopped.
pub(super) struct Cpu {
    masked: bool,
    /// Where it was, then, unless it was in user code, an address in each
    /// call it was in, innermost first.
    places: Vec<u64>,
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
    // bytes of flags. A function that calls nothing has its return address
    // in aarch64's link register alone.
    let (sp, pc, masked, link) = match text.machine {
        Machine::X86_64 => {
            let interrupts = register(17 * 8, 4)? & 1 << 9;
            let (sp, pc) = (register(7 * 8, 8)?, register(16 * 8, 8)?);
            (sp, pc, interrupts == 0, None)
        }
        Machine::Aarch64 => {
            let mask = register(33 * 8, 4)? & 1 << 7;
            let (sp, pc) = (register(31 * 8, 8)?, register(32 * 8, 8)?);
            (sp, pc, mask != 0, Some(register(30 * 8, 8)?))
        }
    };
    let words = match pc >= KERNEL_HALF {
        true => read_stack(client, sp)?,
        false => Vec::new(),
    };
    let link = link.filter(|_| pc >= KERNEL_HALF);
    let calls = text.calls(link.into_iter().chain(words));
    Ok(Cpu {
        masked,
        places: iter::once(pc).chain(calls.map(|call| call - 1)).collect(),
    })
}

/// The words of the stack `sp` points into, then those of the one it
/// interrupted: the last word of a CPU's interrupt stack points there.
fn read_stack(client: &mut GdbClient, sp: u64) -> Result<Vec<u64>, String> {
    let mut words = read_mapped(client, sp)?;
    let end = (sp & !7) + size_of_val(&words[..]) as u64;
    if let Some(&interrupted) = words.last() {
        if interrupted >= KERNEL_HALF && !(sp..end).contains(&interrupted) {
            words.extend(read_mapped(client, interrupted)?);
        }
    }
    Ok(words)
}

/// The words from `sp` up to where the stack's mapping ends.
fn read_mapped(client: &mut GdbClient, sp: u64) -> Result<Vec<u64>, String> {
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

/// What is made of a machine.
pub(super) struct Description {
    /// A few lines.
    pub(super) summary: String,
    pub(super) report: String,
}

/// Describes a machine that hangs: where each CPU was, then what the kernel
/// listed on `console`, with addresses named from the symbols of `kernel`,
/// and the registers last.
pub(super) fn describe(
    snapshot: Result<Snapshot, String>,
    console: &str,
    kernel: &Path,
) -> Description {
    let tasks = tasks(console);
    let cpus = snapshot.iter().flat_map(|snapshot| &snapshot.cpus);
    let places = cpus
        .flat_map(|cpu| &cpu.places)
        .chain(tasks.iter().flat_map(|(_, places)| places));
    let names = Names::find(kernel, places.copied().collect());
    let mut summary = String::new();
    let mut report = String::new();
    match &snapshot {
        Ok(snapshot) => {
            for (index, cpu) in snapshot.cpus.iter().enumerate() {
                let at = cpu.places[0];
                let place = if at < KERNEL_HALF {
                    "in user code"
                } else if cpu.masked {
                    "in the kernel with interrupts masked"
                } else {
                    "in the kernel"
                };
                let _ = writeln!(summary, "CPU {index} {place}: {}", names.function(at));
                let _ = writeln!(report, "CPU {index} {place}:");
                names.write(&mut report, &cpu.places);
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
    for (task, places) in &tasks {
        let _ = writeln!(report, "{task}");
        names.write(&mut report, places);
    }
    if let Ok(snapshot) = &snapshot {
        report.push_str(&snapshot.registers.replace('\r', ""));
    }
    Description { summary, report }
}

/// Describes the panic or the exception that stopped the kernel, if
/// `console` shows one.
pub(super) fn describe_stop(console: &str, kernel: &Path) -> Option<Description> {
    let places = stop(console)?;
    let names = Names::find(kernel, places.iter().copied().collect());
    let mut report = String::new();
    names.write(&mut report, &places);
    let mut summary = String::new();
    names.write(&mut summary, &places[..places.len().min(SUMMARY_CALLS)]);
    Some(Description { summary, report })
}

/// The places on the line about the kernel's stop: the instruction that
/// failed, if it names one, and an address in each call.
fn stop(console: &str) -> Option<Vec<u64>> {
    let line = console[console.find(STOPPED)? + STOPPED.len()..]
        .lines()
        .next()?;
    let (at, calls) = line.split_once(" in ").unwrap_or((line, ""));
    let at = at.trim().strip_prefix("at ").and_then(address);
    Some(at.into_iter().chain(places(calls)).collect())
}

/// An address in each call that the return addresses in `calls` follow.
fn places(calls: &str) -> impl Iterator<Item = u64> + '_ {
    calls
        .split_whitespace()
        .filter_map(address)
        .map(|call| call - 1)
}

fn address(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// Each line of the last list of tasks on `console`, without its calls, and
/// an address in each of those.
fn tasks(console: &str) -> Vec<(String, Vec<u64>)> {
    let Some(start) = console.rfind(TASKS_START) else {
        return Vec::new();
    };
    console[start..]
        .lines()
        .take_while(|line| !line.starts_with(TASKS_END))
        .filter_map(|line| line.trim_end().strip_prefix("Epitaph "))
        .map(|line| match line.split_once(" in 0x") {
            Some((task, _)) => (task.to_string(), places(&line[task.len()..]).collect()),
            None => (line.to_string(), Vec::new()),
        })
        .collect()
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
                    vec![0xffff_ffff_8000_1233, 0xffff_ffff_8000_5677]
                ),
            ]
        );
        assert!(tasks("no list here").is_empty());
    }

    #[test]
    fn reads_where_the_kernel_stopped() {
        assert_eq!(
            stop("Epitaph exception kind=page_fault ip=0xff10\r\nEpitaph stopped at 0xff10 in 0xff20 0xff30\r\n"),
            Some(vec![0xff10, 0xff1f, 0xff2f])
        );
        assert_eq!(
            stop("Epitaph panic: no at lib.rs:3\nEpitaph stopped in 0xff20\n"),
            Some(vec![0xff1f])
        );
        assert_eq!(stop("Epitaph stopped at 0xff10\n"), Some(vec![0xff10]));
        assert_eq!(stop("/ # "), None);
    }
}
