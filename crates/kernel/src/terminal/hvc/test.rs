//! The console with a host that a test plays, which reads when the test says
//! so: QEMU never leaves output in the queue, but drops what its other end has
//! no room for.

use alloc::{boxed::Box, format, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use abi::Errno;

use super::{finish_on, terminal, Port, Shown, PAGES, PATIENCE};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    dma::{self, Shared},
    log,
    mm::PAGE_SIZE,
    mmio::Registers,
    pci::Function,
    sched,
    terminal::{Line, Terminal, OUTPUT},
    test::{Test, TestResult},
    time::{
        self,
        skip::{self, Skips},
    },
    virtio_pci::{Transport, QUEUE_DESC, QUEUE_DEVICE, QUEUE_DRIVER, QUEUE_SIZE},
};

pub(crate) const TESTS: &[Test] = &[
    ("full_queue", full_queue),
    ("silent_host", silent_host),
    ("read_at_last", read_at_last),
    ("finish", finish),
    ("finish_unread", finish_unread),
    ("finish_locked", finish_locked),
];

type Written = Result<usize, Errno>;

/// Longer than anything here takes that does not wait for the host.
const SOON: Duration = Duration::from_millis(500);

fn check(holds: bool, otherwise: &'static str) -> TestResult {
    holds.then_some(()).ok_or(otherwise)
}

/// The host, and the terminal whose other end it has.
struct Simulated {
    /// Those of the queue that was set up last, which is the one for output.
    registers: &'static Shared,
    terminal: Arc<Terminal>,
    /// How many buffers it has read.
    seen: u16,
    _skips: Skips,
}

impl Simulated {
    fn new() -> Result<Simulated, &'static str> {
        let page = || Shared::new(4096).map(|memory| &*Box::leak(Box::new(memory)));
        let registers = page()?;
        registers.store(QUEUE_SIZE, PAGES);
        let function = Function::simulated(page()?);
        let transport = Transport::simulated(Registers::simulated(registers), function);
        Ok(Simulated {
            registers,
            terminal: terminal(Port::new(&transport)?),
            seen: 0,
            _skips: skip::idle_time(),
        })
    }

    /// Reads what is in the queue, and interrupts.
    fn read(&mut self, out: &mut Vec<u8>) {
        self.read_quietly(out);
        self.terminal.take_from_host();
    }

    fn read_quietly(&mut self, out: &mut Vec<u8>) {
        let [table, available, used] =
            [QUEUE_DESC, QUEUE_DRIVER, QUEUE_DEVICE].map(|at| self.registers.load::<u64>(at));
        while dma::device_load::<u16>(available + 2) != self.seen {
            let slot = u64::from(self.seen % PAGES);
            let head: u16 = dma::device_load(available + 4 + 2 * slot);
            let buffer: u64 = dma::device_load(table + 16 * u64::from(head));
            let len: u32 = dma::device_load(table + 16 * u64::from(head) + 8);
            out.extend((buffer..buffer + u64::from(len)).map(dma::device_load::<u8>));
            dma::device_store(used + 4 + 8 * slot, u32::from(head));
            self.seen = self.seen.wrapping_add(1);
            dma::device_store(used + 2, self.seen);
        }
    }

    /// Has the host see the log from here on, but without the thread.
    fn show_log(&self) {
        if let Line::Host(host) = &self.terminal.line {
            *host.shown.lock() = Some(Shown::new(log::end()));
        }
    }
}

/// Writes as a program does to `/dev/hvc0`, or with `gives_up` to
/// `/dev/console`.
fn write(terminal: &Terminal, text: &[u8], nonblocking: bool, gives_up: bool) -> Written {
    let side = &terminal.side;
    let wait = |seen, deadline| {
        let changed = || (side.changes() != seen).then_some(());
        Ok(side.head.wait_kernel(OUTPUT, deadline, changed).is_some())
    };
    terminal.write(text, nonblocking, gives_up, || false, wait)
}

/// Numbers from `start` on, of six digits each.
fn numbers(start: usize, count: usize) -> Vec<u8> {
    let numbers = (start..start + count).map(|number| format!("{number:06}").into_bytes());
    numbers.collect::<Vec<_>>().concat()
}

/// Writes numbers until nothing more is taken, and returns all that was.
fn fill(terminal: &Terminal) -> Result<Vec<u8>, &'static str> {
    let text = numbers(0, 100_000);
    let mut sent = 0;
    loop {
        match write(terminal, &text[sent..], true, false) {
            Ok(count) => sent += count,
            Err(Errno::EAGAIN) => return Ok(text[..sent].to_vec()),
            Err(_) => return Err("a write that does not wait failed"),
        }
        check(sent < text.len(), "a host that reads nothing takes it all")?;
    }
}

/// Output that the host does not read holds up the writers that wait, tells
/// the others so, and is lost for none.
fn full_queue() -> TestResult {
    let mut host = Simulated::new()?;
    let mut wanted = fill(&host.terminal)?;
    let more = numbers(0, 10_000);
    wanted.extend(&more);
    let is_over = Arc::new(AtomicBool::new(false));
    let terminal = host.terminal.clone();
    let over = is_over.clone();
    sched::spawn("ktest", move || {
        let written = write(&terminal, &more, false, false);
        over.store(written == Ok(more.len()), Ordering::Release);
    })
    .map_err(|_| "cannot spawn a thread")?;
    sched::sleep(PATIENCE + SOON);
    check(!is_over.load(Ordering::Acquire), "a writer did not wait")?;
    let mut got = Vec::new();
    let deadline = time::now() + Duration::from_secs(10);
    while got.len() < wanted.len() && time::now() < deadline {
        host.read(&mut got);
        sched::sleep(Duration::from_millis(1));
    }
    check(got == wanted, "the host read something else")?;
    sched::sleep(SOON);
    check(is_over.load(Ordering::Acquire), "the writer waits on")
}

/// `/dev/console` waits a moment for a host that reads nothing, and then not
/// again until it reads.
fn silent_host() -> TestResult {
    let mut host = Simulated::new()?;
    let mut wanted = fill(&host.terminal)?;
    let terminal = host.terminal.clone();
    let console = |text: &[u8]| write(&terminal, text, false, true) == Ok(text.len());
    let start = time::now();
    check(console(b"lost"), "the console fails")?;
    let first = time::now();
    let waited = first.saturating_duration_since(start);
    check(waited >= PATIENCE, "the console did not wait")?;
    check(waited < PATIENCE + SOON, "the console waits on")?;
    check(console(b"lost"), "the console fails again")?;
    let waited = time::now().saturating_duration_since(first);
    check(waited < SOON, "the console waits again")?;
    let mut got = Vec::new();
    while got.len() < wanted.len() {
        let before = got.len();
        host.read(&mut got);
        check(got.len() > before, "the queue holds output back")?;
    }
    check(console(b"kept"), "the console fails at last")?;
    host.read(&mut got);
    wanted.extend(b"kept");
    check(got == wanted, "the host read something else")
}

/// Who waits until the host has read everything, as `tcdrain` does, hears of
/// it from the interrupt, though the terminal had nothing left to send.
fn read_at_last() -> TestResult {
    const LONG: Duration = Duration::from_secs(5);
    let mut host = Simulated::new()?;
    check(
        write(&host.terminal, b"few", true, false) == Ok(3),
        "a write fails",
    )?;
    let is_over = Arc::new(AtomicBool::new(false));
    let terminal = host.terminal.clone();
    let over = is_over.clone();
    sched::spawn("ktest", move || {
        let Line::Host(port) = &terminal.line else {
            return;
        };
        let deadline = Some(time::now() + LONG);
        let has_read = || port.has_read().then_some(());
        let heard = terminal.side.head.wait_kernel(OUTPUT, deadline, has_read);
        over.store(heard.is_some(), Ordering::Release);
    })
    .map_err(|_| "cannot spawn a thread")?;
    sched::sleep(SOON);
    check(
        !is_over.load(Ordering::Acquire),
        "nobody waits for the host",
    )?;
    let mut got = Vec::new();
    host.read(&mut got);
    check(got == b"few", "the host read something else")?;
    sched::sleep(SOON);
    check(
        is_over.load(Ordering::Acquire),
        "nobody heard that the host has read",
    )
}

/// The end of the machine sends more of the output than the queue has room
/// for, and behind it what the log says, with no interrupt and no thread of the
/// console.
fn finish() -> TestResult {
    const MARK: &str = "ktest: the last words of the log";
    let mut host = Simulated::new()?;
    let wanted = fill(&host.terminal)?;
    check(wanted.len() > PAGES as usize * PAGE_SIZE, "all of it fits")?;
    host.show_log();
    log!(Info, "{MARK}");
    let mut got = Vec::new();
    let terminal = host.terminal.clone();
    let took = masked(|| finish_on(&terminal, || host.read_quietly(&mut got)));
    check(took < PATIENCE, "it waits on")?;
    let line = format!("{MARK}\r\n").into_bytes();
    let at = got.windows(line.len()).position(|part| part == line);
    let at = at.ok_or("the log was not sent")?;
    check(at >= wanted.len(), "the log came between the output")?;
    check(got[..wanted.len()] == wanted, "output was lost")
}

/// A host that reads nothing holds up the end of the machine once, though
/// interrupts are off.
fn finish_unread() -> TestResult {
    let host = Simulated::new()?;
    fill(&host.terminal)?;
    let first = finish_masked(&host.terminal);
    check(first >= PATIENCE, "it did not wait")?;
    check(first < PATIENCE + SOON, "it waits on")?;
    check(finish_masked(&host.terminal) < SOON, "it waits again")
}

/// How long the end of the machine takes if the host reads nothing.
fn finish_masked(terminal: &Terminal) -> Duration {
    masked(|| finish_on(terminal, || skip::pass(Duration::from_millis(1))))
}

/// How long `run` takes with interrupts off.
fn masked(run: impl FnOnce()) -> Duration {
    let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
    let start = time::now();
    run();
    let took = time::now().saturating_duration_since(start);
    CurrentArch::cpu().restore_interrupts(interrupts_enabled);
    took
}

/// A CPU that fails with one of the locks here does not wait for itself.
fn finish_locked() -> TestResult {
    let ends = |terminal: &Terminal| finish_masked(terminal) < PATIENCE + SOON;
    for lock in 0..3 {
        let host = Simulated::new()?;
        host.show_log();
        let terminal = &host.terminal;
        let Line::Host(port) = &terminal.line else {
            return Err("not a host's terminal");
        };
        let has_ended = match lock {
            0 => {
                let _shown = port.shown.lock();
                ends(terminal)
            }
            1 => {
                let _state = terminal.state.lock();
                ends(terminal)
            }
            _ => {
                let _port = port.port.lock();
                ends(terminal)
            }
        };
        check(has_ended, "it waits for the CPU it runs on")?;
    }
    Ok(())
}
