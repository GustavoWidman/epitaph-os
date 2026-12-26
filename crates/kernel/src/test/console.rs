use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use abi::Flow;
use tty::OUTPUT_CAPACITY;

use super::{check, sched::Join, Test, TestResult};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    console::{self, port::tap},
    irq::count,
    kprintln,
    percpu::{self, CpuSet},
    sched, sync, terminal, time,
};

/// `echo` waits for input and comes last.
pub(super) const TESTS: &[Test] = &[
    ("output_order", output_order),
    ("full_queue", full_queue),
    ("stopped_output", stopped_output),
    ("lost_interrupts", lost_interrupts),
    ("late_interrupt", late_interrupt),
    ("report_line", report_line),
    ("masked_report", masked_report),
    ("interrupted_holder", interrupted_holder),
    ("hung_holder", hung_holder),
    ("paused_holder", paused_holder),
    ("stuck_port", stuck_port),
    ("echo", echo),
];

/// What starts each line of these tests, so that they know theirs.
const MARK: &str = "serial test: ";
/// Longer than anything here takes to be sent.
const PATIENCE: Duration = Duration::from_secs(5);

/// Writes a line of its own to the serial terminal, for which it waits as a
/// program does.
fn write(line: &str) {
    let line = format!("{MARK}{line}\n");
    let mut rest = line.as_bytes();
    while !rest.is_empty() {
        rest = &rest[terminal::console::write(rest)..];
        if !rest.is_empty() {
            sched::sleep(Duration::from_millis(1));
        }
    }
}

fn say(line: &str) {
    kprintln!("{MARK}{line}");
}

/// Waits until all is sent, and returns the lines of these tests that went
/// out after the first `start` bytes.
fn sent_since(start: usize) -> Result<Vec<String>, &'static str> {
    let deadline = time::now() + PATIENCE;
    while !tap::is_empty() {
        check(time::now() < deadline, "the output was never sent")?;
        sched::sleep(Duration::from_millis(1));
    }
    // Another CPU may have the last byte in hand, which it took from the queue
    // and did not send yet. It has the port until then.
    drop(tap::lock());
    Ok(lines_since(start))
}

/// The whole lines of these tests that went out after the first `start` bytes.
/// Those may end between the two bytes that end the line of someone else.
fn lines_since(start: usize) -> Vec<String> {
    let bytes = tap::since(start);
    String::from_utf8_lossy(&bytes)
        .split('\n')
        .filter_map(|line| line.strip_prefix(MARK)?.strip_suffix('\r'))
        .map(String::from)
        .collect()
}

/// Has every transmit interrupt lost while `body` runs.
fn without_interrupts(body: impl FnOnce() -> TestResult) -> TestResult {
    tap::LOSE.store(u32::MAX, Ordering::SeqCst);
    let result = body();
    tap::LOSE.store(0, Ordering::SeqCst);
    result
}

/// What the terminal and the kernel write comes out in the order in which
/// they did.
fn output_order() -> TestResult {
    let start = tap::count();
    let mut wanted = Vec::new();
    for round in 0..100 {
        let [first, second] = ["program", "kernel"].map(|who| format!("{who} {round}"));
        write(&first);
        say(&second);
        wanted.extend([first, second]);
        if round % 3 == 0 {
            let another = format!("kernel {round} again");
            say(&another);
            wanted.push(another);
        }
    }
    check(sent_since(start)? == wanted, "the lines came out of order")
}

/// Messages that find the queue full are sent all the same, whole and in
/// order, though no interrupt comes.
fn full_queue() -> TestResult {
    let start = tap::count();
    let dots = ".".repeat(100);
    let wanted: Vec<_> = (0..400).map(|round| format!("{round}{dots}")).collect();
    without_interrupts(|| {
        wanted.iter().for_each(|line| say(line));
        Ok(())
    })?;
    check(sent_since(start)? == wanted, "a full queue lost a message")
}

/// Stopped output waits, up to what the terminal holds, while messages pass.
fn stopped_output() -> TestResult {
    sent_since(tap::count())?;
    let start = tap::count();
    terminal::console::flow(Flow::TCOOFF);
    let line = format!("{MARK}{}\n", ".".repeat(80));
    let much = line.repeat(OUTPUT_CAPACITY / line.len() + 1);
    let taken = terminal::console::write(much.as_bytes());
    let more = terminal::console::write(b"x");
    say("passes");
    let passed = sent_since(start);
    terminal::console::flow(Flow::TCOON);
    // The terminal turned each newline into two bytes.
    check(
        taken < much.len() && taken >= OUTPUT_CAPACITY - OUTPUT_CAPACITY / line.len() - 1,
        "a stopped terminal took too little or too much",
    )?;
    check(more == 0, "a full terminal took more")?;
    check(passed? == ["passes"], "a message waited for stopped output")?;
    terminal::console::write(b"\n");
    let count = sent_since(start)?.len();
    check(count > taken / line.len(), "stopped output was lost")
}

/// The timer goes on for interrupts that do not come.
fn lost_interrupts() -> TestResult {
    for lost in [1, 2, u32::MAX] {
        let start = tap::count();
        let wanted: Vec<_> = (0..20)
            .map(|round| format!("lost {lost} {round}"))
            .collect();
        tap::LOSE.store(lost, Ordering::SeqCst);
        wanted.iter().for_each(|line| write(line));
        let sent = sent_since(start);
        tap::LOSE.store(0, Ordering::SeqCst);
        check(sent? == wanted, "a lost interrupt lost output")?;
    }
    Ok(())
}

/// The CPU that takes the port's interrupt has all of them masked until the
/// timer of another has sent what there was. The interrupt comes to nothing
/// then, and does not come for ever.
fn late_interrupt() -> TestResult {
    static MASKED: AtomicBool = AtomicBool::new(false);
    static SENT: AtomicBool = AtomicBool::new(false);
    /// The one that started the machine.
    const TAKES: usize = 0;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != TAKES) else {
        return Ok(());
    };
    sent_since(tap::count())?;
    // The timer of what came before may be with the CPU that is to mask it.
    let deadline = time::now() + PATIENCE;
    while tap::is_watched() {
        check(
            time::now() < deadline,
            "the timer went on with nothing to send",
        )?;
        sched::sleep(Duration::from_millis(10));
    }
    let join: Arc<Join> = Join::new();
    join.spawn_on(CpuSet(1 << TAKES), || {
        let enabled = CurrentArch::cpu().disable_interrupts();
        MASKED.store(true, Ordering::Release);
        let deadline = time::now() + PATIENCE;
        while !SENT.load(Ordering::Acquire) && time::now() < deadline {
            sync::relax();
        }
        CurrentArch::cpu().restore_interrupts(enabled);
        Ok(())
    })?;
    join.spawn_on(CpuSet(1 << other), || {
        while !MASKED.load(Ordering::Acquire) {
            sched::yield_now();
        }
        let start = tap::count();
        say("late");
        let sent = sent_since(start);
        let before = count::consoles(TAKES);
        SENT.store(true, Ordering::Release);
        sched::sleep(Duration::from_millis(100));
        let came = count::consoles(TAKES) - before;
        // A new message has the interrupt served again.
        say("after");
        check(sent? == ["late"], "the timer did not send a message")?;
        check(
            came < 100,
            "an interrupt with nothing to send came for ever",
        )
    })?;
    join.wait(2)?;
    sent_since(tap::count()).map(drop)
}

/// Sends a report with something queued before it, and checks that all of it
/// is out by then.
fn report_after(lines: &[&str]) -> TestResult {
    let start = tap::count();
    let mut wanted = vec![];
    for line in lines {
        write(line);
        say(line);
        wanted.extend([*line, *line]);
    }
    console::with_output(|out| writeln!(out, "{MARK}report"));
    wanted.push("report");
    check(
        lines_since(start) == wanted,
        "a report did not come right after what was written before it",
    )
}

/// A report starts a line of its own after half a one from a program.
fn report_line() -> TestResult {
    let start = tap::count();
    terminal::console::write(format!("{MARK}half").as_bytes());
    console::with_output(|out| writeln!(out, "{MARK}report"));
    check(
        lines_since(start) == ["half", "report"],
        "a report went on with the line of a program",
    )
}

/// A report sends what waits with interrupts off.
fn masked_report() -> TestResult {
    without_interrupts(|| {
        let enabled = CurrentArch::cpu().disable_interrupts();
        let result = report_after(&["one", "two"]);
        CurrentArch::cpu().restore_interrupts(enabled);
        result
    })
}

/// A report does without the port if the CPU was interrupted while it held
/// it.
fn interrupted_holder() -> TestResult {
    without_interrupts(|| {
        let start = tap::count();
        say("before");
        let port = tap::lock();
        console::with_output(|out| writeln!(out, "{MARK}report"));
        let lines = lines_since(start);
        drop(port);
        check(lines == ["before", "report"], "the holder kept a report")
    })
}

/// An interrupt and a report do without the port if another CPU holds it for
/// good.
fn hung_holder() -> TestResult {
    static STAGE: AtomicU32 = AtomicU32::new(0);
    static ENDED: AtomicBool = AtomicBool::new(false);
    let online = percpu::online();
    if online.len() < 3 {
        return Ok(());
    }
    // Those that hang are the first two, wherever this thread goes.
    let watchers = online.len() - 2;
    let join: Arc<Join> = Join::new();
    for cpu in online.iter().skip(2) {
        join.spawn_on(CpuSet(1 << cpu), || {
            let (mut seen, mut since, mut told) = (0, time::now(), 0);
            while !ENDED.load(Ordering::Acquire) {
                sched::sleep(Duration::from_millis(100));
                let stage = STAGE.load(Ordering::Relaxed);
                if stage != seen {
                    (seen, since, told) = (stage, time::now(), 0);
                }
                if time::now().saturating_duration_since(since) > Duration::from_secs(3) && told < 2
                {
                    (since, told) = (time::now(), told + 1);
                    console::with_output(|out| {
                        let (round, stage, port) = (stage / 10, stage % 10, tap::state());
                        writeln!(
                            out,
                            "Epitaph probe: hung round {round} stage {stage}, port {port:?}"
                        )?;
                        sched::report::write(out)
                    });
                }
            }
            Ok(())
        })?;
    }
    let mut result = Ok(());
    for round in 0..40 {
        STAGE.store(round * 10, Ordering::Relaxed);
        result = sent_since(tap::count()).and_then(|_| hang_once(&STAGE));
        if result.is_err() {
            console::with_output(|out| {
                writeln!(
                    out,
                    "Epitaph probe: hung round {round} failed, port {:?}",
                    tap::state()
                )
            });
            break;
        }
    }
    ENDED.store(true, Ordering::Release);
    join.wait(watchers)?;
    result
}

fn hang_once(stage: &AtomicU32) -> TestResult {
    let next = || stage.fetch_add(1, Ordering::Relaxed);
    static HOLDS: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    let me = percpu::this().id;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != me) else {
        return Ok(());
    };
    HOLDS.store(false, Ordering::SeqCst);
    DONE.store(false, Ordering::SeqCst);
    let join: Arc<Join> = Join::new();
    without_interrupts(|| {
        let start = tap::count();
        next();
        write("program");
        say("kernel");
        join.spawn_on(CpuSet(1 << other), || {
            let _port = tap::lock();
            HOLDS.store(true, Ordering::Release);
            while !DONE.load(Ordering::Acquire) {
                sync::relax();
            }
            Ok(())
        })?;
        while !HOLDS.load(Ordering::Acquire) {
            sched::yield_now();
        }
        next();
        tap::interrupt();
        next();
        console::with_output(|out| writeln!(out, "{MARK}report"));
        next();
        let lines = lines_since(start);
        DONE.store(true, Ordering::Release);
        next();
        join.wait(1)?;
        next();
        check(
            lines == ["program", "kernel", "report"],
            "a hung CPU kept a report or what came before it",
        )
    })?;
    // And the port works on.
    let start = tap::count();
    say("after");
    check(sent_since(start)? == ["after"], "the port was left stuck")
}

/// A machine that stops waits for a CPU that was paused while it sent
/// something.
fn paused_holder() -> TestResult {
    static HOLDS: AtomicBool = AtomicBool::new(false);
    let me = percpu::this().id;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != me) else {
        return Ok(());
    };
    let start = tap::count();
    let join: Arc<Join> = Join::new();
    join.spawn_on(CpuSet(1 << other), || {
        let _port = tap::lock();
        tap::send(format!("{MARK}one ").as_bytes());
        HOLDS.store(true, Ordering::Release);
        let end = time::now() + Duration::from_millis(300);
        while time::now() < end {
            sync::relax();
        }
        tap::send(b"line\r\n");
        Ok(())
    })?;
    while !HOLDS.load(Ordering::Acquire) {
        sched::yield_now();
    }
    tap::finish();
    let lines = lines_since(start);
    join.wait(1)?;
    check(
        lines == ["one line"],
        "the machine did not wait for a paused CPU",
    )
}

/// A port that takes nothing any more keeps neither messages nor a report nor
/// the end of the machine waiting, and works on once it does.
fn stuck_port() -> TestResult {
    sent_since(tap::count())?;
    let start = time::now();
    tap::CLOG.store(true, Ordering::SeqCst);
    let dots = ".".repeat(100);
    (0..400).for_each(|_| say(&dots));
    console::with_output(|out| writeln!(out, "{MARK}report"));
    tap::finish();
    let took = time::now().saturating_duration_since(start);
    tap::CLOG.store(false, Ordering::SeqCst);
    let start = tap::count();
    say("after");
    check(sent_since(start)? == ["after"], "the port was left stuck")?;
    check(
        took < Duration::from_secs(3),
        "a stuck port held up the CPU",
    )
}

/// Reads one line from the console and echoes it back for xtask to match.
fn echo() -> TestResult {
    kprintln!("Epitaph ktest console ready");
    let mut line = Vec::new();
    loop {
        let mut buffer = [0u8; 16];
        let count = console::read(&mut buffer);
        for &byte in &buffer[..count] {
            if byte == b'\n' || byte == b'\r' {
                let text = core::str::from_utf8(&line).map_err(|_| "input is not UTF-8")?;
                kprintln!("Epitaph console echo: {text}");
                return Ok(());
            }
            line.push(byte);
        }
    }
}
