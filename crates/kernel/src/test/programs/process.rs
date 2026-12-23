//! A process that has changed whatever it can, and its record.

use core::{sync::atomic::Ordering, time::Duration};

use abi::{KernelSigaction, OpenFlags, Signal, AT_FDCWD};
use handover::{
    parts::{Descriptor, File, Handler, Timer},
    Bytes, Record,
};
use vfs::{Dev, FdTable};

use super::{leaves_alone, page, Program};
use crate::{
    arch::{CurrentArch, Registers, TrapFrame, User, UserFrame},
    kexec::programs::Programs,
    namespace::UtsNs,
    process::{
        alarm::Setting,
        cputime::CpuTimer,
        leave, pid,
        signal::{self, SI_QUEUE},
    },
    test::{
        check,
        process::{as_root, Lone},
        TestResult,
    },
    time,
};

const CALLS: Signal = Signal(40);
const HANDLER: KernelSigaction = KernelSigaction {
    sa_handler: 0x1234,
    sa_flags: 0x0400_0000,
    sa_restorer: 0x5678,
    sa_mask: 1 << 12,
};
const ENTRY: u64 = 0x40_1000;
const STACK: u64 = 0x7f_f000;
const WAIT: Duration = Duration::from_secs(1000);
const INTERVAL: Duration = Duration::from_secs(3);

/// Three descriptors for two open files, one of which goes with `execve`.
fn files(program: &Program) -> Result<FdTable, &'static str> {
    const CONSOLE: Dev = Dev::new(5, 1);
    let files = FdTable::new(vfs::DEFAULT_NOFILE);
    let opened = as_root(&program.vfs, |caller| {
        let vfs = &program.vfs;
        vfs.mknodat(caller, AT_FDCWD, b"/console", 0o020_600, CONSOLE)?;
        let open = |flags| vfs.open(caller, AT_FDCWD, b"/console", flags, 0);
        let first = files.insert(open(OpenFlags::O_RDWR)?, false)?;
        files.insert(open(OpenFlags::O_WRONLY | OpenFlags::O_NONBLOCK)?, true)?;
        files.dup(first)
    });
    let last = opened.map_err(|_| "the console does not open")?;
    check(last == 2, "other descriptors")?;
    Ok(files)
}

fn change(lone: &Lone) -> TestResult {
    let (process, thread) = (&lone.process, lone.thread());
    process.signal_handlers().set_action(CALLS, HANDLER);
    // Both wait, in this order.
    for value in [7, 8] {
        let mut info = signal::info_from(CALLS, SI_QUEUE, 1, 0);
        info._sifields[1] = value;
        signal::send_process(process, info).map_err(|_| "a signal is not sent")?;
    }
    let setting = Setting {
        value: WAIT,
        interval: INTERVAL,
    };
    process.set_alarm(setting);
    process.set_cpu_timer(CpuTimer::Prof, setting);
    let set = process.oom.set(-5, true);
    set.map_err(|_| "the preference is not taken")?;
    process.controls.death_signal.store(15, Ordering::Relaxed);
    process.controls.subreaper.store(true, Ordering::Relaxed);
    thread.timer_slack.set(70);
    thread.persona.store(0x0004_0000, Ordering::Relaxed);
    thread.policy.store(1 << 32 | 2, Ordering::Relaxed);
    thread.set_no_new_privs();
    Ok(())
}

/// The first process, which has `files`.
fn first(program: &Program, files: FdTable) -> Result<Lone, &'static str> {
    let number = pid::claim(1).map_err(|_| "there is a first process")?;
    let mm = Some(program.mm.clone());
    Lone::with(number, &program.vfs, mm, files, || {})
}

fn registers() -> Registers {
    Registers {
        frame: TrapFrame::new_user(ENTRY, STACK),
        context: CurrentArch::new_user_context(),
    }
}

/// The timer has run out and the signal is not sent yet, or it is: the record
/// has one of both.
pub fn an_alarm_that_runs_out_stays() -> TestResult {
    let program = Program::new()?;
    let lone = first(&program, FdTable::new(0))?;
    let registers = registers();
    let handlers = lone.process.signal_handlers();
    handlers.set_action(Signal::SIGALRM, HANDLER);
    lone.process.set_alarm(Setting {
        value: WAIT,
        interval: Duration::ZERO,
    });
    let left = || {
        let holding = leave::programs(&lone.task, &registers, &UtsNs::initial());
        let holding = holding.map_err(|_| "the process cannot be kept")?;
        let process = &holding.record().processes[0];
        Ok::<_, &str>((process.timers[0].next != 0, process.pending.len()))
    };
    let mut between = Err("the alarm is not set");
    lone.process.run_out_now(|| between = left());
    let after = left();
    lone.end();
    check(between? == (true, 0), "an alarm got lost on its way")?;
    check(after? == (false, 1), "an alarm did not become a signal")
}

pub fn has_all_of_a_process() -> TestResult {
    let program = Program::new()?;
    let lone = first(&program, files(&program)?)?;
    let registers = registers();
    let before = time::now().as_nanos();
    let result = change(&lone).and_then(|()| {
        let holding = || leave::programs(&lone.task, &registers, &UtsNs::initial());
        let first = holding().map_err(|_| "the process cannot be kept")?;
        has_what_changed(first.record(), before)?;
        // That checks whether the parts of the record fit together, too.
        let programs = Programs::leave(first, &mut page()?, u64::MAX);
        drop(programs.map_err(|_| "leaving the process failed")?);
        leaves_alone(&program, holding)
    });
    lone.process.set_alarm(Setting::default());
    lone.process
        .set_cpu_timer(CpuTimer::Prof, Setting::default());
    lone.end();
    result
}

fn has_what_changed(record: &Record, before: u64) -> TestResult {
    let ([process], [thread]) = (&record.processes[..], &record.threads[..]) else {
        return Err("not one process with one thread");
    };
    let handler = Handler {
        signal: CALLS.0,
        function: HANDLER.sa_handler,
        flags: HANDLER.sa_flags,
        restorer: HANDLER.sa_restorer,
        mask: HANDLER.sa_mask,
    };
    check(process.handlers == [handler], "other handlers")?;
    let value = |info: &[u8; 128]| info[24];
    let values = process.pending.iter().map(|signal| value(&signal.info));
    check(values.eq([7, 8]), "other signals wait")?;

    let [alarm, virtual_timer, prof_timer] = process.timers;
    let (wait, interval) = (WAIT.as_nanos() as u64, INTERVAL.as_nanos() as u64);
    let is_due = (before + wait..time::now().as_nanos() + wait).contains(&alarm.next);
    check(is_due && alarm.interval == interval, "another alarm")?;
    check(virtual_timer == Timer::default(), "a timer nobody set")?;
    let prof = Timer {
        next: wait,
        interval,
    };
    check(prof_timer == prof, "another timer on the CPU time")?;

    check(process.oom_score_adj == [-5, -5], "another oom_score_adj")?;
    check(process.death_signal == 15, "another signal at death")?;
    check(process.is_subreaper, "it is no subreaper")?;
    check(
        thread.timer_slack == [70, 50_000] && thread.has_no_new_privs,
        "other settings of the thread",
    )?;
    check(thread.persona == 0x0004_0000, "another persona")?;
    check(
        (thread.memory_policy, thread.memory_nodes) == (2, 1),
        "another memory policy",
    )?;
    check(thread.umask == 0o022, "another umask")?;
    has_files(record)?;
    has_registers(record)
}

fn has_files(record: &Record) -> TestResult {
    let has = &record.processes[0].descriptors;
    let [first, second, third] = &has[..] else {
        return Err("not three descriptors");
    };
    let closes = has.iter().map(|one| one.is_closed_by_exec);
    check(closes.eq([false, true, false]), "others go with execve")?;
    check(
        first.file == third.file && first.file != second.file,
        "not the files behind the descriptors",
    )?;
    let flags = |descriptor: &Descriptor| {
        let is_it = |file: &&File| file.number == descriptor.file;
        record.files.iter().find(is_it).map(|file| file.flags)
    };
    let write_only = OpenFlags::O_WRONLY | OpenFlags::O_NONBLOCK;
    let encoded = |flags: OpenFlags| Some(flags.encode(crate::exec::HOST_PERSONALITY));
    check(flags(second) == encoded(write_only), "other flags")?;
    let name = Bytes(b"/console".to_vec());
    let has_name = record.files.iter().all(|file| file.name == name);
    check(has_name, "another name of the console")?;
    check(record.terminals.len() == 1, "more than the console")
}

fn has_registers(record: &Record) -> TestResult {
    let [ip, sp] = match (&record.x86_registers[..], &record.aarch64_registers[..]) {
        ([registers], []) => [registers.general[16], registers.general[19]],
        ([], [registers]) => [registers.general[32], registers.general[31]],
        _ => return Err("not the registers of one thread"),
    };
    check([ip, sp] == [ENTRY, STACK], "other registers")
}
