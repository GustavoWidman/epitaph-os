//! A process that has changed whatever it can, and its record.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{array, sync::atomic::Ordering, time::Duration};

use abi::{KernelSigaction, OpenFlags, Signal, AT_FDCWD};
use epitaph_boot::elf::Machine;
use handover::{
    parts::{Descriptor, File, Handler, Timer, Usage},
    Bytes, Record,
};
use vfs::{Dev, FdTable};

use super::{leaves_alone, page, Program};
use crate::{
    arch::{CurrentArch, Debug, Registers, TrapFrame, User, UserFrame},
    kexec::{
        kept::has_frames,
        programs::{Holding, Programs},
    },
    log,
    mm::{frame, PhysAddr},
    namespace::UtsNs,
    process::{
        self,
        alarm::Setting,
        arrive::{self, Arrived},
        cputime::CpuTimer,
        leave, pid,
        signal::{self, SI_QUEUE},
    },
    terminal::console,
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

/// The record of a process that has changed whatever it can, and that is gone.
fn left_by_one(program: &Program) -> Result<Holding, &'static str> {
    let lone = first(program, files(program)?)?;
    let holding = change(&lone).and_then(|()| {
        let holding = leave::programs(&lone.task, &registers(), &UtsNs::initial());
        holding.map_err(|_| "the process cannot be kept")
    });
    let _ = lone.process.set_alarm(Setting::default());
    let timer = CpuTimer::Prof;
    lone.process.set_cpu_timer(timer, Setting::default());
    lone.end();
    holding
}

/// What it used and how it is scheduled, which only time gives a process, and
/// the terminal that controls it.
fn add_history(record: &mut Record) {
    const MILLISECOND: u64 = 1_000_000;
    let used = |first: u64| Usage {
        time: [first * MILLISECOND + 1, 3 * first * MILLISECOND + 2],
        faults: [first + 1, first + 2],
        switches: [first + 3, first + 4],
        io: array::from_fn(|at| first + 5 + at as u64),
    };
    record.machine.host_name = Bytes(b"tomb".to_vec());
    let ([process], [thread]) = (&mut record.processes[..], &mut record.threads[..]) else {
        return;
    };
    (process.ended, process.children, thread.used) = (used(1000), used(2000), used(3000));
    process.most_resident = [1 << 30, 1 << 29];
    process.programs_run = 5;
    process.is_randomized = true;
    process.tracer = process.pid;
    let in_user_mode = process.ended.time[0] + thread.used.time[0];
    let in_all = in_user_mode + process.ended.time[1] + thread.used.time[1];
    let timer = |used: u64| Timer {
        next: used + 7_000 * MILLISECOND + 3,
        interval: 11,
    };
    process.timers[1..].copy_from_slice(&[in_user_mode, in_all].map(timer));
    process.limits[0] = [50, 60];
    (process.terminal, thread.is_over_limit) = (1, true);
    (thread.policy, thread.priority, thread.nice) = (2, 30, -4);
    thread.timer_slack[0] = 0;
    thread.is_reset_on_fork = true;
    thread.name = *b"another name\0\0\0\0";
    thread.blocked = 1 << 20;
    thread.alternate_stack = [0x10_0000, 0, 0x4000];
    (thread.clear_child_tid, thread.robust_list) = (0x1000, 0x2000);
    thread.rseq = [0x3000, 32, 0x5305_3053];
    thread.io_priority = 2 << 13 | 4;
    thread.login = [1, 2];
    let credentials = &mut record.credentials[0];
    credentials.users = [1, 2, 3, 4];
    credentials.groups = [5, 6, 7, 8];
    credentials.others = vec![9, 10];
    credentials.permitted = 0b1011;
    credentials.effective = 0b0011;
    credentials.securebits = 1 << 4;
    let terminal = &mut record.terminals[0];
    (terminal.session, terminal.foreground) = (1, 1);
    terminal.window = [24, 80, 1, 2];
}

fn arrive_in(program: &Program, record: &Record) -> Result<Arrived, handover::Error> {
    // Its pages have other owners here.
    let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
    arrive::first(record, &program.vfs, &mut own)
}

/// A process made from a record leaves the same record.
pub fn a_process_comes_back() -> TestResult {
    let program = Program::new()?;
    let holding = left_by_one(&program)?;
    let mut record = holding.record().clone();
    let before = owners(&record);
    let terminal = record.terminals[0].clone();
    add_history(&mut record);
    let arrived = arrive_in(&program, &record).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it cannot be made"
    });
    let result = arrived.and_then(|arrived| {
        let lone = Lone::of(arrived.enter());
        let result = leaves(&lone, &record);
        lone.process.set_alarm(Setting::default());
        lone.end();
        result
    });
    let line = console::line(Dev::decode(terminal.device)).ok_or("no console")?;
    line.go_on_as(&terminal)?;
    result?;
    let after = owners(&record);
    drop(holding);
    check(after == before, "a page has another count of owners")
}

/// How many owners each page has that `record` names. The memory that they
/// were of went with its last thread.
fn owners(record: &Record) -> Vec<u32> {
    let runs = record.runs.iter().flat_map(|runs| &runs.runs);
    let frames = runs
        .filter(|run| has_frames(run))
        .flat_map(|run| run.frame..run.frame + u64::from(run.count));
    frames
        .map(|frame| frame::page_info(PhysAddr::from_pfn(frame as usize)).refcount())
        .collect()
}

/// `record` with its files in the order of their first descriptors. A record
/// has them by their addresses, which another process has in another order.
fn in_order(record: &Record) -> Record {
    let mut record = record.clone();
    let mut order: Vec<u32> = Vec::new();
    for descriptor in &mut record.processes[0].descriptors {
        let place = order.iter().position(|file| *file == descriptor.file);
        let place = place.unwrap_or_else(|| {
            order.push(descriptor.file);
            order.len() - 1
        });
        descriptor.file = place as u32 + 1;
    }
    for file in &mut record.files {
        let place = order.iter().position(|number| *number == file.number);
        file.number = place.expect("a file without a descriptor") as u32 + 1;
    }
    record.files.sort_unstable_by_key(|file| file.number);
    record
}

fn leaves(lone: &Lone, record: &Record) -> TestResult {
    // SAFETY: the thread has not run, and its frame stays as long as it.
    let frame = unsafe { &*lone.task.trap_frame() };
    check([frame.pc(), frame.sp()] == [ENTRY, STACK], "another frame")?;
    let found = process::find(1).ok_or("nobody finds it")?;
    check(Arc::ptr_eq(&found, &lone.process), "another first process")?;
    drop(found);
    let registers = CurrentArch::recorded(record, 1)?;
    let names = lone.thread().namespaces().uts.clone();
    let holding = leave::programs(&lone.task, &registers, &names);
    let holding = holding.map_err(|_| "it cannot be kept again")?;
    let (again, record) = (&in_order(holding.record()), &in_order(record));
    let host_name = &again.machine.host_name;
    let same = [
        (again.processes == record.processes, "another process"),
        (again.threads == record.threads, "another thread"),
        (again.credentials == record.credentials, "other credentials"),
        (again.files == record.files, "other files"),
        (again.terminals == record.terminals, "another terminal"),
        (again.spaces == record.spaces, "another address space"),
        (again.objects == record.objects, "other objects"),
        (again.runs == record.runs, "other pages"),
        (*host_name == record.machine.host_name, "another name"),
        (
            again.x86_registers == record.x86_registers
                && again.aarch64_registers == record.aarch64_registers,
            "other registers",
        ),
    ];
    if !same[0].0 {
        log!(
            Error,
            "ktest: {:?} and not {:?}",
            again.processes,
            record.processes
        );
    }
    if !same[1].0 {
        log!(
            Error,
            "ktest: {:?} and not {:?}",
            again.threads,
            record.threads
        );
    }
    same.into_iter()
        .try_for_each(|(is_so, why)| check(is_so, why))
}

/// What is wrong with a record, and how it gets there.
type Damage = (&'static str, fn(&mut Record));

/// Each of these is refused, and nothing of it stays.
pub fn takes_no_process_that_it_cannot_run() -> TestResult {
    let wrong: [Damage; 10] = [
        ("a second process", |record| {
            let again = record.processes[0].clone();
            record.processes.push(again);
        }),
        ("another architecture", |record| {
            record.processes[0].machine ^= 1
        }),
        ("a parent", |record| record.processes[0].parent = 1),
        ("a signal 0", |record| {
            record.processes[0].pending[0].info = [0; 128]
        }),
        ("a line that is not there", |record| {
            record.terminals[0].device ^= 1 << 8
        }),
        ("a file that is not there", |record| {
            record.files[0].name = Bytes(b"/none".to_vec())
        }),
        ("securebits", |record| {
            record.credentials[0].securebits = 1 << 31
        }),
        ("a policy", |record| record.threads[0].policy = 77),
        ("a priority", |record| record.threads[0].priority = 1),
        ("a kernel address", |record| match Machine::THIS {
            Machine::X86_64 => record.x86_registers[0].general[21] = 1 << 63,
            Machine::Aarch64 => record.aarch64_registers[0].general[33] = 5,
        }),
    ];
    let program = Program::new()?;
    let holding = left_by_one(&program)?;
    let before = owners(holding.record());
    let result = wrong.iter().try_for_each(|(what, change)| {
        let mut record = holding.record().clone();
        change(&mut record);
        let is_refused = arrive_in(&program, &record).is_err();
        if !is_refused {
            log!(Error, "ktest: takes {what}");
        }
        check(is_refused, "it takes a process that it cannot run")
    });
    let after = owners(holding.record());
    drop(holding);
    result?;
    check(after == before, "a page has another count of owners")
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
