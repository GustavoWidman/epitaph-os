//! A process that has changed whatever it can, and its record.

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::{
    array,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::Ordering,
    time::Duration,
};

use abi::{
    CloneFlags, EpollEvent, EpollFlags, Errno, EventFlags, KernelSigaction, OpenFlags, Signal,
    AT_FDCWD,
};
use cred::Cred;
use epitaph_boot::elf::Machine;
use handover::{
    parts::{
        self, Call, Descriptor, Descriptors, Dump, End, Ended, Extent, File, First, Gone, Handler,
        Handlers, Holder, Interface, Interfaces, Kind, Life, Like, Nameless, Names, Namespace,
        NamespaceFile, News, Phase, Place, Places, Routing, Sleeping, TcpLife, Timer, TimerClock,
        TimerTells, To, Usage, UserNamespace, View, Was, Worker, INITIAL,
    },
    Bytes, Record,
};
use vfs::{Dev, FdTable, FileOps, OpenFile, PollEvents, Vfs};

use super::{
    by_use, check_found, confined, copy_of, datagrams, each_request_fails, ipc, leaves_alone,
    machine, name_at, of_programs, packets, page, pages_in, rings, room, sockets, Before, Next,
    Program,
};
use crate::{
    arch::{CurrentArch, Debug, Registers, TrapFrame, User, UserFrame},
    cgroup::ROOT,
    epoll::{self, Control, Epoll},
    eventfd::EventFd,
    fs::{nsfs, rest::Parts},
    inet::{
        tcp::{Data, SendFlags, TcpSocket},
        Family, Owner,
    },
    kexec::{
        kept::has_frames,
        memory::scarce,
        programs::{Holding, Programs},
    },
    log,
    mm::{frame, PhysAddr, PAGE_SIZE},
    namespace::{self, Namespaces, Net, NetNs},
    netdev::config::record::{recorded, routes::Paths},
    pipe::Pipe,
    process::{
        self,
        alarm::Setting,
        arrive::{self, Arrived},
        cputime::{CpuClock, CpuTimer},
        leave::{self, Everybody, Leaving},
        pid,
        rest::GoesOn,
        signal::{self, SI_QUEUE},
        timers::{self, Clock, Notify},
    },
    procfs,
    sched::{self, Task},
    signalfd::SignalFd,
    terminal::console,
    test::{
        check,
        process::{as_root, Lone},
        TestResult,
    },
    time,
    timerfd::{self, TimerFd, CLOCK_MONOTONIC, CLOCK_REALTIME},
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

/// [`files_but_sockets`], and then sockets.
fn files(program: &Program) -> Result<FdTable, &'static str> {
    let files = files_but_sockets(program)?;
    add_sockets(&files)?;
    datagrams::add(&files)?;
    packets::add(&files)?;
    rings::add(&files)?;
    Ok(files)
}

/// Three descriptors for two open files, one of which goes with `execve`, and
/// then [`add_objects`].
fn files_but_sockets(program: &Program) -> Result<FdTable, &'static str> {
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
    add_objects(&files)?;
    Ok(files)
}

pub(super) fn add(
    files: &FdTable,
    ops: Arc<dyn FileOps>,
    flags: OpenFlags,
) -> Result<Arc<OpenFile>, &'static str> {
    let file = OpenFile::anonymous(ops, flags).map_err(|_| "a file does not open")?;
    let added = files.insert(file.clone(), false);
    added.map_err(|_| "no place for a file")?;
    Ok(file)
}

const PIPE_SIZE: usize = 2 * PAGE_SIZE;

/// All the bytes that ever were in the pipe. The first [`GONE`] have been read,
/// and the last ones are at the start of its ring again.
fn stream() -> Vec<u8> {
    (0..GONE + PIPE_SIZE - 100)
        .map(|at| at as u8 ^ (at >> 8) as u8)
        .collect()
}

const GONE: usize = 5000;

/// Both ends of a pipe, an eventfd, a signalfd, and three timers: one that
/// runs, one that ran out and stands still, and one that setting the wall
/// clock would cancel. Then an epoll that watches one end and another epoll,
/// which watches the other end and the eventfd. That told of its count, once.
fn add_objects(files: &FdTable) -> TestResult {
    let add = |ops, flags| add(files, ops, flags);
    let left = parts::Pipe {
        number: 1,
        file: Nameless {
            inode: 77,
            user: 3,
            group: 4,
            mode: 0o640,
        },
        counts_for: 5,
        size: PIPE_SIZE as u64,
        waiting: 0,
        readers_ever: 8,
        writers_ever: 9,
    };
    let pipe = Pipe::arrived(&left, &machine()).map_err(|_| "no pipe")?;
    let end = |flags| {
        let left = End {
            pipe: 1,
            alone_since: Some(8),
        };
        pipe.end_again(&left, flags).map_err(|_| "no end")
    };
    let nonblocking = OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK;
    let reader = add(end(nonblocking)?, nonblocking)?;
    let writer = add(end(OpenFlags::O_WRONLY)?, OpenFlags::O_WRONLY)?;
    let (stream, first) = (stream(), 6000);
    let mut gone = vec![0; GONE];
    let moved = [
        writer.write(&stream[..first]),
        reader.read(&mut gone),
        writer.write(&stream[first..]),
    ];
    check(
        moved == [Ok(first), Ok(GONE), Ok(stream.len() - first)],
        "bytes do not fit in the pipe",
    )?;

    let counted = add(EventFd::new(6, true), OpenFlags::O_RDWR)?;
    add(SignalFd::new(1 << 13), OpenFlags::O_RDWR)?;
    let timer = |clock, value, flags| {
        let timer = TimerFd::new(clock).ok_or("no timer")?;
        let interval = INTERVAL;
        timer.set(timerfd::Setting { value, interval }, flags);
        add(timer, OpenFlags::O_RDWR)
    };
    let relative = EventFlags(0);
    timer(CLOCK_MONOTONIC, WAIT, relative)?;
    let cancels = EventFlags::TFD_TIMER_ABSTIME | EventFlags::TFD_TIMER_CANCEL_ON_SET;
    timer(CLOCK_REALTIME, time::realtime() + WAIT, cancels)?;
    let due = timer(CLOCK_MONOTONIC, Duration::from_nanos(1), relative)?;
    let end = time::now() + Duration::from_secs(5);
    while due.poll() & PollEvents::IN == PollEvents(0) {
        check(time::now() < end, "a timer does not run out")?;
        sched::yield_now();
    }

    // Nobody may have an interest before that.
    epoll::init();
    let [outer, inner] = [6, 7].map(Epoll::new);
    let outer_file = add(outer.clone(), OpenFlags::O_RDWR)?;
    let inner_file = add(inner.clone(), OpenFlags::O_RDWR)?;
    let watch = |epoll: &Arc<Epoll>, own, fd, file, events| {
        let event = EpollEvent { events, data: DATA };
        let added = epoll.control(own, fd, file, Control::Add(event));
        added.map_err(|_| "an epoll does not watch a file")
    };
    watch(&inner, &inner_file, 5, &counted, ONCE | IN)?;
    let told = inner.collect(9, |_| Ok(()));
    check(told == Ok(1), "an epoll does not tell of a count")?;
    watch(&inner, &inner_file, 3, &reader, EpollFlags::EPOLLET.0 | IN)?;
    watch(&outer, &outer_file, 40, &writer, EpollFlags::EPOLLOUT.0)?;
    watch(&outer, &outer_file, 11, &inner_file, IN)
}

/// Several sockets of TCP at one port, whose order says who gets a connection,
/// one of IPv6 with an address alone, and a new one.
fn add_sockets(files: &FdTable) -> TestResult {
    const MEMBERS: usize = 4;
    let new = |family| {
        let owner = Owner { uid: 5, gid: 6 };
        let groups = Some([7, 8].into());
        let socket = TcpSocket::opened(family, owner, NetNs::INITIAL, Arc::default(), groups);
        add(files, socket.clone(), OpenFlags::O_RDWR)?;
        Ok::<_, &str>(socket)
    };
    let mut place = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    for member in 0..MEMBERS {
        let socket = new(Family::V4)?;
        socket.set_options(|options| options.common.reuseport = true);
        socket.bind(place).map_err(|_| "no port")?;
        place = socket.local_address();
        if member == 0 {
            datagrams::label(&*socket)?;
        }
        // One of them only has the port.
        if member != 2 {
            let listens = socket.listen(member + 1);
            listens.map_err(|_| "it does not listen")?;
        }
    }
    let socket = new(Family::V6)?;
    socket.set_options(|options| {
        options.common.no_port = true;
        (options.nodelay, options.linger2) = (true, 7);
    });
    let place = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
    socket.bind(place).map_err(|_| "no address")?;
    new(Family::V6)?;

    // Two clients of a listener, whose ends are in its queue with what the
    // clients sent. All go away without a trace.
    let without_trace = |socket: &TcpSocket| {
        socket.set_options(|options| options.common.linger = Some(0));
    };
    let listener = new(Family::V4)?;
    without_trace(&listener);
    let listens = listener.listen(5);
    listens.map_err(|_| "it does not listen")?;
    let port = listener.local_address().port();
    let place = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    for sent in [70_000, 9] {
        let client = new(Family::V4)?;
        without_trace(&client);
        client.connect(place, false).map_err(|_| "no connection")?;
        let bytes = &stream().repeat(8)[..sent];
        let count = client.send(Data::Slice(bytes), SendFlags::default(), true);
        check(count == Ok(sent), "a client has no room for its bytes")?;
    }
    Ok(())
}

const IN: u32 = EpollFlags::EPOLLIN.0;
const ONCE: u32 = EpollFlags::EPOLLONESHOT.0;
/// What an epoll says of each file.
const DATA: u64 = 0xda7a << 40;

/// The value of the signals of timers.
const TIMED: u64 = 9;
/// The timer whose signal waits for the process.
const WAITS: i32 = 3;
/// The timer whose signal the process ignores.
const IGNORED: i32 = 4;

/// Timers of each clock and of each kind of notification. All run, but for
/// [`WAITS`] and [`IGNORED`], which ran out.
fn add_timers(lone: &Lone) -> TestResult {
    let process = &lone.process;
    let heard = |signal: Signal, kind| Notify {
        signal: Some(signal),
        thread: None,
        value: Some(TIMED),
        kind,
        number: signal.0 as i32,
    };
    let by_signal = || heard(CALLS, Notify::SIGNAL);
    let to_thread = Notify {
        thread: Some((1, Arc::downgrade(&lone.task))),
        value: None,
        ..by_signal()
    };
    let to_nobody = Notify {
        signal: None,
        ..heard(Signal(0), Notify::NOBODY)
    };
    let used = Clock::Cpu(CpuClock::of_process(process.clone()));
    let wall_end = time::realtime() + WAIT;
    let timers = [
        (Clock::Monotonic, 1, by_signal(), WAIT, false),
        (Clock::Realtime, 0, to_thread, wall_end, true),
        (used, 2, by_signal(), WAIT, false),
        (Clock::Monotonic, 1, by_signal(), WAIT, false),
        (
            Clock::Boottime,
            7,
            heard(Signal::SIGURG, Notify::SIGNAL),
            WAIT,
            false,
        ),
        (Clock::Atomic, 11, to_nobody, WAIT, true),
        (
            Clock::Realtime,
            0,
            heard(CALLS, Notify::HELPER),
            WAIT,
            false,
        ),
    ];
    for (clock, named, notify, value, is_absolute) in timers {
        let interval = INTERVAL;
        let setting = timers::Setting { value, interval };
        let made = process.create_timer(clock, named, notify);
        let set = made.and_then(|id| process.set_timer(id, setting, is_absolute));
        set.map_err(|_| "a timer cannot be set")?;
    }
    for id in [WAITS, IGNORED] {
        process.run_timer_out(id, || {});
    }
    Ok(())
}

fn has_timers(record: &Record, before: u64) -> TestResult {
    let [runs, walled, used, waits, ignored, silent, relative] = &record.timers[..] else {
        return Err("not all timers");
    };
    let ids = record.timers.iter().map(|timer| (timer.process, timer.id));
    check(ids.eq((0..7).map(|id| (1, id))), "other ids of timers")?;
    let next = record.processes[0].next_timer;
    check(next == 7, "another next id of a timer")?;
    let (wait, interval) = (WAIT.as_nanos() as u64, INTERVAL.as_nanos() as u64);
    let is_ahead = |due| (before + wait..time::now().as_nanos() + wait).contains(&due);
    check(
        [runs, relative].iter().all(|one| {
            one.countdown.phase == Phase::Running
                && one.countdown.interval == interval
                && is_ahead(one.countdown.due)
        }),
        "a timer runs out at another time",
    )?;
    check(
        !runs.is_relative && relative.is_relative && !walled.is_relative,
        "a timer on another clock than it says",
    )?;
    let clocks = [runs, walled, silent].map(|one| &one.clock);
    check(
        clocks
            == [
                &TimerClock::Monotonic,
                &TimerClock::Wall,
                &TimerClock::Atomic,
            ],
        "other clocks of timers",
    )?;
    let TimerClock::Cpu(time) = &used.clock else {
        return Err("a timer on no CPU time");
    };
    check(time.of == Worker::Process(1), "the time of something else")?;
    let told = [runs, walled, silent, relative].map(|one| &one.tells);
    check(
        told == [
            &TimerTells::Process,
            &TimerTells::Thread(1),
            &TimerTells::Nobody,
            &TimerTells::Helper,
        ],
        "timers tell others",
    )?;
    let values = [runs.value, walled.value];
    check(values == [Some(TIMED), None], "other values of timers")?;
    let named = record.timers.iter().map(|timer| timer.named);
    check(named.eq([1, 0, 2, 1, 7, 11, 0]), "other names of clocks")?;
    let ran_out = [waits, ignored].map(|one| (&one.countdown.phase, one.is_unsent));
    check(
        ran_out == [(&Phase::Due, false), (&Phase::Due, true)],
        "timers that ran out do not say so",
    )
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
    add_timers(lone)?;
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
pub(super) fn first(program: &Program, files: FdTable) -> Result<Lone, &'static str> {
    let namespaces = Namespaces::initial(program.vfs.mounts().clone());
    first_among(namespaces, program, files)
}

fn first_among(
    namespaces: Arc<Namespaces>,
    program: &Program,
    files: FdTable,
) -> Result<Lone, &'static str> {
    let number = pid::claim(1).map_err(|_| "there is a first process")?;
    let mm = Some(program.mm.clone());
    let lone = Lone::among(namespaces, number, &program.vfs, mm, files, || {})?;
    lone.process.begin_with(&lone.task);
    Ok(lone)
}

fn registers() -> Registers {
    Registers {
        frame: TrapFrame::new_user(ENTRY, STACK),
        context: CurrentArch::new_user_context(),
    }
}

/// Each request for memory for the registers of a thread may fail, as there may
/// be thousands of them. On `x86_64` that is one for those that the record
/// keeps, one to look at them as the next kernel does, and one for its list.
pub fn no_memory_for_registers() -> TestResult {
    const REQUESTS: usize = if cfg!(target_arch = "x86_64") { 3 } else { 1 };
    let registers = registers();
    for granted in 0..=REQUESTS {
        let mut record = machine();
        scarce::after(granted);
        let result = CurrentArch::record(&registers, 1, &mut record);
        let left = scarce::after(usize::MAX);
        let count = record.x86_registers.len() + record.aarch64_registers.len();
        match granted == REQUESTS {
            true => check(
                result == Ok(()) && count == 1 && left == 0,
                "it asks for another number of pieces of memory",
            )?,
            false => check(
                result == Err(Errno::ENOMEM) && count == 0,
                "it goes on without memory",
            )?,
        }
    }
    Ok(())
}

/// The record of `lone`, which goes on at [`ENTRY`] and has its files in `vfs`.
pub(super) fn left(lone: &Lone, vfs: &Vfs) -> Result<Holding, Errno> {
    let goes_on = GoesOn::ToUser(None);
    let thread = Leaving::with(lone.task.clone(), goes_on, registers());
    let all = Everybody {
        processes: vec![lone.process.clone()],
        threads: vec![thread],
    };
    leave::programs(all, Vec::new(), vfs.mounts(), Parts::default(), Vec::new())
}

/// The names of the machine are those of a namespace that only a file leads to.
pub fn a_file_keeps_the_names() -> TestResult {
    let program = Program::new()?;
    let mut own = (*Namespaces::initial(program.vfs.mounts().clone())).clone();
    let first = own.uts.clone();
    let copy = first.copy(&Cred::root());
    own.uts = copy.map_err(|_| "no other names")?;
    let named = first.host.set(b"kept").and(own.uts.host.set(b"own"));
    named.map_err(|_| "a name is not taken")?;
    let files = FdTable::new(1);
    let file = nsfs::arrived(
        namespace::Namespace::Uts(first),
        None,
        None,
        OpenFlags::O_RDONLY,
    );
    let file = file.map_err(|_| "no file")?;
    files.insert(file, false).map_err(|_| "no descriptor")?;

    let lone = first_among(Arc::new(own), &program, files)?;
    let look = || {
        let holding = left(&lone, &program.vfs);
        let holding = holding.map_err(|_| "the process cannot be kept")?;
        let record = holding.record();
        check(record.machine.host_name.0 == b"kept", "another name")?;
        let own = record.namespaces.first().map(|own| &own.kind);
        let has_own = matches!(own, Some(Kind::Names(names)) if names.host.0 == b"own");
        check(has_own, "another name of its own")
    };
    let result = look();
    lone.end();
    result
}

/// The timer has run out and the signal is not sent yet, or it is: the record
/// has one of both.
pub fn an_alarm_that_runs_out_stays() -> TestResult {
    let program = Program::new()?;
    let lone = first(&program, FdTable::new(0))?;
    let handlers = lone.process.signal_handlers();
    handlers.set_action(Signal::SIGALRM, HANDLER);
    lone.process.set_alarm(Setting {
        value: WAIT,
        interval: Duration::ZERO,
    });
    let look = || {
        let holding = left(&lone, &program.vfs);
        let holding = holding.map_err(|_| "the process cannot be kept")?;
        let process = &holding.record().processes[0];
        Ok::<_, &str>((process.timers[0].next != 0, process.pending.len()))
    };
    let mut between = Err("the alarm is not set");
    lone.process.run_out_now(|| between = look());
    let after = look();
    lone.end();
    check(between? == (true, 0), "an alarm got lost on its way")?;
    check(after? == (false, 1), "an alarm did not become a signal")
}

/// The same with a timer of `timer_create`, whose signal is still to be sent
/// if the record does not have it.
pub fn a_timer_that_runs_out_stays() -> TestResult {
    let program = Program::new()?;
    let lone = first(&program, FdTable::new(0))?;
    lone.process.signal_handlers().set_action(CALLS, HANDLER);
    let look = || {
        let holding = left(&lone, &program.vfs);
        let holding = holding.map_err(|_| "the process cannot be kept")?;
        let (process, timers) = (&holding.record().processes[0], &holding.record().timers);
        let timer = &timers[WAITS as usize];
        let ran_out = timer.countdown.phase == Phase::Due;
        let waiting = process.pending.iter().filter(|signal| signal.is_of_timer);
        Ok::<_, &str>((ran_out, timer.is_unsent, waiting.count()))
    };
    let (mut before, mut between) = (Err("no timer"), Err("the timer is not set"));
    let set = add_timers(&lone).and_then(|()| {
        // It stands still for as long as its signal waits.
        let setting = timers::Setting {
            value: WAIT,
            interval: Duration::ZERO,
        };
        let set = lone.process.set_timer(WAITS, setting, false);
        set.map(drop).map_err(|_| "a timer cannot be set")
    });
    if set.is_ok() {
        before = look();
        lone.process.run_timer_out(WAITS, || between = look());
    }
    let after = set.and_then(|()| look());
    lone.process.delete_timers();
    lone.end();
    check(before? == (false, false, 0), "a timer has its signal early")?;
    check(between? == (true, true, 0), "a signal got lost on its way")?;
    check(after? == (true, false, 1), "a signal is not there once")
}

/// Also if a CPU is about to send its signal, which holds the timer.
pub fn a_deleted_timer_counts_for_nobody() -> TestResult {
    let program = Program::new()?;
    let lone = first(&program, FdTable::new(0))?;
    let process = &lone.process;
    let count = || process.signal_queue().0;
    let before = count();
    let (mut with, mut without) = (before, before);
    let set = add_timers(&lone);
    if set.is_ok() {
        process.run_timer_out(0, || {
            with = count();
            process.delete_timers();
            without = count();
        });
    }
    process.delete_timers();
    lone.end();
    set?;
    check(with == before + 7, "not every timer counts")?;
    check(without == before, "a deleted timer counts")
}

pub fn has_all_of_a_process() -> TestResult {
    let program = Program::new()?;
    let lone = first(&program, files(&program)?)?;
    let before = time::now().as_nanos();
    let result = change(&lone).and_then(|()| {
        let holding = || left(&lone, &program.vfs);
        let first = holding().map_err(|_| "the process cannot be kept")?;
        has_what_changed(first.record(), before)?;
        // That checks whether the parts of the record fit together, too.
        let programs = Programs::leave(first, &mut page()?, &room(u64::MAX));
        drop(programs.map_err(|_| "leaving the process failed")?);
        leaves_alone(&program, holding)
    });
    lone.process.set_alarm(Setting::default());
    lone.process
        .set_cpu_timer(CpuTimer::Prof, Setting::default());
    lone.process.delete_timers();
    lone.end();
    result
}

/// The record of a process that has changed whatever it can, and that is gone.
pub(super) fn left_by_one(program: &Program) -> Result<Holding, &'static str> {
    left_with(program, files(program)?)
}

fn left_with(program: &Program, files: FdTable) -> Result<Holding, &'static str> {
    let lone = first(program, files)?;
    let holding = change(&lone).and_then(|()| {
        let holding = left(&lone, &program.vfs);
        holding.map_err(|_| "the process cannot be kept")
    });
    let _ = lone.process.set_alarm(Setting::default());
    let timer = CpuTimer::Prof;
    lone.process.set_cpu_timer(timer, Setting::default());
    lone.process.delete_timers();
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
    (thread.io_priority, thread.io_context) = (2 << 13 | 4, 1);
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

/// The processes of `record` and their files.
pub(super) fn arrive_all(record: &Record) -> Result<(Arrived, Next), handover::Error> {
    let mut next = Next::of(record)?;
    // Its pages have other owners here.
    let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
    let record = of_programs(record);
    let arrived = arrive::all(&record, &mut next.files, &next.vfs, &mut own)?;
    Ok((arrived, next))
}

/// A process made from a record leaves the same record.
pub fn a_process_comes_back() -> TestResult {
    let program = Program::new()?;
    let holding = left_by_one(&program)?;
    let mut record = copy_of(holding.record());
    let before = owners(&record);
    let terminal = record.terminals[0].clone();
    add_history(&mut record);
    let arrived = arrive_all(&record).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it cannot be made"
    });
    let result = arrived.and_then(|(arrived, mut next)| {
        let entered = arrived.enter(&record, &mut next.files);
        let mut entered = entered.map_err(|_| "it has no place")?;
        let task = entered.threads.pop().ok_or("no thread")?;
        let lone = Lone::of(task);
        // It would wake the thread before all else is there.
        let is_early = lone.process.alarm().value != Duration::ZERO;
        let (state, _) = procfs::state(&lone.process, Some(&lone.task));
        entered.set_timers(&record, &next.files);
        let result = leaves(&lone, &record, &next.vfs);
        lone.process.set_alarm(Setting::default());
        lone.process.delete_timers();
        lone.end();
        check(!is_early, "an alarm runs before the programs do")?;
        check(
            state == 'R',
            "a thread that nobody woke yet sleeps in no call",
        )?;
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
pub(super) fn owners(record: &Record) -> Vec<u32> {
    let runs = record.runs.iter().flat_map(|runs| &runs.runs);
    let frames = runs
        .filter(|run| has_frames(run))
        .flat_map(|run| run.frame..run.frame + u64::from(run.count));
    frames
        .map(|frame| frame::page_info(PhysAddr::from_pfn(frame as usize)).refcount())
        .collect()
}

/// The new number of each old one.
#[derive(Default)]
pub struct Order(Vec<u32>);

impl Order {
    /// Gives `number` its new one, which is the next if it has none yet.
    pub fn put(&mut self, number: &mut u32) {
        if *number != 0 {
            if self.place_of(*number) == 0 {
                self.0.push(*number);
            }
            *number = self.place_of(*number);
        }
    }

    /// The new one of `number`, or 0.
    pub fn place_of(&self, number: u32) -> u32 {
        let place = self.0.iter().position(|old| *old == number);
        place.map_or(0, |place| place as u32 + 1)
    }
}

/// `record` with what processes and threads name in the order in which they
/// name it first. A record has it by its addresses, which other processes have
/// in another order.
fn in_order(mut record: Box<Record>) -> Box<Record> {
    let (mut credentials, mut handlers) = <(Order, Order)>::default();
    let (mut places, mut tables, mut files) = <(Order, Order, Order)>::default();
    let (mut priorities, mut undos, mut views) = <(Order, Order, Order)>::default();
    for process in &mut record.processes {
        credentials.put(&mut process.credentials);
        handlers.put(&mut process.handlers);
    }
    for thread in &mut record.threads {
        credentials.put(&mut thread.credentials);
        views.put(&mut thread.view);
        places.put(&mut thread.places);
        tables.put(&mut thread.descriptors);
        priorities.put(&mut thread.io_context);
        undos.put(&mut thread.semaphores);
    }
    let of_all = |order: &mut Order, number: &mut u32| order.put(number);
    let own = record.views.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut views, number));
    record.views.sort_unstable_by_key(|one| one.number);
    // The files come in the order of the descriptors, whose tables are in that
    // of the threads.
    let own = record.descriptors.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut tables, number));
    record.descriptors.sort_unstable_by_key(|one| one.number);
    let named = record
        .descriptors
        .iter_mut()
        .flat_map(|one| &mut one.descriptors);
    named.for_each(|one| files.put(&mut one.file));
    let own = record.files.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut files, number));
    record.files.sort_unstable_by_key(|one| one.number);
    let (mut pipes, mut eventfds) = <(Order, Order)>::default();
    let (mut timerfds, mut epolls) = <(Order, Order)>::default();
    let mut tcp_sockets = Order::default();
    for file in &mut record.files {
        match &mut file.to {
            To::Pipe(end) => pipes.put(&mut end.pipe),
            To::Fifo(fifo) => pipes.put(&mut fifo.end.pipe),
            To::EventFd(number) => eventfds.put(number),
            To::TimerFd(number) => timerfds.put(number),
            To::TcpSocket(number) => tcp_sockets.put(number),
            To::Epoll(number) => epolls.put(number),
            To::NativeQueue(_) => {}
            // There is one.
            To::IoRing(_) => {}
            To::Line(_)
            | To::Master(_)
            | To::Queue(_)
            | To::Signals(_)
            | To::PidFd(_)
            | To::Node(_)
            | To::Watcher(_)
            | To::BpfProgram(_)
            | To::BpfMap(_)
            | To::Written(_)
            | To::Namespace(_) => {}
            // `sockets` has its own.
            To::Unix(_) => {}
            // `tuns` makes those without a file.
            To::Tun(_) => {}
            // And so have `datagrams` and `packets`.
            To::UdpSocket(_) | To::RawSocket(_) | To::PacketSocket(_) | To::NetlinkSocket(_) => {}
        }
    }
    sockets::put_in_order(&mut record, &mut files);
    packets::put_in_order(&mut record);
    datagrams::put_in_order(&mut record);
    let own = record.epolls.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut epolls, number));
    record.epolls.sort_unstable_by_key(|one| one.number);
    for some in &mut record.interests {
        epolls.put(&mut some.epoll);
        let named = some.interests.iter_mut().map(|one| &mut one.file);
        named.for_each(|number| of_all(&mut files, number));
        (some.interests).sort_unstable_by_key(|one| (one.descriptor, one.file));
    }
    record.interests.sort_unstable_by_key(|one| one.epoll);
    let own = record.pipes.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut pipes, number));
    record.pipes.sort_unstable_by_key(|one| one.number);
    let own = record.eventfds.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut eventfds, number));
    record.eventfds.sort_unstable_by_key(|one| one.number);
    let own = record.timerfds.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut timerfds, number));
    record.timerfds.sort_unstable_by_key(|one| one.number);
    // Those in the queues of listeners have no file.
    let place = |number: u32| tcp_sockets.0.iter().position(|old| *old == number);
    (record.tcp_sockets).sort_by_key(|one| place(one.number));
    for socket in &mut record.tcp_sockets {
        if let TcpLife::Listens(listener) = &mut socket.life {
            let queue = listener.queue.iter_mut();
            queue.for_each(|number| tcp_sockets.put(number));
        }
    }
    let own = record.tcp_sockets.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut tcp_sockets, number));
    record.tcp_sockets.sort_unstable_by_key(|one| one.number);
    for connection in &mut record.tcp_connections {
        tcp_sockets.put(&mut connection.socket);
        // It is that of the look.
        connection.at = 0;
    }
    record
        .tcp_connections
        .sort_unstable_by_key(|one| one.socket);
    for own in &mut record.socket_attributes {
        if own.socket == Holder::tcp(own.socket.number) {
            tcp_sockets.put(&mut own.socket.number);
        }
    }
    let key = |holder: &Holder| (holder.kind, holder.number);
    (record.socket_attributes).sort_unstable_by_key(|own| key(&own.socket));
    for part in &mut record.waiting {
        let number = part.holder.number;
        if part.holder == Holder::pipe(number) {
            pipes.put(&mut part.holder.number);
        } else if part.holder == Holder::connection(number) {
            tcp_sockets.put(&mut part.holder.number);
        }
    }
    (record.waiting).sort_unstable_by_key(|one| (one.holder.kind, one.holder.number, one.part));
    for file in &mut record.files {
        match &mut file.to {
            To::Node(node) => credentials.put(&mut node.opener),
            To::Written(written) => credentials.put(&mut written.node.opener),
            To::Line(line) => credentials.put(&mut line.node.opener),
            To::Master(master) => credentials.put(&mut master.node.opener),
            To::Queue(own) => credentials.put(&mut own.node.opener),
            To::Fifo(fifo) => credentials.put(&mut fifo.node.opener),
            To::Namespace(own) => credentials.put(&mut own.opener),
            _ => {}
        }
        let chooser = file.notice.as_mut().and_then(|own| own.chooser.as_mut());
        if let Some(chooser) = chooser {
            credentials.put(&mut chooser.credentials);
        }
    }
    let openers = record.netlink_sockets.iter_mut();
    openers.for_each(|socket| credentials.put(&mut socket.opener));
    let own = record.credentials.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut credentials, number));
    record.credentials.sort_unstable_by_key(|one| one.number);
    confined::put_in_order(&mut record);
    let own = record.handlers.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut handlers, number));
    record.handlers.sort_unstable_by_key(|one| one.number);
    let own = record.places.iter_mut().map(|one| &mut one.number);
    own.for_each(|number| of_all(&mut places, number));
    record.places.sort_unstable_by_key(|one| one.number);
    for lock in &mut record.locks {
        files.put(&mut lock.file);
        tables.put(&mut lock.descriptors);
        // Those of a process name any open file of the one that is locked.
        if lock.descriptors != 0 {
            let place = |number: u32| match &record.files[number as usize - 1].to {
                To::Node(node) => Some(&node.place),
                _ => None,
            };
            let mut same = (1..=lock.file).filter(|&number| place(number) == place(lock.file));
            lock.file = same.next().expect("it is one of them");
        }
    }
    let order = |own: &parts::Locks| (own.file, own.descriptors, own.is_whole);
    record.locks.sort_by_key(order);
    let leases = record.leases.iter_mut();
    leases.for_each(|lease| files.put(&mut lease.file));
    record.leases.sort_unstable_by_key(|lease| lease.file);
    let watches = record.watches.iter_mut();
    watches.for_each(|own| files.put(&mut own.file));
    record.watches.sort_by_key(|own| own.file);
    let heard = record.heard.iter_mut();
    heard.for_each(|own| files.put(&mut own.file));
    record.heard.sort_by_key(|own| own.file);
    let readers = record.log_readers.iter_mut();
    readers.for_each(|own| files.put(&mut own.file));
    record.log_readers.sort_by_key(|own| own.file);
    let unread = record.unread.iter_mut();
    unread.for_each(|own| files.put(&mut own.file));
    record.unread.sort_by_key(|own| own.file);
    record
}

/// `record` with its named files in the order of their paths, as the kernel
/// numbers them as it comes to look at them.
fn by_name(mut record: Box<Record>) -> Box<Record> {
    let mut order: Vec<_> = (1..)
        .zip(&record.named_files)
        .map(|(number, own)| {
            let place = Place {
                mount: 0,
                file: number,
            };
            ((own.mounted, name_at(&record, &place), own.inode), number)
        })
        .collect();
    order.sort_unstable();
    let new = |file: &mut u32| {
        let place = order.iter().position(|(_, number)| number == file);
        *file = place.map_or(0, |place| place as u32 + 1);
    };
    for file in &mut record.named_files {
        new(&mut file.number);
        new(&mut file.directory);
    }
    record.named_files.sort_unstable_by_key(|file| file.number);
    for rules in &mut record.landlock_rules {
        rules.files.iter_mut().for_each(|rule| new(&mut rule.file));
        rules.files.sort_unstable_by_key(|rule| rule.file);
    }
    for mount in &mut record.mounts {
        new(&mut mount.root);
        mount
            .place
            .iter_mut()
            .for_each(|place| new(&mut place.file));
    }
    for object in &mut record.objects {
        if let parts::Contents::File(place) = &mut object.contents {
            new(&mut place.file);
        }
    }
    let programs = record.spaces.iter_mut();
    let programs = programs.flat_map(|space| &mut space.executable);
    let own = record.places.iter_mut();
    let own = own.flat_map(|own| [&mut own.root, &mut own.working]);
    let open = record
        .files
        .iter_mut()
        .filter_map(|file| match &mut file.to {
            To::Line(line) => Some(&mut line.node.place),
            To::Master(master) => Some(&mut master.node.place),
            To::Queue(own) => Some(&mut own.node.place),
            To::Node(node) => Some(&mut node.place),
            To::Written(written) => Some(&mut written.node.place),
            To::Fifo(fifo) => Some(&mut fifo.node.place),
            To::Tun(opening) => Some(&mut opening.node.place),
            To::Pipe(_)
            | To::EventFd(_)
            | To::TimerFd(_)
            | To::Signals(_)
            | To::Epoll(_)
            | To::NativeQueue(_)
            | To::IoRing(_)
            | To::PidFd(_)
            | To::TcpSocket(_)
            | To::UdpSocket(_)
            | To::RawSocket(_)
            | To::PacketSocket(_)
            | To::NetlinkSocket(_)
            | To::Unix(_)
            | To::Watcher(_)
            | To::BpfProgram(_)
            | To::BpfMap(_)
            | To::Namespace(_) => None,
        });
    let all = programs.chain(own).chain(open);
    all.for_each(|place| new(&mut place.file));
    record
}

/// Whether `holding` has what `record` has.
fn is_same(holding: &Holding, record: &Record) -> TestResult {
    let record = &by_name(in_order(by_use(copy_of(record))));
    let again = &by_name(in_order(by_use(copy_of(holding.record()))));
    let host_name = &again.machine.host_name;
    let same = [
        (again.processes == record.processes, "another process"),
        (again.threads == record.threads, "another thread"),
        (again.timers == record.timers, "other timers"),
        (again.gone == record.gone, "others are gone"),
        (again.credentials == record.credentials, "other credentials"),
        (again.layers == record.layers, "other layers of domains"),
        (again.rulesets == record.rulesets, "other rulesets"),
        (again.landlock_rules == record.landlock_rules, "other rules"),
        (
            again.user_namespaces == record.user_namespaces,
            "other user namespaces",
        ),
        (again.namespaces == record.namespaces, "other namespaces"),
        (
            again.views == record.views,
            "threads that see something else",
        ),
        (again.ipc == record.ipc, "other tables of System V"),
        (
            again.semaphore_sets == record.semaphore_sets,
            "other semaphores",
        ),
        (
            again.semaphore_undos == record.semaphore_undos,
            "others that take something back",
        ),
        (
            again.semaphore_waits == record.semaphore_waits,
            "others that wait for a semaphore",
        ),
        (
            again.message_queues == record.message_queues,
            "other queues of messages",
        ),
        (again.handlers == record.handlers, "other handlers"),
        (again.places == record.places, "other places"),
        (again.mounts == record.mounts, "other mounts"),
        (again.named_files == record.named_files, "other files there"),
        (again.descriptors == record.descriptors, "other descriptors"),
        (again.files == record.files, "other files"),
        (again.locks == record.locks, "other locks"),
        (again.leases == record.leases, "other leases"),
        (
            again.log_readers == record.log_readers,
            "other readers of the log",
        ),
        (again.terminals == record.terminals, "another terminal"),
        (again.pipes == record.pipes, "other pipes"),
        (
            again.unix_sockets == record.unix_sockets,
            "other UNIX sockets",
        ),
        (again.messages == record.messages, "other messages"),
        (again.waiting == record.waiting, "other bytes that wait"),
        (again.eventfds == record.eventfds, "other eventfds"),
        (again.timerfds == record.timerfds, "other timerfds"),
        (again.tcp_sockets == record.tcp_sockets, "other TCP sockets"),
        (
            again.tcp_connections == record.tcp_connections,
            "other connections",
        ),
        (again.udp_sockets == record.udp_sockets, "other UDP sockets"),
        (again.raw_sockets == record.raw_sockets, "other raw sockets"),
        (
            again.packet_sockets == record.packet_sockets,
            "other packet sockets",
        ),
        (again.frames == record.frames, "other frames"),
        (
            again.netlink_sockets == record.netlink_sockets,
            "other sockets of netlink",
        ),
        (again.notices == record.notices, "other messages of netlink"),
        (again.datagrams == record.datagrams, "other datagrams"),
        (
            again.sent_datagrams == record.sent_datagrams,
            "other datagrams that were sent",
        ),
        (
            again.socket_filters == record.socket_filters,
            "other filters",
        ),
        (
            again.socket_attributes == record.socket_attributes,
            "other attributes of sockets",
        ),
        (
            again.further_options == record.further_options,
            "other options of sockets",
        ),
        (
            again.frame_marks == record.frame_marks,
            "other marks of frames",
        ),
        (again.io_rings == record.io_rings, "other rings"),
        (
            again.packet_rings == record.packet_rings,
            "other rings of packet sockets",
        ),
        (again.epolls == record.epolls, "other epolls"),
        (again.interests == record.interests, "other files in epolls"),
        (again.spaces == record.spaces, "another address space"),
        (again.objects == record.objects, "other objects"),
        (pages_in(again) == pages_in(record), "other pages"),
        (*host_name == record.machine.host_name, "another name"),
        (
            again.x86_registers == record.x86_registers
                && again.aarch64_registers == record.aarch64_registers,
            "other registers",
        ),
    ];
    for (one, wanted) in again.processes.iter().zip(&record.processes) {
        if one != wanted {
            log!(Error, "ktest: {one:?} and not {wanted:?}");
        }
    }
    for (one, wanted) in again.threads.iter().zip(&record.threads) {
        if one != wanted {
            log!(Error, "ktest: {one:?} and not {wanted:?}");
        }
    }
    same.into_iter()
        .try_for_each(|(is_so, why)| check(is_so, why))
}

/// The first process and what may be in a family: 20001 runs with a second
/// thread, 20003, and the first process waits for it in `vfork`; 20005 is
/// stopped, and a child of 20001 that has ended is 20004.
const FAMILY: [i32; 4] = [1, 20001, 20004, 20005];

/// Gives the table of the first process pidfds of others, some of which are
/// gone.
fn add_pidfds(record: &mut Record) {
    let first = record.machine.next_serial;
    record.machine.next_serial += 5;
    let serials = first..record.machine.next_serial;
    for process in &mut record.processes {
        process.serial = match process.pid {
            20001 => first,
            20004 => first + 1,
            _ => 0,
        };
    }
    for thread in record.threads.iter_mut().filter(|at| at.tid == 20003) {
        thread.serial = first + 2;
    }
    let dump = Some(Dump {
        signal: 11,
        code: 1,
        dumpable: 2,
    });
    let status = 0x8b;
    record.gone = vec![
        Gone {
            serial: first + 3,
            control_group: ROOT,
            namespace: INITIAL,
            was: Was::Process(Ended {
                pid: 20099,
                numbers: Vec::new(),
                status,
                dump,
            }),
        },
        Gone {
            serial: first + 4,
            control_group: ROOT,
            namespace: INITIAL,
            was: Was::Thread(5 << 8),
        },
    ];
    let descriptors = &mut record.descriptors[0].descriptors;
    for serial in serials {
        let file = record.files.last().map_or(1, |last| last.number + 1);
        record.files.push(File {
            number: file,
            flags: OpenFlags::O_RDWR.0,
            notice: None,
            to: To::PidFd(serial),
        });
        descriptors.push(Descriptor {
            number: descriptors.last().map_or(0, |last| last.number + 1),
            is_closed_by_exec: true,
            file,
        });
    }
}

/// Makes the family of the one process in `record`.
fn add_family(record: &mut Record) -> TestResult {
    let ([process], [thread]) = (&record.processes[..], &record.threads[..]) else {
        return Err("not one process with one thread");
    };
    let (process, thread) = (process.clone(), thread.clone());
    let [first, child, ended, stopped] = FAMILY;
    let mut pending = process.pending.clone();
    // Its timers are its own.
    pending.retain(|signal| !signal.is_of_timer);
    let relative = |pid, parent, place, life| parts::Process {
        pid,
        parent,
        place,
        life,
        mother: parent,
        exit_signal: 17,
        parent_programs: process.programs_run,
        timers: Default::default(),
        pending: pending.clone(),
        tracer: 0,
        ..process.clone()
    };
    record.processes = vec![
        process.clone(),
        parts::Process {
            leaves_no_zombie: true,
            ..relative(child, first, 1, Life::Runs)
        },
        parts::Process {
            space: 0,
            dump: Some(Dump {
                signal: 11,
                code: 2,
                dumpable: 1,
            }),
            exit_signal: 10,
            first: Some(First {
                name: *b"gone\0\0\0\0\0\0\0\0\0\0\0\0",
                login: [1000, 3],
                guard: Some(1),
            }),
            ..relative(ended, child, 0, Life::Ended(0x8b))
        },
        parts::Process {
            handlers: 2,
            news: News::Stopped(19),
            stops: 3,
            last_stop: 19,
            tracer: child,
            ..relative(stopped, first, 0, Life::Stopped(19))
        },
    ];
    record.handlers.push(Handlers {
        number: 2,
        handlers: Vec::new(),
    });
    let again = record.descriptors[0].clone();
    record.descriptors.push(Descriptors { number: 2, ..again });
    let again = record.places[0].clone();
    record.places.push(Places {
        number: 2,
        umask: 0o77,
        ..again
    });
    let other = |tid, process, goes_on| parts::Thread {
        tid,
        process,
        goes_on,
        pending: Vec::new(),
        ..thread.clone()
    };
    let sleeping = Sleeping {
        until: 1 << 60,
        remaining: 1 << 12,
    };
    let call = Call {
        like: Like::Resume(parts::Resume::Sleep(sleeping.clone())),
        is_interrupted: false,
        until: Some(1 << 61),
        done: 77,
        part: 7,
        room: Some([16, 64]),
        began: Some(1 << 59),
    };
    let waits = Call {
        like: Like::Never,
        ..call.clone()
    };
    record.threads = vec![
        other(first, first, parts::GoesOn::BehindChild(child)),
        parts::Thread {
            io_context: 2,
            semaphores: 1,
            ..other(child, child, parts::GoesOn::InCall(waits))
        },
        parts::Thread {
            started: thread.started + 1,
            io_context: 2,
            semaphores: 1,
            blocked_before: Some(1 << 13),
            ..other(20003, child, parts::GoesOn::InCall(call))
        },
        parts::Thread {
            view: 2,
            places: 2,
            descriptors: 2,
            resumes: Some(parts::Resume::Sleep(sleeping)),
            ..other(stopped, stopped, parts::GoesOn::InUserMode)
        },
    ];
    add_namespaces(record)?;
    (record.x86_registers, record.aarch64_registers) = Default::default();
    for thread in &record.threads.clone() {
        let mut own = registers();
        if let parts::GoesOn::BehindChild(child) = thread.goes_on {
            own.frame.set_return(child as u64);
        }
        let added = CurrentArch::record(&own, thread.tid, record);
        added.map_err(|_| "no memory for registers")?;
    }
    Ok(())
}

/// Makes `record`, which is that of one process, one with something of everything
/// that processes have.
pub(super) fn make_family(record: &mut Record) -> TestResult {
    add_history(record);
    add_family(record)?;
    add_pidfds(record);
    let of = |pid| record.processes.iter().find(|process| process.pid == pid);
    let living = of(20001).map_or(0, |process| process.serial);
    let gone = record.gone[0].serial;
    sockets::add(record, [gone, living]);
    Ok(())
}

/// The number of the network namespace of [`add_namespaces`].
const NETWORK: u32 = 5;

/// The interfaces of [`NETWORK`]: every network has its `lo`.
fn loopback() -> Result<(Interfaces, Vec<Interface>), Errno> {
    let (all, mut interfaces) = recorded(&Net::INITIAL, NETWORK)?;
    interfaces.retain(|one| one.number == 1);
    Ok((all, interfaces))
}

/// Has all be in a user namespace within another one, and the last view have names
/// that belong to the outer one, and a tree of mounts and objects of System V of
/// the inner one. Files lead
/// to some of them, and one to a tree that nobody sees otherwise.
fn add_namespaces(record: &mut Record) -> TestResult {
    let first = record.machine.next_namespace;
    record.machine.next_namespace += 7;
    let extent = Extent {
        inside: 0,
        outside: 100_000,
        count: 500,
    };
    let outer = UserNamespace {
        number: 1,
        inode: first,
        parent: INITIAL,
        owner: 5,
        group: 6,
        maker_set_fcaps: true,
        allows_setgroups: false,
        users: Some(vec![extent.clone()]),
        groups: Some(vec![
            extent.clone(),
            Extent {
                inside: 600,
                outside: 7,
                count: 1,
            },
        ]),
        limits: [9, 8, 7, 6, 5, 4, 3, 2],
    };
    let inner = UserNamespace {
        number: 2,
        inode: first + 2,
        parent: 1,
        owner: 100_003,
        maker_set_fcaps: false,
        groups: None,
        ..outer.clone()
    };
    record.user_namespaces = vec![outer, inner];
    record.credentials[0].user_namespace = 2;
    let names = Names {
        host: Bytes(b"crypt".to_vec()),
        domain: Bytes(Vec::new()),
    };
    let kinds = [
        (1, 1, Kind::Names(names)),
        (2, 3, Kind::Mounts),
        (2, 4, Kind::Mounts),
        (2, 5, Kind::Ipc),
        (2, 6, Kind::Net),
    ];
    let namespaces = (1..)
        .zip(kinds)
        .map(|(number, (owner, place, kind))| Namespace {
            number,
            inode: first + place,
            owner,
            maker: 100_004,
            kind,
        });
    record.namespaces = namespaces.collect();
    let (all, mut interfaces) = loopback().map_err(|_| "no interfaces")?;
    record.all_interfaces.push(all);
    record.interfaces.append(&mut interfaces);
    record.views.push(View {
        number: record.views[0].number + 1,
        names: 1,
        mounts: 2,
        processes: INITIAL,
        groups: INITIAL,
        ipc: 4,
        net: NETWORK,
    });
    ipc::add(record, 4, 20001);
    add_tree(record, 2);
    add_tree(record, 3);
    let files = [
        (CloneFlags::CLONE_NEWUTS, 1),
        (CloneFlags::CLONE_NEWUTS, INITIAL),
        (CloneFlags::CLONE_NEWUSER, 1),
        (CloneFlags::CLONE_NEWNS, 3),
        (CloneFlags::CLONE_NEWIPC, 4),
        (CloneFlags::CLONE_NEWIPC, INITIAL),
        (CloneFlags::CLONE_NEWNET, NETWORK),
        (CloneFlags::CLONE_NEWNET, INITIAL),
    ];
    for (kind, namespace) in files {
        let last = record.files.last().map_or(0, |file| file.number);
        let own = &mut record.descriptors[0].descriptors;
        own.push(Descriptor {
            number: own.last().map_or(0, |one| one.number) + 1,
            is_closed_by_exec: true,
            file: last + 1,
        });
        record.files.push(File {
            number: last + 1,
            flags: 0,
            notice: None,
            to: To::Namespace(NamespaceFile {
                kind: kind.0,
                namespace,
                opener: 0,
                place: None,
            }),
        });
    }
    Ok(())
}

/// Adds the lowest two mounts of the first tree once more, as those of the
/// namespace `tree`.
fn add_tree(record: &mut Record, tree: u32) {
    let last = record.mounts.iter().rposition(|mount| mount.tree.is_some());
    let place = last.map_or(0, |last| last + 1);
    let next = record.next_numbers.as_mut().expect("a tree");
    let mut copies: Vec<_> = record.mounts[..2].to_vec();
    for (mount, number) in copies.iter_mut().zip(place as u32 + 1..) {
        mount.number = number;
        mount.id = next.mount;
        next.mount += 1;
        mount.tree = Some(tree);
        mount.is_locked = true;
        if let Some(below) = &mut mount.place {
            below.mount = place as u32 + 1;
        }
    }
    assert_eq!(place, record.mounts.len(), "one that is in no tree");
    record.mounts.append(&mut copies);
}

/// Processes made from a record leave the same record: parents and children in
/// their order, one that ended, one that is stopped, one in `vfork`, and
/// threads with what they share.
pub fn a_family_comes_back() -> TestResult {
    let program = Program::new()?;
    let holding = left_by_one(&program)?;
    let mut record = copy_of(holding.record());
    let before = owners(&record);
    let terminal = record.terminals[0].clone();
    make_family(&mut record)?;
    let arrived = arrive_all(&record).map_err(|error| {
        log!(Error, "ktest: {error}");
        "it cannot be made"
    });
    let result = arrived.and_then(|(arrived, mut next)| {
        let entered = arrived.enter(&record, &mut next.files);
        let entered = entered.map_err(|error| {
            log!(Error, "ktest: {error}");
            "one has no place"
        })?;
        entered.set_timers(&record, &next.files);
        let tasks = entered.threads;
        let found = FAMILY.iter().map(|pid| process::find(*pid));
        let found: Option<Vec<_>> = found.collect();
        let result = match &found {
            Some(processes) => leaves_family(&tasks, processes, &record, &next.vfs),
            None => Err("nobody finds one of them"),
        };
        end_all(tasks, found.unwrap_or_default());
        result
    });
    let line = console::line(Dev::decode(terminal.device)).ok_or("no console")?;
    line.go_on_as(&terminal)?;
    result?;
    let after = owners(&record);
    drop(holding);
    check(after == before, "a page has another count of owners")
}

fn leaves_family(
    tasks: &[Arc<Task>],
    processes: &[Arc<process::Process>],
    record: &Record,
    vfs: &Vfs,
) -> TestResult {
    let thread = |task: &Arc<Task>| {
        task.user()
            .map(|thread| (thread.tid(), thread.take_restart()))
    };
    let threads = tasks.iter().map(|task| {
        let (tid, restart) = thread(task).ok_or("no user task")?;
        let left = record.threads.iter().find(|left| left.tid == tid);
        let goes_on = match left.ok_or("a thread that nobody left")?.goes_on {
            parts::GoesOn::BehindChild(child) => GoesOn::WithChild(child),
            _ => GoesOn::ToUser(restart),
        };
        Ok::<_, &str>((task, goes_on))
    });
    let threads = threads.collect::<Result<Vec<_>, _>>()?;
    let leaving = |(task, goes_on): &(&Arc<Task>, GoesOn)| {
        let mut own = registers();
        if let GoesOn::WithChild(child) = goes_on {
            own.frame.set_return(*child as u64);
        }
        Leaving::with((*task).clone(), *goes_on, own)
    };
    let again = || {
        let all = Everybody {
            processes: processes.to_vec(),
            threads: threads.iter().map(leaving).collect(),
        };
        leave::programs(all, Vec::new(), vfs.mounts(), Parts::default(), Vec::new())
    };
    let first = again().map_err(|_| "they cannot be kept again")?;
    is_same(&first, record)?;
    drop(first);
    // That checks whether the parts of the record fit together, too.
    let again = || {
        let paths = Paths {
            routing: Routing {
                net: NETWORK,
                last_nexthop: 0,
            },
            addresses: Vec::new(),
            nexthops: Vec::new(),
            routes: Vec::new(),
            timed_routes: Vec::new(),
            rules: Vec::new(),
            neighbors: Vec::new(),
        };
        again()?.with_interfaces(loopback()?, Vec::new(), paths)
    };
    let whole = again().map_err(|_| "they have no interfaces")?;
    let mut page = page()?;
    let programs = Programs::leave(whole, &mut page, &room(u64::MAX));
    drop(programs.map_err(|_| "leaving them failed")?);
    let before = Before::at_rest()?;
    each_request_fails(&mut page, again, || before.is_back())
}

/// Has threads that never ran end, after their sockets, and then their
/// processes.
fn end_all(tasks: Vec<Arc<Task>>, processes: Vec<Arc<process::Process>>) {
    for process in &processes {
        process.set_alarm(Setting::default());
        process.delete_timers();
    }
    for task in tasks {
        let thread = task.user().expect("a user task");
        sockets::close(&thread.files());
        thread.process().remove_thread(&task, thread, false);
        while Arc::strong_count(&task) > 1 {
            sched::yield_now();
        }
    }
    for process in processes.iter().rev() {
        process::release(process);
    }
}

pub(super) fn leaves(lone: &Lone, record: &Record, vfs: &Vfs) -> TestResult {
    // SAFETY: the thread has not run, and its frame stays as long as it.
    let frame = unsafe { &*lone.task.trap_frame() };
    check([frame.pc(), frame.sp()] == [ENTRY, STACK], "another frame")?;
    let found = process::find(1).ok_or("nobody finds it")?;
    check(Arc::ptr_eq(&found, &lone.process), "another first process")?;
    drop(found);
    let holding = left(lone, vfs);
    is_same(&holding.map_err(|_| "it cannot be kept again")?, record)
}

/// What is wrong with a record, and how it gets there.
pub(super) type Damage = (&'static str, fn(&mut Record));

/// Each of these is refused, by the kernel that leaves it as well, and nothing of
/// it stays.
pub fn takes_no_process_that_it_cannot_run() -> TestResult {
    let wrong: [Damage; 22] = [
        ("an end by no signal", |record| {
            record.processes[0].life = Life::Ended(0x7e)
        }),
        ("another architecture", |record| {
            record.processes[0].machine ^= 1
        }),
        ("a signal 0", |record| {
            record.processes[0].pending[0].info = [0; 128]
        }),
        ("an oom_score_adj", |record| {
            record.processes[0].oom_score_adj = [1001, 0]
        }),
        ("a core dump by no signal", |record| {
            record.processes[0].dump = Some(Dump {
                signal: 0,
                code: 0,
                dumpable: 1,
            })
        }),
        ("memory that is seen by nobody known", |record| {
            record.spaces[0].dumpable = 7
        }),
        ("securebits", |record| {
            record.credentials[0].securebits = 1 << 31
        }),
        ("groups out of order", |record| {
            record.credentials[0].others = vec![2, 1]
        }),
        ("a place for rseq", |record| {
            record.threads[0].rseq = [1, 32, 0]
        }),
        ("a signal past the last one", |record| {
            let mut signal = record.processes[0].pending[0].clone();
            signal.info[..4].copy_from_slice(&65_u32.to_ne_bytes());
            record.threads[0].pending = vec![signal]
        }),
        ("a priority that no context has", |record| {
            (record.threads[0].io_priority, record.threads[0].io_context) = (4, 0)
        }),
        ("a policy", |record| record.threads[0].policy = 77),
        ("a priority", |record| record.threads[0].priority = 1),
        ("a nice value", |record| record.threads[0].nice = 20),
        ("a part of no message", |record| {
            record.threads[0].goes_on = parts::GoesOn::InCall(Call {
                like: Like::Restart,
                is_interrupted: false,
                until: None,
                done: 0,
                part: 1,
                room: None,
                began: None,
            })
        }),
        ("a thread of a process that ended", |record| {
            record.processes[0].life = Life::Ended(0)
        }),
        ("a parent that is not there", |record| {
            record.processes[0].parent = 7
        }),
        ("a pipe that is too large", |record| {
            record.pipes[0].size = 1 << 27
        }),
        ("a clock that no timer has", |record| {
            record.timerfds[0].clock = 3
        }),
        ("a period without a number", |record| {
            record.timerfds[0].interval[1] = 1_000_000_000
        }),
        ("a timer on the time of nobody", |record| {
            if let TimerClock::Cpu(time) = &mut record.timers[2].clock {
                time.of = Worker::Thread(7);
            }
        }),
        ("something gone that did not end", |record| {
            record.gone.push(Gone {
                serial: 1,
                control_group: ROOT,
                namespace: INITIAL,
                was: Was::Process(Ended {
                    pid: 7,
                    numbers: Vec::new(),
                    status: 0x7e,
                    dump: None,
                }),
            });
        }),
    ];
    // Whoever leaves these has taken them from what it runs with.
    let its_own: [Damage; 2] = [
        ("a line that is not there", |record| {
            record.terminals[0].device ^= 1 << 8
        }),
        ("a kernel address", |record| match Machine::THIS {
            Machine::X86_64 => record.x86_registers[0].general[21] = 1 << 63,
            Machine::Aarch64 => record.aarch64_registers[0].general[33] = 5,
        }),
    ];
    let program = Program::new()?;
    // A socket whose file nobody opens is closed by nobody.
    let holding = left_with(&program, files_but_sockets(&program)?)?;
    let before = owners(holding.record());
    check_found(holding.record(), &wrong)?;
    let mut wrong = wrong.iter().chain(&its_own);
    let result = wrong.try_for_each(|(what, change)| {
        let mut record = copy_of(holding.record());
        change(&mut record);
        let is_refused = arrive_all(&record).is_err();
        if !is_refused {
            log!(Error, "ktest: takes {what}");
        }
        check(is_refused, "it takes a process that it cannot run")
    });
    // So none of the others was refused for what one before it left.
    let takes_a_good_one = arrive_all(holding.record()).is_ok();
    let after = owners(holding.record());
    drop(holding);
    result?;
    check(takes_a_good_one, "it takes no good one")?;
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
    check(record.handlers[0].handlers == [handler], "other handlers")?;
    let value = |info: &[u8; 128]| info[24];
    let values = process.pending.iter().map(|signal| value(&signal.info));
    check(values.eq([7, 8, TIMED as u8]), "other signals wait")?;
    let of_timers = process.pending.iter().map(|signal| signal.is_of_timer);
    check(of_timers.eq([false, false, true]), "a signal of no timer")?;
    has_timers(record, before)?;
    let of_tcp = datagrams::by_number(record, |to| match to {
        To::TcpSocket(number) => Some(number),
        _ => None,
    });
    let first = of_tcp.first().ok_or("no socket of TCP")?;
    datagrams::is_labeled(record, &Holder::tcp(**first))?;
    datagrams::are_in(record)?;
    packets::are_in(record)?;

    let [alarm, virtual_timer, prof_timer] = process.timers;
    let (wait, interval) = (WAIT.as_nanos() as u64, INTERVAL.as_nanos() as u64);
    let is_due = (before + wait..time::now().as_nanos() + wait).contains(&alarm.next);
    check(is_due && alarm.interval == interval, "another alarm")?;
    check(virtual_timer == Timer::default(), "a timer nobody set")?;
    // The time that the process used before counts, which is not much. The
    // signals wake its thread, which may run while the record is made.
    let second = Duration::from_secs(1).as_nanos() as u64;
    let is_set = (wait - second..wait + second).contains(&prof_timer.next);
    check(
        is_set && prof_timer.interval == interval,
        "another timer on the CPU time",
    )?;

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
    check(record.places[0].umask == 0o022, "another umask")?;
    has_files(record)?;
    has_registers(record)
}

fn has_files(record: &Record) -> TestResult {
    let has = &record.descriptors[0].descriptors;
    let [first, second, third, objects @ ..] = &has[..] else {
        return Err("not three descriptors");
    };
    let closes = has[..3].iter().map(|one| one.is_closed_by_exec);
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
    let mut lines = record.files.iter().filter_map(|file| match &file.to {
        To::Line(line) => Some(name_at(record, &line.node.place)),
        _ => None,
    });
    let has_name = lines.by_ref().take(2).eq([b"/console", b"/console"]);
    check(has_name, "another name of the console")?;
    check(record.terminals.len() == 1, "more than the console")?;
    has_objects(record, objects)
}

/// What [`add_objects`] made, behind these `descriptors`.
fn has_objects(record: &Record, descriptors: &[Descriptor]) -> TestResult {
    let to = |descriptor: &Descriptor| {
        let is_it = |file: &&File| file.number == descriptor.file;
        record.files.iter().find(is_it).map(|file| &file.to)
    };
    let (Some(To::Pipe(reader)), Some(To::Pipe(writer))) =
        (to(&descriptors[0]), to(&descriptors[1]))
    else {
        return Err("no pipe behind its descriptors");
    };
    check(reader == writer, "the ends are of two pipes")?;
    check(reader.alone_since == Some(8), "another age of an end")?;
    let pipe = &record.pipes[0];
    let mut bytes = vec![0; pipe.waiting as usize];
    let taken = record
        .waiting_in(&Holder::pipe(pipe.number))
        .take(&mut bytes);
    check(
        taken.is_ok() && bytes == stream()[GONE..],
        "other bytes in the pipe",
    )?;
    check(
        (pipe.file.user, pipe.file.group, pipe.file.mode) == (3, 4, 0o640),
        "another inode of the pipe",
    )?;
    check(
        (pipe.counts_for, pipe.size) == (5, PIPE_SIZE as u64),
        "another size of the pipe",
    )?;
    check(
        (record.eventfds[0].count, record.eventfds[0].is_semaphore) == (6, true),
        "another eventfd",
    )?;
    check(
        to(&descriptors[3]) == Some(&To::Signals(1 << 13)),
        "other signals",
    )?;
    let timer = |descriptor| match to(descriptor) {
        Some(To::TimerFd(number)) => Some(&record.timerfds[*number as usize - 1]),
        _ => None,
    };
    let timers = [&descriptors[4], &descriptors[5], &descriptors[6]].map(timer);
    let [Some(runs), Some(cancels), Some(due)] = timers else {
        return Err("no timers behind their descriptors");
    };
    check(
        runs.countdown.phase == Phase::Running && runs.expirations == 0,
        "a timer does not run",
    )?;
    check(
        cancels.is_walled && cancels.cancels,
        "another kind of timer",
    )?;
    check(
        due.countdown.phase == Phase::Due && due.expirations == 1,
        "a timer that ran out does not say so",
    )?;
    let watched = |descriptor: &Descriptor| {
        let Some(To::Epoll(number)) = to(descriptor) else {
            return None;
        };
        let user = record.epolls[*number as usize - 1].user;
        let some = record.interests.iter().find(|some| some.epoll == *number)?;
        let all = some.interests.iter();
        let all = all.map(|one| (one.descriptor, one.file, one.events, one.data));
        Some((user, all.collect::<Vec<_>>()))
    };
    let file = |at: usize| descriptors[at].file;
    // It hears of these, asked or not.
    let always = EpollFlags::EPOLLERR.0 | EpollFlags::EPOLLHUP.0;
    let edges = EpollFlags::EPOLLET.0 | IN | always;
    let outer = vec![
        (11, file(8), IN | always, DATA),
        (40, file(1), EpollFlags::EPOLLOUT.0 | always, DATA),
    ];
    check(
        watched(&descriptors[7]) == Some((6, outer)),
        "another epoll",
    )?;
    let inner = vec![(3, file(0), edges, DATA), (5, file(2), ONCE, DATA)];
    check(
        watched(&descriptors[8]) == Some((7, inner)),
        "another epoll in an epoll",
    )
}

fn has_registers(record: &Record) -> TestResult {
    let [ip, sp] = match (&record.x86_registers[..], &record.aarch64_registers[..]) {
        ([registers], []) => [registers.general[16], registers.general[19]],
        ([], [registers]) => [registers.general[32], registers.general[31]],
        _ => return Err("not the registers of one thread"),
    };
    check([ip, sp] == [ENTRY, STACK], "other registers")
}
