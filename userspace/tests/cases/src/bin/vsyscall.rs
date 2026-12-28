//! The page of x86_64 that programs jump into for `gettimeofday`, `time` and
//! `getcpu`, as C libraries did before there was a vDSO: what the three calls
//! give, what ends in a signal and with which registers, what filters and
//! tracers do to a call, and that nobody can read the page. With
//! `vsyscall=none` on the kernel's command line there is no such page.

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    cases::skip("a page of x86_64");
}

#[cfg(target_arch = "x86_64")]
fn main() {
    let options = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    if options.split_whitespace().any(|it| it == "vsyscall=none") {
        return x86_64::nothing_there();
    }
    x86_64::calls();
    x86_64::wrong_jumps();
    x86_64::bad_pointers();
    x86_64::ways_back();
    x86_64::filters();
    x86_64::tracers();
    x86_64::files();
    x86_64::reads();
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::arch::asm;
    use std::ffi::{c_int, c_void};
    use std::fs;
    use std::sync::atomic::{AtomicI32, Ordering};

    use cases::cputime::clock;
    use cases::filter::*;
    use cases::identity::{expect, must};
    use cases::raw::{call, Sys, EFAULT, EIO, ENOSYS};
    use cases::trace::{self, *};
    use cases::{cpu, fail, sys};

    const PAGE: u64 = 0xffff_ffff_ff60_0000;
    const GETTIMEOFDAY: u64 = PAGE;
    const TIME: u64 = PAGE + 0x400;
    const GETCPU: u64 = PAGE + 0x800;
    const TIME_NUMBER: u32 = 201;

    const REALTIME: c_int = 0;
    const REALTIME_COARSE: c_int = 5;

    const SIGKILL: c_int = 9;
    const SIGSEGV: c_int = 11;
    const SIGSYS: c_int = 31;
    const SEGV_MAPERR: c_int = 1;
    const SYS_SECCOMP: c_int = 1;
    const SA_ONSTACK: c_int = 0x0800_0000;

    /// Where the kernel half starts. A program can return there, and faults.
    const KERNEL: u64 = 0xffff_8000_0000_0000;
    /// No address at all: it is not canonical, also with page tables of five
    /// levels, with which Linux gives programs 56 bits where the CPU has them.
    const NOWHERE: u64 = 1 << 63;

    fn enter(entry: u64, first: u64, second: u64) -> u64 {
        const THIRD: u64 = 0x1234_5678_9abc_def0;
        let (result, third, moved): (u64, u64, u64);
        // SAFETY: the page writes to the two pointers alone.
        unsafe {
            asm!(
                "mov r12, rsp",
                "call {entry}",
                "sub r12, rsp",
                entry = in(reg) entry,
                in("rdi") first,
                in("rsi") second,
                inout("rdx") THIRD => third,
                out("r12") moved,
                lateout("rax") result,
                out("rcx") _,
                out("r11") _,
            );
        }
        expect(moved, 0, "how far the stack pointer moved");
        expect(third, THIRD, "a register that is no argument");
        result
    }

    pub fn calls() {
        // `time` gives the seconds of the last tick, so it may be behind the
        // exact clock.
        let before = clock(REALTIME_COARSE).as_secs();
        let mut stored = 0u64;
        let at = &raw mut stored as u64;
        let (alone, both) = (enter(TIME, 0, 0), enter(TIME, at, 0));
        let mut time = [0u64; 2];
        let mut zone = [u32::MAX; 2];
        let pointers = (&raw mut time as u64, &raw mut zone as u64);
        expect(
            enter(GETTIMEOFDAY, pointers.0, pointers.1),
            0,
            "gettimeofday",
        );
        expect(enter(GETTIMEOFDAY, 0, 0), 0, "gettimeofday of nothing");
        let after = clock(REALTIME).as_secs();
        let (stored, time, zone) = std::hint::black_box((stored, time, zone));
        expect(both, stored, "what time returns and stores");
        for (what, got) in [
            ("time", alone),
            ("time stored", stored),
            ("gettimeofday", time[0]),
        ] {
            if !(before..=after).contains(&got) {
                fail(format!("{what} says {got}, from {before} to {after}"));
            }
        }
        expect(time[1] < 1_000_000, true, "the microseconds");
        expect(zone, [0, 0], "the time zone");

        for own in cpu::usable() {
            cpu::pin(own);
            let (mut on, mut node) = (u32::MAX, u32::MAX);
            let pointers = (&raw mut on as u64, &raw mut node as u64);
            expect(enter(GETCPU, pointers.0, pointers.1), 0, "getcpu");
            let got = std::hint::black_box((on, node));
            expect(got, (own as u32, 0), "the CPU and its node");
        }
    }

    /// What a handler sees of a signal.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct Seen {
        signal: c_int,
        code: c_int,
        address: u64,
        pc: u64,
        sp: u64,
    }

    /// The rest that it sees of a call that a filter refused.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct Refused {
        data: c_int,
        number: c_int,
        result: u64,
    }

    static TO: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn catch(_: c_int, info: *const c_void, context: *const c_void) {
        // SAFETY: the kernel hands both structures, with `sigcontext` 40 bytes
        // into the second.
        let seen = unsafe {
            let (numbers, words) = (info.cast::<c_int>(), info.cast::<u64>());
            let registers = context.cast::<u64>().add(5);
            (
                Seen {
                    signal: numbers.read(),
                    code: numbers.add(2).read(),
                    address: words.add(2).read(),
                    pc: registers.add(16).read(),
                    sp: registers.add(15).read(),
                },
                Refused {
                    data: numbers.add(1).read(),
                    number: numbers.add(6).read(),
                    result: registers.add(13).read(),
                },
            )
        };
        let size = size_of_val(&seen);
        // SAFETY: a handler may make both calls.
        unsafe {
            sys::write(TO.load(Ordering::Relaxed), (&raw const seen).cast(), size);
            sys::_exit(0)
        }
    }

    /// Has a child that is `ready` jump to `entry` with its stack pointer at
    /// `sp`, and returns what comes of it.
    fn jump_when(
        ready: impl FnOnce(),
        entry: u64,
        sp: u64,
        first: u64,
        second: u64,
    ) -> (Seen, Refused) {
        let (from, to) = sys::pipe_pair();
        let child = sys::spawn(|| {
            TO.store(to, Ordering::Relaxed);
            let stack = vec![0u8; 1 << 16];
            let place = [stack.as_ptr() as u64, 0, stack.len() as u64];
            must(
                call(Sys::sigaltstack, [place.as_ptr() as u64, 0]),
                "sigaltstack",
            );
            for signal in [SIGSEGV, SIGSYS] {
                let handler = catch as extern "C" fn(_, _, _) as usize;
                sys::set_handler(signal, handler, sys::SA_SIGINFO | SA_ONSTACK);
            }
            ready();
            // SAFETY: the handler has a stack of its own and ends the process.
            unsafe {
                asm!(
                    "mov rsp, {sp}",
                    "jmp {entry}",
                    sp = in(reg) sp,
                    entry = in(reg) entry,
                    in("rdi") first,
                    in("rsi") second,
                    options(noreturn),
                )
            }
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
        // SAFETY: both descriptors are this process's own.
        unsafe { sys::close(to) };
        let bytes = must(sys::read_to_end(from), "the pipe");
        // SAFETY: as above.
        unsafe { sys::close(from) };
        expect(bytes.len(), size_of::<(Seen, Refused)>(), "the bytes");
        // SAFETY: they are those of this same program.
        unsafe { bytes.as_ptr().cast::<(Seen, Refused)>().read_unaligned() }
    }

    fn jump(entry: u64, sp: u64, first: u64, second: u64) -> Seen {
        jump_when(|| (), entry, sp, first, second).0
    }

    /// A fault, which has the registers as they were at the jump.
    fn fault(code: c_int, address: u64, pc: u64, sp: u64) -> Seen {
        Seen {
            signal: SIGSEGV,
            code,
            address,
            pc,
            sp,
        }
    }

    pub fn wrong_jumps() {
        let stack = [KERNEL; 4];
        let sp = stack.as_ptr() as u64;
        for within in [1, 0x100, 0x3ff, 0x401, 0xc00, 0xfff] {
            let entry = PAGE + within;
            let want = fault(SI_KERNEL, 0, entry, sp);
            expect(jump(entry, sp, 0, 0), want, "a jump to no entry");
        }
        for entry in [PAGE - 1, PAGE + 0x1000] {
            let want = fault(SEGV_MAPERR, entry, entry, sp);
            expect(jump(entry, sp, 0, 0), want, "a jump beside the page");
        }
        for sp in [8, PAGE, NOWHERE] {
            let want = fault(SI_KERNEL, 0, TIME, sp);
            expect(jump(TIME, sp, 0, 0), want, "a stack that is none");
        }
    }

    pub fn bad_pointers() {
        let stack = [KERNEL; 4];
        let sp = stack.as_ptr() as u64;
        for (entry, first, second) in [
            (TIME, 16, 0),
            (GETTIMEOFDAY, 16, 0),
            (GETTIMEOFDAY, 0, 16),
            (GETCPU, 16, 0),
            (GETCPU, 0, 16),
        ] {
            let want = fault(SI_KERNEL, 0, entry, sp);
            let got = jump(entry, sp, first, second);
            expect(got, want, "a pointer to no memory");
        }
        for pointer in [PAGE, KERNEL, NOWHERE] {
            for (entry, first, second) in [
                (TIME, pointer, 0),
                (GETTIMEOFDAY, pointer, 0),
                (GETTIMEOFDAY, 0, pointer),
                (GETCPU, pointer, 0),
                (GETCPU, 0, pointer),
            ] {
                let want = fault(SEGV_MAPERR, pointer, entry, sp);
                let got = jump(entry, sp, first, second);
                expect(got, want, "a pointer past the user half");
            }
        }
    }

    /// Whatever the stack says is where the program goes on.
    pub fn ways_back() {
        let stack = [KERNEL; 4];
        let sp = stack.as_ptr() as u64;
        let want = fault(SEGV_MAPERR, KERNEL, KERNEL, sp + 8);
        expect(jump(TIME, sp, 0, 0), want, "back into the kernel half");

        let mut stored = 0u64;
        let chain = [GETCPU, GETTIMEOFDAY, KERNEL, 0];
        let sp = chain.as_ptr() as u64;
        let want = fault(SEGV_MAPERR, KERNEL, KERNEL, sp + 24);
        let got = jump(TIME, sp, &raw mut stored as u64, 0);
        expect(got, want, "from one call into the next");

        // A `ret` faults before it is there. Linux says that it was.
        let stack = [NOWHERE; 2];
        let got = jump(TIME, stack.as_ptr() as u64, 0, 0);
        let seen = (got.signal, got.code, got.address);
        expect(seen, (SIGSEGV, SI_KERNEL, 0), "back to no address");
    }

    /// `action` for a `time` that comes from the page.
    fn from_page(action: u32) -> Vec<Op> {
        const PC_LOW: u32 = 8;
        const PC_HIGH: u32 = 12;
        vec![
            load(PC_HIGH),
            skip_unless((TIME >> 32) as u32, 5),
            load(PC_LOW),
            skip_unless(TIME as u32, 3),
            load(NUMBER),
            skip_unless(TIME_NUMBER, 1),
            ret(action),
            ret(ALLOW),
        ]
    }

    fn limit(ops: &[Op]) {
        no_new_privs();
        must(add_filter(0, ops), "a filter");
    }

    /// How a child ends that comes back with whether `time` gives `want`
    /// under a filter that says `action`.
    fn end_of(action: u32, want: Option<i32>) -> c_int {
        sys::wait(sys::spawn(|| {
            limit(&from_page(action));
            let got = enter(TIME, 0, 0) as i64;
            let others = enter(GETTIMEOFDAY, 0, 0);
            let is_right = match want {
                Some(errno) => got == -i64::from(errno),
                None => got > 0,
            };
            c_int::from(!is_right || others != 0)
        }))
    }

    pub fn filters() {
        for (action, want, what) in [
            (ERRNO | 99, Some(99), "an error"),
            (
                ERRNO | EFAULT as u32,
                Some(EFAULT),
                "EFAULT, which is no fault",
            ),
            (ERRNO, Some(0), "success without a call"),
            (TRACE, Some(ENOSYS), "a tracer that is not there"),
            (LOG, None, "a call that is logged"),
        ] {
            expect(sys::exit_code(end_of(action, want)), Some(0), what);
        }
        for action in [KILL_PROCESS, KILL_THREAD] {
            let status = end_of(action, None);
            expect(sys::term_signal(status), Some(SIGSYS), "a kill");
        }
        let strict = sys::wait(sys::spawn(|| {
            must(call(Sys::seccomp, [SET_MODE_STRICT, 0, 0]), "strict mode");
            enter(TIME, 0, 0) as c_int
        }));
        expect(sys::term_signal(strict), Some(SIGKILL), "strict mode");

        // The handler sees the call at the page and the registers behind it.
        let stack = [KERNEL; 2];
        let sp = stack.as_ptr() as u64;
        let (seen, refused) = jump_when(|| limit(&from_page(TRAP | 5)), TIME, sp, 0, 0);
        let want = Seen {
            signal: SIGSYS,
            code: SYS_SECCOMP,
            address: TIME,
            pc: KERNEL,
            sp: sp + 8,
        };
        expect(seen, want, "a trap");
        let want = Refused {
            data: 5,
            number: TIME_NUMBER as c_int,
            result: TIME_NUMBER.into(),
        };
        expect(refused, want, "the call of a trap");
    }

    /// A tracee at the event of its call, which is to give `want`.
    fn at_event(want: u64) -> Pid {
        let pid = traced(O_TRACESECCOMP, move || {
            limit(&from_page(TRACE | 7));
            c_int::from(enter(TIME, 0, 0) != want)
        });
        go_on(pid, 0);
        expect_next(pid, Event::Event(EVENT_SECCOMP), "the call");
        expect(trace::message(pid), 7, "the data of the filter");
        let registers = Registers::of(pid);
        expect(registers.pc(), TIME, "where the call is");
        expect(registers.number(), TIME_NUMBER.into(), "its number");
        expect(registers.result() as i64, -i64::from(ENOSYS), "its result");
        pid
    }

    pub fn tracers() {
        let pid = at_event(4321);
        let mut registers = Registers::of(pid);
        registers.set_result(4321);
        registers.set(pid);
        set_number(pid, -1);
        // There is no stop behind a call that is none of the CPU's.
        resume(SYSCALL, pid);
        expect_next(pid, Event::Signal(SIGTRAP), "the exit of the tracee");
        expect(
            Registers::of(pid).number(),
            Sys::exit_group.number(),
            "the next call",
        );
        go_on(pid, 0);
        expect_next(pid, Event::Exited(0), "a call that is skipped");

        let pid = at_event(0);
        set_number(pid, Sys::getpid.number() as i32);
        go_on(pid, 0);
        expect_next(pid, Event::Killed(SIGSYS, false), "another call");

        let pid = at_event(0);
        let mut registers = Registers::of(pid);
        registers.set_pc(catch as extern "C" fn(_, _, _) as usize as u64);
        registers.set(pid);
        go_on(pid, 0);
        expect_next(pid, Event::Killed(SIGSYS, false), "a call from elsewhere");
    }

    const LINE: &str =
        "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]";

    pub fn files() {
        let maps = must(fs::read_to_string("/proc/self/maps"), "maps");
        expect(maps.lines().last(), Some(LINE), "the end of maps");
        let smaps = must(fs::read_to_string("/proc/self/smaps"), "smaps");
        let Some((_, details)) = smaps.split_once(&format!("{LINE}\n")) else {
            fail(format!("smaps does not show the page:\n{smaps}"));
        };
        let mut fields = details.lines().map(|line| {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            (name, value.trim())
        });
        for (name, value) in fields.by_ref() {
            let want = match name {
                "Size" | "KernelPageSize" | "MMUPageSize" => "4 kB",
                "THPeligible" | "ProtectionKey" => "0",
                "VmFlags" => "ex",
                _ => "0 kB",
            };
            expect(value, want, &format!("{name} in smaps"));
        }
        let numa = must(fs::read_to_string("/proc/self/numa_maps"), "numa_maps");
        expect(numa.contains("ffffffffff600000"), false, "numa_maps");
    }

    pub fn reads() {
        let stack = [KERNEL; 2];
        let sp = stack.as_ptr() as u64;
        // SAFETY: the handler ends the process.
        let read = || unsafe { asm!("mov rax, [{}]", in(reg) TIME, out("rax") _) };
        let (seen, _) = jump_when(read, TIME, sp, 0, 0);
        let got = (seen.signal, seen.code, seen.address);
        expect(got, (SIGSEGV, SEGV_MAPERR, TIME), "a read of the page");

        let mut word = 0u64;
        let to = [&raw mut word as u64, 8];
        let from = [PAGE, 8];
        let own = own_tid() as u64;
        let args = [own, to.as_ptr() as u64, 1, from.as_ptr() as u64, 1, 0];
        let got = call(Sys::process_vm_readv, args);
        expect(got, Err(EFAULT), "process_vm_readv");
        let pid = traced(0, || 0);
        expect(peek(pid, PAGE), Err(EIO), "a tracer that reads");
        go_on(pid, 0);
        expect_next(pid, Event::Exited(0), "the tracee");
    }

    pub fn nothing_there() {
        let maps = must(fs::read_to_string("/proc/self/maps"), "maps");
        expect(maps.contains("[vsyscall]"), false, "the page in maps");
        let stack = [KERNEL; 2];
        let sp = stack.as_ptr() as u64;
        for entry in [GETTIMEOFDAY, TIME, GETCPU, PAGE + 1] {
            let want = fault(SEGV_MAPERR, entry, entry, sp);
            expect(jump(entry, sp, 0, 0), want, "a jump to the page");
        }
    }
}
