//! Goes on under one kernel after another. The machine's first kernel starts
//! it as the first process, and it has a second one start in the usual way,
//! with itself in the initramfs. From there on the call to start the next
//! kernel returns under that one, and the program looks whether it has all
//! that it had before. The kernels are two builds in turn, which differ in
//! what they keep for themselves.

use std::arch::asm;
use std::cell::Cell;
use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{Region, MADV_DONTNEED, MAP_PRIVATE, MAP_SHARED};
use cases::namespaces::{enter, put, unshare, CLONE_NEWTIME};
use cases::pty::{self, TIOCGSID, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, CWD, EBUSY, ENOMEM};
#[cfg(target_arch = "x86_64")]
use cases::segment;
use cases::signals::{self, Taken};
use cases::sys;
use disk::consoles;
use disk::kexec::CMD_KEXEC;
use disk::next::{self, say, with_proc, Look, Next, INIT};
use disk::settings;
use disk::steering::Steered;
use disk::written::PAGE;

/// How many kernels it goes on under.
const KERNELS: u32 = 10;
/// The one that it goes on under with all memory in use, and the one that gets
/// no more than was counted. Both have odd numbers, so they say what they took.
const FULL: u32 = 11;
const TIGHT: u32 = 13;

const SIGUSR1: c_int = 10;
const SIGUSR2: c_int = 12;
const SIGALRM: c_int = 14;
const ITIMER_REAL: u64 = 0;
const ITIMER_PROF: u64 = 2;
/// Microseconds from one alarm to the next.
const BETWEEN_ALARMS: u64 = 20_000;
/// Seconds of CPU time that nobody here uses.
const LONG: u64 = 1000;

const PR_SET_MDWE: u64 = 65;
const PR_GET_MDWE: u64 = 66;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => next::start_again(),
    }
}

fn go_on() -> ! {
    let next = Next::found();
    let mut state = State::new();
    let mut clock = Steered::new();
    // This kernel has just started, and a zone that is UTC moves no clock.
    tell_zone(0);
    for number in 1..=KERNELS {
        next.load(number);
        if number == 1 {
            refuse();
            settings::refuse();
            settings::change();
            consoles::change();
        }
        state.pass_to_next(number);
        next::look_at_count(number);
        settings::check();
        consoles::check();
        clock.check();
        tell_zone(180);
        say(&format!("goes on under kernel {number}"));
    }
    // That kernel leaves the one after it no page more than it counted.
    next.load_with(FULL, "epitaph.handover=tight");
    squeeze();
    next::look_at_count(FULL);
    next.load(TIGHT);
    let shared = Shared::new();
    clock.change_little();
    expect(next::reboot(), Ok(0), "leaving the next kernel little");
    next::look_at_count(TIGHT);
    shared.check();
    clock.check_little();
    say("goes on where the kernel has as much memory as the last one counted");
    say(&format!("the program went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

/// Tells the kernel that the machine is so many `minutes` west of UTC. The first
/// one to do so after a start says with it that the wall clock is in local time,
/// and has it set. For a clock that goes on, that is long over.
fn tell_zone(minutes: i32) {
    let zone = [minutes, 0];
    let before = SystemTime::now();
    let args = [0, zone.as_ptr() as u64];
    must(call(Sys::settimeofday, args), "settimeofday of a zone");
    let passed = SystemTime::now().duration_since(before);
    if !passed
        .as_ref()
        .is_ok_and(|passed| *passed < Duration::from_secs(60))
    {
        fail(format!("a time zone moved the clock: {passed:?}"));
    }
}

/// Memory that the program may share with others. The kernel has a list of its
/// pages, which it makes anew.
struct Shared(Region);

impl Shared {
    /// 256 MiB.
    const PAGES: usize = 1 << 16;

    fn new() -> Shared {
        let pages = Region::anonymous(Self::PAGES, MAP_SHARED);
        for page in 0..Self::PAGES {
            // SAFETY: the page is its own.
            unsafe { pages.page(page).cast::<u64>().write_volatile(word(page)) };
        }
        Shared(pages)
    }

    fn check(&self) {
        for page in 0..Self::PAGES {
            // SAFETY: the page is its own.
            let found = unsafe { self.0.page(page).cast::<u64>().read_volatile() };
            expect(found, word(page), "a page of shared memory");
        }
    }
}

/// Goes on with as much memory in use as there can be: with more the kernel
/// has none to write down what it leaves, and says so.
fn squeeze() {
    /// In pages. The small ones come last, and go first.
    const PIECES: [usize; 2] = [1024, 16];
    const MADV_POPULATE_WRITE: c_int = 23;
    // Its own memory is there before it takes all of the machine's.
    let mut pieces: Vec<(Region, usize)> = Vec::with_capacity(16384);
    for len in PIECES {
        loop {
            let piece = Region::anonymous(len, MAP_PRIVATE);
            let result = piece.advise(0..len, MADV_POPULATE_WRITE);
            if result == Err(ENOMEM) {
                break;
            }
            must(result, "MADV_POPULATE_WRITE");
            (0..len).for_each(|page| piece.set(page, (pieces.len() + page) as u8));
            pieces.push((piece, len));
        }
    }
    let all = pieces.len();
    loop {
        match next::reboot() {
            Ok(_) => break,
            Err(ENOMEM) if pieces.pop().is_some() => {}
            Err(other) => fail(format!("with memory in use it says {other}")),
        }
    }
    let used: usize = pieces.iter().map(|(_, len)| len * PAGE).sum();
    say(&format!(
        "goes on with {} KiB more in use, after {} times no",
        used >> 10,
        all - pieces.len()
    ));
    expect(pieces.len() < all, true, "there was a no");
    for (number, (piece, len)) in pieces.iter().enumerate() {
        for page in 0..*len {
            expect(piece.get(page), (number + page) as u8, "a page in use");
        }
    }
}

/// With mounts that nothing leads to but a descriptor it cannot go on, and all
/// stays as it is.
fn refuse() {
    const OPEN_TREE_CLONE: u64 = 1;
    let root = text("/");
    let tree = call(Sys::open_tree, [CWD, at(&root), OPEN_TREE_CLONE]);
    let tree = must(tree, "open_tree");
    let result = next_kernel(&mut Registers::new(0));
    expect(result, -i64::from(EBUSY), "leaving with a tree of mounts");
    must(call(Sys::close, [tree]), "close");
}

/// What the program has, in each place where it can have something.
struct State {
    pages: Region,
    /// With what the kernel notes of it for the program.
    _marked: Region,
    /// Many small pieces of the heap.
    small: Vec<String>,
    clocks: Clocks,
    looks: [Look; 2],
    /// What `/proc/meminfo` said under each kernel.
    memory: Vec<String>,
    last_child: i32,
}

static HANDLED: AtomicU32 = AtomicU32::new(0);
static ALARMS: AtomicU32 = AtomicU32::new(0);

extern "C" fn count(signal: c_int) {
    let count = if signal == SIGALRM { &ALARMS } else { &HANDLED };
    count.fetch_add(1, Ordering::Relaxed);
}

thread_local! {
    static OWN: Cell<u64> = const { Cell::new(1) };
}

/// A page of the program's file for each kernel. None is touched before that
/// one runs.
#[repr(align(4096))]
struct Untouched([[u64; PAGE / 8]; KERNELS as usize + 1]);

const fn untouched() -> Untouched {
    let mut pages = [[0; PAGE / 8]; KERNELS as usize + 1];
    let mut page = 0;
    while page < pages.len() {
        pages[page] = [0x1111_1111_1111 * (page as u64 + 1); PAGE / 8];
        page += 1;
    }
    Untouched(pages)
}

static mut UNTOUCHED: Untouched = untouched();

/// 64 MiB.
const PAGES: usize = 16384;

fn word(page: usize) -> u64 {
    (page as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Pages with one mark each.
fn marked() -> Region {
    const RANDOM: c_int = 1;
    const SEQUENTIAL: c_int = 2;
    const DONTFORK: c_int = 10;
    const DONTDUMP: c_int = 16;
    const WIPEONFORK: c_int = 18;
    const PR_SET_VMA: u64 = 0x5356_4d41;
    let marks = [RANDOM, SEQUENTIAL, DONTFORK, DONTDUMP, WIPEONFORK];
    let pages = Region::anonymous(marks.len() + 1, MAP_PRIVATE);
    for (page, mark) in marks.into_iter().enumerate() {
        must(pages.advise(page..page + 1, mark), "madvise");
    }
    let last = pages.page(marks.len()) as u64;
    must(call(Sys::mlock, [last, PAGE as u64]), "mlock");
    let name = c"a name".as_ptr() as u64;
    let named = [PR_SET_VMA, 0, last, PAGE as u64, name];
    must(call(Sys::prctl, named), "a name");
    pages
}

fn small_pieces() -> Vec<String> {
    (0..10_000)
        .map(|number| format!("piece {number}"))
        .collect()
}

impl State {
    fn new() -> State {
        // The first process leads a session from the start.
        must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
        pty::set_size(1, 33, 101);
        must(call(Sys::umask, [0o27]), "umask");
        must(call(Sys::prctl, [PR_SET_MDWE, 1, 0, 0, 0]), "PR_SET_MDWE");
        let name = b"goes on";
        must(
            call(Sys::sethostname, [name.as_ptr() as u64, name.len() as u64]),
            "sethostname",
        );
        let groups = [5u32, 6];
        must(
            call(Sys::setgroups, [2, groups.as_ptr() as u64]),
            "setgroups",
        );
        for signal in [SIGUSR1, SIGALRM] {
            sys::set_handler(signal, count as *const () as usize, sys::SA_RESTART);
        }
        signals::block(&[SIGUSR2]);
        set_timer(ITIMER_REAL, [0, BETWEEN_ALARMS, 0, BETWEEN_ALARMS]);
        set_timer(ITIMER_PROF, [0, 0, LONG, 0]);
        let pages = Region::anonymous(PAGES, MAP_PRIVATE);
        for page in 0..PAGES {
            // SAFETY: the page is its own.
            unsafe { pages.page(page).cast::<u64>().write_volatile(word(page)) };
        }
        State {
            pages,
            _marked: marked(),
            small: small_pieces(),
            clocks: Clocks::read(),
            looks: [Look::at(1), Look::at(1)],
            memory: Vec::new(),
            last_child: 1,
        }
    }

    /// Goes on under the next kernel, the `number`th, and compares.
    fn pass_to_next(&mut self, number: u32) {
        let mut termios = pty::termios(0);
        // `VTIME`.
        termios.cc[5] = number as u8;
        must(pty::set_termios(0, termios), "TCSETS");
        send_value(SIGUSR2, u64::from(number));
        OWN.set(u64::from(number) << 32);
        let mut registers = Registers::new(number);
        let [before, after] = &mut self.looks;
        with_proc(|| before.take());
        self.clocks = Clocks::read();
        let alarms = ALARMS.load(Ordering::Relaxed);

        let base = OwnBase::set();
        let result = next_kernel(&mut registers);
        base.check();

        let clocks = Clocks::read();
        // Before anything else, as any call may need another page.
        with_proc(|| after.take());
        expect(result, 0, "starting the next kernel");
        self.clocks.check_next(&clocks);
        before.compare(after);
        // Of the last kernel of the same build, as the two have another size.
        let had = self.memory.iter().nth_back(1);
        let has = after.memory();
        say(&has);
        expect(
            had.is_none_or(|had| *had == has),
            true,
            "the size of the memory",
        );
        self.memory.push(has);
        expect(registers == Registers::new(number), true, "the registers");
        expect(OWN.get(), u64::from(number) << 32, "a value of the thread");
        expect(pty::termios(0), termios, "the terminal's settings");
        expect(pty::size(1), (33, 101), "the size of the terminal");
        expect(pty::get(0, TIOCGSID), Ok(1), "the terminal's session");
        let refused = call(Sys::prctl, [PR_GET_MDWE, 0, 0, 0, 0]);
        expect(refused, Ok(1), "that no memory gains execution");
        check_signals(number, alarms);
        self.check_memory(number);
        self.check_children();
    }

    fn check_memory(&mut self, number: u32) {
        for page in 0..PAGES {
            // SAFETY: the page is its own.
            let found = unsafe { self.pages.page(page).cast::<u64>().read_volatile() };
            if found != word(page) {
                fail(format!("page {page} has {found:#x}"));
            }
        }
        // The allocator goes on, too.
        let again = small_pieces();
        expect(self.small == again, true, "the heap");
        self.small = again;
        self.check_file(number as usize);
    }

    /// Pages of the program's file come from there, also after a change.
    fn check_file(&self, number: usize) {
        // SAFETY: only the address is taken.
        let first = unsafe { &raw mut UNTOUCHED.0 }.cast::<u8>();
        let pages = Region {
            at: first,
            pages: KERNELS as usize + 1,
        };
        let place = pages.page(number).cast::<u64>();
        let of_file = 0x1111_1111_1111 * (number as u64 + 1);
        // SAFETY: it is the only thread, and this is the only place that
        // looks at that memory.
        unsafe {
            expect(place.read_volatile(), of_file, "a page of the file");
            place.write_volatile(1);
            must(pages.advise(number..number + 1, MADV_DONTNEED), "madvise");
            expect(place.read_volatile(), of_file, "the page after a change");
            // This one stays, for the next kernel to keep.
            place.add(1).write_volatile(number as u64);
            let last = pages.page(number - 1).cast::<u64>().add(1);
            if number > 1 {
                expect(last.read_volatile(), number as u64 - 1, "a changed page");
            }
        }
        std::mem::forget(pages);
    }

    /// It has children and threads as before.
    fn check_children(&mut self) {
        let pages = &self.pages;
        let child = sys::spawn(|| i32::from(pages.get(PAGES - 1) != word(PAGES - 1) as u8));
        expect(sys::exit_code(sys::wait(child)), Some(0), "a child");
        if child <= self.last_child {
            fail(format!("child {child} came after {}", self.last_child));
        }
        self.last_child = child;
        let there = thread::spawn(|| OWN.get()).join();
        expect(there.ok(), Some(1), "a second thread");
        with_proc(check_time_namespace);
    }
}

/// A child in a time namespace has another vDSO, and the functions of that are
/// where the program looked them up.
fn check_time_namespace() {
    const AHEAD: Duration = Duration::from_secs(86_400);
    let is_near = |after: Duration, what| {
        let (start, now) = (after, monotonic());
        let range = start..start + Duration::from_secs(60);
        expect(range.contains(&now), true, what);
    };
    let start = monotonic();
    let child = sys::spawn(|| {
        must(unshare(CLONE_NEWTIME), "unshare");
        let offsets = format!("monotonic {} 0", AHEAD.as_secs());
        must(put("self", "timens_offsets", &offsets), "the offsets");
        let inside = sys::spawn(|| {
            is_near(start + AHEAD, "the clock of a child in a time namespace");
            0
        });
        expect(sys::exit_code(sys::wait(inside)), Some(0), "that child");
        is_near(start, "the clock beside it");
        must(
            enter("/proc/self/ns/time_for_children", CLONE_NEWTIME),
            "setns",
        );
        is_near(start + AHEAD, "the clock in there");
        must(enter("/proc/1/ns/time", CLONE_NEWTIME), "the way back");
        is_near(start, "the clock after that");
        0
    });
    expect(
        sys::exit_code(sys::wait(child)),
        Some(0),
        "a child with clocks",
    );
}

fn check_signals(number: u32, alarms: u32) {
    let Taken { code, value, .. } = signals::take(SIGUSR2);
    expect((code, value), (-1, number.into()), "the signal that waited");
    let handled = HANDLED.load(Ordering::Relaxed);
    must(call(Sys::kill, [1, SIGUSR1 as u64]), "kill");
    expect(HANDLED.load(Ordering::Relaxed), handled + 1, "the handler");
    let start = Instant::now();
    while ALARMS.load(Ordering::Relaxed) < alarms + 3 {
        if start.elapsed() > Duration::from_secs(10) {
            fail("the alarms have stopped");
        }
        thread::sleep(Duration::from_millis(1));
    }
    let mut left = [0u64; 4];
    must(
        call(Sys::getitimer, [ITIMER_PROF, left.as_mut_ptr() as u64]),
        "getitimer",
    );
    expect((LONG / 2..=LONG).contains(&left[2]), true, "the CPU timer");
}

fn set_timer(which: u64, setting: [u64; 4]) {
    let args = [which, setting.as_ptr() as u64, 0];
    must(call(Sys::setitimer, args), "setitimer");
}

/// Sends itself `signal` with `value`, as `sigqueue` does.
fn send_value(signal: c_int, value: u64) {
    const SI_QUEUE: i32 = -1;
    let mut info = [0u64; 16];
    info[0] = signal as u64;
    info[1] = u64::from(SI_QUEUE as u32);
    info[2] = 1;
    info[3] = value;
    let args = [1, signal as u64, info.as_ptr() as u64];
    must(call(Sys::rt_sigqueueinfo, args), "rt_sigqueueinfo");
}

/// The clocks, read one after the other.
struct Clocks {
    vdso: Duration,
    call: Duration,
    later: Duration,
    wall: Duration,
}

impl Clocks {
    fn read() -> Clocks {
        const MONOTONIC: u64 = 1;
        let mut time = [0u64; 2];
        // The time since the machine started, as nothing else is one that the
        // vDSO and the call can be compared by.
        let vdso = monotonic();
        must(
            call(Sys::clock_gettime, [MONOTONIC, time.as_mut_ptr() as u64]),
            "clock_gettime",
        );
        let later = monotonic();
        let wall = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        Clocks {
            vdso,
            call: Duration::new(time[0], time[1] as u32),
            later,
            wall: must(wall, "the wall clock"),
        }
    }

    /// Whether the clocks that say `next` go on from these.
    fn check_next(&self, next: &Clocks) {
        let order = [
            self.vdso, self.call, self.later, next.vdso, next.call, next.later,
        ];
        if !order.is_sorted() {
            fail(format!("the clock says one after the other {order:?}"));
        }
        // An alarm may come between two of them, or the host may.
        let drift = (next.wall - next.vdso).abs_diff(self.wall - self.vdso);
        if drift > Duration::from_millis(500) {
            fail(format!("the wall clock is {drift:?} off"));
        }
        say(&format!(
            "the next kernel took {} ms",
            (next.vdso - self.later).as_millis()
        ));
    }
}

/// `CLOCK_MONOTONIC` from the vDSO.
fn monotonic() -> Duration {
    extern "C" {
        fn clock_gettime(clock: c_int, time: *mut [i64; 2]) -> c_int;
    }
    let mut time = [0; 2];
    // SAFETY: the kernel's `struct timespec` is these two.
    let result = unsafe { clock_gettime(1, &mut time) };
    expect(result, 0, "the clock of the vDSO");
    Duration::new(time[0] as u64, time[1] as u32)
}

/// The registers that no function of the program looks after.
#[derive(Clone, PartialEq)]
#[repr(C, align(32))]
struct Registers {
    vectors: [[u64; 4]; 32],
    /// How it rounds.
    control: u64,
}

impl Registers {
    fn new(number: u32) -> Registers {
        let mut vectors = [[0; 4]; 32];
        for (at, vector) in vectors.iter_mut().enumerate() {
            *vector = [1, 2, 3, 4].map(|part| (u64::from(number) << 32) + at as u64 * 8 + part);
        }
        Registers {
            vectors,
            control: ROUNDING,
        }
    }
}

/// A base of the segment GS that no memory of a program is at. Nothing keeps a
/// program from having one, where the CPU lets it write the base.
struct OwnBase;

#[cfg(target_arch = "x86_64")]
impl OwnBase {
    const BASE: u64 = 0xffff_8000_0000_1000;

    fn set() -> OwnBase {
        if segment::is_free() {
            segment::set_gs(Self::BASE);
        }
        OwnBase
    }

    fn check(self) {
        if segment::is_free() {
            let base = segment::gs();
            segment::set_gs(0);
            expect(base, Self::BASE, "the base of GS");
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl OwnBase {
    fn set() -> OwnBase {
        OwnBase
    }

    fn check(self) {}
}

/// Towards zero, with the exceptions masked as at the start.
#[cfg(target_arch = "x86_64")]
const ROUNDING: u64 = 0x7f80;
#[cfg(target_arch = "aarch64")]
const ROUNDING: u64 = 0b11 << 22;

/// `reboot`, with `registers` in place all the while. Returns what the call
/// does, and what the registers have then.
#[cfg(target_arch = "x86_64")]
fn next_kernel(registers: &mut Registers) -> i64 {
    macro_rules! with {
        ($move:literal, $register:literal) => {{
            let result: i64;
            let usual: u32 = 0x1f80;
            // SAFETY: the call reads nothing, and the block says what it
            // changes.
            unsafe {
                asm!(
                    concat!(
                        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n",
                        $move, " ", $register, "\\n, [r9 + 32 * \\n]\n",
                        ".endr"
                    ),
                    "ldmxcsr [r9 + 1024]",
                    "syscall",
                    "stmxcsr [r9 + 1024]",
                    "ldmxcsr [r8]",
                    concat!(
                        ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n",
                        $move, " [r9 + 32 * \\n], ", $register, "\\n\n",
                        ".endr"
                    ),
                    in("r9") registers,
                    in("r8") &usual,
                    inlateout("rax") Sys::reboot.number() => result,
                    in("rdi") 0xfee1_deadu32, in("rsi") 672274793, in("rdx") CMD_KEXEC,
                    out("rcx") _, out("r11") _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                    options(nostack),
                )
            };
            result
        }};
    }
    if std::arch::is_x86_feature_detected!("avx") {
        with!("vmovups", "ymm")
    } else {
        with!("movups", "xmm")
    }
}

/// The same.
#[cfg(target_arch = "aarch64")]
fn next_kernel(registers: &mut Registers) -> i64 {
    let result: i64;
    // SAFETY: the call reads nothing, and the block says what it changes.
    unsafe {
        asm!(
            ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            "ldr q\\n, [x9, #32 * \\n]",
            ".endr",
            "ldr x10, [x9, #1024]",
            "msr fpcr, x10",
            "svc #0",
            "mrs x10, fpcr",
            "str x10, [x9, #1024]",
            "msr fpcr, xzr",
            ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            "str q\\n, [x9, #32 * \\n]",
            ".endr",
            in("x9") registers,
            in("x8") Sys::reboot.number(),
            inlateout("x0") 0xfee1_deadu64 => result,
            in("x1") 672274793, in("x2") CMD_KEXEC,
            out("x10") _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        )
    };
    result
}
