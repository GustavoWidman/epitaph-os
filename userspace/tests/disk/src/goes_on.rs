//! Goes on under one kernel after another. The machine's first kernel starts
//! it as the first process, and it has a second one start in the usual way,
//! with itself in the initramfs. From there on the call to start the next
//! kernel returns under that one, and the program looks whether it has all
//! that it had before. The kernels are two builds in turn, which differ in
//! what they keep for themselves.

use std::arch::asm;
use std::cell::Cell;
use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{Region, MADV_DONTNEED, MAP_PRIVATE};
use cases::pty::{self, TIOCGSID, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, EBUSY};
use cases::signals::{self, Taken};
use cases::sys;
use disk::kexec::{self, CMD_KEXEC, KEEP_PROGRAMS};
use disk::written::PAGE;

/// How many kernels it goes on under.
const KERNELS: u32 = 10;
/// Where the root of the first kernel has the two builds.
const INSTALLED: [&str; 2] = ["/etc/kexec-kernel", "/etc/kexec-other-kernel"];
/// Where the initramfs has them. The first is that of the even numbers.
const BUILDS: [&str; 2] = ["/kernel", "/other-kernel"];
/// Where this program is there.
const INIT: &str = "/init";
const INITRAMFS: &str = "/next";

const SIGUSR1: c_int = 10;
const SIGUSR2: c_int = 12;
const SIGALRM: c_int = 14;
const ITIMER_REAL: u64 = 0;
const ITIMER_PROF: u64 = 2;
/// Microseconds from one alarm to the next.
const BETWEEN_ALARMS: u64 = 20_000;
/// Seconds of CPU time that nobody here uses.
const LONG: u64 = 1000;

fn main() {
    match std::env::args().next().as_deref() {
        Some(INIT) => go_on(),
        _ => start_again(),
    }
}

fn say(line: &str) {
    println!("kexec: {line}");
}

/// Starts a kernel with both builds and itself in the initramfs, as programs go
/// on only where the root is one.
fn start_again() -> ! {
    let own = std::env::args().next().expect("a program has a name");
    let archive = archive(INSTALLED, &own);
    must(fs::write(INITRAMFS, archive), "writing an initramfs");
    let line = with_proc(|| must(fs::read_to_string("/proc/cmdline"), "the command line"));
    // What is for this kernel alone. The last one has another test's kernels
    // leave no program.
    const NOT_OURS: [&str; 3] = ["root=", "init=", "epitaph.handover="];
    let is_ours = |option: &&str| !NOT_OURS.iter().any(|name| option.starts_with(name));
    let options: Vec<&str> = line.split_whitespace().filter(is_ours).collect();
    load(INSTALLED[0], &options.join(" "), 0);
    let failed = next_kernel(&mut Registers::new(0));
    fail(format!("the second kernel does not start: {failed}"));
}

fn load(kernel: &str, line: &str, flags: u64) {
    let open = |path: &str| must(File::open(path), path);
    let loaded = kexec::load(&open(kernel), &open(INITRAMFS), line, flags);
    must(loaded, "loading a kernel");
}

/// An archive of the `builds`, of `init` and of the directories to mount on.
fn archive(builds: [&str; 2], init: &str) -> Vec<u8> {
    const DIRECTORY: u32 = 0o040755;
    const PROGRAM: u32 = 0o100755;
    let mut archive = Vec::new();
    let read = |path: &str| must(fs::read(path), path);
    let [first, second] = builds.map(read);
    let init = read(init);
    let entries: [(&str, u32, &[u8]); 6] = [
        ("dev", DIRECTORY, &[]),
        ("proc", DIRECTORY, &[]),
        (&BUILDS[0][1..], PROGRAM, &first),
        (&BUILDS[1][1..], PROGRAM, &second),
        (&INIT[1..], PROGRAM, &init),
        ("TRAILER!!!", 0, &[]),
    ];
    for (number, (name, mode, data)) in entries.into_iter().enumerate() {
        let (len, name_len) = (data.len() as u32, name.len() as u32 + 1);
        archive.extend(b"070701");
        for field in [
            number as u32 + 1,
            mode,
            0,
            0,
            1,
            0,
            len,
            0,
            0,
            0,
            0,
            name_len,
            0,
        ] {
            archive.extend(format!("{field:08x}").as_bytes());
        }
        for part in [&[name.as_bytes(), &[0]].concat(), data] {
            archive.extend(part);
            archive.resize(archive.len().next_multiple_of(4), 0);
        }
    }
    archive
}

/// Runs `look` while `/proc` is mounted. The next kernel mounts nothing that
/// this one has mounted, so it takes no program that sees more.
fn with_proc<T>(look: impl FnOnce() -> T) -> T {
    let (kind, place) = (text("proc"), text("/proc"));
    let args = [at(&kind), at(&place), at(&kind), 0, 0];
    must(call(Sys::mount, args), "mounting /proc");
    let seen = look();
    must(call(Sys::umount2, [at(&place), 0]), "unmounting /proc");
    seen
}

fn go_on() -> ! {
    let archive = archive(BUILDS, INIT);
    let line = with_proc(|| must(fs::read_to_string("/proc/cmdline"), "the command line"));
    let mut state = State::new();
    for number in 1..=KERNELS {
        // The root is another kernel's, and has what that one was loaded with.
        must(fs::write(INITRAMFS, &archive), "writing an initramfs");
        load(BUILDS[number as usize % 2], line.trim(), KEEP_PROGRAMS);
        if number == 1 {
            refuse();
        }
        state.pass_to_next(number);
        say(&format!("goes on under kernel {number}"));
    }
    say(&format!("the program went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

/// With a file open it cannot go on, and all stays as it is.
fn refuse() {
    let file = must(File::open(INIT), INIT);
    let result = next_kernel(&mut Registers::new(0));
    expect(result, -i64::from(EBUSY), "leaving with an open file");
    drop(file);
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
    let marks = [RANDOM, SEQUENTIAL, DONTFORK, DONTDUMP, WIPEONFORK];
    let pages = Region::anonymous(marks.len() + 1, MAP_PRIVATE);
    for (page, mark) in marks.into_iter().enumerate() {
        must(pages.advise(page..page + 1, mark), "madvise");
    }
    let last = pages.page(marks.len()) as u64;
    must(call(Sys::mlock, [last, PAGE as u64]), "mlock");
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
            looks: [Look::new(), Look::new()],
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

        let result = next_kernel(&mut registers);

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
    }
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

/// What the kernel says of the program and the machine. It takes no memory
/// to read, so that the program's own does not change meanwhile.
struct Look {
    files: [(&'static str, Vec<u8>); 8],
}

impl Look {
    fn new() -> Look {
        let files = [
            "/proc/self/maps",
            "/proc/self/smaps",
            "/proc/self/status",
            "/proc/self/stat",
            "/proc/self/limits",
            "/proc/meminfo",
            "/proc/sys/kernel/random/boot_id",
            "/proc/sys/kernel/hostname",
        ];
        Look {
            files: files.map(|path| (path, Vec::with_capacity(64 << 10))),
        }
    }

    fn take(&mut self) {
        for (path, text) in &mut self.files {
            text.clear();
            let mut file = must(OpenOptions::new().read(true).open(*path), path);
            let room = text.capacity();
            text.resize(room, 0);
            let mut len = 0;
            loop {
                match must(file.read(&mut text[len..]), path) {
                    0 => break,
                    more => len += more,
                }
            }
            text.truncate(len);
        }
    }

    /// What `/proc/meminfo` says of `MemTotal`.
    fn memory(&self) -> String {
        let of = |(path, _): &&(&str, Vec<u8>)| *path == "/proc/meminfo";
        let (_, text) = self.files.iter().find(of).expect("it is there");
        let text = String::from_utf8_lossy(text);
        text.lines().next().unwrap_or_default().to_string()
    }

    /// Names all that differs before it fails, as each try takes long.
    fn compare(&self, next: &Look) {
        let mut is_same = true;
        for ((path, before), (_, after)) in self.files.iter().zip(&next.files) {
            let [before, after] = [before, after].map(|text| what_stays(path, text));
            let of_both = before.len().max(after.len());
            for at in 0..of_both {
                let (before, after) = (before.get(at), after.get(at));
                if before != after {
                    say(&format!("{path} has {after:?} and not {before:?}"));
                    is_same = false;
                }
            }
        }
        if !is_same {
            fail("the kernel says something else of the program");
        }
    }
}

/// What of the `text` of `path` is the same under the next kernel, by line or
/// by field.
fn what_stays(path: &str, text: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(text);
    let lines = text.lines().map(str::to_string);
    match path {
        // The kept pages of a file have no device and no inode.
        "/proc/self/maps" => lines
            .map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let name = fields.get(5..).unwrap_or_default().join(" ");
                format!("{} {} {} {name}", fields[0], fields[1], fields[2])
            })
            .collect(),
        "/proc/self/smaps" => lines.filter(|line| line.starts_with("VmFlags:")).collect(),
        "/proc/self/status" => {
            let changes = [
                "VmRSS",
                "VmHWM",
                "VmPTE",
                "VmPin",
                "Rss",
                "voluntary",
                "nonvol",
            ];
            lines
                .filter(|line| !changes.iter().any(|name| line.starts_with(name)))
                .map(|line| match line.strip_prefix("ShdPnd:\t") {
                    // An alarm may be due just then.
                    Some(set) => {
                        let set = u64::from_str_radix(set, 16).expect("a set of signals");
                        format!("ShdPnd: {:x}", set & !(1 << (SIGALRM - 1)))
                    }
                    None => line,
                })
                .collect()
        }
        // The family, the terminal, the priorities, when it started and the
        // size of its memory.
        "/proc/self/stat" => {
            let fields: Vec<&str> = text.rsplit(')').next().unwrap().split(' ').collect();
            // The first of them is the third, after an empty one.
            [4, 5, 6, 7, 8, 18, 19, 20, 22, 23]
                .map(|field| format!("{field}: {}", fields[field - 2]))
                .to_vec()
        }
        // `Look::memory` looks at that.
        "/proc/meminfo" => Vec::new(),
        _ => lines.collect(),
    }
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
