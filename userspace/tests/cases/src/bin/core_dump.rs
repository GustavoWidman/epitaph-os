// standalone: Reads its own ELF headers.
//! Core dumps in files: their names, who gets one, what is in them, and
//! what the status of the process says.

use std::arch::asm;
use std::ffi::c_int;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cases::corefile::*;
use cases::filter::{add_filter, no_new_privs, only, KILL_PROCESS, KILL_THREAD};
use cases::identity::{become_user, expect, must};
use cases::memory::{Region, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ, PROT_RW};
use cases::raw::{self, call, Sys};
use cases::supervise::until;
use cases::trace::{kill, own_tid, Registers, SigInfo};
use cases::{fail, sys};

const USES_PID: &str = "/proc/sys/kernel/core_uses_pid";
const SUID_DUMPABLE: &str = "/proc/sys/fs/suid_dumpable";
const DIR: &str = "/tmp/core-dump";
const CORE: &str = "/tmp/core-dump/core";

const UNLIMITED: u64 = u64::MAX;
const PR_SET_DUMPABLE: u64 = 4;
const MADV_DONTDUMP: c_int = 16;
const MAGIC: u64 = 0x1122_3344_5566_7788;
/// The base of GS of a thread, and where the registers have it.
#[cfg(target_arch = "x86_64")]
const GS_BASE: (u64, usize) = (0x1234_5000, 22);

/// Runs `child`, which a signal ends, and returns its pid and how it ended.
fn crash(child: impl FnOnce() -> c_int) -> (sys::Pid, c_int) {
    let pid = sys::spawn(|| {
        limit(UNLIMITED);
        child()
    });
    (pid, sys::wait(pid))
}

/// The core dump of a process that runs `child` up to a `SIGABRT`.
fn dumped(child: impl FnOnce()) -> CoreFile {
    let _ = fs::remove_file(CORE);
    let (_, status) = crash(|| {
        child();
        end_by(SIGABRT)
    });
    expect(
        status,
        SIGABRT | DUMPED,
        "the status of one that dumped core",
    );
    CoreFile::open(CORE)
}

fn there(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn names() {
    set(
        PATTERN,
        &format!("{DIR}/%e,%p,%P,%i,%u,%g,%s,%d,%c,%h,%E,%f,%%,%q,%t"),
    );
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (pid, status) = crash(|| {
        become_user(1000, 1000, &[]);
        // Who has changed its user is nobody's business.
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1, 0, 0, 0]), "dumpable");
        end_by(SIGABRT)
    });
    expect(status, SIGABRT | DUMPED, "a core dump by pattern");
    let exe = fs::read_link("/proc/self/exe").unwrap();
    let exe = exe.to_str().unwrap();
    let want = format!(
        "core_dump,{pid},{pid},{pid},1000,1000,6,1,{UNLIMITED},{},{},{},%,,",
        get("/proc/sys/kernel/hostname"),
        exe.replace('/', "!"),
        exe.rsplit('/').next().unwrap(),
    );
    let names: Vec<_> = fs::read_dir(DIR)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let [path] = &names[..] else {
        fail(format!("the core dumps are {names:?}"));
    };
    let name = path.file_name().unwrap().to_str().unwrap();
    let Some(time) = name.strip_prefix(&want) else {
        fail(format!("the core dump is {name}, not {want}"));
    };
    let time: u64 = time.parse().unwrap_or(0);
    if !(before..=before + 10).contains(&time) {
        fail(format!("the time is {time}, not {before}"));
    }
    let meta = fs::metadata(path).unwrap();
    let owner = (meta.uid(), meta.gid(), meta.permissions().mode() & 0o777);
    expect(owner, (1000, 1000, 0o600), "whose core dump it is");
    fs::remove_file(path).unwrap();
}

/// A name without a directory goes to the one the process works in.
fn relative() {
    set(PATTERN, "core");
    expect(get(PATTERN), "core".to_owned(), "the pattern");
    let abort = || {
        crash(|| {
            std::env::set_current_dir(DIR).unwrap();
            end_by(SIGABRT)
        })
    };
    let (_, status) = abort();
    expect(status, SIGABRT | DUMPED, "a core dump where it works");
    let first = fs::metadata(CORE).unwrap().ino();
    // It takes the place of what is there, and follows no link.
    fs::rename(CORE, format!("{CORE}.old")).unwrap();
    std::os::unix::fs::symlink("elsewhere", CORE).unwrap();
    let (_, status) = abort();
    expect(status, SIGABRT | DUMPED, "a core dump in place of a link");
    if there(&format!("{DIR}/elsewhere")) || fs::symlink_metadata(CORE).unwrap().is_symlink() {
        fail("the core dump went through a symbolic link");
    }
    if fs::metadata(CORE).unwrap().ino() == first {
        fail("the core dump is the old file");
    }
    fs::remove_file(CORE).unwrap();
    fs::remove_file(format!("{CORE}.old")).unwrap();
    set(USES_PID, "1");
    let (pid, status) = abort();
    set(USES_PID, "0");
    expect(status, SIGABRT | DUMPED, "a core dump with the pid");
    if there(CORE) || !there(&format!("{CORE}.{pid}")) {
        fail("core_uses_pid does not add the pid");
    }
    fs::remove_file(format!("{CORE}.{pid}")).unwrap();
    // There is no place for a file where a directory is missing.
    set(PATTERN, &format!("{DIR}/missing/core"));
    expect(
        crash(|| end_by(SIGABRT)).1,
        SIGABRT,
        "no directory to dump to",
    );
    set(PATTERN, "");
    expect(crash(|| end_by(SIGABRT)).1, SIGABRT, "an empty pattern");
    set(PATTERN, CORE);
}

/// Which signals leave a core dump.
fn signals() {
    for signal in 1..=31 {
        // Those that stop a process or leave it alone.
        if [17, 18, 19, 20, 21, 22, 23, 28].contains(&signal) {
            continue;
        }
        let _ = fs::remove_file(CORE);
        let (_, status) = crash(|| {
            if signal != sys::SIGKILL {
                // The runner and Rust ignore some.
                sys::set_handler(signal, sys::SIG_DFL, 0);
            }
            end_by(signal)
        });
        let dumps = [3, 4, 5, 6, 7, 8, 11, 24, 25, 31].contains(&signal);
        let want = if dumps { signal | DUMPED } else { signal };
        expect(status, want, &format!("the end by signal {signal}"));
        expect(there(CORE), dumps, &format!("a file for signal {signal}"));
    }
}

/// Signals that a handler does not get to see.
fn forced() {
    extern "C" fn handler(_: c_int) {
        // SAFETY: ends the process in a way no one expects.
        unsafe { sys::_exit(1) };
    }
    const SIGSYS: c_int = 31;
    for action in [KILL_PROCESS, KILL_THREAD] {
        let _ = fs::remove_file(CORE);
        let (_, status) = crash(|| {
            sys::set_handler(SIGSYS, handler as *const () as usize, 0);
            no_new_privs();
            must(add_filter(0, &only(Sys::getppid, action | 5)), "a filter");
            let _ = call(Sys::getppid, []);
            0
        });
        expect(status, SIGSYS | DUMPED, "a call that a filter forbids");
        let core = CoreFile::open(CORE);
        let info = core.note(NT_SIGINFO);
        // `SYS_SECCOMP`, the number and what the filter said.
        let said = (info.u32(8), info.u32(24) as i64, info.u32(4));
        expect(said, (1, Sys::getppid.number(), 5), "the signal");
        let register = if cfg!(target_arch = "x86_64") { 15 } else { 8 };
        let number = core.note(NT_PRSTATUS).register(register);
        expect(number as i64, Sys::getppid.number(), "the call it made");
    }
    // A handler whose stack is gone.
    const SIGILL: c_int = 4;
    let (_, status) = crash(|| {
        sys::set_handler(SIGILL, handler as *const () as usize, 0);
        // SAFETY: the process ends here.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!("mov rsp, {}", "ud2", in(reg) 64u64, options(noreturn));
            #[cfg(target_arch = "aarch64")]
            asm!("mov sp, {}", "udf #0", in(reg) 64u64, options(noreturn));
        }
    });
    expect(status, sys::SIGSEGV | DUMPED, "a handler without a stack");
}

fn limits() {
    let abort = |bytes: u64| {
        let _ = fs::remove_file(CORE);
        crash(|| {
            let full = Region::anonymous(64, MAP_PRIVATE);
            (0..64).for_each(|page| full.set(page, 1));
            limit(bytes);
            end_by(SIGABRT)
        })
        .1
    };
    for none in [0, 1, PAGE as u64 - 1] {
        expect(abort(none), SIGABRT, "a limit too low for a core dump");
        expect(there(CORE), false, "a file");
    }
    let most = 40 * PAGE as u64;
    expect(abort(most), SIGABRT | DUMPED, "a core dump cut short");
    let blocks = fs::metadata(CORE).unwrap().blocks() * 512;
    if blocks > most || blocks < most / 2 {
        fail(format!(
            "the limit is {most} bytes, the file takes {blocks}"
        ));
    }
}

/// Who is not to be looked into leaves nothing, or something for root.
fn guarded() {
    let abort = |dumpable: u64| {
        let _ = fs::remove_file(CORE);
        crash(|| {
            let result = call(Sys::prctl, [PR_SET_DUMPABLE, dumpable, 0, 0, 0]);
            expect(result, Ok(0), "PR_SET_DUMPABLE");
            end_by(SIGABRT)
        })
        .1
    };
    expect(abort(0), SIGABRT, "one that is not dumpable");
    expect(there(CORE), false, "a file");
    expect(abort(1), SIGABRT | DUMPED, "one that is");

    let changed = || {
        let _ = fs::remove_file(CORE);
        crash(|| {
            std::env::set_current_dir(DIR).unwrap();
            become_user(1000, 1000, &[]);
            end_by(SIGABRT)
        })
        .1
    };
    expect(changed(), SIGABRT, "one that changed its user");
    expect(get(SUID_DUMPABLE), "0".to_owned(), "suid_dumpable");
    set(SUID_DUMPABLE, "2");
    expect(changed(), SIGABRT | DUMPED, "with suid_dumpable");
    let meta = fs::metadata(CORE).unwrap();
    expect((meta.uid(), meta.mode() & 0o777), (0, 0o600), "its file");
    expect(changed(), SIGABRT | DUMPED, "with no file there");
    fs::write(CORE, "taken").unwrap();
    let (_, status) = crash(|| {
        become_user(1000, 1000, &[]);
        end_by(SIGABRT)
    });
    expect(status, SIGABRT, "with a file there");
    expect(fs::read(CORE).unwrap(), b"taken".to_vec(), "that file");
    set(PATTERN, "core");
    expect(changed(), SIGABRT, "with a name that the process picks");
    set(PATTERN, CORE);
    set(SUID_DUMPABLE, "0");
}

/// The addresses and ids that a child tells its parent.
#[repr(C)]
struct Told {
    tids: [AtomicI32; 2],
}

/// Spins with values that a core dump is to show in its registers.
fn spin(told: &AtomicI32) -> ! {
    #[cfg(target_arch = "x86_64")]
    {
        const ARCH_SET_GS: u64 = 0x1001;
        let base = [ARCH_SET_GS, GS_BASE.0];
        must(call(Sys::arch_prctl, base), "ARCH_SET_GS");
    }
    // SAFETY: an endless loop over registers of its own.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        asm!(
            "movq xmm5, r12",
            "mov dword ptr [{told}], {tid:e}",
            "2: pause",
            "jmp 2b",
            told = in(reg) told.as_ptr(),
            tid = in(reg) own_tid(),
            in("r12") MAGIC,
            options(noreturn)
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "fmov d5, x21",
            "str {tid:w}, [{told}]",
            "2: yield",
            "b 2b",
            told = in(reg) told.as_ptr(),
            tid = in(reg) own_tid(),
            in("x21") MAGIC,
            options(noreturn)
        );
    }
}

/// What the notes say of a process with three threads: one that spins, one
/// that sleeps, and the one that takes the signal.
fn notes() {
    const REGISTER: usize = if cfg!(target_arch = "x86_64") { 3 } else { 21 };
    const VECTOR: usize = if cfg!(target_arch = "x86_64") {
        160 + 5 * 16
    } else {
        5 * 16
    };
    let shared = Region::anonymous(1, MAP_SHARED);
    // SAFETY: the page is there for as long as the test, and zeroed.
    let told: &'static Told = unsafe { &*shared.at.cast() };
    let _ = fs::remove_file(CORE);
    let (pid, status) = crash(|| {
        thread::spawn(|| spin(&told.tids[0]));
        thread::spawn(|| {
            told.tids[1].store(own_tid(), Ordering::SeqCst);
            loop {
                thread::park();
            }
        });
        for tid in &told.tids {
            until("the threads start", || tid.load(Ordering::SeqCst) != 0);
        }
        // SAFETY: none, which is the point.
        unsafe {
            (MAGIC as *mut u8)
                .wrapping_sub(MAGIC as usize - 0x10)
                .write_volatile(1)
        };
        0
    });
    let tids = [0, 1].map(|index| told.tids[index].load(Ordering::SeqCst));
    expect(
        status,
        sys::SIGSEGV | DUMPED,
        "a process with three threads",
    );
    let core = CoreFile::open(CORE);

    let statuses: Vec<_> = core.notes(NT_PRSTATUS).collect();
    expect(statuses[0].tid(), pid, "the thread that comes first");
    let mut seen: Vec<_> = statuses.iter().map(|note| note.tid()).collect();
    let mut want = vec![pid, tids[0], tids[1]];
    seen.sort();
    want.sort();
    expect(seen, want, "the threads");
    for note in &statuses {
        let size = 112 + Registers::COUNT * 8 + 8;
        expect(note.data.len(), size, "the size of NT_PRSTATUS");
        expect(note.u32(0) as c_int, sys::SIGSEGV, "its signal");
        // The floating point registers are there too.
        expect(note.u32(size - 8), 1, "pr_fpvalid");
        expect(note.u32(36) as i32, own_tid(), "the parent");
        expect(note.name.as_str(), "CORE", "the name of the note");
    }
    expect(
        core.notes(NT_PRFPREG).count(),
        3,
        "floating point registers",
    );
    let place = |note: &cases::corefile::Note| note.kind == NT_PRSTATUS && note.tid() == tids[0];
    let start = core.notes.iter().position(place).unwrap();
    expect(core.notes[start].register(REGISTER), MAGIC, "a register");
    #[cfg(target_arch = "x86_64")]
    expect(
        core.notes[start].register(GS_BASE.1),
        GS_BASE.0,
        "the base of GS",
    );
    let vectors = core.notes[start..]
        .iter()
        .find(|note| note.kind == NT_PRFPREG)
        .unwrap();
    if vectors.u64(VECTOR) != MAGIC {
        let others = core.notes[start + 1..].iter();
        let own = others.take_while(|note| note.kind != NT_PRSTATUS);
        for note in core.notes[start..=start].iter().chain(own) {
            eprintln!("note {:#x}, {} bytes", note.kind, note.data.len());
            for (row, bytes) in note.data.chunks(32).enumerate() {
                if bytes.iter().any(|&byte| byte != 0) {
                    eprintln!("{:4}: {bytes:02x?}", row * 32);
                }
            }
        }
    }
    expect(vectors.u64(VECTOR), MAGIC, "a vector register");

    let info = core.note(NT_SIGINFO);
    expect(
        info.data.len(),
        size_of::<SigInfo>(),
        "the size of NT_SIGINFO",
    );
    let signal = (info.u32(0) as c_int, info.u32(8), info.u64(16));
    expect(signal, (sys::SIGSEGV, 1, 0x10), "the signal");

    let process = core.note(NT_PRPSINFO);
    expect(process.data.len(), 136, "the size of NT_PRPSINFO");
    expect(process.u32(24) as i32, pid, "the process");
    expect(process.u32(28) as i32, own_tid(), "its parent");
    expect(process.text(40), "core_dump".to_owned(), "its name");
    let command = std::env::args().collect::<Vec<_>>().join(" ");
    expect(
        process.text(56).trim_end().to_owned(),
        command,
        "its command",
    );

    let auxv = fs::read("/proc/self/auxv").unwrap();
    expect(
        core.note(NT_AUXV).data == auxv,
        true,
        "NT_AUXV is the vector",
    );
    files(core.note(NT_FILE));
}

/// `NT_FILE` lists what `/proc/self/maps` has of files.
fn files(note: &cases::corefile::Note) {
    let (count, page) = (note.u64(0), note.u64(8));
    expect(page, PAGE as u64, "the unit of offsets");
    let mut at = 16 + 24 * count as usize;
    let mut listed = Vec::new();
    for index in 0..count as usize {
        let entry = 16 + 24 * index;
        let name = note.text(at);
        at += name.len() + 1;
        let [start, end, offset] = [0, 8, 16].map(|field| note.u64(entry + field));
        listed.push((start, end, offset * page, name));
    }
    expect(at, note.data.len(), "the size of NT_FILE");
    let exe = fs::read_link("/proc/self/exe").unwrap();
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    let mut mapped = Vec::new();
    for line in maps
        .lines()
        .filter(|line| line.ends_with(exe.to_str().unwrap()))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        let (start, end) = fields[0].split_once('-').unwrap();
        let number = |text: &str| u64::from_str_radix(text, 16).unwrap();
        mapped.push((
            number(start),
            number(end),
            number(fields[2]),
            fields[5].to_owned(),
        ));
    }
    listed.retain(|(.., name)| name == exe.to_str().unwrap());
    expect(listed, mapped, "the mappings of the program");
}

fn memory() {
    let private = Region::anonymous(8, MAP_PRIVATE);
    let left_out = Region::anonymous(4, MAP_PRIVATE);
    // A mapping of its own, which joins with no other.
    let untouched = Region::map(4, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    let untouched = must(untouched, "mmap");
    let shared = Region::anonymous(4, MAP_SHARED);
    let path = "/tmp/core-dump-file";
    fs::write(path, vec![7u8; 4 * PAGE]).unwrap();
    let file = fs::File::options()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let map = |prot, flags| must(Region::map(4, prot, flags, file.as_raw_fd()), "mmap");
    let of_file = map(PROT_RW, MAP_SHARED);
    let read = map(PROT_READ, MAP_PRIVATE);
    let written = map(PROT_RW, MAP_PRIVATE);
    let exe = fs::File::open("/proc/self/exe").unwrap();
    let elf = Region::map(4, PROT_READ, MAP_PRIVATE, exe.as_raw_fd());
    let elf = must(elf, "mmap of the program");
    must(left_out.advise(0..4, MADV_DONTDUMP), "MADV_DONTDUMP");
    // The second page stays untouched, and the third has nothing but zeros.
    private.set(0, 1);
    private.set(2, 0);
    private.set(7, 8);
    private.protect(4..6, PROT_READ);
    left_out.number();
    shared.number();
    written.set(1, 9);
    let start = |region: &Region| region.at as u64;

    let filter = |text: &str| set("/proc/self/coredump_filter", text);
    // Whether the headers of ELF files are in it is up to the kernel's build.
    let default = get("/proc/self/coredump_filter");
    if default != "00000033" && default != "00000023" {
        fail(format!("the filter is {default}"));
    }
    let in_file = |core: &CoreFile, region: &Region| core.segment(start(region)).in_file;
    let whole = |region: &Region| (region.pages * PAGE) as u64;

    let core = dumped(|| filter("0x33"));
    let segment = core.segment(start(&private));
    // `PF_R` and `PF_W`.
    expect(
        (segment.flags, segment.in_file),
        (6, 4 * PAGE as u64),
        "private memory",
    );
    expect(
        core.segment(start(&private) + 4 * PAGE as u64).flags,
        4,
        "read-only memory",
    );
    let byte = |page: usize| {
        core.memory(private.page(page) as u64, 1)
            .map(|bytes| bytes[0])
    };
    expect(
        [0, 1, 2, 7].map(byte),
        [Some(1), Some(0), Some(0), Some(8)],
        "its bytes",
    );
    expect(in_file(&core, &left_out), 0, "memory with MADV_DONTDUMP");
    expect(
        core.segment(start(&left_out)).in_memory,
        whole(&left_out),
        "its size",
    );
    let segment = core.segment(start(&untouched));
    expect(
        (segment.in_file, segment.in_memory),
        (0, whole(&untouched)),
        "memory that nobody touched",
    );
    expect(in_file(&core, &shared), whole(&shared), "shared memory");
    let page = core.memory(shared.page(3) as u64, 1).map(|bytes| bytes[0]);
    expect(page, Some(4), "a byte of it");
    expect(in_file(&core, &of_file), 0, "a shared file");
    expect(in_file(&core, &read), 0, "a private file");
    expect(
        in_file(&core, &written),
        whole(&written),
        "a private file written to",
    );
    let pages = [0, 1].map(|page| core.memory(written.page(page) as u64, 1).unwrap()[0]);
    expect(pages, [7, 9], "its bytes");
    expect(
        in_file(&core, &elf),
        PAGE as u64,
        "the header of an ELF file",
    );
    let size = fs::metadata(CORE).unwrap().len();
    let last = core.segments.last().unwrap();
    expect(size, last.offset + last.in_file, "the size of the file");

    let core = dumped(|| filter("0"));
    for region in [&private, &shared, &of_file, &read, &written, &elf] {
        expect(in_file(&core, region), 0, "memory the filter leaves out");
    }
    let core = dumped(|| filter("0xc"));
    for region in [&of_file, &read, &written, &elf] {
        expect(in_file(&core, region), whole(region), "files");
    }
    expect(in_file(&core, &private), 0, "private memory");
    expect(
        core.memory(start(&of_file), 1),
        Some(&[7][..]),
        "a byte of a file",
    );

    // A child has the filter of its parent.
    let core = dumped(|| {
        filter("0x2");
        let child = sys::spawn(|| {
            expect(
                get("/proc/self/coredump_filter"),
                "00000002".to_owned(),
                "a child's",
            );
            0
        });
        expect(sys::wait(child), 0, "the child with a filter");
    });
    expect(in_file(&core, &private), 0, "private memory");
    expect(in_file(&core, &shared), whole(&shared), "shared memory");
    let _ = fs::remove_file(path);
}

/// Far more memory than there is, set aside and barely used. The search for
/// what there is of it keeps nobody else from running, and ends by `SIGKILL`
/// if it has not come to its end.
fn huge() {
    const TIB: usize = 1 << 40;
    const MAP_NORESERVE: c_int = 0x4000;
    const FLAGS: c_int = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let _ = fs::remove_file(CORE);
    let pid = sys::spawn(|| {
        limit(UNLIMITED);
        for _ in 0..4 {
            let region = Region::map(16 * TIB / PAGE, PROT_RW, FLAGS, -1);
            let region = must(region, "setting memory aside");
            region.set(region.pages - 1, 1);
            std::mem::forget(region);
        }
        end_by(SIGABRT)
    });
    until("the core dump begins", || there(CORE));
    thread::sleep(Duration::from_millis(20));
    must(kill(pid, sys::SIGKILL), "SIGKILL");
    let mut status = 0;
    until("the process ends", || {
        // SAFETY: the status is a local.
        unsafe { sys::waitpid(pid, &raw mut status, sys::WNOHANG) == pid }
    });
    if status != sys::SIGKILL && status != SIGABRT | DUMPED {
        fail(format!("a core dump of much memory: status {status:#x}"));
    }
}

/// One dump for a process of which several threads crash at once, some of
/// them while others start.
fn together() {
    for _ in 0..10 {
        let _ = fs::remove_file(CORE);
        let (_, status) = crash(|| {
            for _ in 0..4 {
                thread::spawn(|| end_by(SIGABRT));
                thread::spawn(|| loop {
                    let _ = thread::spawn(|| {}).join();
                });
            }
            loop {
                thread::park();
            }
        });
        expect(status, SIGABRT | DUMPED, "a crash of many threads");
        let core = CoreFile::open(CORE);
        let mut tids: Vec<_> = core.notes(NT_PRSTATUS).map(|note| note.tid()).collect();
        let count = tids.len();
        tids.sort();
        tids.dedup();
        expect(tids.len(), count, "threads that are there once");
    }
}

/// Core dumps go to a directory that others change all the time. Each waits for
/// them, though its process ends, and none is lost.
fn contended() {
    const OTHERS: usize = 4;
    const DUMPS: usize = 200;
    let others: Vec<_> = (0..OTHERS)
        .map(|other| {
            sys::spawn(|| loop {
                let (old, new) = (format!("{DIR}/{other}-old"), format!("{DIR}/{other}-new"));
                must(fs::File::create(&old), "create");
                must(fs::rename(&old, &new), "rename");
                must(fs::remove_file(&new), "remove");
            })
        })
        .collect();
    let lost = (0..DUMPS)
        .filter(|_| {
            let pid = sys::spawn(|| {
                limit(40 * PAGE as u64);
                end_by(SIGABRT)
            });
            sys::wait(pid) != SIGABRT | DUMPED
        })
        .count();
    for pid in others {
        must(kill(pid, sys::SIGKILL), "kill");
        sys::wait(pid);
    }
    expect(lost, 0, "core dumps lost");
    fs::remove_file(CORE).unwrap();
}

fn main() {
    let pattern = get(PATTERN);
    let _ = fs::remove_dir_all(DIR);
    fs::create_dir(DIR).unwrap();
    fs::set_permissions(DIR, fs::Permissions::from_mode(0o777)).unwrap();
    names();
    relative();
    signals();
    forced();
    limits();
    guarded();
    notes();
    memory();
    huge();
    together();
    contended();
    expect(
        call(Sys::prctl, [PR_SET_DUMPABLE, 2, 0, 0, 0]),
        Err(raw::EINVAL),
        "PR_SET_DUMPABLE for root alone",
    );
    set(PATTERN, &pattern);
    let _ = fs::remove_dir_all(DIR);
}
