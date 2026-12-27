//! Files that the kernel writes as somebody reads them, open under one kernel
//! after another. Who is in the middle of a text gets the rest of that one, and
//! hears of what changed before.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::{self, Command};

use cases::ev::{epoll_add, epoll_events, O_CLOEXEC};
use cases::identity::{capset, expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::pty;
use cases::raw::{at, call, text as text_of, Sys, ENODEV, ENOENT, ESRCH};
use cases::sys::{self, Pid, SIGUSR1};
use disk::stay::{make, mount, unmount};
use disk::written::PAGE;

use crate::{open, KERNELS, O_PATH, WAIT};

/// The flag of the architecture that opens a link itself.
const O_NOFOLLOW: u64 = if cfg!(target_arch = "aarch64") {
    0o100_000
} else {
    0o400_000
};

/// A file of which somebody reads some bytes under each kernel.
struct Reader {
    path: &'static str,
    file: File,
    /// What it said when that began, or how that began.
    text: Vec<u8>,
    is_all: bool,
    step: usize,
    read: usize,
}

impl Reader {
    fn new(path: &'static str, text: Vec<u8>, is_all: bool, step: usize) -> Self {
        Self {
            path,
            file: open(path, File::options().read(true)),
            text,
            is_all,
            step,
            read: 0,
        }
    }

    /// One that reads all until the last kernel.
    fn of(path: &'static str, step: usize) -> Self {
        Self::new(path, must(fs::read(path), path), true, step)
    }

    fn look(&mut self, is_last: bool) {
        let left = self.text.len() - self.read;
        let is_to_end = is_last && self.is_all;
        // More than there is, to see the end.
        let count = if is_to_end { left + 100 } else { self.step };
        let mut bytes = vec![0; count];
        let mut len = 0;
        loop {
            let more = must(self.file.read(&mut bytes[len..]), self.path);
            len += more;
            if more == 0 || len == count {
                break;
            }
        }
        let wanted = &self.text[self.read..][..count.min(left)];
        if bytes[..len] != *wanted {
            let [found, wanted] = [&bytes[..len], wanted].map(String::from_utf8_lossy);
            cases::fail(format!("{} has {found:?}, not {wanted:?}", self.path));
        }
        self.read += len;
    }
}

/// Reads files that are written at once, one of which says something else by
/// the time.
pub fn texts() -> impl FnMut() {
    const LIMITS: &str = "/proc/self/limits";
    const RLIMIT_CORE: u64 = 4;
    let mut readers = [
        Reader::of(LIMITS, 90),
        Reader::of("/sys/devices/system/cpu/possible", 1),
        Reader::of("/sys/fs/cgroup/cgroup.controllers", 1),
        Reader::new("/proc/pressure/cpu", b"some avg10=".to_vec(), false, 1),
    ];
    let mut number = 0;
    move || {
        number += 1;
        for reader in &mut readers {
            reader.look(number > KERNELS);
        }
        let limit = [u64::from(number), 1000];
        let args = [0, RLIMIT_CORE, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, args), "prlimit64");
    }
}

/// Reads a table of many mappings, and changes some of those that it has not
/// come to.
pub fn pieces() -> impl FnMut() {
    const PAGES: usize = 2000;
    const DONTDUMP: i32 = 16;
    const STEP: usize = 5000;
    const MAPS: &str = "/proc/self/maps";
    let pages = Region::anonymous(PAGES, MAP_PRIVATE);
    for page in (0..PAGES).step_by(2) {
        must(pages.advise(page..page + 1, DONTDUMP), "madvise");
    }
    // Neither takes memory between the two.
    let mut text = vec![0; 1 << 20];
    let mut bytes = vec![0; 1 << 20];
    let mut all = open(MAPS, File::options().read(true));
    let mut file = open(MAPS, File::options().read(true));
    let mut len = 0;
    while let more @ 1.. = must(all.read(&mut text[len..]), MAPS) {
        len += more;
    }
    expect(len > 2 * STEP * KERNELS as usize, true, "it is long");
    let mut number = 0;
    let mut read = 0;
    move || {
        number += 1;
        let end = if number > KERNELS { len } else { read + STEP };
        while read < end {
            let more = must(file.read(&mut bytes[..end - read]), MAPS);
            expect(more != 0, true, "a table that is over too soon");
            expect(bytes[..more] == text[read..][..more], true, "a table");
            read += more;
        }
        if number > 1 {
            // The rest came along from the first kernel.
            pages.protect(PAGES - 1..PAGES, number as i32 % 2);
        }
        if number > KERNELS {
            expect(must(file.read(&mut bytes), MAPS), 0, "the end of a table");
            let new = must(file.read_at(&mut bytes, 0), MAPS);
            expect(new != 0, true, "a table from its start");
        }
    }
}

/// Files that `poll` and an epoll tell of whenever they say something else. Each is
/// changed right before a kernel, for the next one to tell of.
pub fn news() -> impl FnMut() {
    const POLLPRI: i16 = 2;
    const EPOLLPRI: u32 = 2;
    const NEWS: &str = "/run/news";
    const DOMAIN: &str = "/proc/sys/kernel/domainname";
    make(NEWS);
    let paths = ["/proc/self/mountinfo", DOMAIN];
    let files = paths.map(|path| open(path, File::options().read(true)));
    let watched = paths.map(|path| open(path, File::options().read(true)));
    let epoll = must(call(Sys::epoll_create1, [0]), "epoll_create1") as i32;
    for (file, number) in watched.iter().zip(0..) {
        epoll_add(epoll, file.as_raw_fd(), EPOLLPRI, number);
    }
    let told = move || {
        let events = epoll_events(epoll, 0);
        let mut of: Vec<_> = events.iter().map(|&(_, number)| number).collect();
        of.sort_unstable();
        of
    };
    let has_news = |file: &File| pty::poll(file.as_raw_fd(), 0) & POLLPRI != 0;
    let mut number = 0;
    let mut last = 0;
    move || {
        // The files are open as long as the epoll.
        let _ = &watched;
        let wanted = match last {
            0 => vec![],
            _ => vec![0, 1],
        };
        expect(told(), wanted, "what the epoll tells");
        expect(told(), vec![], "what the epoll told already");
        for (file, path) in files.iter().zip(paths) {
            // Every third kernel has nothing to tell.
            expect(has_news(file), last != 0, path);
            expect(has_news(file), false, "what was told already");
        }
        let mut text = vec![0; 1 << 16];
        let len = must(files[0].read_at(&mut text, 0), paths[0]);
        let text = String::from_utf8_lossy(&text[..len]);
        expect(text.contains(NEWS), last == 1, "a mount in the table");
        number += 1;
        last = number % 3;
        match last {
            1 => mount("news", NEWS, "tmpfs", 0, ""),
            2 => drop(must(unmount(NEWS, 0), NEWS)),
            _ => return,
        }
        must(fs::write(DOMAIN, format!("news-{number}")), DOMAIN);
    }
}

/// Writes through files that were open before.
pub fn settings() -> impl FnMut() {
    const SCORE: &str = "/proc/self/oom_score_adj";
    const NAME: &str = "/proc/self/comm";
    const MEMBERS: &str = "/sys/fs/cgroup/cgroup.procs";
    let options = &mut File::options();
    let options = options.read(true).write(true);
    let mut score = open(SCORE, options);
    let mut name = open(NAME, options);
    let mut members = open(MEMBERS, options);
    let mut number = 0;
    move || {
        number += 1;
        let wanted = [
            format!("{}\n", 100 + number),
            format!("settings {number}\n"),
        ];
        must(score.write_all(wanted[0].as_bytes()), SCORE);
        // A line end would be part of the name.
        must(name.write_all(wanted[1].trim_end().as_bytes()), NAME);
        let own = process::id().to_string();
        must(members.write_all(own.as_bytes()), MEMBERS);
        let found = [SCORE, NAME].map(|path| must(fs::read_to_string(path), path));
        expect(found, wanted, "what it has set");
    }
}

/// Files about the memory of a program, its own and that of one that ran
/// another since.
pub fn memory() -> impl FnMut() {
    const MEM: &str = "/proc/self/mem";
    const PAGE_MAP: &str = "/proc/self/pagemap";
    const AUXV: &str = "/proc/self/auxv";
    const ALL: u64 = (1 << 41) - 1;
    const SYS_ADMIN: u64 = 1 << 21;
    let pages = Region::anonymous(1, MAP_PRIVATE);
    pages.set(0, 1);
    let options = &mut File::options();
    let own = open(MEM, options.read(true).write(true));
    let read = &mut File::options();
    let read = read.read(true);
    let with_frames = open(PAGE_MAP, read);
    must(capset(ALL & !SYS_ADMIN, ALL, 0), "capset");
    let without_frames = open(PAGE_MAP, read);
    must(capset(ALL, ALL, 0), "capset");
    let summary = open("/proc/self/smaps_rollup", read);
    let environment = open("/proc/self/environ", read);
    let vector = open(AUXV, read);
    let wanted = must(fs::read(AUXV), AUXV);

    let pid = other();
    let mut of_other = |name: &str| open(&format!("/proc/{pid}/{name}"), read);
    let gone = of_other("mem");
    let old_vector = of_other("auxv");
    let mut old_table = of_other("maps");
    let path = format!("/proc/{pid}/maps");
    let mut table = must(fs::read(&path), &path);
    let mut look_at_table = move || {
        // Only the first line is there once the memory is gone, for a read
        // under each kernel and two before. A random place may put a mapping
        // without a name below the program, whose line has 48 bytes.
        let mut bytes = [0; 5];
        must(old_table.read_exact(&mut bytes), "a table");
        let rest = table.split_off(bytes.len());
        expect(bytes[..] == table[..], true, "a table that somebody reads");
        table = rest;
    };
    // The rest of what it has written by then stays when the memory goes.
    look_at_table();
    let mut old = vec![0; 1024];
    let len = must(old_vector.read_at(&mut old, 0), "auxv");
    old.truncate(len);
    must(call(Sys::kill, [pid as u64, SIGUSR1 as u64]), "kill");
    let name = format!("/proc/{pid}/cmdline");
    let has_begun = || must(fs::read(&name), &name).ends_with(b"\0wait\0");
    pty::expect_soon(has_begun, true, "another program");

    let mut number = 1;
    move || {
        let at = pages.page(0) as u64;
        let mut byte = [0];
        must(own.read_exact_at(&mut byte, at), MEM);
        expect(byte, [number], "a byte of its memory");
        number += 1;
        must(own.write_all_at(&[number], at), MEM);
        expect(pages.get(0), number, "what it wrote to its memory");

        let entry = |file: &File| {
            let mut entry = [0; 8];
            must(
                file.read_exact_at(&mut entry, at / PAGE as u64 * 8),
                PAGE_MAP,
            );
            u64::from_ne_bytes(entry)
        };
        const FRAME: u64 = (1 << 55) - 1;
        let new = open(PAGE_MAP, File::options().read(true));
        let wanted_entry = entry(&new);
        expect(wanted_entry & FRAME != 0, true, "a page is somewhere");
        expect(entry(&with_frames), wanted_entry, "where a page is");
        let hidden = wanted_entry & !FRAME;
        expect(
            entry(&without_frames),
            hidden,
            "where a page is, for others",
        );

        let start = |file: &File| {
            let mut text = vec![0; 1024];
            let len = must(file.read_at(&mut text, 0), "a file about memory");
            text.truncate(len);
            text
        };
        expect(start(&vector) == wanted, true, "the auxiliary vector");
        let rollup = start(&summary);
        let has_sum = String::from_utf8_lossy(&rollup).contains("[rollup]");
        expect(has_sum, true, "the sum of its mappings");
        let now = must(fs::read("/proc/self/environ"), "environ");
        expect(start(&environment) == now, true, "the environment");

        expect(start(&old_vector) == old, true, "an older program's vector");
        let nothing = gone.read_at(&mut byte, at).ok();
        expect(nothing, Some(0), "memory that is gone");
        look_at_table();
    }
}

/// Files and directories about a process that has ended, and a file of a control
/// group that is removed.
pub fn gone() -> impl FnMut() {
    const GROUP: &str = "/sys/fs/cgroup/gone";
    let read = |path: String| {
        let file = open(&path, File::options().read(true));
        (file, path)
    };
    let pid = other();
    let of_process = |name: &str| read(format!("/proc/{pid}/{name}"));
    let directories = [
        (read(format!("/proc/{pid}")), ESRCH),
        (of_process("fd"), ENOENT),
        (of_process(&format!("task/{pid}")), ENOENT),
    ];
    let names = ["status", "cmdline", "maps", "smaps_rollup"];
    let mut wrong = Vec::from(names.map(|name| (of_process(name), ESRCH)));
    let empty = ["environ", "mem"].map(of_process);
    let (vector, path) = of_process("auxv");
    let bytes = must(fs::read(&path), &path);
    must(fs::create_dir(GROUP), GROUP);
    wrong.push((read(format!("{GROUP}/cgroup.procs")), ENODEV));
    must(fs::remove_dir(GROUP), GROUP);
    must(call(Sys::kill, [pid as u64, 9]), "kill");
    sys::wait(pid);

    move || {
        let start = |file: &File| {
            let mut text = vec![0; 1024];
            let len = file.read_at(&mut text, 0);
            text.truncate(len.as_ref().copied().unwrap_or(0));
            len.map(|_| text).map_err(|why| why.raw_os_error())
        };
        for ((file, path), errno) in &wrong {
            expect(start(file), Err(Some(*errno)), path);
        }
        // What is in them may be of another process by then.
        for ((directory, path), errno) in &directories {
            let name = format!("/proc/self/fd/{}/status", directory.as_raw_fd());
            let found = fs::metadata(name).map(drop);
            let found = found.map_err(|why| why.raw_os_error());
            expect(found, Err(Some(*errno)), path);
        }
        for (file, path) in &empty {
            expect(start(file), Ok(Vec::new()), path);
        }
        expect(start(&vector) == Ok(bytes.clone()), true, "an old vector");
    }
}

/// Files that are about descriptors, one about its own and one about a
/// descriptor that is closed, and open now and then.
pub fn descriptors() -> impl FnMut() {
    let options = &mut File::options();
    let mut about = open("/proc/self/limits", options.read(true));
    let of = |file: &File, directory: &str| {
        let number = file.as_raw_fd();
        format!("/proc/self/{directory}/{number}")
    };
    let read = |path: &str| open(path, File::options().read(true));
    let info = read(&of(&about, "fdinfo"));
    let place = must(pty::open(&of(&about, "fd"), O_PATH | O_NOFOLLOW), "a link");
    let own = open("/dev/null", File::options().read(true));
    let on_itself = read(&of(&own, "fdinfo"));
    let [from, to] = [&on_itself, &own].map(|file| file.as_raw_fd() as u64);
    must(call(Sys::dup3, [from, to, 0]), "dup3");
    let closed = open("/dev/null", File::options().read(true));
    let of_closed = read(&of(&closed, "fdinfo"));
    let number_of_closed = closed.as_raw_fd() as u64;
    drop(closed);
    let start = |file: &File| {
        let mut text = vec![0; 1024];
        let len = file.read_at(&mut text, 0);
        let len = len.map_err(|why| why.raw_os_error().unwrap_or(0))?;
        Ok::<_, i32>(String::from_utf8_lossy(&text[..len]).into_owned())
    };
    let before = start(&of_closed);
    let mut number = 0;
    move || {
        number += 1;
        must(about.read_exact(&mut [0]), "a byte");
        let text_of_about = must(start(&info), "what a descriptor is");
        let text = &text_of_about;
        let position = text.lines().next().map(|line| line.replace('\t', " "));
        expect(position, Some(format!("pos: {number}")), "a position");
        let mut target = [0u8; 100];
        let (none, len) = (text_of(""), target.len() as u64);
        let args = [place as u64, at(&none), target.as_mut_ptr() as u64, len];
        let len = must(call(Sys::readlinkat, args), "readlinkat") as usize;
        let target = String::from_utf8_lossy(&target[..len]);
        expect(target.ends_with("/limits"), true, "where a link leads");
        let text = must(start(&own), "what is about itself");
        expect(text.starts_with("pos:\t0\n"), true, "its own position");
        expect(start(&of_closed), before.clone(), "a closed descriptor");
        let again = [about.as_raw_fd() as u64, number_of_closed, O_CLOEXEC as u64];
        must(call(Sys::dup3, again), "dup3");
        expect(
            start(&of_closed),
            Ok(text_of_about),
            "one that is open again",
        );
        must(call(Sys::close, [number_of_closed]), "close");
    }
}

/// A process that runs another program once it is told to.
fn other() -> Pid {
    sys::spawn(|| {
        const PR_SET_PDEATHSIG: u64 = 1;
        must(call(Sys::prctl, [PR_SET_PDEATHSIG, 9]), "PR_SET_PDEATHSIG");
        let asks = 1u64 << (SIGUSR1 - 1);
        let waits = [&raw const asks as u64, 0, 0, 8];
        must(call(Sys::rt_sigtimedwait, waits), "waiting");
        let failed = Command::new("/proc/self/exe").arg(WAIT).exec();
        cases::fail(format!("another program: {failed}"))
    })
}
