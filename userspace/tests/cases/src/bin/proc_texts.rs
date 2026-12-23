// standalone: Executes a copy of itself.
//! Openings of files in `/proc` that were read in part: the kernel does not
//! keep all that such files say for each, and who reads one in pieces still
//! gets whole lines.

use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

use cases::ev::epoll_add;
use cases::identity::{
    all_caps, become_user, cap, capset, expect, isolated, must, CAP_SYS_RESOURCE,
};
use cases::memory::{Region, MAP_ANONYMOUS, MAP_PRIVATE, PAGE, PROT_READ, PROT_RW};
use cases::namespaces::{inside, mount, umount, MS_BIND, MS_RDONLY};
use cases::overlays;
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use cases::{fail, sys};

const RLIMIT_NOFILE: u64 = 7;
const PR_SET_MM: u64 = 35;
const PR_SET_MM_ARG_START: u64 = 8;
const PR_SET_MM_ARG_END: u64 = 9;
const PR_SET_MM_ENV_START: u64 = 10;
const PR_SET_MM_ENV_END: u64 = 11;

/// The argument of a copy that only waits until it is let go.
const WAIT: &str = "wait";
const USER: u32 = 4321;
const OTHER: u32 = 4322;

fn open(path: &str) -> File {
    must(File::open(path), path)
}

/// `count` openings of `path`, each of which had one byte read.
fn started(path: &str, count: usize) -> Vec<File> {
    let open = |_| {
        let mut file = open(path);
        must(file.read_exact(&mut [0]), path);
        file
    };
    (0..count).map(open).collect()
}

/// What openings may take in kB: more than the 64 MB that Epitaph keeps for a
/// user, and less than all that the tests open would say.
const LITTLE: u64 = 80 << 10;

/// Fails if `body` leaves the system with much less memory.
fn takes_little_memory<T>(what: &str, body: impl FnOnce() -> T) -> T {
    let free = || {
        let text = must(fs::read_to_string("/proc/meminfo"), "meminfo");
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix("MemAvailable:"));
        let number = line.and_then(|line| line.trim().strip_suffix(" kB")?.parse::<u64>().ok());
        number.unwrap_or_else(|| fail("no MemAvailable"))
    };
    let before = free();
    let kept = body();
    let taken = before.saturating_sub(free());
    if taken > LITTLE {
        fail(format!("{what} take {taken} kB"));
    }
    kept
}

/// Arguments and an environment of two megabytes are read from the program's
/// own memory, wherever a read starts.
fn arguments() {
    const PAGES: usize = 512;
    let region = Region::anonymous(PAGES, MAP_PRIVATE);
    let len = PAGES * PAGE;
    // SAFETY: nothing else has the region's memory yet.
    let bytes = unsafe { std::slice::from_raw_parts_mut(region.at, len) };
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = b'a' + (at / 1000 % 26) as u8;
    }
    bytes[len - 1] = 0;
    let (start, end) = (region.at as u64, region.at as u64 + len as u64);
    for (which, address) in [
        (PR_SET_MM_ARG_START, start),
        (PR_SET_MM_ARG_END, end),
        (PR_SET_MM_ENV_START, start),
        (PR_SET_MM_ENV_END, end),
    ] {
        must(
            call(Sys::prctl, [PR_SET_MM, which, address, 0, 0]),
            "PR_SET_MM",
        );
    }
    for path in ["/proc/self/cmdline", "/proc/self/environ"] {
        let whole = must(fs::read(path), path);
        expect(whole.len(), len, &format!("the size of {path}"));
        expect(whole == bytes, true, &format!("what {path} says"));
        let file = open(path);
        let mut piece = vec![0; 5000];
        for offset in [
            0,
            1,
            PAGE - 1,
            3 * PAGE + 7,
            len - 5000,
            len - 100,
            len,
            2 * len,
        ] {
            let got = must(file.read_at(&mut piece, offset as u64), path);
            let wanted = &bytes[offset.min(len)..(offset + 5000).min(len)];
            let what = format!("{path} at {offset}");
            // A kernel may give a part of what was asked for.
            expect(got == 0, wanted.is_empty(), &what);
            expect(piece[..got] == wanted[..got], true, &what);
        }
        let files = takes_little_memory(path, || started(path, 75));
        for file in files.iter().step_by(25) {
            let mut rest = Vec::new();
            must((&mut &*file).read_to_end(&mut rest), path);
            expect(rest == bytes[1..], true, &format!("the rest of {path}"));
        }
    }
}

const MAPPINGS: usize = 3000;

/// Memory that takes [`MAPPINGS`] of them.
fn many_mappings() -> Region {
    let region = must(
        Region::map(MAPPINGS, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, -1),
        "memory",
    );
    for page in (0..MAPPINGS).step_by(2) {
        region.protect(page..page + 1, PROT_READ);
    }
    region
}

/// The table of many mappings, of which one byte was read, goes on after it.
fn mappings() {
    let _region = many_mappings();
    let path = "/proc/self/smaps";
    let mut text = String::new();
    must(started(path, 1)[0].read_to_string(&mut text), path);
    let sizes = text.lines().filter(|line| line.starts_with("Size:"));
    let sizes = sizes.count();
    if sizes < MAPPINGS || !text.lines().last().unwrap_or("").starts_with("VmFlags:") {
        fail(format!("{path} has the sizes of {sizes} mappings"));
    }
}

const PLACE: &str = "/tmp/proc_texts";

fn place(at: usize) -> String {
    format!("{PLACE}/{at}")
}

/// Who reads the table of mounts in pieces while it changes gets whole lines.
fn pieces() {
    const MOUNTS: usize = 60;
    const CHANGES: usize = 30;
    must(fs::create_dir_all(PLACE), PLACE);
    must(mount("tmpfs", PLACE, "tmpfs", 0), "a mount");
    for at in 0..MOUNTS {
        must(fs::create_dir(place(at)), "a directory");
    }
    for at in 0..MOUNTS {
        must(mount("tmpfs", &place(at), "tmpfs", MS_RDONLY), "a mount");
    }
    let mut file = open("/proc/self/mountinfo");
    let (mut text, mut piece) = (Vec::new(), [0; 100]);
    for round in 0.. {
        let got = must(file.read(&mut piece), "mountinfo");
        if got == 0 {
            break;
        }
        text.extend_from_slice(&piece[..got]);
        // Something before what was read goes, and comes back at the end. If
        // that went on, a kernel that keeps no text would never get there.
        if round < CHANGES {
            let which = place(round % 5);
            must(umount(&which, 0), "umount");
            must(mount("tmpfs", &which, "tmpfs", MS_RDONLY), "a mount");
        }
    }
    let text = String::from_utf8_lossy(&text);
    for line in text.lines() {
        let fields = line.split(' ').count();
        let numbers = line.split(' ').take(2).all(|id| id.parse::<u32>().is_ok());
        if !numbers || !line.contains(" - ") || fields < 9 {
            fail(format!("mountinfo has the line {line:?}"));
        }
    }
    for at in 5..MOUNTS {
        let name = format!(" {} ", place(at));
        expect(text.contains(&name), true, "a mount that stayed");
    }
}

/// A file that Epitaph writes whole: what there is to say of an epoll
/// instance, a line for each file that it watches.
struct Watches {
    epoll: OwnedFd,
    path: String,
    _files: Vec<OwnedFd>,
}

impl Watches {
    fn new() -> Watches {
        const FILES: u64 = 16000;
        let limit = [2 * FILES; 2];
        let limits = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, limits), "RLIMIT_NOFILE");
        let epoll = must(epoll_create(), "epoll_create1");
        let file = OwnedFd::from(must(io::pipe(), "pipe").0);
        let files: Vec<OwnedFd> = (0..FILES)
            .map(|_| must(file.try_clone(), "a copy"))
            .collect();
        for file in &files {
            epoll_add(epoll.as_raw_fd(), file.as_raw_fd(), 0, 0);
        }
        let path = format!("/proc/self/fdinfo/{}", epoll.as_raw_fd());
        let len = must(fs::read(&path), &path).len();
        if len * OPENINGS < (LITTLE as usize) << 10 {
            fail(format!("{path} has only {len} bytes"));
        }
        Watches {
            epoll,
            path,
            _files: files,
        }
    }

    /// Whether the rest of the file, once it was read in part, is from when
    /// it was: its second line has the flags of the epoll instance.
    fn is_kept(&self) -> bool {
        const F_SETFL: u64 = 4;
        const O_NONBLOCK: u64 = 0o4000;
        let set = |flags| {
            let epoll = self.epoll.as_raw_fd() as u64;
            must(call(Sys::fcntl, [epoll, F_SETFL, flags]), "F_SETFL");
        };
        let file = started(&self.path, 1).remove(0);
        set(O_NONBLOCK);
        let mut rest = [0; 200];
        let len = must((&file).read(&mut rest), &self.path);
        set(0);
        let rest = String::from_utf8_lossy(&rest[..len]);
        let flags = rest.lines().nth(1);
        let flags = flags.and_then(|line| line.strip_prefix("flags:"));
        let flags = flags.and_then(|flags| u64::from_str_radix(flags.trim(), 8).ok());
        let flags = flags.unwrap_or_else(|| fail(format!("no flags in {rest:?}")));
        flags & O_NONBLOCK == 0
    }
}

fn epoll_create() -> Result<OwnedFd, i32> {
    // SAFETY: a new descriptor, which nothing else has.
    call(Sys::epoll_create1, []).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

const MOUNTINFO: &str = "/proc/self/mountinfo";
/// How many openings of [`MOUNTINFO`] go past [`LITTLE`].
const MANY: usize = 30;

/// Makes [`MOUNTINFO`] long, mostly by the options of an overlay, which take
/// a kernel little time to write.
fn long_table() {
    const MOUNTS: usize = 800;
    must(mount("tmpfs", PLACE, "tmpfs", 0), "a mount");
    for at in 0..MOUNTS {
        must(fs::create_dir(place(at)), "a directory");
    }
    let long = format!("{}{}", place(1), "/.".repeat(1900));
    let options = format!("lowerdir={long}:{}", place(2));
    must(overlays::mount(&place(0), &options), "an overlay");
    for at in 1..MOUNTS {
        must(mount(&place(0), &place(at), "", MS_BIND), "a bind mount");
    }
    let len = must(fs::read(MOUNTINFO), MOUNTINFO).len();
    if len * MANY < (LITTLE as usize) << 10 {
        fail(format!("{MOUNTINFO} has only {len} bytes"));
    }
}

/// The answer to [`Watches::is_kept`] of a process with real user `uid`,
/// which has every capability but, unless it is `exempt`, that to go past
/// limits.
fn kept_by(watches: &Watches, uid: u32, exempt: bool) -> bool {
    let (mut read, write) = must(io::pipe(), "pipe");
    let child = sys::spawn(|| {
        must(call(Sys::setresuid, [uid.into(), 0, 0]), "setresuid");
        if !exempt {
            let kept = all_caps() & !cap(CAP_SYS_RESOURCE);
            must(capset(kept, kept, 0), "capset");
        }
        must(
            (&write).write_all(&[u8::from(watches.is_kept())]),
            "an answer",
        );
        0
    });
    expect(sys::wait(child), 0, "how a reader ended");
    let mut answer = [0];
    must(read.read_exact(&mut answer), "an answer");
    answer == [1]
}

/// How a process gets rid of the files it opened.
#[derive(Clone, Copy, Debug)]
enum Way {
    Close,
    Exec,
    Exit,
}

/// A process of [`USER`] with files that were read in part.
struct Holder {
    child: sys::Pid,
    heard: PipeReader,
    let_go: PipeWriter,
}

impl Holder {
    /// Runs `body` with where it waits to be let go and where it tells that
    /// it got somewhere, and waits until it first does.
    fn start(body: impl FnOnce(&PipeReader, &PipeWriter)) -> Holder {
        let (heard, tell) = must(io::pipe(), "pipe");
        let (go, let_go) = must(io::pipe(), "pipe");
        let child = sys::spawn(|| {
            become_user(USER, USER, &[]);
            body(&go, &tell);
            0
        });
        // If the child ends early, what it tells ends too.
        drop((go, tell));
        let mut holder = Holder {
            child,
            heard,
            let_go,
        };
        holder.hear();
        holder
    }

    fn hear(&mut self) {
        must(self.heard.read_exact(&mut [0]), "what a holder tells");
    }

    fn go(&mut self) {
        must(self.let_go.write_all(b"."), "go");
    }

    fn end(self) {
        expect(sys::wait(self.child), 0, "how a holder ended");
    }
}

fn tell(mut to: &PipeWriter) {
    must(to.write_all(b"."), "tell");
}

fn wait(mut go: &PipeReader) {
    must(go.read_exact(&mut [0]), "go");
}

/// Many openings of a long table by one user take little memory.
fn openings() {
    let holder = Holder::start(|_, to| {
        takes_little_memory(MOUNTINFO, || started(MOUNTINFO, MANY));
        tell(to);
    });
    holder.end();
}

/// How many openings of [`Watches`] go past [`LITTLE`].
const OPENINGS: usize = 75;

/// What Epitaph keeps for a user of files that it writes whole has a bound,
/// which only that user meets, and only while they have the files.
fn bound() {
    // How many the first holder closes, and more than there is room for then.
    const ROOM: usize = 3;
    const MORE: usize = 6;
    let watches = &Watches::new();
    let path = &watches.path;
    let kept_by = |uid, exempt| kept_by(watches, uid, exempt);
    expect(kept_by(USER, false), true, "a text of a user with few");
    let mut first = Holder::start(|go, to| {
        let mut files = takes_little_memory(path, || started(path, OPENINGS));
        tell(to);
        wait(go);
        files.drain(..ROOM);
        tell(to);
        wait(go);
    });
    expect(kept_by(USER, false), false, "a text past the bound");
    expect(kept_by(USER, true), true, "one with every capability");
    expect(kept_by(OTHER, false), true, "a text of another user");
    first.go();
    first.hear();
    let ways = [Way::Close, Way::Exec, Way::Exit];
    for way in ways {
        let mut second = Holder::start(|go, to| {
            let files = started(path, MORE);
            tell(to);
            wait(go);
            match way {
                Way::Close => drop(files),
                Way::Exec => {
                    let mut program = Command::new("/proc/self/exe");
                    program.arg(WAIT);
                    program.stdin(must(go.try_clone(), "a copy"));
                    program.stdout(must(to.try_clone(), "a copy"));
                    fail(program.exec());
                }
                Way::Exit => return,
            }
            tell(to);
            wait(go);
        });
        expect(kept_by(USER, false), false, "a text past the bound again");
        second.go();
        let left = match way {
            Way::Exit => {
                second.end();
                None
            }
            _ => {
                second.hear();
                Some(second)
            }
        };
        expect(kept_by(USER, false), true, &format!("one after {way:?}"));
        if let Some(mut second) = left {
            second.go();
            second.end();
        }
    }
    first.go();
    first.end();
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(WAIT) {
        must((&io::stdout()).write_all(b"."), "tell");
        must(io::stdout().flush(), "tell");
        must(io::stdin().read_exact(&mut [0]), "go");
        return;
    }
    isolated(arguments);
    isolated(mappings);
    inside(0, || {
        pieces();
        long_table();
        openings();
        if is_epitaph() {
            bound();
        }
    });
}
