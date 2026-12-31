//! Has a kernel start while the server of a mount says nothing and programs wait
//! for it. The server is Linux on a machine beside, whose cable is as good as
//! cut for a while. Threads of the first process are in the middle of calls that
//! only read, and of a load from a mapped file, and the kernel has asked for
//! pages that nobody waits for. Each of them has to come to its end under the
//! next kernel as if there had been none, once the server is back. Under that
//! kernel a start is given up, after which they wait on, but for one of a mount
//! that waits for some seconds only: it hears that the server is away when it
//! would have without the start. Then one starts as before.
//!
//! No kernel starts while a program writes to a pipe from a page that has yet to
//! come from the server, or makes a directory there. Both get what they want
//! afterwards.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::mem;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::nfs_beside::{numbers, serve, serves, try_mount_of, Beside, AT, SERVER};
use cases::nfs_use::{drop_caches, look_at_survey, same, Mapped};
use cases::raw::{at, call, text, Sys, EBUSY, ECANCELED, EIO};
use cases::supervise::until;
use cases::sys;
use disk::next::{self, is_emulated, say, Next};
use disk::stay::{self, make, mount, NODEV, NOEXEC, NOSUID};

/// Where the same files are for a mount that does not wait for ever.
const SOFT: &str = "/tmp/soft";
/// How long that waits: as long again once it has asked a second time.
const LIMIT: Duration = Duration::from_secs(3);
/// Each file has so many lines, some 2.7 MB.
const LINES: usize = 400_000;
const PAGE: usize = 4096;
const NAMES: usize = 2000;
/// How much of a file is in memory before the server goes silent.
const KNOWN: usize = 1 << 16;
/// `SIGURG`, for which nothing here waits.
const SIGNAL: u64 = 23;

static SIGNALS: AtomicU32 = AtomicU32::new(0);

fn main() -> ! {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("proc", "/proc", "proc", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    if serves() {
        serve();
        fail("the server is over");
    }
    let next = Next::on_disk();
    stay::begin();
    sys::set_handler(SIGNAL as i32, count as extern "C" fn(i32) as usize, 0);
    let mut beside = Beside::find();
    for (path, options) in [
        (AT, "actimeo=0"),
        (SOFT, "actimeo=0,soft,timeo=15,retrans=1"),
    ] {
        make(path);
        let options = format!("vers=4.2,{options}");
        must(try_mount_of((SERVER, "/"), path, &options, 0), path);
    }
    for name in ["read", "sent", "mapped", "ahead", "piped"] {
        beside.order(&format!("numbers {LINES} {name}"));
    }
    beside.order(&format!(
        "mkdir many; cd many; i=0; \
         while [ $i -lt {NAMES} ]; do : > file_$i; i=$((i+1)); done"
    ));
    next.load_with(1, "epitaph.handover=refuses:1");
    starts(&mut beside);
    next.load(2);
    starts_once_refused(&mut beside);
    next.load(3);
    refuses(&mut beside);
    say("calls went on under 2 kernels while a server was silent");
    loop {
        thread::park();
    }
}

extern "C" fn count(_: i32) {
    SIGNALS.fetch_add(1, Ordering::Relaxed);
}

/// Has the server say nothing for so many `seconds` from now on, or some more
/// where a start takes longer. Returns when it does so again.
fn cut(beside: &mut Beside, seconds: u64) -> Instant {
    let seconds = seconds + if is_emulated() { 3 } else { 0 };
    beside.order(&format!("silent {seconds}"));
    // The cable goes 300 ms after the answer to that.
    thread::sleep(Duration::from_millis(600));
    Instant::now() + Duration::from_secs(seconds) - Duration::from_millis(300)
}

/// A thread that waits for the server.
struct Hang {
    name: &'static str,
    tid: u64,
    over: Receiver<Instant>,
}

impl Hang {
    /// Prepares something with the server, which `work` does without it later.
    fn new(name: &'static str, work: impl FnOnce() + Send + 'static) -> (Self, impl FnOnce()) {
        let (go, goes) = channel();
        let (tell, over) = channel();
        let (tells_tid, hears_tid) = channel();
        thread::spawn(move || {
            must(
                tells_tid.send(must(call(Sys::gettid, []), "gettid")),
                "a number",
            );
            must(goes.recv(), "a word");
            work();
            let _ = tell.send(Instant::now());
        });
        let tid = must(hears_tid.recv(), "the number of a thread");
        (Self { name, tid, over }, move || {
            must(go.send(()), "a word")
        })
    }

    fn waits(&self) {
        if self.over.try_recv().is_ok() {
            fail(format!("{} does not wait for the server", self.name));
        }
    }

    /// Waits for its end, and returns when that was.
    fn ends(self) -> Instant {
        let end = self.over.recv_timeout(Duration::from_secs(60));
        end.unwrap_or_else(|_| fail(format!("{} never ends", self.name)))
    }
}

/// Has the kernel ask for pages of an open file for which nobody waits.
struct Ahead(File);

impl Ahead {
    fn new() -> Self {
        let path = format!("{AT}/ahead");
        Self(must(File::open(&path), &path))
    }

    fn ask(&self) {
        const WILLNEED: u64 = 3;
        let args = [self.0.as_raw_fd() as u64, 0, 1 << 20, WILLNEED];
        must(call(Sys::fadvise64, args), "fadvise64");
    }

    fn has_all(&self) {
        same("what was read ahead", &all_of(&self.0), &numbers(LINES));
    }
}

fn all_of(mut file: &File) -> Vec<u8> {
    let mut all = Vec::new();
    must(file.seek(SeekFrom::Start(0)), "lseek");
    must(file.read_to_end(&mut all), "read");
    all
}

/// Has a thread begin what it was made for.
type Go = Box<dyn FnOnce()>;

/// Everything that only reads, with the server still there. Whoever has the
/// result has them wait.
fn hangs() -> (Vec<Hang>, Vec<Go>) {
    let (mut hangs, mut go) = (Vec::new(), Vec::<Go>::new());
    let mut add = |name, work: Box<dyn FnOnce() + Send>| {
        let (hang, goes) = Hang::new(name, work);
        hangs.push(hang);
        go.push(Box::new(goes));
    };
    let path = |name: &str| format!("{AT}/{name}");
    // The next kernel may have none of them in memory, and this one no more.
    drop_caches();

    let before = statfs();
    let works = move || expect(statfs(), before, "statfs");
    add("a statfs", Box::new(works));

    let (read, number) = (path("read"), inode(&path("read")));
    let works = move || expect(inode(&read), number, "the number of a file");
    add("a stat", Box::new(works));

    let directory = must(File::open(path("many")), "a directory");
    let mut names: BTreeSet<_> = stay::entries(&directory, 1024).into_iter().collect();
    let works = move || {
        loop {
            let more = stay::entries(&directory, 1024);
            if more.is_empty() {
                break;
            }
            for name in more {
                expect(names.insert(name.clone()), true, &name);
            }
        }
        expect(names.len(), NAMES + 2, "how many names there were");
    };
    add("a getdents64", Box::new(works));

    let mut file = must(File::open(path("read")), "a file");
    let mut first = vec![0; KNOWN];
    must(file.read_exact(&mut first), "read");
    must(file.rewind(), "lseek");
    let works = move || {
        let wanted = numbers(LINES);
        let mut is = vec![0; wanted.len() + PAGE];
        let count = must(file.read(&mut is), "read");
        same("what one read brought", &is[..count], &wanted);
        let place = must(file.stream_position(), "lseek");
        expect(place, wanted.len() as u64, "where the file is");
    };
    add("a read", Box::new(works));

    let file = must(File::open(path("sent")), "a file");
    let works = move || {
        let wanted = numbers(LINES);
        let path = "/tmp/copy";
        let copy = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path);
        let copy = must(copy, path);
        let args = [copy.as_raw_fd() as u64, file.as_raw_fd() as u64, 0, 1 << 30];
        let count = must(call(Sys::sendfile, args), "sendfile");
        expect(count, wanted.len() as u64, "how much was sent");
        same("what was sent", &all_of(&copy), &wanted);
        must(fs::remove_file(path), path);
    };
    add("a sendfile", Box::new(works));

    let mapped = map("mapped");
    let works = move || {
        let mut is = [0; 100];
        mapped.get(300 * PAGE, &mut is);
        same("a mapped file", &is, &numbers(LINES)[300 * PAGE..][..100]);
    };
    add("a load", Box::new(works));
    (hangs, go)
}

fn map(name: &str) -> SentMap {
    let path = format!("{AT}/{name}");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    SentMap(Mapped::new(&must(file, &path), 400 * PAGE))
}

/// A mapping that another thread uses, and nobody else.
struct SentMap(Mapped);

// SAFETY: the memory stays where it is, and one thread has it at a time.
unsafe impl Send for SentMap {}

impl SentMap {
    fn get(&self, at: usize, bytes: &mut [u8]) {
        self.0.get(at, bytes);
    }

    fn address(&self, at: usize) -> u64 {
        self.0.address(at)
    }
}

fn inode(path: &str) -> u64 {
    must(fs::metadata(path), path).ino()
}

/// The type, the size of a block and how many there are.
fn statfs() -> [u64; 3] {
    let mut is = [0u64; 32];
    must(
        call(Sys::statfs, [at(&text(AT)), is.as_mut_ptr() as u64]),
        "statfs",
    );
    [is[0], is[1], is[2]]
}

/// `reboot` by a thread that made no other call, as the kernel tells how much of
/// its stack that took at most.
fn reboot() -> Result<u64, i32> {
    let asked = thread::spawn(next::reboot).join();
    asked.unwrap_or_else(|_| fail("a thread"))
}

/// Starts the next kernel while the server is silent.
fn start(hangs: &[Hang], back: Instant) {
    look_at_survey(|lines| expect(lines, "", "what is in the way"));
    hangs.iter().for_each(Hang::waits);
    expect(reboot(), Ok(0), "starting the next kernel");
    say(&format!(
        "started {:?} before the server is back",
        back - Instant::now()
    ));
    hangs.iter().for_each(Hang::waits);
}

fn starts(beside: &mut Beside) {
    let (hangs, go) = hangs();
    let ahead = Ahead::new();
    let back = cut(beside, 4);
    ahead.ask();
    go.into_iter().for_each(|go| go());
    thread::sleep(Duration::from_millis(300));
    // The handler runs before the call is made again, and has no say in it.
    let of_stat = &hangs[1];
    let args = [u64::from(std::process::id()), of_stat.tid, SIGNAL];
    must(call(Sys::tgkill, args), "tgkill");
    start(&hangs, back);
    // The thread has yet to go on under the next kernel when this one does.
    let ran = || SIGNALS.load(Ordering::Relaxed);
    until("a handler that runs before the server is back", || {
        ran() != 0
    });
    hangs[1].waits();
    next::look_at_count(1);
    for hang in hangs {
        hang.ends();
    }
    expect(ran(), 1, "how often the handler ran");
    ahead.has_all();
}

/// The same after a start that is given up once all is at rest.
fn starts_once_refused(beside: &mut Beside) {
    let (hangs, go) = hangs();
    let (tell, hears) = channel();
    let (soft, soft_goes) = Hang::new("a statfs that gives up", move || {
        let mut is = [0u64; 32];
        let result = call(Sys::statfs, [at(&text(SOFT)), is.as_mut_ptr() as u64]);
        let _ = tell.send(result);
    });
    let back = cut(beside, 8);
    let begun = Instant::now();
    go.into_iter().for_each(|go| go());
    soft_goes();
    thread::sleep(LIMIT * 5 / 8);
    soft.waits();
    refused(ECANCELED);
    let refused_at = Instant::now();
    hangs.iter().for_each(Hang::waits);
    expect(
        must(hears.recv(), "a result"),
        Err(EIO),
        "a statfs that gives up",
    );
    let ended = soft.ends();
    say(&format!("it gave up after {:?}", ended - begun));
    if ended < begun + LIMIT || ended > refused_at + LIMIT * 7 / 8 {
        fail("the start changed how long a call waits");
    }
    start(&hangs, back);
    next::look_at_count(2);
    for hang in hangs {
        hang.ends();
    }
}

/// Has the kernel give a start up, for the reason that `why` stands for.
fn refused(why: i32) {
    let mut busy = 0;
    loop {
        match reboot() {
            Err(EBUSY) if why != EBUSY && busy < 20 => {
                busy += 1;
                thread::sleep(Duration::from_millis(20));
            }
            result => return expect(result, Err(why), "a start"),
        }
    }
}

fn refuses(beside: &mut Beside) {
    drop_caches();
    let mapped = map("piped");
    let (mut reads, writes) = must(std::io::pipe(), "a pipe");
    let (pipe, pipe_goes) = Hang::new("a write from a mapped page", move || {
        let args = [
            writes.as_raw_fd() as u64,
            mapped.address(300 * PAGE),
            PAGE as u64,
        ];
        expect(call(Sys::write, args), Ok(PAGE as u64), "a write");
        mem::drop(writes);
    });
    let path = format!("{AT}/made");
    let (make, make_goes) = Hang::new("a mkdir", move || {
        must(fs::create_dir(&path), &path);
    });
    cut(beside, 7);
    pipe_goes();
    thread::sleep(Duration::from_millis(100));
    refused(EIO);
    pipe.waits();
    make_goes();
    thread::sleep(Duration::from_millis(100));
    refused(EIO);
    make.waits();
    pipe.ends();
    make.ends();
    let mut is = Vec::new();
    must(reads.read_to_end(&mut is), "read");
    same(
        "what came by the pipe",
        &is,
        &numbers(LINES)[300 * PAGE..][..PAGE],
    );
}
