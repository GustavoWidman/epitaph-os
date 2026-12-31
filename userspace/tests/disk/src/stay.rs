//! Children of a first process that stay while one kernel after another starts,
//! each with something of its own. The first process asks them to look at that
//! whenever a kernel has started.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys};
use cases::sys::{self, Pid, SIGUSR1, SIGUSR2};

use crate::next::say;

/// Has a program do nothing but [`answer`].
pub const WAIT: &str = "wait";

pub const RDONLY: u64 = 1;
pub const NOSUID: u64 = 1 << 1;
pub const NODEV: u64 = 1 << 2;
pub const NOEXEC: u64 = 1 << 3;
pub const REMOUNT: u64 = 1 << 5;
pub const NOATIME: u64 = 1 << 10;
pub const BIND: u64 = 1 << 12;
pub const UNBINDABLE: u64 = 1 << 17;
pub const SLAVE: u64 = 1 << 19;
pub const SHARED: u64 = 1 << 20;
pub const DETACH: u64 = 2;

pub fn mount(source: &str, target: &str, kind: &str, flags: u64, options: &str) {
    let [from, to, kind, options] = [source, target, kind, options].map(text);
    let args = [at(&from), at(&to), at(&kind), flags, at(&options)];
    must(call(Sys::mount, args), &format!("mounting {target}"));
}

pub fn unmount(target: &str, flags: u64) -> Result<u64, i32> {
    call(Sys::umount2, [at(&text(target)), flags])
}

pub fn make(directory: &str) {
    must(fs::create_dir_all(directory), directory);
}

pub fn names(directory: &str) -> BTreeSet<OsString> {
    let entries = must(fs::read_dir(directory), directory);
    entries
        .map(|entry| must(entry, "an entry").file_name())
        .collect()
}

/// The path of the disk number `at` of those that the machine has beside its
/// root, which are known by their sizes. It may take a moment to come.
pub fn disk(at: usize) -> String {
    /// The size of each in sectors, a line each.
    const DISKS: &str = "/etc/kexec-disks";
    let sizes = must(fs::read_to_string(DISKS), DISKS);
    let wanted = sizes.lines().nth(at).expect("there are four disks");
    let start = Instant::now();
    loop {
        for name in names("/sys/block") {
            let size = Path::new("/sys/block").join(&name).join("size");
            let node = Path::new("/dev").join(&name);
            let size = fs::read_to_string(size).unwrap_or_default();
            if size.trim() == wanted && node.exists() {
                return node.display().to_string();
            }
        }
        if start.elapsed() > Duration::from_secs(30) {
            fail("a disk takes too long");
        }
        sleep(Duration::from_millis(20));
    }
}

/// The next names in the open `directory`, as many as `room` bytes take.
pub fn entries(directory: &File, room: usize) -> Vec<String> {
    let mut entries = vec![0u8; room];
    let args = [
        directory.as_raw_fd() as u64,
        entries.as_mut_ptr() as u64,
        room as u64,
    ];
    let len = must(call(Sys::getdents64, args), "getdents64") as usize;
    let mut left = &entries[..len];
    let mut names = Vec::new();
    while !left.is_empty() {
        let len = u16::from_ne_bytes([left[16], left[17]]) as usize;
        let mut name = left[19..len].split(|&byte| byte == 0);
        let name = name.next().unwrap_or_default();
        names.push(String::from_utf8_lossy(name).into_owned());
        left = &left[len..];
    }
    names
}

/// Has the caller ask others and answer. Its children do so from the start.
pub fn begin() {
    let set = 1u64 << (SIGUSR1 - 1) | 1 << (SIGUSR2 - 1);
    let block = [0, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, block), "the mask");
}

/// Calls `look` whenever the parent asks, and tells it that all is well.
pub fn answer(mut look: impl FnMut()) -> ! {
    let asks = 1u64 << (SIGUSR1 - 1);
    loop {
        match call(Sys::rt_sigtimedwait, [&raw const asks as u64, 0, 0, 8]) {
            Ok(_) => {}
            Err(sys::EINTR) => continue,
            other => fail(format!("waiting for a question: {other:?}")),
        }
        look();
        // SAFETY: the call takes nothing.
        let parent = unsafe { sys::getppid() };
        must(
            call(Sys::kill, [parent as u64, SIGUSR2 as u64]),
            "an answer",
        );
    }
}

pub struct Child {
    pub name: &'static str,
    pub pid: Pid,
}

impl Child {
    /// One that gets itself something in `begin`, and looks at it with what
    /// that returns: once here, and then whenever it is asked.
    pub fn new<L: FnMut()>(name: &'static str, begin: impl FnOnce() -> L) -> Self {
        let pid = sys::spawn(|| answer(begin()));
        Self { name, pid }.ready()
    }

    /// One that runs the program at `path` after `begin`, which gets [`WAIT`] as
    /// its argument.
    pub fn running(name: &'static str, path: &str, begin: impl FnOnce()) -> Self {
        let (program, wait) = (text(path), text(WAIT));
        let pid = sys::spawn(|| {
            begin();
            let (args, none) = ([at(&program), at(&wait), 0], [0u64]);
            let all = [at(&program), args.as_ptr() as u64, none.as_ptr() as u64];
            fail(format!("{path}: {:?}", call(Sys::execve, all)));
        });
        Self { name, pid }.ready()
    }

    /// Once it has seen what there is.
    pub fn ready(self) -> Self {
        self.look();
        self
    }

    /// Has it look at what it has.
    pub fn look(&self) {
        must(call(Sys::kill, [self.pid as u64, SIGUSR1 as u64]), "kill");
        let answers = 1u64 << (SIGUSR2 - 1);
        let mut info = [0u32; 32];
        let time = [60u64, 0];
        let args = [
            &raw const answers as u64,
            info.as_mut_ptr() as u64,
            time.as_ptr() as u64,
            8,
        ];
        match call(Sys::rt_sigtimedwait, args) {
            Ok(_) => expect(info[4], self.pid as u32, "who answers"),
            Err(why) => fail(format!("the one {} does not answer: {why}", self.name)),
        }
    }

    pub fn end(self) {
        must(call(Sys::kill, [self.pid as u64, 9]), "kill");
        expect(sys::term_signal(sys::wait(self.pid)), Some(9), self.name);
    }

    /// Ends it with the process group that it leads, and waits until all of that
    /// is gone. The caller is the first process, whose children the others are
    /// once this one has ended.
    pub fn end_with_group(self) {
        let group = -i64::from(self.pid) as u64;
        must(call(Sys::kill, [group, 9]), "kill");
        expect(sys::term_signal(sys::wait(self.pid)), Some(9), self.name);
        loop {
            match call(Sys::wait4, [group, 0, 0, 0]) {
                Ok(_) | Err(sys::EINTR) => {}
                Err(sys::ECHILD) => return,
                Err(why) => fail(format!("waiting for those {}: {why}", self.name)),
            }
        }
    }
}

/// Names all that differs before it fails, as each try takes long.
pub fn compare(before: &[(String, String)], after: &[(String, String)]) {
    let paths = |all: &[(String, String)]| -> Vec<String> {
        all.iter().map(|(path, _)| path.clone()).collect()
    };
    expect(paths(after), paths(before), "the files that there are");
    let mut is_same = true;
    for ((path, before), (_, after)) in before.iter().zip(after) {
        let lines = before.lines().count().max(after.lines().count());
        let line = |text: &str, at| text.lines().nth(at).map(str::to_string);
        for at in 0..lines {
            let (before, after) = (line(before, at), line(after, at));
            if before != after {
                say(&format!("{path} has {after:?} and not {before:?}"));
                is_same = false;
            }
        }
    }
    if !is_same {
        fail("the kernel says something else");
    }
}
