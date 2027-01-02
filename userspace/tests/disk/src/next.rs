//! What the programs share that go on under one kernel after another. The
//! machine's first kernel starts such a program from the disk. Most have a
//! second one start in the usual way, with themselves in the initramfs. From
//! there on each loads the next kernel to keep programs. The kernels are two builds in
//! turn, which differ in what they keep for themselves.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::identity::must;
use cases::kernel_log::KernelLog;
use cases::raw::{at, call, text, Sys};
use cases::{fail, sys};

use crate::kexec::{self, CMD_KEXEC, KEEP_PROGRAMS};

/// Where the root of the first kernel has the two builds.
const INSTALLED: [&str; 2] = ["/etc/kexec-kernel", "/etc/kexec-other-kernel"];
/// Where that root has the EFI programs with them.
const PROGRAMS: [&str; 2] = ["/etc/kexec-program", "/etc/kexec-other-program"];
/// Where the initramfs has the builds. The first is that of the even numbers.
const BUILDS: [&str; 2] = ["/kernel", "/other-kernel"];
/// Where this program is there.
pub const INIT: &str = "/init";
const INITRAMFS: &str = "/next";
/// Where the files of a boot loader are, for whoever starts its default entry.
const BOOT: &str = "/boot";

/// The program of such an entry, with the kernel in it.
pub const PROGRAM: &str = "/boot/EFI/epitaph/kernel.efi";

pub fn say(line: &str) {
    println!("kexec: {line}");
}

/// `SIGALRM`, which a timer sends whenever it is due.
const ALARM: u64 = 1 << 13;

/// Starts a kernel with both builds and this program in the initramfs, as
/// programs go on only where the root is one.
pub fn start_again() -> ! {
    let own = std::env::args().next().expect("a program has a name");
    let archive = archive(INSTALLED, &own);
    must(fs::write(INITRAMFS, archive), "writing an initramfs");
    // The next kernel starts the program of its initramfs.
    let line = line_without(&["root=", "init=", ANOTHERS]);
    load(INSTALLED[0], &line, 0);
    let failed = reboot();
    fail(format!("the second kernel does not start: {failed:?}"));
}

/// `reboot` into the kernel that is loaded.
pub fn reboot() -> Result<u64, i32> {
    ask(CMD_KEXEC)
}

/// `reboot` with the command `what`.
pub fn ask(what: u64) -> Result<u64, i32> {
    call(Sys::reboot, [0xfee1_dead, 672_274_793, what])
}

/// Has the kernels of another test leave no program.
const ANOTHERS: &str = "epitaph.handover=";

/// The command line but for the options that begin with one of `names`.
fn line_without(names: &[&str]) -> String {
    let line = command_line();
    let stays = |option: &&str| !names.iter().any(|name| option.starts_with(name));
    let options: Vec<&str> = line.split_whitespace().filter(stays).collect();
    options.join(" ")
}

pub fn command_line() -> String {
    let read = || fs::read_to_string("/proc/cmdline");
    // A service manager has mounted it.
    read().unwrap_or_else(|_| with_proc(|| must(read(), "the command line")))
}

/// Whether the CPUs are emulated, on which a change of the kernel takes some
/// four times as long.
pub fn is_emulated() -> bool {
    command_line().split_whitespace().any(|it| it == "emulated")
}

fn load(kernel: &str, line: &str, flags: u64) {
    let open = |path: &str| must(File::open(path), path);
    let loaded = kexec::load(&open(kernel), &open(INITRAMFS), line, flags);
    must(loaded, "loading a kernel");
}

/// What each kernel loads for the next one.
pub struct Next {
    builds: [&'static str; 2],
    archive: Vec<u8>,
    line: String,
}

impl Next {
    /// Under the first kernel that has the initramfs.
    pub fn found() -> Self {
        Self {
            builds: BUILDS,
            archive: archive(BUILDS, INIT),
            line: command_line(),
        }
    }

    /// Under the machine's first kernel, on its disk. The initramfs has no
    /// program: whoever unpacks it finds nothing to start.
    pub fn on_disk() -> Self {
        Self {
            builds: INSTALLED,
            archive: archive_of(&[]),
            line: line_without(&[ANOTHERS]),
        }
    }

    /// The same with a program there, for one whose root is not that disk. No
    /// kernel that goes on with programs starts it.
    pub fn on_disk_with(init: &[u8]) -> Self {
        Self {
            archive: archive_of(&[(INIT, init)]),
            ..Self::on_disk()
        }
    }

    /// Has the `number`th be what the boot loader would start.
    pub fn install(&self, number: u32) {
        self.install_with(number, "");
    }

    /// The same, with `options` for that kernel alone.
    pub fn install_with(&self, number: u32, options: &str) {
        for directory in ["EFI/epitaph", "loader/entries"] {
            let directory = format!("{BOOT}/{directory}");
            must(fs::create_dir_all(&directory), &directory);
        }
        let write = |path: &str, bytes: &[u8]| must(fs::write(path, bytes), path);
        let program = PROGRAMS[number as usize % 2];
        write(PROGRAM, &must(fs::read(program), program));
        let initramfs = format!("{BOOT}/EFI/epitaph/initramfs.cpio");
        write(&initramfs, &self.archive);
        let config = format!("{BOOT}/loader/loader.conf");
        write(&config, b"default next.conf\n");
        let line = self.line.trim();
        let entry = format!(
            "linux /EFI/epitaph/kernel.efi\ninitrd /EFI/epitaph/initramfs.cpio\n\
             options {line} {options}\n"
        );
        let file = format!("{BOOT}/loader/entries/next.conf");
        write(&file, entry.as_bytes());
    }

    /// Loads the `number`th, which programs go on under.
    pub fn load(&self, number: u32) {
        self.load_with(number, "");
    }

    /// The same, with `options` for that kernel alone.
    pub fn load_with(&self, number: u32, options: &str) {
        // The root is another kernel's, and has what that one was loaded with.
        must(fs::write(INITRAMFS, &self.archive), "writing an initramfs");
        let line = format!("{} {options}", self.line.trim());
        load(self.builds[number as usize % 2], line.trim(), KEEP_PROGRAMS);
    }
}

/// An archive of the `builds`, of `init` and of the directories to mount on.
fn archive(builds: [&str; 2], init: &str) -> Vec<u8> {
    let read = |path: &str| must(fs::read(path), path);
    let [first, second] = builds.map(read);
    let init = read(init);
    archive_of(&[(BUILDS[0], &first), (BUILDS[1], &second), (INIT, &init)])
}

/// An archive of the directories to mount on and of `files`, which have paths
/// from the root and may run.
pub fn archive_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    const DIRECTORY: u32 = 0o040755;
    const PROGRAM: u32 = 0o100755;
    let mut archive = Vec::new();
    let directories = ["dev", "proc"].map(|name| (name, DIRECTORY, &[][..]));
    let files = files
        .iter()
        .map(|(path, data)| (&path[1..], PROGRAM, *data));
    let end = [("TRAILER!!!", 0, &[][..])];
    let entries = directories.into_iter().chain(files).chain(end);
    for (number, (name, mode, data)) in entries.enumerate() {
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

/// Runs `look` while `/proc` is mounted.
pub fn with_proc<T>(look: impl FnOnce() -> T) -> T {
    with_mounted("proc", look)
}

/// Runs `look` while a filesystem of `kind` is mounted on `/proc`.
pub fn with_mounted<T>(kind: &str, look: impl FnOnce() -> T) -> T {
    let (kind, place) = (text(kind), text("/proc"));
    let args = [at(&kind), at(&place), at(&kind), 0, 0];
    must(call(Sys::mount, args), "mounting on /proc");
    let seen = look();
    must(call(Sys::umount2, [at(&place), 0]), "unmounting /proc");
    seen
}

/// Fails if the `number`th kernel took more memory to make its programs than the
/// last one counted. Its log says that if it is the build with the feature
/// `handover`, which the odd numbers are.
pub fn look_at_count(number: u32) {
    if number.is_multiple_of(2) {
        return;
    }
    let mut found = None;
    for line in KernelLog::whole() {
        // What came before is of an earlier kernel.
        if line.starts_with("Epitaph kernel entered ") {
            found = None;
        }
        let Some(memory) = line.strip_prefix("Epitaph took ") else {
            continue;
        };
        let words: Vec<&str> = memory.split(' ').collect();
        let [took, "of", counted, ..] = words[..] else {
            continue;
        };
        found = Some([took, counted].map(|kib| must(kib.parse::<u64>(), "a number")));
    }
    let Some([took, counted]) = found else {
        fail("the kernel does not say what it took");
    };
    say(&format!("the programs took {took} KiB of {counted}"));
    if took > counted {
        fail("the last kernel counted too little");
    }
}

/// What the kernel says of a program and the machine. It takes no memory to
/// read, so that the program's own does not change meanwhile.
pub struct Look {
    files: Vec<(String, Vec<u8>)>,
}

impl Look {
    /// At the program `pid`, once somebody has it look.
    pub fn at(pid: sys::Pid) -> Look {
        let own = ["maps", "smaps", "status", "stat", "limits"];
        let own = own.map(|name| format!("/proc/{pid}/{name}"));
        let files = own.into_iter().chain([
            "/proc/meminfo".to_string(),
            "/proc/sys/kernel/random/boot_id".to_string(),
            "/proc/sys/kernel/hostname".to_string(),
        ]);
        Look {
            files: files
                .map(|path| (path, Vec::with_capacity(64 << 10)))
                .collect(),
        }
    }

    pub fn take(&mut self) {
        for (path, text) in &mut self.files {
            text.clear();
            let mut file = must(OpenOptions::new().read(true).open(&*path), path);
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

    /// The same once the program waits. After a start it runs for a moment,
    /// in which its call is made again.
    pub fn take_asleep(&mut self) {
        let is_running = |(path, text): &(String, Vec<u8>)| {
            path.ends_with("/status") && String::from_utf8_lossy(text).contains("R (running)")
        };
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            self.take();
            if !self.files.iter().any(is_running) {
                return;
            }
            if Instant::now() > until {
                fail(format!("{} runs for long", self.files[0].0));
            }
            sleep(Duration::from_millis(1));
        }
    }

    /// What `/proc/meminfo` says of `MemTotal`.
    pub fn memory(&self) -> String {
        let of = |(path, _): &&(String, Vec<u8>)| path == "/proc/meminfo";
        let (_, text) = self.files.iter().find(of).expect("it is there");
        let text = String::from_utf8_lossy(text);
        text.lines().next().unwrap_or_default().to_string()
    }

    /// Names all that differs before it fails, as each try takes long.
    pub fn compare(&self, next: &Look) {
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
    match path.rsplit('/').next().unwrap_or_default() {
        "smaps" => lines.filter(|line| line.starts_with("VmFlags:")).collect(),
        "status" => {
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
                        format!("ShdPnd: {:x}", set & !ALARM)
                    }
                    None => line,
                })
                .collect()
        }
        // The family, the terminal, the priorities, when it started and the
        // size of its memory.
        "stat" => {
            let fields: Vec<&str> = text.rsplit(')').next().unwrap().split(' ').collect();
            // The first of them is the third, after an empty one.
            [4, 5, 6, 7, 8, 18, 19, 20, 22, 23]
                .map(|field| format!("{field}: {}", fields[field - 2]))
                .to_vec()
        }
        // `Look::memory` looks at that.
        "meminfo" => Vec::new(),
        _ => lines.collect(),
    }
}
