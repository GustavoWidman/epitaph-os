//! Has a user logged in on a virtual console go on under one kernel after
//! another, next to a getty on the second one where only the first letters of a
//! name are typed. The program on the third says when that leaves the front,
//! and the fourth shows what the kernel says. What stands on the screens is as
//! it was, and the kernels in between show nothing there.

use std::ffi::c_int;
use std::fs::{self, File, Permissions};
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::pty::{self, control, expect_soon, Termios, O_NOCTTY, O_RDWR, POLLPRI};
use cases::raw::{call, Sys, EBUSY};
use cases::signals;
use cases::sys::{self, Pid, SIGKILL};
use cases::trace;
use disk::next::{self, say, Next};
use disk::stay::{make, mount, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The one that has no more memory to begin with than the last one counted.
const TIGHT: u32 = 4;

/// The consoles of the user, of the getty, of the program that has a say in
/// what is in front, of the kernel, and of a program that draws.
const USER: u32 = 1;
const GETTY: u32 = 2;
const PROGRAM: u32 = 3;
const MESSAGES: u32 = 4;
const DRAWN: u32 = 5;

const TIOCSTI: u64 = 0x5412;
const TIOCLINUX: u64 = 0x541c;
const KDSETMODE: u64 = 0x4b3a;
const KD_GRAPHICS: u64 = 1;
const VT_GETMODE: u64 = 0x5601;
const VT_SETMODE: u64 = 0x5602;
const VT_RELDISP: u64 = 0x5605;
const VT_ACTIVATE: u64 = 0x5606;
/// `TIOCL_UNBLANKSCREEN`, `TIOCL_SETKMSGREDIRECT`, `TIOCL_BLANKSCREEN` and
/// `TIOCL_BLANKEDSCREEN`.
const UNBLANK: u8 = 4;
const REDIRECT: u8 = 11;
const BLANK: u8 = 14;
const IS_BLANK: u8 = 15;

/// What the program hears when its console is to leave the front, and when it
/// is there.
const RELEASE: i32 = 40;
const ACQUIRE: i32 = 41;
/// `struct vt_mode` with `VT_PROCESS`.
const MODE: [u16; 4] = [1, RELEASE as u16, ACQUIRE as u16, 0];

const INTERRUPT: &[u8] = b"\x03";
const FRONT: &str = "/sys/class/tty/tty0/active";
/// Has a line for all that is in the way.
const SURVEY: &str = "/sys/kernel/epitaph_handover";
const AGETTY: &str = "/nix/profile/disk/agetty";
/// What a getty starts: a shell, or a greeting for whoever gave a name.
const LOGIN: &str = "/run/login";
const SCRIPT: &str = "#!/bin/sh
if [ $# != 0 ]; then
    echo \"hello $*\"
    exec sleep 1000
fi
export PS1='ready> '
exec sh -i
";

fn main() -> ! {
    let next = Next::on_disk();
    mount_all();
    must(fs::write(LOGIN, SCRIPT), LOGIN);
    must(
        fs::set_permissions(LOGIN, Permissions::from_mode(0o755)),
        LOGIN,
    );
    let messages = console(MESSAGES);
    ask(messages, [REDIRECT, MESSAGES as u8]);
    let logins = [
        getty(USER, &["--skip-login"], "ready> "),
        getty(GETTY, &[], "login: "),
    ];
    let [shell, getty] = logins.each_ref().map(|child| child.id() as Pid);
    enter(GETTY, b"vis");
    shows(GETTY, "login: vis");
    let program = Program::new();
    let mut reader = must(File::open(FRONT), FRONT);
    is_refused_with_graphics(&next, program.console);
    for number in 1..=KERNELS {
        let options = match number {
            TIGHT => "epitaph.handover=tight",
            _ => "",
        };
        // A job in the foreground.
        enter(USER, b"sleep 1000\n");
        expect_soon(
            || foreground(shell) != shell,
            true,
            "a job in the foreground",
        );
        program.is_asked_to_leave();
        expect(read_front(&mut reader), front_of(PROGRAM), "in front");
        // Whoever has not read what is in front since the last switch hears of
        // it once more.
        let late = must(File::open(FRONT), FRONT);
        if number.is_multiple_of(2) {
            ask(messages, [BLANK, 0]);
        }
        next.load_with(number, options);
        let before = look([shell, getty]);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        expect(&look([shell, getty]), &before, "the consoles");
        let blank = [PROGRAM, 0][number as usize % 2];
        let is_blank = ask(messages, [IS_BLANK, 0]);
        expect(is_blank, blank.into(), "the console whose screen is dark");
        ask(messages, [UNBLANK, 0]);
        expect(has_news(&reader), false, "news without a switch");
        program.leaves();
        expect_soon(front, front_of(USER), "the console in front");
        expect(has_news(&reader), true, "news of a switch");
        expect(has_news(&late), true, "news for another one");
        // The job has the terminal, and gives it back.
        enter(USER, INTERRUPT);
        expect_soon(|| foreground(shell), shell, "who has the terminal");
        let line = format!("echo under $((100 + {number})) $$ $(tty)\n");
        enter(USER, line.as_bytes());
        let answer = format!("under {} {shell} /dev/tty{USER}", 100 + number);
        shows(USER, &answer);
        is_quiet(number);
        say(&format!("somebody is logged in under kernel {number}"));
    }
    enter(GETTY, b"itor\n");
    shows(GETTY, "hello -- visitor");
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("somebody was logged in under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    make("/sys");
    make("/run");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    mount("tmpfs", "/run", "tmpfs", NOSUID | NODEV, "");
}

fn console(number: u32) -> c_int {
    let path = format!("/dev/tty{number}");
    must(pty::open(&path, O_RDWR | O_NOCTTY), &path)
}

/// Runs `look` with console `number`, which nobody has open for long.
fn with_console<T>(number: u32, look: impl FnOnce(c_int) -> T) -> T {
    let fd = console(number);
    let seen = look(fd);
    pty::close(fd);
    seen
}

fn ask(console: c_int, request: [u8; 2]) -> u64 {
    let answer = control(console, TIOCLINUX, request.as_ptr() as u64);
    must(answer, &format!("TIOCLINUX {}", request[0]))
}

/// A getty on console `number`, once its screen shows `ready`.
fn getty(number: u32, options: &[&str], ready: &str) -> Child {
    let mut command = Command::new(AGETTY);
    command.args(["--noclear", "--login-program", LOGIN]);
    command.args(options);
    command.args([&format!("tty{number}"), "linux"]);
    // It takes a terminal only as the leader of a session.
    let lead = || {
        must(call(Sys::setsid, []), "setsid");
        Ok(())
    };
    // SAFETY: the closure only makes a call.
    unsafe { command.pre_exec(lead) };
    let child = must(command.spawn(), AGETTY);
    shows(number, ready);
    child
}

/// Types `keys` on console `number`.
fn enter(number: u32, keys: &[u8]) {
    with_console(number, |fd| {
        for key in keys {
            must(control(fd, TIOCSTI, &raw const *key as u64), "TIOCSTI");
        }
    });
}

/// What `/dev/vcsa` has of console `number`: its size, where the cursor is, and
/// each character with its colors. Nothing before somebody has opened it.
fn screen(number: u32) -> Vec<u8> {
    fs::read(format!("/dev/vcsa{number}")).unwrap_or_default()
}

/// Its text without the ends of the lines, as a word may go on in the next.
fn letters(number: u32) -> String {
    let screen = screen(number);
    let cells = screen.iter().skip(4).step_by(2);
    cells.map(|&letter| char::from(letter)).collect()
}

fn shows(number: u32, text: &str) {
    let has_text = || letters(number).contains(text);
    expect_soon(has_text, true, &format!("tty{number} shows {text:?}"));
}

/// The parent, the group, the session, the terminal and the group in its
/// foreground.
fn family(pid: Pid) -> Vec<i32> {
    let path = format!("/proc/{pid}/stat");
    let stat = must(fs::read_to_string(&path), &path);
    let fields = stat.rsplit(") ").next().unwrap_or_default();
    let fields = fields.split(' ').skip(1).take(5);
    fields.map(|field| must(field.parse(), &path)).collect()
}

/// The process group in the foreground of the terminal of `pid`.
fn foreground(pid: Pid) -> Pid {
    family(pid)[4]
}

fn front_of(number: u32) -> String {
    format!("tty{number}\n")
}

fn front() -> String {
    must(fs::read_to_string(FRONT), FRONT)
}

fn read_front(file: &mut File) -> String {
    let mut name = String::new();
    must(file.rewind(), FRONT);
    must(file.read_to_string(&mut name), FRONT);
    name
}

/// Whether the console in front is another than the one last read from `file`.
fn has_news(file: &File) -> bool {
    pty::poll(file.as_raw_fd(), 0) & POLLPRI != 0
}

/// What a console has that a user can see.
#[derive(Debug, PartialEq)]
struct Look {
    screen: Vec<u8>,
    settings: Termios,
    size: (u16, u16),
    family: Vec<i32>,
}

fn look(on_it: [Pid; 2]) -> ([Look; 2], String, [u16; 4]) {
    let looks = [(USER, on_it[0]), (GETTY, on_it[1])].map(|(number, pid)| {
        let (settings, size) = with_console(number, |fd| (pty::termios(fd), pty::size(fd)));
        Look {
            screen: screen(number),
            settings,
            size,
            family: family(pid),
        }
    });
    let mut mode = [0u16; 4];
    with_console(PROGRAM, |fd| {
        must(
            control(fd, VT_GETMODE, mode.as_mut_ptr() as u64),
            "VT_GETMODE",
        )
    });
    (looks, front(), mode)
}

/// A program that has its console leave the front once it is told to.
struct Program {
    console: c_int,
    tell: c_int,
    /// Has a letter whenever its console has come to the front.
    is_there: c_int,
}

impl Program {
    fn new() -> Self {
        let console = console(PROGRAM);
        let (told, tell) = sys::pipe_pair();
        let (is_there, says) = sys::pipe_pair();
        sys::spawn(|| {
            signals::block(&[RELEASE, ACQUIRE]);
            let mode = MODE;
            must(
                control(console, VT_SETMODE, mode.as_ptr() as u64),
                "VT_SETMODE",
            );
            loop {
                let signal = signals::take_any(&[RELEASE, ACQUIRE], Duration::from_secs(600));
                let answer = |answer| {
                    let told = control(console, VT_RELDISP, answer);
                    must(told, "VT_RELDISP")
                };
                match signal.map(|taken| taken.signo) {
                    Some(RELEASE) => {
                        must(pty::read(told), "a word to leave");
                        answer(1);
                    }
                    Some(ACQUIRE) => {
                        answer(2);
                        must(pty::write(says, b"x"), "a word on the front");
                    }
                    _ => return 1,
                }
            }
        });
        let has_mode = || {
            let mut mode = [0u16; 4];
            let got = control(console, VT_GETMODE, mode.as_mut_ptr() as u64);
            got.is_ok() && mode == MODE
        };
        expect_soon(has_mode, true, "a program that has a say");
        Self {
            console,
            tell,
            is_there,
        }
    }

    /// Has its console come to the front, and the one of the user after it,
    /// which waits.
    fn is_asked_to_leave(&self) {
        let activate = |number: u32| {
            must(
                control(self.console, VT_ACTIVATE, number.into()),
                "VT_ACTIVATE",
            )
        };
        activate(PROGRAM);
        // An answer that comes later would be one to the next switch.
        must(pty::read(self.is_there), "a word on the front");
        activate(USER);
        expect(front(), front_of(PROGRAM), "a console that waits");
    }

    fn leaves(&self) {
        must(pty::write(self.tell, b"x"), "a word to leave");
    }
}

/// The next kernel shows only text, so it does not start while a program draws,
/// whether that has its console open or only a say in when it leaves the front.
fn is_refused_with_graphics(next: &Next, console: c_int) {
    next.load(1);
    let is_refused = |number: u32| {
        expect(next::reboot(), Err(EBUSY), "a start with a picture");
        let line = format!("tty{number} is in graphics mode");
        expect(survey().contains(&line), true, &line);
    };
    must(control(console, KDSETMODE, KD_GRAPHICS), "KDSETMODE");
    is_refused(PROGRAM);
    must(control(console, KDSETMODE, 0), "KDSETMODE");
    let (has_closed, says) = sys::pipe_pair();
    let draws = sys::spawn(|| {
        with_console(DRAWN, |fd| {
            let mode = MODE;
            must(control(fd, VT_SETMODE, mode.as_ptr() as u64), "VT_SETMODE");
            must(control(fd, KDSETMODE, KD_GRAPHICS), "KDSETMODE");
        });
        must(pty::write(says, b"x"), "a word on the picture");
        loop {
            thread::park();
        }
    });
    must(pty::read(has_closed), "a word on the picture");
    is_refused(DRAWN);
    must(trace::kill(draws, SIGKILL), "SIGKILL");
    sys::wait(draws);
    expect(survey().contains("graphics mode"), false, "a picture left");
}

fn survey() -> String {
    must(fs::read_to_string(SURVEY), SURVEY)
}

/// The kernel says something on its console, and what it said until programs
/// went on is not there.
fn is_quiet(number: u32) {
    const KMSG: &str = "/dev/kmsg";
    let word = format!("a word under kernel {number}");
    let mut log = must(fs::OpenOptions::new().write(true).open(KMSG), KMSG);
    must(log.write_all(word.as_bytes()), KMSG);
    shows(MESSAGES, &word);
    // The last thing that it says before they run.
    let has_start = letters(MESSAGES).contains("Epitaph goes on with");
    expect(has_start, false, "messages of a start on a screen");
}
