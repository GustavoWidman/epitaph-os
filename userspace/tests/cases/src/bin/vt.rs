//! The foreground console and a numbered terminal with its own line discipline.
use cases::pty::*;

const VT_GETMODE: u64 = 0x5601;
const VT_SETMODE: u64 = 0x5602;
const VT_GETSTATE: u64 = 0x5603;
const VT_RELDISP: u64 = 0x5605;
const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;
const KDGETMODE: u64 = 0x4b3b;
const KDSETMODE: u64 = 0x4b3a;
const KDGKBMODE: u64 = 0x4b44;
const KDSKBMODE: u64 = 0x4b45;
const KDGKBENT: u64 = 0x4b46;
const KDSKBENT: u64 = 0x4b47;
const KDGKBSENT: u64 = 0x4b48;
const KDSKBSENT: u64 = 0x4b49;
const KDKBDREP: u64 = 0x4b52;
const EVIOCGID: u64 = 0x80084502;

const VT_AUTO: u16 = 0;
const VT_PROCESS: u16 = 1;
const VT_ACKACQ: u64 = 2;
const KD_TEXT: u64 = 0;
const KD_GRAPHICS: u64 = 1;
const K_MEDIUMRAW: u64 = 2;

fn main() {
    let flags = O_RDWR | O_NOCTTY;
    let front = open("/dev/tty0", flags).unwrap();
    let other = open("/dev/tty63", flags).unwrap();
    let (rows, cols) = size(front);
    assert!(rows > 0 && cols > 0);
    assert_eq!(size(other), (rows, cols));
    shared_keys();
    state_of_the_console();
    let saved = termios(other);
    make_raw(other);
    write(other, b"\x1b[2;3H\x1b[6n").unwrap();
    expect_data(other, b"\x1b[2;3R", "cursor report");
    set_termios(other, saved).unwrap();
    answers_to_answers(other);
    screen_dump(other);
    switching(front, other);
    cases::namespaces::with_sys(|| watch_switch(front));
    keyboard(front);
    close(other);
    close(front);
}

/// The owner of a console sets its keyboard's mode, but not what the keys of
/// every console do. The requests would leave all as it is. The console hangs
/// up as its session ends, so it is one that nothing else here uses.
fn shared_keys() {
    use cases::{
        identity,
        raw::{call, Sys},
        sys,
    };
    let try_all = |tty: i32| {
        let mode = get(tty, KDGKBMODE).unwrap();
        let mut entry = [0, 30, 0, 0u8];
        control(tty, KDGKBENT, entry.as_mut_ptr() as u64).unwrap();
        let mut string = [0u8; 513];
        control(tty, KDGKBSENT, string.as_mut_ptr() as u64).unwrap();
        let mut repeat = [0i32; 2];
        [
            control(tty, KDSKBMODE, mode as u64),
            control(tty, KDSKBENT, entry.as_ptr() as u64),
            control(tty, KDSKBSENT, string.as_ptr() as u64),
            control(tty, KDKBDREP, repeat.as_mut_ptr() as u64),
        ]
        .map(|result| result.err())
    };
    let child = sys::spawn(|| {
        const EPERM: Option<i32> = Some(1);
        call(Sys::setsid, [0; 1]).unwrap();
        let tty = open("/dev/tty62", O_RDWR).unwrap();
        let own = call(Sys::getpid, [0; 1]).unwrap();
        assert_eq!(get(tty, TIOCGSID), Ok(own as i32));
        assert_eq!(try_all(tty), [None; 4], "as root");
        identity::become_user(1000, 1000, &[]);
        assert_eq!(try_all(tty), [None, EPERM, EPERM, EPERM], "as a user");
        0
    });
    assert_eq!(sys::wait(child), 0);
}

/// `TIOCLINUX` tells of the console in front, whoever uses it. It answers the
/// session of the terminal, and who administers the machine.
fn state_of_the_console() {
    use cases::{identity, raw, sys};
    const TIOCLINUX: u64 = 0x541c;
    const GETSHIFTSTATE: u8 = 6;
    const GETMOUSEREPORTING: u8 = 7;
    const GETFGCONSOLE: u8 = 12;
    const BLANKEDSCREEN: u8 = 15;
    let ask_all = |tty: i32| {
        [
            GETSHIFTSTATE,
            GETMOUSEREPORTING,
            GETFGCONSOLE,
            BLANKEDSCREEN,
        ]
        .map(|command| {
            let mut request = [command, 0, 0, 0];
            control(tty, TIOCLINUX, request.as_mut_ptr() as u64).err()
        })
    };
    let child = sys::spawn(|| {
        raw::call(raw::Sys::setsid, [0; 1]).unwrap();
        let other = open("/dev/tty61", O_RDWR | O_NOCTTY).unwrap();
        assert_eq!(ask_all(other), [None; 4], "as root");
        let own = open("/dev/tty62", O_RDWR).unwrap();
        identity::become_user(1000, 1000, &[]);
        assert_eq!(ask_all(own), [None; 4], "of the own terminal");
        assert_eq!(ask_all(other), [Some(raw::EPERM); 4], "of another");
        0
    });
    assert_eq!(sys::wait(child), 0);
}

fn switching(front: i32, other: i32) {
    use cases::{signals, sys};
    let set_mode = |fd, mode: u16| {
        let request = [mode, 10, 12, 0];
        control(fd, VT_SETMODE, request.as_ptr() as u64).unwrap();
        let mut actual = [0u16; 4];
        control(fd, VT_GETMODE, actual.as_mut_ptr() as u64).unwrap();
        assert_eq!(actual, request);
    };
    let active = || {
        let mut state = [0u16; 3];
        control(front, VT_GETSTATE, state.as_mut_ptr() as u64).unwrap();
        state[0]
    };
    assert_eq!(active(), 1);
    assert_eq!(get(other, KDGETMODE), Ok(0));
    control(other, KDSETMODE, KD_GRAPHICS).unwrap();
    assert_eq!(get(other, KDGETMODE), Ok(1));
    control(other, KDSETMODE, KD_TEXT).unwrap();
    let original = get(other, KDGKBMODE).unwrap();
    control(other, KDSKBMODE, K_MEDIUMRAW).unwrap();
    assert_eq!(get(other, KDGKBMODE), Ok(2));
    control(other, KDSKBMODE, original as u64).unwrap();
    signals::block(&[10, 12]);
    set_mode(front, VT_PROCESS);
    let child = sys::spawn(|| {
        set_mode(other, VT_PROCESS);
        control(other, VT_ACTIVATE, 63).unwrap();
        signals::take(12);
        control(other, VT_RELDISP, VT_ACKACQ).unwrap();
        assert_eq!(active(), 63);
        control(other, VT_ACTIVATE, 1).unwrap();
        signals::take(10);
        control(other, VT_RELDISP, 1).unwrap();
        control(other, VT_WAITACTIVE, 1).unwrap();
        set_mode(other, VT_AUTO);
        0
    });
    signals::take(10);
    assert_eq!(active(), 1);
    control(front, VT_RELDISP, 1).unwrap();
    signals::take(12);
    control(front, VT_RELDISP, VT_ACKACQ).unwrap();
    assert_eq!(active(), 1);
    set_mode(front, VT_AUTO);
    assert_eq!(sys::wait(child), 0);
}

// A dead VT_PROCESS owner cannot prevent a later switch. Each read of
// tty0/active acknowledges the switch for this descriptor.
fn watch_switch(front: i32) {
    use cases::sys;
    use std::{
        fs::File,
        io::{Read, Seek},
        os::fd::AsRawFd,
    };
    let mut active = File::open("/sys/class/tty/tty0/active").unwrap();
    let mut name = String::new();
    active.read_to_string(&mut name).unwrap();
    assert_eq!(name, "tty1\n");
    let owner = sys::spawn(|| {
        let request = [1u16, 10, 12, 0];
        control(front, VT_SETMODE, request.as_ptr() as u64).unwrap();
        0
    });
    assert_eq!(sys::wait(owner), 0);
    control(front, VT_ACTIVATE, 63).unwrap();
    control(front, VT_WAITACTIVE, 63).unwrap();
    expect_soon(
        || poll(active.as_raw_fd(), 0) & POLLPRI,
        POLLPRI,
        "switch notification",
    );
    active.rewind().unwrap();
    name.clear();
    active.read_to_string(&mut name).unwrap();
    assert_eq!(name, "tty63\n");
    control(front, VT_ACTIVATE, 1).unwrap();
    control(front, VT_WAITACTIVE, 1).unwrap();
}

fn keyboard(front: i32) {
    let keyboard_ready = || {
        (0..8).any(|number| {
            let Ok(fd) = open(&format!("/dev/input/event{number}"), O_NOCTTY) else {
                return false;
            };
            let mut id = [0u16; 4];
            let got = control(fd, EVIOCGID, id.as_mut_ptr() as u64);
            close(fd);
            got.is_ok()
                && if cfg!(target_arch = "aarch64") {
                    id[0] == 3 && id[1] == 0x627
                } else {
                    id[0] == 17 && id[1] == 1
                }
        })
    };
    expect_soon(keyboard_ready, true, "keyboard device");
    let saved = termios(front);
    make_raw(front);
    let console = open("/dev/console", O_WRONLY | O_NOCTTY).unwrap();
    write(console, b"vt-test key\n").unwrap();
    close(console);
    expect_soon(|| poll(front, 0) & POLLIN, POLLIN, "keyboard readable");
    expect_data(front, b"a", "QEMU keyboard");
    set_termios(front, saved).unwrap();
}

/// An answer of the screen can edit the unfinished line so that its echo asks
/// the next question. The console goes on however often that happens.
fn answers_to_answers(tty: i32) {
    const ECHOCTL: u32 = 0o1000;
    const VERASE: usize = 2;
    const VREPRINT: usize = 12;
    const ATTRIBUTES: &[u8] = b"\x1b[c";
    let saved = termios(tty);
    let mut edited = saved;
    edited.lflag &= !ECHOCTL;
    // The answer ESC [ ? 6 c loses its ? to the 6, which leaves the question.
    edited.cc[VERASE] = b'6';
    set_termios(tty, edited).unwrap();
    write(tty, ATTRIBUTES).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    // The ? of the next answer prints the line again, and so asks again.
    edited.cc[VERASE] = saved.cc[VERASE];
    edited.cc[VREPRINT] = b'?';
    set_termios(tty, edited).unwrap();
    write(tty, ATTRIBUTES).unwrap();
    set_termios(tty, saved).unwrap();
    make_raw(tty);
    std::thread::sleep(std::time::Duration::from_millis(50));
    control(tty, TCFLSH, 2).unwrap();
    write(tty, b"\x1b[4;5H\x1b[6n").unwrap();
    expect_data(tty, b"\x1b[4;5R", "cursor report");
    set_termios(tty, saved).unwrap();
}

fn screen_dump(other: i32) {
    use std::{
        fs::File,
        io::{Read, Seek},
        os::fd::AsRawFd,
    };
    write(other, b"\x1b[Hconsole").unwrap();
    let mut text = [0; 7];
    let mut dump = File::open("/dev/vcs63").unwrap();
    // Even with an earlier read, Linux reports data on the first poll.
    dump.read_exact(&mut text).unwrap();
    assert_eq!(poll(dump.as_raw_fd(), 0) & POLLPRI, POLLPRI);
    dump.rewind().unwrap();
    dump.read_exact(&mut text).unwrap();
    assert_eq!(&text, b"console");
    assert_eq!(poll(dump.as_raw_fd(), 0) & POLLPRI, 0);
    write(other, b"X\x08").unwrap();
    expect_soon(
        || poll(dump.as_raw_fd(), 0) & POLLPRI,
        POLLPRI,
        "screen notification",
    );
    dump.read_exact(&mut text[..1]).unwrap();
    assert_eq!(text[0], b'X');
    let mut header = [0; 6];
    File::open("/dev/vcsa63")
        .unwrap()
        .read_exact(&mut header)
        .unwrap();
    let (rows, cols) = size(other);
    assert_eq!(&header[..5], &[rows as u8, cols as u8, 7, 0, b'c']);
    let mut unicode = [0; 4];
    File::open("/dev/vcsu63")
        .unwrap()
        .read_exact(&mut unicode)
        .unwrap();
    assert_eq!(u32::from_ne_bytes(unicode), u32::from(b'c'));
}
