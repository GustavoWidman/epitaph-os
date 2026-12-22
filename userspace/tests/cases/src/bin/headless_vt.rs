//! The virtual consoles of a machine without a screen. They have the size of
//! Linux's dummy console, take any other, keep their text and switch, but have
//! no font. The runner gives this test such a machine.
use cases::pty::*;
use std::{fs, path::Path};

const VT_GETSTATE: u64 = 0x5603;
const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;
const VT_DISALLOCATE: u64 = 0x5608;
const VT_RESIZE: u64 = 0x5609;
const KDGETMODE: u64 = 0x4b3b;
const KDFONTOP: u64 = 0x4b72;
const KD_TEXT: i32 = 0;

const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;

fn main() {
    cases::namespaces::with_sys(names);
    let front = open("/dev/tty0", O_RDWR | O_NOCTTY).unwrap();
    let other = open("/dev/tty9", O_RDWR | O_NOCTTY).unwrap();
    for tty in [front, other] {
        assert_eq!(window(tty), [25, 80, 0, 0]);
        assert_eq!(get(tty, KDGETMODE), Ok(KD_TEXT));
    }
    text(other);
    cases::namespaces::with_sys(|| switch(front, other));
    // Without a screen, Linux on x86_64 takes the memory where a VGA card
    // would have its text for one.
    if cfg!(target_arch = "aarch64") || !Path::new("/proc/modules").exists() {
        resize(front, other);
        no_font(other);
    }
    close(other);
    // Linux lets go of a closed console a moment later, and calls one that is
    // gone busy.
    let gone = || {
        let _ = control(front, VT_DISALLOCATE, 9);
        !Path::new("/dev/vcs9").exists()
    };
    expect_soon(gone, true, "discarded console");
    close(front);
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|why| panic!("{path}: {why}"))
}

/// Every console has its name from the start, the first one its text too. The
/// kernel's messages and `/dev/console` stay with the serial port.
fn names() {
    for number in 0..64 {
        assert!(Path::new(&format!("/dev/tty{number}")).exists());
        assert!(Path::new(&format!("/sys/class/tty/tty{number}")).exists());
    }
    for name in ["vcs", "vcsa", "vcsu", "vcs1", "vcsa1", "vcsu1"] {
        assert!(Path::new(&format!("/dev/{name}")).exists(), "{name}");
    }
    assert!(!Path::new("/dev/vcs9").exists());
    assert_eq!(read("/sys/class/tty/tty0/active"), "tty1\n");
    let port = match cfg!(target_arch = "aarch64") {
        true => "ttyAMA0",
        false => "ttyS0",
    };
    assert_eq!(read("/sys/class/tty/console/active"), format!("{port}\n"));
    let consoles = read("/proc/consoles");
    assert_eq!(consoles.lines().count(), 1, "{consoles}");
    assert!(consoles.starts_with(port), "{consoles}");
}

fn window(tty: i32) -> [u16; 4] {
    let mut size = [0; 4];
    control(tty, TIOCGWINSZ, size.as_mut_ptr() as u64).unwrap();
    size
}

fn text(tty: i32) {
    write(tty, b"\x1b[2J\x1b[Hhello\r\n\x1b[31mred").unwrap();
    let dump = fs::read("/dev/vcs9").unwrap();
    assert_eq!(dump.len(), 80 * 25);
    assert_eq!(&dump[..6], b"hello ");
    assert_eq!(&dump[80..84], b"red ");
    let saved = termios(tty);
    make_raw(tty);
    write(tty, b"\x1b[99;99H\x1b[6n").unwrap();
    expect_data(tty, b"\x1b[25;80R", "cursor in the last corner");
    set_termios(tty, saved).unwrap();
}

fn switch(front: i32, other: i32) {
    let state = || {
        let mut state = [0u16; 3];
        control(front, VT_GETSTATE, state.as_mut_ptr() as u64).unwrap();
        state
    };
    let [active, _, open] = state();
    assert_eq!(active, 1);
    assert_eq!(open & (1 << 9 | 1), 1 << 9 | 1);
    control(front, VT_ACTIVATE, 9).unwrap();
    control(front, VT_WAITACTIVE, 9).unwrap();
    assert_eq!(state()[0], 9);
    assert_eq!(read("/sys/class/tty/tty0/active"), "tty9\n");
    assert_eq!(control(other, VT_DISALLOCATE, 9), Err(EBUSY));
    // The unnumbered device shows the console in front.
    assert_eq!(&fs::read("/dev/vcs").unwrap()[..5], b"hello");
    control(front, VT_ACTIVATE, 1).unwrap();
    control(front, VT_WAITACTIVE, 1).unwrap();
    assert_eq!(read("/sys/class/tty/tty0/active"), "tty1\n");
}

/// No screen says what fits. A count of zero stays as it is.
fn resize(front: i32, other: i32) {
    let set = |rows: u16, columns: u16| {
        let size = [rows, columns, 0];
        control(other, VT_RESIZE, size.as_ptr() as u64)
    };
    for (rows, columns, wanted) in [
        (50, 132, [50, 132, 0, 0]),
        (0, 100, [50, 100, 0, 0]),
        (40, 0, [40, 100, 0, 0]),
        (0, 0, [40, 100, 0, 0]),
    ] {
        assert_eq!(set(rows, columns), Ok(0));
        assert_eq!([window(front), window(other)], [wanted; 2]);
    }
    assert_eq!(set(30000, 30000), Err(EINVAL));
    assert_eq!(&fs::read("/dev/vcs9").unwrap()[100..104], b"red ");
    assert_eq!(set(25, 80), Ok(0));
    assert_eq!([window(front), window(other)], [[25, 80, 0, 0]; 2]);
}

fn no_font(tty: i32) {
    #[repr(C)]
    struct FontOp {
        operation: u32,
        flags: u32,
        width: u32,
        height: u32,
        count: u32,
        data: u64,
    }
    const SET: u32 = 0;
    const GET: u32 = 1;
    const DEFAULT: u32 = 2;
    let mut glyphs = vec![0u8; 256 * 32];
    let data = glyphs.as_mut_ptr() as u64;
    for (operation, data) in [(SET, data), (GET, data), (GET, 0), (DEFAULT, 0)] {
        let mut request = FontOp {
            operation,
            flags: 0,
            width: 8,
            height: 16,
            count: 256,
            data,
        };
        let result = control(tty, KDFONTOP, &mut request as *mut FontOp as u64);
        assert_eq!(result, Err(ENOSYS), "font operation {operation}");
    }
}
