//! The foreground console and a numbered terminal with its own line discipline.
use cases::pty::*;

fn main() {
    if !std::path::Path::new("/dev/tty0").exists() {
        cases::skip("no virtual consoles");
    }
    let flags = O_RDWR | O_NOCTTY;
    let front = open("/dev/tty0", flags).unwrap();
    let other = open("/dev/tty63", flags).unwrap();
    let (rows, cols) = size(front);
    assert!(rows > 0 && cols > 0);
    assert_eq!(size(other), (rows, cols));
    let saved = termios(other);
    make_raw(other);
    write(other, b"\x1b[2;3H\x1b[6n").unwrap();
    expect_data(other, b"\x1b[2;3R", "cursor report");
    set_termios(other, saved).unwrap();
    screen_dump(other);
    switching(front, other);
    keyboard(front);
    close(other);
    close(front);
}

fn switching(front: i32, other: i32) {
    use cases::{signals, sys};
    let set_mode = |fd, mode: u16| {
        let request = [mode, 10, 12, 0];
        control(fd, 0x5602, request.as_ptr() as u64).unwrap();
    };
    let active = || {
        let mut state = [0u16; 3];
        control(front, 0x5603, state.as_mut_ptr() as u64).unwrap();
        state[0]
    };
    assert_eq!(active(), 1);
    assert_eq!(get(other, 0x4b3b), Ok(0));
    let original = get(other, 0x4b44).unwrap();
    control(other, 0x4b45, 2).unwrap();
    assert_eq!(get(other, 0x4b44), Ok(2));
    control(other, 0x4b45, original as u64).unwrap();
    signals::block(&[10, 12]);
    set_mode(front, 1);
    let child = sys::spawn(|| {
        set_mode(other, 1);
        control(other, 0x5606, 63).unwrap();
        signals::take(12);
        control(other, 0x5605, 2).unwrap();
        assert_eq!(active(), 63);
        control(other, 0x5606, 1).unwrap();
        signals::take(10);
        control(other, 0x5605, 1).unwrap();
        control(other, 0x5607, 1).unwrap();
        set_mode(other, 0);
        0
    });
    signals::take(10);
    assert_eq!(active(), 1);
    control(front, 0x5605, 1).unwrap();
    signals::take(12);
    control(front, 0x5605, 2).unwrap();
    assert_eq!(active(), 1);
    set_mode(front, 0);
    assert_eq!(sys::wait(child), 0);
}

fn keyboard(front: i32) {
    let keyboard_ready = || {
        (0..8).any(|n| {
            let Ok(fd) = open(&format!("/dev/input/event{n}"), O_NOCTTY) else {
                return false;
            };
            let mut id = [0u16; 4];
            let got = control(fd, 0x80084502, id.as_mut_ptr() as u64);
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

fn screen_dump(other: i32) {
    use std::{fs::File, io::Read};
    write(other, b"\x1b[Hconsole").unwrap();
    let mut text = [0; 7];
    File::open("/dev/vcs63")
        .unwrap()
        .read_exact(&mut text)
        .unwrap();
    assert_eq!(&text, b"console");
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
