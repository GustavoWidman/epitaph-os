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
    close(other);
    close(front);
}
