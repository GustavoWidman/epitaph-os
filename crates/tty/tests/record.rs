//! What a terminal leaves to the next kernel, and how that goes on with it.

use abi::{Flow, LocalFlags, Winsize};
use handover::{
    parts::{Lines, Typed},
    Bytes,
};
use tty::{Read, Tty};

const CTRL_D: u8 = 0x04;
const CTRL_V: u8 = 0x16;

fn type_keys(tty: &mut Tty, keys: &[u8]) {
    for &key in keys {
        let _ = tty.receive(key);
    }
}

#[test]
fn has_the_lines_that_nobody_has_read() {
    let mut tty = Tty::serial();
    type_keys(&mut tty, b"one\ntwo\n");
    assert_eq!(tty.read(&mut [0; 2]), Read::Done(2));
    type_keys(&mut tty, &[CTRL_D]);
    type_keys(&mut tty, b"thr");
    type_keys(&mut tty, &[CTRL_V]);
    let line = |bytes: &[u8]| Bytes(bytes.to_vec());
    let Typed::Lines(Lines {
        lines,
        editing,
        is_literal_next,
        ..
    }) = tty.recorded().unwrap().input
    else {
        panic!("not in lines");
    };
    assert_eq!(lines, [line(b"e\n"), line(b"two\n"), line(b"")]);
    assert_eq!(editing, line(b"thr"));
    assert!(is_literal_next);
}

#[test]
fn has_the_bytes_without_lines() {
    let mut tty = Tty::serial();
    let mut termios = tty.termios();
    termios.c_lflag &= !LocalFlags::ICANON.0;
    tty.set_termios(termios);
    type_keys(&mut tty, b"abc");
    assert_eq!(tty.read(&mut [0; 1]), Read::Done(1));
    assert_eq!(
        tty.recorded().unwrap().input,
        Typed::Raw(Bytes(b"bc".to_vec()))
    );
}

#[test]
fn has_its_settings() {
    let mut tty = Tty::serial();
    let first = tty.recorded().unwrap();
    assert_eq!(first.settings, first.initial);
    let mut termios = tty.termios2();
    termios.termios.c_lflag &= !LocalFlags::ECHO.0;
    (termios.c_ispeed, termios.c_ospeed) = (9600, 9600);
    tty.set_termios2(termios);
    let mut locks = tty.locks();
    locks.c_oflag = 1;
    tty.set_locks(locks);
    tty.set_window_size(Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 1,
        ws_ypixel: 2,
    });
    tty.set_foreground_group(Some(7));
    tty.flow(Flow::TCOOFF).unwrap();
    let now = tty.recorded().unwrap();
    assert_eq!(now.initial, first.initial);
    assert_eq!(now.settings, abi::Pod::as_bytes(&tty.termios2()));
    assert_ne!(now.settings, first.settings);
    assert_eq!(now.locks, abi::Pod::as_bytes(&locks));
    assert_eq!(now.window, [24, 80, 1, 2]);
    assert_eq!(now.foreground, 7);
    assert!(now.is_stopped && now.is_stopped_by_call);
}

fn goes_on(old: &Tty) -> Tty {
    let left = old.recorded().unwrap();
    let mut new = Tty::serial();
    new.go_on_as(&left).unwrap();
    assert_eq!(new.recorded().unwrap(), left);
    new
}

#[test]
fn goes_on_with_its_lines() {
    let mut tty = Tty::serial();
    type_keys(&mut tty, b"one\nthr");
    tty.set_foreground_group(Some(7));
    tty.flow(Flow::TCOOFF).unwrap();
    let mut new = goes_on(&tty);
    type_keys(&mut new, b"ee\n");
    let mut line = [0; 16];
    assert_eq!(new.read(&mut line), Read::Done(4));
    assert_eq!(line[..4], *b"one\n");
    assert_eq!(new.read(&mut line), Read::Done(6));
    assert_eq!(line[..6], *b"three\n");
}

#[test]
fn goes_on_without_lines() {
    let mut tty = Tty::serial();
    let mut termios = tty.termios2();
    termios.termios.c_lflag &= !LocalFlags::ICANON.0;
    (termios.c_ispeed, termios.c_ospeed) = (9600, 9600);
    tty.set_termios2(termios);
    type_keys(&mut tty, b"abc");
    let mut new = goes_on(&tty);
    assert_eq!(new.termios2(), tty.termios2());
    assert_eq!(new.read(&mut [0; 4]), Read::Done(3));
    // A hangup goes back to what it was first.
    new.hang_up();
    assert_eq!(new.termios(), Tty::serial().termios());
}

#[test]
fn takes_no_input_that_no_kernel_records() {
    let mut raw = Tty::serial().recorded().unwrap();
    raw.input = Typed::Raw(Bytes(b"a".to_vec()));
    let mut many = Tty::serial().recorded().unwrap();
    many.input = Typed::Lines(Lines {
        lines: vec![Bytes(vec![b'a'; 4097])],
        editing: Bytes(Vec::new()),
        start_column: 0,
        is_literal_next: false,
    });
    for left in [raw, many] {
        let mut tty = Tty::serial();
        assert!(tty.go_on_as(&left).is_err());
        assert_eq!(tty.recorded(), Tty::serial().recorded());
    }
}
