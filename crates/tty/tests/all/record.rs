//! What a terminal leaves to the next kernel, and how that goes on with it.

use abi::{ControlChar, Flow, FlushQueue, LocalFlags, PacketStatus, Winsize};
use handover::{
    parts::{Lines, PseudoTerminal, Terminal, Typed},
    Bytes,
};
use tty::{Read, Tty, Waiting, OUTPUT_LIMIT};

const CTRL_D: u8 = 0x04;
const CTRL_V: u8 = 0x16;

fn type_keys(tty: &mut Tty, keys: &[u8]) {
    for &key in keys {
        let _ = tty.receive(key);
    }
}

/// What `copy` gives once there is room for what waits, which comes with it.
fn copied<T>(copy: impl Fn(&mut Waiting) -> Option<T>) -> (T, Waiting) {
    let mut waiting = Waiting::default();
    loop {
        if let Some(copied) = copy(&mut waiting) {
            return (copied, waiting);
        }
        waiting.make_room().unwrap();
    }
}

fn recorded(tty: &Tty) -> Terminal {
    let (mut left, waiting) = copied(|waiting| tty.recorded(waiting));
    waiting.put_into(&mut left).unwrap();
    left
}

fn of_master(tty: &Tty) -> PseudoTerminal {
    let (left, waiting) = copied(|waiting| tty.recorded_for_master(waiting));
    let output = waiting.into_output();
    PseudoTerminal { output, ..left }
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
    }) = recorded(&tty).input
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
    assert_eq!(recorded(&tty).input, Typed::Raw(Bytes(b"bc".to_vec())));
}

#[test]
fn has_its_settings() {
    let mut tty = Tty::serial();
    let first = recorded(&tty);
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
    let now = recorded(&tty);
    assert_eq!(now.initial, first.initial);
    assert_eq!(now.settings, abi::Pod::as_bytes(&tty.termios2()));
    assert_ne!(now.settings, first.settings);
    assert_eq!(now.locks, abi::Pod::as_bytes(&locks));
    assert_eq!(now.window, [24, 80, 1, 2]);
    assert_eq!(now.foreground, 7);
    assert!(now.is_stopped && now.is_stopped_by_call);
}

fn goes_on(old: &Tty) -> Tty {
    let left = recorded(old);
    let mut new = Tty::serial();
    new.go_on_as(&left).unwrap();
    assert_eq!(recorded(&new), left);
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
    let mut raw = recorded(&Tty::serial());
    raw.input = Typed::Raw(Bytes(b"a".to_vec()));
    let mut many = recorded(&Tty::serial());
    many.input = Typed::Lines(Lines {
        lines: vec![Bytes(vec![b'a'; 4097])],
        editing: Bytes(Vec::new()),
        start_column: 0,
        is_literal_next: false,
    });
    for left in [raw, many] {
        let mut tty = Tty::serial();
        assert!(tty.go_on_as(&left).is_err());
        assert_eq!(recorded(&tty), recorded(&Tty::serial()));
    }
}

#[test]
fn a_master_reads_on() {
    let mut tty = Tty::pseudo();
    assert_eq!(tty.write(b"some\tthing"), 10);
    assert_eq!(tty.transmit(&mut [0; 3]), 3);
    tty.flush(FlushQueue::TCIFLUSH).unwrap();
    type_keys(&mut tty, b"\tx");
    let (left, for_master) = (recorded(&tty), of_master(&tty));
    assert_eq!(for_master.output, Bytes(b"e\tthing\tx".to_vec()));
    let mut new = Tty::pseudo();
    new.go_on_as(&left).unwrap();
    new.go_on_for_master(&for_master).unwrap();
    assert_eq!(of_master(&new), for_master);
    // The tab goes back to where it began.
    for tty in [&mut tty, &mut new] {
        let mut out = [0; 64];
        assert_eq!(tty.transmit(&mut out), 9);
        assert_eq!(tty.take_packet_status(), PacketStatus::TIOCPKT_FLUSHREAD.0);
        assert!(!tty.has_packet_status());
        let erase = tty.termios().c_cc[ControlChar::VERASE.0];
        type_keys(tty, &[erase, erase]);
        let len = tty.transmit(&mut out);
        assert_eq!(out[..len], *b"\x08 \x08\x08\x08\x08");
    }
}

#[test]
fn takes_no_output_that_no_kernel_records() {
    let mut left = of_master(&Tty::pseudo());
    let mut tty = Tty::pseudo();
    left.output = Bytes(vec![b'a'; OUTPUT_LIMIT]);
    assert_eq!(tty.go_on_for_master(&left), Ok(()));
    left.output.0.push(b'a');
    left.news = 1;
    assert!(tty.go_on_for_master(&left).is_err());
    assert_eq!(tty.pending_output(), OUTPUT_LIMIT);
    assert!(!tty.has_packet_status());
}

#[test]
fn copies_nothing_without_room_for_all() {
    let mut tty = Tty::pseudo();
    let mut waiting = Waiting::default();
    assert!(tty.recorded(&mut waiting).is_some());
    type_keys(&mut tty, b"one\n");
    assert!(tty.recorded(&mut waiting).is_none());
    waiting.make_room().unwrap();
    // More came while the lock was free.
    type_keys(&mut tty, &[b'x'; 64]);
    type_keys(&mut tty, b"\n");
    assert!(tty.recorded(&mut waiting).is_none());
    waiting.make_room().unwrap();
    assert!(tty.recorded(&mut waiting).is_some());
    // A line without a byte needs a place, too.
    type_keys(&mut tty, &[CTRL_D]);
    let Typed::Lines(Lines { lines, .. }) = recorded(&tty).input else {
        panic!("not in lines");
    };
    let lens: Vec<_> = lines.iter().map(|line| line.0.len()).collect();
    assert_eq!(lens, [4, 65, 0]);
    // The echo of all that is more than the lines were.
    assert!(tty.recorded_for_master(&mut waiting).is_none());
}
