//! The terminal of a serial line, whose queue has output of its own.

use abi::{Flow, FlushQueue};
use tty::{Tty, OUTPUT_CAPACITY, OUTPUT_LIMIT, WAKE_BELOW};

const CTRL_C: u8 = 0x03;
const CTRL_Q: u8 = 0x11;
const CTRL_S: u8 = 0x13;

/// What the line takes, and keeps if it `sends` nothing.
fn take(tty: &mut Tty, sends: bool) -> Vec<u8> {
    let mut out = vec![0; 2 * OUTPUT_LIMIT];
    let count = tty.transmit(&mut out);
    out.truncate(count);
    if !sends {
        tty.set_unsent(tty.unsent() + count);
    }
    out
}

#[test]
fn a_write_counts_what_the_line_has_yet_to_send() {
    let mut tty = Tty::serial();
    assert_eq!(tty.write(&[b'x'; 1000]), 1000);
    assert_eq!(take(&mut tty, false).len(), 1000);
    assert_eq!((tty.pending_output(), tty.unsent()), (0, 1000));
    let much = [b'x'; OUTPUT_CAPACITY];
    assert_eq!(tty.write(&much), OUTPUT_CAPACITY - 1000);
    assert_eq!(tty.write(&much), 0);
}

#[test]
fn a_writer_that_waits_has_no_line_cut() {
    let mut tty = Tty::serial();
    let text = [&[b'x'; 99][..], b"\n"].concat().repeat(60);
    let taken = tty.write_lines(&text);
    // Each newline is sent as two bytes.
    assert_eq!(taken, OUTPUT_CAPACITY / 101 * 100);
    assert_eq!(tty.write_lines(&text[taken..]), 0);
    assert!(take(&mut tty, false).ends_with(b"x\r\n"));
    assert_eq!(tty.write_lines(&text[taken..]), 0);
    tty.set_unsent(WAKE_BELOW - 1);
    assert_eq!(tty.write_lines(&text[taken..]), text.len() - taken);
    // The start of a line that ends with a later write stays whole, too.
    let start = [b'y'; 2000];
    assert_eq!(tty.write_lines(&start), 0);
    tty.set_unsent(0);
    take(&mut tty, true);
    assert_eq!(tty.write_lines(&start), 2000);
}

#[test]
fn a_line_longer_than_the_queue_is_cut() {
    let mut tty = Tty::serial();
    assert_eq!(tty.write_lines(b"before\n"), 7);
    let long = [&[b'x'; 2 * OUTPUT_CAPACITY][..], b"\n"].concat();
    assert_eq!(tty.write_lines(&long), OUTPUT_CAPACITY - 8);
}

#[test]
fn writers_go_on_once_little_is_left() {
    let mut tty = Tty::serial();
    assert!(tty.writable());
    tty.write(&[b'x'; WAKE_BELOW]);
    assert!(!tty.writable());
    take(&mut tty, false);
    assert!(!tty.writable());
    tty.set_unsent(WAKE_BELOW - 1);
    assert!(tty.writable());
}

#[test]
fn a_stopped_line_takes_writes_until_it_is_full() {
    let mut tty = Tty::serial();
    let _ = tty.receive(CTRL_S);
    assert!(tty.is_stopped() && tty.writable());
    let much = [b'x'; OUTPUT_CAPACITY + 1];
    assert_eq!(tty.write(&much), OUTPUT_CAPACITY);
    assert_eq!(take(&mut tty, true), b"");
    let _ = tty.receive(CTRL_Q);
    assert_eq!(take(&mut tty, true).len(), OUTPUT_CAPACITY);
}

#[test]
fn a_flush_empties_the_line_too() {
    let mut tty = Tty::serial();
    for flush in [
        |tty: &mut Tty| tty.flush(FlushQueue::TCOFLUSH).unwrap(),
        |tty: &mut Tty| _ = tty.receive(CTRL_C),
    ] {
        assert!(!tty.has_orders());
        tty.write(b"lost");
        take(&mut tty, false);
        tty.write(b"lost");
        flush(&mut tty);
        assert!(tty.has_orders() && tty.take_discard());
        assert!(!tty.take_discard());
        let left = take(&mut tty, true);
        assert!(left.is_empty() || left == b"^C");
        assert_eq!(tty.unsent(), 0);
    }
}

#[test]
fn a_hangup_loses_no_output() {
    let mut tty = Tty::serial();
    tty.write(b"on the line");
    take(&mut tty, false);
    let _ = tty.receive(CTRL_S);
    tty.write(b"held");
    tty.hang_up();
    assert!(!tty.is_stopped() && !tty.has_orders());
    assert_eq!(tty.unsent(), 15);
    assert_eq!(take(&mut tty, true), b"held");
}

#[test]
fn flow_characters_go_past_stopped_output() {
    let mut tty = Tty::serial();
    tty.write(b"held");
    tty.flow(Flow::TCOOFF).unwrap();
    tty.flow(Flow::TCIOFF).unwrap();
    assert!(tty.has_orders());
    assert_eq!(tty.take_urgent(), Some(CTRL_S));
    assert_eq!(tty.take_urgent(), None);
    tty.flow(Flow::TCION).unwrap();
    assert_eq!(tty.take_urgent(), Some(CTRL_Q));
    tty.flow(Flow::TCOON).unwrap();
    assert_eq!(take(&mut tty, true), b"held");
}

#[test]
fn echoes_never_exceed_what_the_line_has_room_for() {
    let mut tty = Tty::serial();
    for _ in 0..2 * OUTPUT_LIMIT {
        let _ = tty.receive(b'\r');
        take(&mut tty, false);
    }
    assert!(tty.unsent() <= OUTPUT_LIMIT);
    assert!(tty.unsent() > OUTPUT_LIMIT - 4);
}
