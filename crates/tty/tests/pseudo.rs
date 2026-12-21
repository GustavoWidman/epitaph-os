//! Flow control, and what the master of a pseudo-terminal goes by: room for
//! input, packet status, and speeds as numbers.

use abi::{ControlFlags, Flow, FlushQueue, InputFlags, LocalFlags, PacketStatus, Termios};
use tty::{Read, Tty, OUTPUT_CAPACITY};

const CTRL_C: u8 = 0x03;
const CTRL_Q: u8 = 0x11;
const CTRL_S: u8 = 0x13;

fn screen(tty: &mut Tty) -> Vec<u8> {
    let mut out = vec![0; 1 << 16];
    let n = tty.transmit(&mut out);
    out.truncate(n);
    out
}

fn type_keys(tty: &mut Tty, keys: &[u8]) {
    for &key in keys {
        let _ = tty.receive(key);
    }
}

fn update(tty: &mut Tty, change: impl FnOnce(&mut Termios)) {
    let mut termios = tty.termios();
    change(&mut termios);
    tty.set_termios(termios);
}

fn status(tty: &mut Tty) -> u8 {
    tty.take_packet_status()
}

#[test]
fn ctrl_s_stops_the_output_and_ctrl_q_starts_it() {
    let mut tty = Tty::pseudo();
    assert_eq!(tty.write(b"held"), 4);
    type_keys(&mut tty, &[CTRL_S]);
    assert_eq!(tty.pending_output(), 0);
    assert_eq!(screen(&mut tty), b"");
    assert!(!tty.writable());
    assert_eq!(tty.write(b"more"), 0, "a stopped terminal takes no writes");
    assert!(tty.receive(CTRL_Q).transmit);
    assert!(tty.writable());
    assert_eq!(screen(&mut tty), b"held");
    assert!(!tty.readable(), "the characters are not input");
}

#[test]
fn a_write_stops_where_the_queue_is_full() {
    let mut tty = Tty::pseudo();
    let bytes = vec![b'x'; 2 * OUTPUT_CAPACITY];
    assert_eq!(tty.write(&bytes), OUTPUT_CAPACITY);
    assert!(!tty.writable());
    assert_eq!(screen(&mut tty).len(), OUTPUT_CAPACITY);
    assert!(tty.writable());
}

#[test]
fn any_character_starts_the_output_with_ixany() {
    let mut tty = Tty::pseudo();
    type_keys(&mut tty, &[CTRL_S, b'a']);
    assert_eq!(screen(&mut tty), b"", "without IXANY");
    update(&mut tty, |t| t.c_iflag |= InputFlags::IXANY.0);
    type_keys(&mut tty, b"b");
    assert_eq!(screen(&mut tty), b"ab");
}

#[test]
fn without_ixon_ctrl_s_is_input() {
    let mut tty = Tty::pseudo();
    update(&mut tty, |t| t.c_iflag &= !InputFlags::IXON.0);
    type_keys(&mut tty, &[CTRL_S, b'\n']);
    let mut buf = [0; 8];
    assert_eq!(tty.read(&mut buf), Read::Done(2));
    assert_eq!(buf[0], CTRL_S);
}

#[test]
fn leaving_ixon_starts_the_output() {
    let mut tty = Tty::pseudo();
    tty.write(b"held");
    type_keys(&mut tty, &[CTRL_S]);
    update(&mut tty, |t| t.c_iflag &= !InputFlags::IXON.0);
    assert_eq!(screen(&mut tty), b"held");
}

#[test]
fn ctrl_c_starts_the_output_again() {
    let mut tty = Tty::pseudo();
    tty.write(b"lost");
    type_keys(&mut tty, &[CTRL_S]);
    type_keys(&mut tty, &[CTRL_C]);
    assert_eq!(screen(&mut tty), b"^C");
}

#[test]
fn tcxonc_stops_until_it_starts() {
    let mut tty = Tty::pseudo();
    tty.write(b"lost");
    tty.flow(Flow::TCOOFF).unwrap();
    type_keys(&mut tty, &[CTRL_C]);
    assert_eq!(screen(&mut tty), b"", "a key does not start it");
    tty.flow(Flow::TCOON).unwrap();
    assert_eq!(screen(&mut tty), b"^C");
    tty.flow(Flow::TCIOFF).unwrap();
    tty.flow(Flow::TCION).unwrap();
    assert_eq!(screen(&mut tty), [CTRL_S, CTRL_Q]);
    assert!(tty.flow(Flow(9)).is_err());
}

#[test]
fn packet_status_tells_what_happened() {
    let mut tty = Tty::pseudo();
    assert!(!tty.has_packet_status());
    type_keys(&mut tty, &[CTRL_S]);
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_STOP.0);
    assert_eq!(status(&mut tty), 0, "read once");
    type_keys(&mut tty, &[CTRL_S]);
    assert_eq!(status(&mut tty), 0, "already stopped");
    type_keys(&mut tty, &[CTRL_Q, CTRL_S, CTRL_Q]);
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_START.0);

    let both = PacketStatus::TIOCPKT_FLUSHREAD.0 | PacketStatus::TIOCPKT_FLUSHWRITE.0;
    type_keys(&mut tty, &[CTRL_C]);
    assert_eq!(status(&mut tty), both, "a signal flushes");
    tty.flush(FlushQueue::TCIFLUSH).unwrap();
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_FLUSHREAD.0);
    tty.flush(FlushQueue::TCOFLUSH).unwrap();
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_FLUSHWRITE.0);

    update(&mut tty, |t| t.c_iflag &= !InputFlags::IXON.0);
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_NOSTOP.0);
    update(&mut tty, |t| t.c_iflag |= InputFlags::IXON.0);
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_DOSTOP.0);
    update(&mut tty, |t| t.c_lflag |= LocalFlags::EXTPROC.0);
    assert_eq!(status(&mut tty), PacketStatus::TIOCPKT_IOCTL.0);
}

#[test]
fn input_room_shrinks_with_unread_input() {
    let mut tty = Tty::pseudo();
    assert_eq!(tty.input_room(), 4095);
    type_keys(&mut tty, b"abc\n");
    assert_eq!(tty.input_room(), 4091);
    type_keys(&mut tty, &vec![b'x'; 5000]);
    assert_eq!(tty.input_room(), 0, "a reader must make room");
    let mut buf = [0; 16];
    assert_eq!(tty.read(&mut buf), Read::Done(4));
    assert_eq!(tty.input_room(), 4);
}

#[test]
fn an_end_of_file_takes_room() {
    let mut tty = Tty::pseudo();
    type_keys(&mut tty, &[0x04; 5000]);
    assert_eq!(tty.input_room(), 0);
    let mut buf = [0; 16];
    assert_eq!(tty.read(&mut buf), Read::Done(0));
    let mut ends = 1;
    while tty.read(&mut buf) == Read::Done(0) {
        ends += 1;
    }
    assert_eq!(ends, 4096);
    assert_eq!(tty.input_room(), 4095);
}

#[test]
fn a_full_line_takes_its_end() {
    let mut tty = Tty::pseudo();
    type_keys(&mut tty, &vec![b'x'; 5000]);
    assert_eq!(tty.input_room(), 1);
    type_keys(&mut tty, b"\n");
    let mut buf = [0; 8192];
    assert_eq!(tty.read(&mut buf), Read::Done(4096));
}

#[test]
fn echoes_nobody_reads_do_not_pile_up() {
    let mut tty = Tty::pseudo();
    for _ in 0..100 {
        type_keys(&mut tty, &vec![b'x'; 4000]);
        type_keys(&mut tty, &[0x15]);
    }
    assert!(tty.pending_output() <= 4 * OUTPUT_CAPACITY);
}

#[test]
fn speeds_are_numbers_in_termios2() {
    let mut tty = Tty::pseudo();
    let start = tty.termios2();
    assert_eq!((start.c_ispeed, start.c_ospeed), (38400, 38400));
    // B115200.
    update(&mut tty, |t| {
        t.c_cflag = t.c_cflag & !ControlFlags::CBAUD.0 | 0o10002
    });
    assert_eq!(tty.termios2().c_ospeed, 115_200);
    let mut other = tty.termios2();
    other.termios.c_cflag = other.termios.c_cflag & !ControlFlags::CBAUD.0 | 0o10000;
    other.c_ospeed = 31_250;
    tty.set_termios2(other);
    let got = tty.termios2();
    assert_eq!((got.c_ispeed, got.c_ospeed), (31_250, 31_250));
}

#[test]
fn a_hangup_leaves_a_new_terminal_of_the_same_size() {
    let mut tty = Tty::pseudo();
    let window = abi::Winsize {
        ws_row: 24,
        ws_col: 80,
        ..tty.window_size()
    };
    tty.set_window_size(window);
    tty.set_foreground_group(Some(7));
    update(&mut tty, |t| t.c_lflag = 0);
    type_keys(&mut tty, b"lost");
    tty.hang_up();
    assert_eq!(tty.termios(), Tty::pseudo().termios());
    assert_eq!(tty.window_size(), window);
    assert_eq!(tty.foreground_group(), None);
    assert_eq!(tty.bytes_available(), 0);
}

/// Long runs of plain characters take another way than single ones.
#[test]
fn runs_and_single_characters_come_out_alike() {
    let text: Vec<u8> = (0..3000u32)
        .map(|index| match index % 37 {
            0 => b'\n',
            1 => b'\t',
            2 => 0x07,
            3 => 0xc3,
            rest => b'a' + rest as u8 % 26,
        })
        .collect();
    let (mut whole, mut single) = (Tty::pseudo(), Tty::pseudo());
    assert_eq!(whole.write(&text), text.len());
    for byte in &text {
        single.write(&[*byte]);
    }
    assert_eq!(screen(&mut whole), screen(&mut single));
    // The column the cursor is left in shows in how a tab is erased.
    for tty in [&mut whole, &mut single] {
        type_keys(tty, &[b'\t', 0x7f]);
    }
    assert_eq!(screen(&mut whole), screen(&mut single));
}
