//! What a user at a serial terminal sees and what programs read.

use std::time::Duration;

use abi::{ControlChar, FlushQueue, InputFlags, LocalFlags, OutputFlags, Signal, Winsize};
use tty::{Read, Received, Tty, OUTPUT_CAPACITY};

const DEL: u8 = 0x7f;
const CTRL_C: u8 = 0x03;
const CTRL_D: u8 = 0x04;
const CTRL_U: u8 = 0x15;
const CTRL_V: u8 = 0x16;
const CTRL_W: u8 = 0x17;
const CTRL_Z: u8 = 0x1a;
const CTRL_BACKSLASH: u8 = 0x1c;
const CTRL_R: u8 = 0x12;

fn type_keys(tty: &mut Tty, keys: &[u8]) -> Vec<Received> {
    keys.iter().map(|&key| tty.receive(key)).collect()
}

/// Everything sent to the terminal since the last call.
fn screen(tty: &mut Tty) -> Vec<u8> {
    let mut out = vec![0; tty.pending_output()];
    let n = tty.transmit(&mut out);
    out.truncate(n);
    out
}

fn read(tty: &mut Tty) -> Option<Vec<u8>> {
    let mut buf = [0; 256];
    match tty.read(&mut buf) {
        Read::Done(n) => Some(buf[..n].to_vec()),
        Read::Block { .. } => None,
    }
}

fn update(tty: &mut Tty, change: impl FnOnce(&mut abi::Termios)) {
    let mut termios = tty.termios();
    change(&mut termios);
    tty.set_termios(termios);
}

fn raw_mode(tty: &mut Tty, min: u8, time: u8) {
    update(tty, |t| {
        t.c_iflag &= !(InputFlags::ICRNL | InputFlags::IXON).0;
        t.c_lflag &= !(LocalFlags::ICANON | LocalFlags::ECHO | LocalFlags::ISIG).0;
        t.c_cc[ControlChar::VMIN.0] = min;
        t.c_cc[ControlChar::VTIME.0] = time;
    });
}

#[test]
fn locked_settings_stay_as_they_are() {
    let mut tty = Tty::new();
    let mut locks = tty.locks();
    locks.c_lflag = (LocalFlags::ECHO | LocalFlags::TOSTOP).0;
    locks.c_cc[ControlChar::VINTR.0] = 1;
    tty.set_locks(locks);
    let old = tty.termios();
    update(&mut tty, |t| {
        t.c_lflag ^= (LocalFlags::ECHO | LocalFlags::TOSTOP | LocalFlags::ISIG).0;
        t.c_cc[ControlChar::VINTR.0] = b'a';
        t.c_cc[ControlChar::VQUIT.0] = b'b';
    });
    let mut want = old;
    want.c_lflag ^= LocalFlags::ISIG.0;
    want.c_cc[ControlChar::VQUIT.0] = b'b';
    assert_eq!(tty.termios(), want);

    tty.hang_up();
    assert_eq!((tty.termios(), tty.locks()), (old, locks));
    tty.unlock();
    update(&mut tty, |t| t.c_lflag ^= LocalFlags::ECHO.0);
    assert_eq!(tty.termios().c_lflag, old.c_lflag ^ LocalFlags::ECHO.0);
}

#[test]
fn a_new_tty_has_the_linux_defaults() {
    let termios = Tty::new().termios();
    // `stty -g` on a new Linux tty: 500:5:4bf:8a3b:3:1c:7f:15:4:0:1:0:11:13:1a:0:12:f:17:16:0:...
    assert_eq!(termios.c_iflag, 0x500);
    assert_eq!(termios.c_oflag, 0x5);
    assert_eq!(termios.c_cflag, 0x4bf);
    assert_eq!(termios.c_lflag, 0x8a3b);
    assert_eq!(
        termios.c_cc,
        [
            0x03, 0x1c, 0x7f, 0x15, 0x04, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0,
            0, 0
        ]
    );
}

#[test]
fn enter_releases_the_line_as_typed_with_a_newline() {
    let mut tty = Tty::new();
    let events = type_keys(&mut tty, b"ls -l");
    assert!(events.iter().all(|e| !e.wake_readers && e.transmit));
    assert!(!tty.readable());
    assert_eq!(read(&mut tty), None);

    let enter = tty.receive(b'\r');
    assert!(enter.wake_readers);
    assert!(tty.readable());
    assert_eq!(screen(&mut tty), b"ls -l\r\n");
    assert_eq!(read(&mut tty).unwrap(), b"ls -l\n");
    assert_eq!(read(&mut tty), None);
}

#[test]
fn backspace_erases_the_last_character_on_screen_and_in_the_line() {
    let mut tty = Tty::new();
    type_keys(&mut tty, &[b'h', b'e', b'l', b'o', DEL, b'l', b'o', b'\r']);
    assert_eq!(screen(&mut tty), b"helo\x08 \x08lo\r\n");
    assert_eq!(read(&mut tty).unwrap(), b"hello\n");
}

#[test]
fn backspace_at_the_start_of_a_line_does_nothing() {
    let mut tty = Tty::new();
    type_keys(&mut tty, &[DEL, b'a', b'\r']);
    assert_eq!(screen(&mut tty), b"a\r\n");
    assert_eq!(read(&mut tty).unwrap(), b"a\n");
}

#[test]
fn ctrl_u_erases_the_whole_line() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"rm -rf");
    type_keys(&mut tty, &[CTRL_U]);
    type_keys(&mut tty, b"ls\r");
    let mut expected = b"rm -rf".to_vec();
    expected.extend(b"\x08 \x08".repeat(6));
    expected.extend(b"ls\r\n");
    assert_eq!(screen(&mut tty), expected);
    assert_eq!(read(&mut tty).unwrap(), b"ls\n");
}

#[test]
fn ctrl_u_without_echoke_echoes_the_kill_character_and_a_newline() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_lflag &= !LocalFlags::ECHOKE.0);
    type_keys(&mut tty, &[b'x', b'y', CTRL_U, b'z', b'\r']);
    assert_eq!(screen(&mut tty), b"xy^U\r\nz\r\n");
    assert_eq!(read(&mut tty).unwrap(), b"z\n");
}

#[test]
fn ctrl_w_erases_the_last_word_and_the_punctuation_after_it() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"echo foo bar..");
    type_keys(&mut tty, &[CTRL_W]);
    type_keys(&mut tty, b"baz\r");
    let mut expected = b"echo foo bar..".to_vec();
    expected.extend(b"\x08 \x08".repeat(5));
    expected.extend(b"baz\r\n");
    assert_eq!(screen(&mut tty), expected);
    assert_eq!(read(&mut tty).unwrap(), b"echo foo baz\n");
}

#[test]
fn ctrl_w_erases_trailing_spaces_with_the_word() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"cat file  ");
    type_keys(&mut tty, &[CTRL_W, b'\r']);
    assert_eq!(read(&mut tty).unwrap(), b"cat \n");
}

#[test]
fn ctrl_v_inserts_the_next_character_literally() {
    let mut tty = Tty::new();
    let events = type_keys(&mut tty, &[b'a', CTRL_V, CTRL_C, b'b', CTRL_V, DEL, b'\r']);
    assert!(events.iter().all(|e| e.signal.is_none()));
    assert_eq!(screen(&mut tty), b"a^\x08^Cb^\x08^?\r\n");
    assert_eq!(read(&mut tty).unwrap(), b"a\x03b\x7f\n");
}

#[test]
fn ctrl_v_then_enter_keeps_editing_the_line() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag &= !InputFlags::ICRNL.0);
    type_keys(&mut tty, &[b'a', CTRL_V, b'\n', b'b']);
    assert!(!tty.readable());
    type_keys(&mut tty, b"\n");
    assert_eq!(read(&mut tty).unwrap(), b"a\nb\n");
}

#[test]
fn erasing_an_echoed_control_character_erases_both_columns() {
    let mut tty = Tty::new();
    type_keys(&mut tty, &[CTRL_V, 0x01, DEL]);
    assert_eq!(screen(&mut tty), b"^\x08^A\x08 \x08\x08 \x08");
}

#[test]
fn erasing_a_tab_moves_back_to_where_the_tab_started() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"$ ");
    screen(&mut tty);
    type_keys(&mut tty, b"ab\t");
    type_keys(&mut tty, &[DEL]);
    // The line starts at column 2, so the tab runs from column 4 to 8.
    assert_eq!(screen(&mut tty), b"ab\t\x08\x08\x08\x08");
}

#[test]
fn an_editing_key_tells_how_long_the_line_was() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"one two");
    let edited = |tty: &mut Tty, key| tty.receive(key).edited;
    assert_eq!(edited(&mut tty, b'!'), 0);
    assert_eq!(edited(&mut tty, CTRL_R), 8);
    assert_eq!(edited(&mut tty, DEL), 8);
    assert_eq!(edited(&mut tty, CTRL_W), 7);
    assert_eq!(edited(&mut tty, CTRL_U), 4);
    assert_eq!(edited(&mut tty, CTRL_U), 0);
    assert_eq!(edited(&mut tty, CTRL_R), 0);
}

#[test]
fn ctrl_r_reprints_the_line() {
    let mut tty = Tty::new();
    type_keys(&mut tty, &[b'a', b'b', CTRL_R]);
    assert_eq!(screen(&mut tty), b"ab^R\r\nab");
}

#[test]
fn ctrl_c_sends_sigint_and_discards_the_line() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"sleep 10");
    assert_eq!(screen(&mut tty), b"sleep 10");
    let interrupt = tty.receive(CTRL_C);
    assert_eq!(interrupt.signal, Some(Signal::SIGINT));
    assert!(interrupt.transmit);
    assert_eq!(screen(&mut tty), b"^C");
    assert!(!tty.readable());

    type_keys(&mut tty, b"ls\r");
    assert_eq!(read(&mut tty).unwrap(), b"ls\n");
}

#[test]
fn ctrl_c_discards_released_lines_and_pending_output() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"one\r");
    assert_eq!(tty.write(b"output"), 6);
    assert_eq!(tty.receive(CTRL_C).signal, Some(Signal::SIGINT));
    assert_eq!(screen(&mut tty), b"^C");
    assert_eq!(read(&mut tty), None);
}

#[test]
fn ctrl_backslash_and_ctrl_z_send_sigquit_and_sigtstp() {
    let mut tty = Tty::new();
    assert_eq!(tty.receive(CTRL_BACKSLASH).signal, Some(Signal::SIGQUIT));
    assert_eq!(screen(&mut tty), b"^\\");
    assert_eq!(tty.receive(CTRL_Z).signal, Some(Signal::SIGTSTP));
    assert_eq!(screen(&mut tty), b"^Z");
}

#[test]
fn noflsh_keeps_the_line_across_a_signal() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_lflag |= LocalFlags::NOFLSH.0);
    type_keys(&mut tty, b"ab");
    assert_eq!(tty.receive(CTRL_C).signal, Some(Signal::SIGINT));
    type_keys(&mut tty, b"c\r");
    assert_eq!(read(&mut tty).unwrap(), b"abc\n");
}

#[test]
fn without_isig_ctrl_c_is_input() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_lflag &= !LocalFlags::ISIG.0);
    assert_eq!(tty.receive(CTRL_C).signal, None);
    type_keys(&mut tty, b"\r");
    assert_eq!(read(&mut tty).unwrap(), b"\x03\n");
}

#[test]
fn ctrl_d_at_the_start_of_a_line_reads_as_end_of_file() {
    let mut tty = Tty::new();
    assert!(tty.receive(CTRL_D).wake_readers);
    assert_eq!(screen(&mut tty), b"");
    assert_eq!(read(&mut tty).unwrap(), b"");
    assert_eq!(read(&mut tty), None);
}

#[test]
fn ctrl_d_mid_line_releases_the_partial_line() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"abc");
    type_keys(&mut tty, &[CTRL_D, CTRL_D]);
    assert_eq!(screen(&mut tty), b"abc");
    assert_eq!(read(&mut tty).unwrap(), b"abc");
    assert_eq!(read(&mut tty).unwrap(), b"");
}

#[test]
fn veol_releases_the_line_with_the_character() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_cc[ControlChar::VEOL.0] = b';');
    type_keys(&mut tty, b"a;");
    assert_eq!(read(&mut tty).unwrap(), b"a;");
}

#[test]
fn a_canonical_read_returns_one_line_across_small_buffers() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"hello\rworld\r");
    let mut buf = [0; 4];
    assert_eq!(tty.read(&mut buf), Read::Done(4));
    assert_eq!(&buf, b"hell");
    assert_eq!(tty.bytes_available(), 8);
    assert_eq!(tty.read(&mut buf), Read::Done(2));
    assert_eq!(&buf[..2], b"o\n");
    assert_eq!(read(&mut tty).unwrap(), b"world\n");
}

#[test]
fn raw_mode_with_vmin_1_returns_each_byte_at_once() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 1, 0);
    assert_eq!(tty.read(&mut [0; 16]), Read::Block { timeout: None });
    assert!(!tty.readable());

    let key = tty.receive(b'q');
    assert!(key.wake_readers);
    assert!(!key.transmit);
    assert!(tty.readable());
    assert_eq!(read(&mut tty).unwrap(), b"q");

    type_keys(&mut tty, &[b'\r', CTRL_C, DEL]);
    assert_eq!(read(&mut tty).unwrap(), b"\r\x03\x7f");
    assert_eq!(screen(&mut tty), b"");
}

#[test]
fn raw_mode_waits_for_vmin_bytes() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 3, 0);
    type_keys(&mut tty, b"ab");
    assert!(!tty.readable());
    assert_eq!(read(&mut tty), None);
    type_keys(&mut tty, b"c");
    assert_eq!(read(&mut tty).unwrap(), b"abc");
}

#[test]
fn vtime_times_the_gap_after_the_first_byte() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 3, 5);
    assert_eq!(tty.read(&mut [0; 8]), Read::Block { timeout: None });
    type_keys(&mut tty, b"a");
    assert!(tty.readable());
    assert_eq!(
        tty.read(&mut [0; 8]),
        Read::Block {
            timeout: Some(Duration::from_millis(500))
        }
    );
    let mut buf = [0; 8];
    assert_eq!(tty.read_timed_out(&mut buf), 1);
    assert_eq!(buf[0], b'a');
}

#[test]
fn vmin_0_with_vtime_reads_zero_bytes_after_the_timeout() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 0, 2);
    assert_eq!(
        tty.read(&mut [0; 8]),
        Read::Block {
            timeout: Some(Duration::from_millis(200))
        }
    );
    assert_eq!(tty.read_timed_out(&mut [0; 8]), 0);
    type_keys(&mut tty, b"x");
    assert_eq!(read(&mut tty).unwrap(), b"x");
}

#[test]
fn vmin_0_vtime_0_polls() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 0, 0);
    assert_eq!(read(&mut tty).unwrap(), b"");
}

#[test]
fn raw_mode_echo_shows_control_characters() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 1, 0);
    update(&mut tty, |t| t.c_lflag |= LocalFlags::ECHO.0);
    type_keys(&mut tty, &[b'a', 0x1b, b'\n']);
    assert_eq!(screen(&mut tty), b"a^[\r\n");
}

#[test]
fn leaving_canonical_mode_keeps_typed_bytes() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"one\rtw");
    raw_mode(&mut tty, 1, 0);
    assert_eq!(read(&mut tty).unwrap(), b"one\ntw");
}

#[test]
fn entering_canonical_mode_makes_raw_bytes_the_line_being_edited() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 1, 0);
    type_keys(&mut tty, b"ab");
    tty.set_termios(tty::default_termios());
    assert!(!tty.readable());
    type_keys(&mut tty, &[DEL, b'\r']);
    assert_eq!(read(&mut tty).unwrap(), b"a\n");
}

#[test]
fn echo_off_hides_a_password() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_lflag &= !LocalFlags::ECHO.0);
    type_keys(&mut tty, b"hunter3");
    type_keys(&mut tty, &[DEL, b'2', b'\r']);
    assert_eq!(screen(&mut tty), b"");
    assert_eq!(read(&mut tty).unwrap(), b"hunter2\n");
}

#[test]
fn echonl_echoes_only_the_newline() {
    let mut tty = Tty::new();
    update(&mut tty, |t| {
        t.c_lflag = (LocalFlags(t.c_lflag) & !LocalFlags::ECHO | LocalFlags::ECHONL).0
    });
    type_keys(&mut tty, b"secret\r");
    assert_eq!(screen(&mut tty), b"\r\n");
}

#[test]
fn onlcr_turns_newlines_into_crlf_on_output() {
    let mut tty = Tty::new();
    assert_eq!(tty.write(b"a\nb\n"), 4);
    assert_eq!(screen(&mut tty), b"a\r\nb\r\n");
}

#[test]
fn without_opost_output_passes_through() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_oflag &= !OutputFlags::OPOST.0);
    tty.write(b"a\nb\r");
    assert_eq!(screen(&mut tty), b"a\nb\r");
}

#[test]
fn ocrnl_turns_carriage_returns_into_newlines() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_oflag |= OutputFlags::OCRNL.0);
    tty.write(b"a\r");
    assert_eq!(screen(&mut tty), b"a\n");
}

#[test]
fn echo_and_writes_share_one_stream_in_order() {
    let mut tty = Tty::new();
    tty.write(b"$ ");
    type_keys(&mut tty, b"id\r");
    tty.write(b"uid=0\n");
    assert_eq!(screen(&mut tty), b"$ id\r\nuid=0\r\n");
}

#[test]
fn a_full_transmit_queue_takes_no_more_writes() {
    let mut tty = Tty::new();
    let big = vec![b'x'; OUTPUT_CAPACITY + 10];
    assert_eq!(tty.write(&big), OUTPUT_CAPACITY);
    assert!(!tty.writable());
    assert_eq!(tty.write(b"y"), 0);

    let mut buf = [0; 100];
    assert_eq!(tty.transmit(&mut buf), 100);
    assert!(tty.writable());
    assert_eq!(tty.write(b"y"), 1);
}

#[test]
fn carriage_return_without_icrnl_is_input() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag &= !InputFlags::ICRNL.0);
    type_keys(&mut tty, b"a\r");
    assert!(!tty.readable());
    type_keys(&mut tty, b"\n");
    assert_eq!(read(&mut tty).unwrap(), b"a\r\n");
}

#[test]
fn igncr_drops_carriage_returns() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag |= InputFlags::IGNCR.0);
    type_keys(&mut tty, b"a\r\n");
    assert_eq!(read(&mut tty).unwrap(), b"a\n");
}

#[test]
fn inlcr_turns_newlines_into_carriage_returns() {
    let mut tty = Tty::new();
    raw_mode(&mut tty, 1, 0);
    update(&mut tty, |t| t.c_iflag |= InputFlags::INLCR.0);
    type_keys(&mut tty, b"\n");
    assert_eq!(read(&mut tty).unwrap(), b"\r");
}

#[test]
fn istrip_clears_the_high_bit() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag |= InputFlags::ISTRIP.0);
    type_keys(&mut tty, &[b'a' | 0x80, b'\r']);
    assert_eq!(read(&mut tty).unwrap(), b"a\n");
}

#[test]
fn iutf8_backspace_erases_a_whole_character() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag |= InputFlags::IUTF8.0);
    type_keys(&mut tty, "café".as_bytes());
    type_keys(&mut tty, &[DEL, b'e', b'\r']);
    assert_eq!(screen(&mut tty), "café\x08 \x08e\r\n".as_bytes());
    assert_eq!(read(&mut tty).unwrap(), b"cafe\n");
}

#[test]
fn without_iutf8_backspace_erases_one_byte() {
    let mut tty = Tty::new();
    type_keys(&mut tty, "é".as_bytes());
    type_keys(&mut tty, &[DEL, b'\r']);
    assert_eq!(read(&mut tty).unwrap(), b"\xc3\n");
}

#[test]
fn iutf8_ctrl_w_erases_a_multibyte_word() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag |= InputFlags::IUTF8.0);
    type_keys(&mut tty, "cd über".as_bytes());
    type_keys(&mut tty, &[CTRL_W]);
    screen(&mut tty);
    type_keys(&mut tty, b"\r");
    assert_eq!(read(&mut tty).unwrap(), b"cd \n");
}

#[test]
fn iutf8_tab_erase_counts_a_multibyte_character_as_one_column() {
    let mut tty = Tty::new();
    update(&mut tty, |t| t.c_iflag |= InputFlags::IUTF8.0);
    type_keys(&mut tty, "é\t".as_bytes());
    screen(&mut tty);
    type_keys(&mut tty, &[DEL]);
    assert_eq!(screen(&mut tty), b"\x08".repeat(7));
}

#[test]
fn tcsetsf_flushes_unread_input() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"typeahead\r");
    tty.flush(FlushQueue::TCIFLUSH).unwrap();
    tty.set_termios(tty.termios());
    assert_eq!(read(&mut tty), None);
    assert_eq!(tty.bytes_available(), 0);
}

#[test]
fn tcflsh_flushes_the_selected_queues() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"in\r");
    tty.flush(FlushQueue::TCOFLUSH).unwrap();
    assert_eq!(screen(&mut tty), b"");
    assert_eq!(read(&mut tty).unwrap(), b"in\n");

    type_keys(&mut tty, b"in\r");
    tty.flush(FlushQueue::TCIOFLUSH).unwrap();
    assert_eq!(screen(&mut tty), b"");
    assert_eq!(read(&mut tty), None);

    assert_eq!(tty.flush(FlushQueue(7)), Err(abi::Errno::EINVAL));
}

#[test]
fn fionread_counts_released_input_only() {
    let mut tty = Tty::new();
    type_keys(&mut tty, b"ab\rcd");
    assert_eq!(tty.bytes_available(), 3);
    raw_mode(&mut tty, 1, 0);
    assert_eq!(tty.bytes_available(), 5);
}

#[test]
fn a_window_size_change_sends_sigwinch() {
    let mut tty = Tty::new();
    let size = Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    assert_eq!(tty.set_window_size(size), Some(Signal::SIGWINCH));
    assert_eq!(tty.window_size(), size);
    assert_eq!(tty.set_window_size(size), None);
}

#[test]
fn the_foreground_group_is_kept_for_the_kernel() {
    let mut tty = Tty::new();
    assert_eq!(tty.foreground_group(), None);
    tty.set_foreground_group(Some(42));
    assert_eq!(tty.foreground_group(), Some(42));
}

#[test]
fn a_full_line_drops_characters_but_still_takes_enter() {
    let mut tty = Tty::new();
    type_keys(&mut tty, &vec![b'x'; 5000]);
    type_keys(&mut tty, b"\r");
    let mut buf = vec![0; 8192];
    let Read::Done(n) = tty.read(&mut buf) else {
        panic!("line not released");
    };
    assert_eq!(n, 4096);
    assert_eq!(buf[n - 1], b'\n');
}
