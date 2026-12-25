use klog::{Cursor, Level, Priority, RateLimit, Record, Ring, TEXT_MAX};

const SIZE: usize = 2 * (16 + TEXT_MAX);

fn ring<const COUNT: usize>(messages: [&str; COUNT]) -> Ring<SIZE> {
    let mut ring = Ring::new();
    for message in messages {
        ring.add(
            Priority::kernel(Level::Info),
            1_234_567_890,
            format_args!("{message}"),
        );
    }
    ring
}

fn all(ring: &Ring<SIZE>, from: Cursor) -> Vec<(Record, Vec<u8>)> {
    let mut next = from;
    let mut text = [0; TEXT_MAX];
    let read = || {
        let (record, after) = ring.read(next, &mut text)?;
        next = after;
        Some((record, text[..record.len].to_vec()))
    };
    std::iter::from_fn(read).collect()
}

fn lines(ring: &Ring<SIZE>, from: Cursor) -> String {
    let mut out = Vec::new();
    for (record, text) in all(ring, from) {
        let before = out.len();
        record.write_lines(&text, &mut |bytes| out.extend_from_slice(bytes));
        assert_eq!(out.len() - before, record.lines_len(), "{record:?}");
    }
    String::from_utf8(out).expect("text")
}

#[test]
fn every_line_has_a_priority_and_a_time() {
    let mut ring = ring(["one\ntwo", "three\n", ""]);
    ring.add(
        Priority::kernel(Level::Error),
        12_345_000_000_000,
        format_args!("a {}\n\n", "b"),
    );
    let text = "<6>[    1.234567] one\n<6>[    1.234567] two\n<6>[    1.234567] three\n\
        <6>[    1.234567] \n<3>[12345.000000] a b\n<3>[12345.000000] \n";
    assert_eq!(lines(&ring, Cursor::START), text);
    assert_eq!(ring.lines_len(Cursor::START), text.len());
    assert_eq!(ring.end().number, 4);
}

#[test]
fn a_message_is_one_line_of_a_device() {
    let record = |priority| Record {
        number: 339,
        nanos: 5_140_900_999,
        priority,
        len: 0,
        lines: 1,
    };
    let message = |text: &[u8]| {
        let mut out = Vec::new();
        let record = record(Priority::kernel(Level::Info));
        record.write_message(text, &mut |bytes| out.extend_from_slice(bytes));
        String::from_utf8(out).expect("text")
    };
    assert_eq!(message(b"plain text"), "6,339,5140900,-;plain text\n");
    assert_eq!(message(b""), "6,339,5140900,-;\n");
    assert_eq!(
        message(b"a\\b\nc\x7f \xc3\xa9"),
        "6,339,5140900,-;a\\x5cb\\x0ac\\x7f \\xc3\\xa9\n"
    );
}

#[test]
fn programs_choose_a_priority_but_not_the_kernels() {
    let of = |message: &'static str| {
        let (priority, text) = Priority::of_program(message.as_bytes(), Level::Warning);
        (
            priority.to_string(),
            priority.level(),
            std::str::from_utf8(text).expect("text"),
        )
    };
    let warning = |text| ("12".to_owned(), Level::Warning, text);
    assert_eq!(of("text"), warning("text"));
    assert_eq!(of("<6>text"), ("14".to_owned(), Level::Info, "text"));
    assert_eq!(of("<30>text"), ("30".to_owned(), Level::Info, "text"));
    assert_eq!(of("<>text"), warning("<>text"));
    assert_eq!(of("<6 text"), warning("<6 text"));
    assert_eq!(of("<a>text"), warning("<a>text"));
}

#[test]
fn the_oldest_go_to_make_room() {
    let mut ring = ring([]);
    for number in 0..1000 {
        let text = "x".repeat(number % 300);
        ring.add(
            Priority::kernel(Level::Info),
            number as u64,
            format_args!("{number} {text}"),
        );
        let left = all(&ring, Cursor::START);
        assert_eq!(left.last().expect("the new one").0.number, number as u64);
        for (index, (record, text)) in left.iter().enumerate() {
            assert_eq!(record.number, ring.first().number + index as u64);
            assert_eq!(record.nanos, record.number);
            let count = record.number as usize;
            let expected = format!("{count} {}", "x".repeat(count % 300));
            assert_eq!(String::from_utf8_lossy(text), expected);
        }
    }
    assert!(ring.first().number > 900);
    // One who reads slowly goes on with the oldest.
    assert_eq!(ring.valid(Cursor::START), ring.first());
    assert_eq!(ring.valid(ring.end()), ring.end());
}

#[test]
fn a_message_has_an_end() {
    let long = "x".repeat(3 * TEXT_MAX);
    let ring = ring(["first", &long, &long]);
    let left = all(&ring, Cursor::START);
    assert_eq!(left.last().expect("a message").1, vec![b'x'; TEXT_MAX]);
    assert_eq!(left.len(), 2);
    assert_eq!(left[0].0.number, 1);
}

#[test]
fn text_is_cut_to_what_the_reader_has_room_for() {
    let ring = ring(["message"]);
    let mut text = [0; 4];
    let (record, next) = ring.read(Cursor::START, &mut text).expect("a message");
    assert_eq!((record.len, &text), (7, b"mess"));
    assert_eq!(next, ring.end());
    assert_eq!(ring.read(next, &mut text), None);
}

#[test]
fn readers_get_the_last_messages_that_fit() {
    let ring = ring(["1", "2\n2", "3"]);
    let line = lines(&ring, Cursor::START).len() / 4;
    let last = |room| ring.last(Cursor::START, room).number;
    assert_eq!(last(4 * line), 0);
    assert_eq!(last(4 * line - 1), 1);
    assert_eq!(last(3 * line - 1), 2);
    assert_eq!(last(line), 2);
    assert_eq!(last(line - 1), 3);
    let end = ring.end();
    assert_eq!(ring.last(end, 0), end);
}

#[test]
fn bytes_need_not_be_text() {
    let mut ring = ring([]);
    ring.add_bytes(Priority::kernel(Level::Debug), 0, b"\xff\n\xfe\n");
    let messages = all(&ring, Cursor::START);
    assert_eq!(messages[0].1, b"\xff\n\xfe");
    assert_eq!(messages[0].0.lines, 2);
}

#[test]
fn a_source_speaks_so_often_and_no_more() {
    let mut limit = RateLimit::default();
    let spoke = |limit: &mut RateLimit, now| (0..15).filter(|_| limit.admits(now, 100, 10)).count();
    assert_eq!(spoke(&mut limit, 1000), 10);
    assert_eq!(spoke(&mut limit, 1099), 0);
    assert_eq!(limit.missed, 20);
    assert_eq!(spoke(&mut limit, 1100), 10);
    assert_eq!((0..15).filter(|_| limit.admits(1100, 0, 0)).count(), 15);
}

/// Who asks for a time before the period has a share of it, and does not begin
/// another.
#[test]
fn a_late_question_is_of_the_same_period() {
    let mut limit = RateLimit::default();
    let mut ask = |now| limit.admits(now, 100, 2);
    assert_eq!(
        [1000, 999, 998, 1099].map(&mut ask),
        [true, true, false, false]
    );
    assert!(ask(1100));
}
