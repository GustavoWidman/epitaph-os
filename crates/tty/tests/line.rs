//! The order in which a serial line sends the output of its terminal and the
//! messages of the kernel.

use tty::line::Queue;
use tty::OUTPUT_LIMIT;

/// Sends everything that may be sent.
fn send(queue: &Queue) -> String {
    let bytes = std::iter::from_fn(|| queue.next()).collect();
    String::from_utf8(bytes).unwrap()
}

fn say(queue: &Queue, message: &str) {
    assert!(queue.begin());
    assert_eq!(queue.say(message.as_bytes()), message.len());
}

#[test]
fn both_come_out_as_they_were_written() {
    let queue = Queue::new();
    say(&queue, "[1]");
    queue.write(b"ab");
    say(&queue, "[2]");
    say(&queue, "[3]");
    queue.write(b"cd");
    say(&queue, "[4]");
    queue.write(b"e");
    assert_eq!(send(&queue), "[1]ab[2][3]cd[4]e");
    assert!(queue.is_empty());
}

#[test]
fn messages_overtake_output_that_is_held() {
    let queue = Queue::new();
    queue.write(b"abc");
    queue.hold(true);
    assert!(queue.is_empty());
    say(&queue, "[1]");
    assert!(!queue.is_empty());
    assert_eq!(send(&queue), "[1]");
    assert_eq!(queue.unsent(), 3);
    queue.hold(false);
    say(&queue, "[2]");
    assert_eq!(send(&queue), "abc[2]");
}

#[test]
fn a_message_stays_whole_when_the_output_goes_on() {
    let queue = Queue::new();
    queue.write(b"abc");
    queue.hold(true);
    say(&queue, "[message]");
    assert_eq!(queue.next(), Some(b'['));
    queue.hold(false);
    assert_eq!(send(&queue), "message]abc");
}

#[test]
fn discarded_output_takes_no_message_with_it() {
    let queue = Queue::new();
    queue.write(b"abc");
    say(&queue, "[1]");
    queue.write(b"def");
    assert_eq!(queue.next(), Some(b'a'));
    queue.discard();
    assert_eq!(queue.unsent(), 0);
    queue.write(b"g");
    assert_eq!(send(&queue), "[1]g");
}

#[test]
fn an_urgent_byte_goes_first_even_past_held_output() {
    let queue = Queue::new();
    queue.write(b"abc");
    queue.hold(true);
    queue.put_first(0x13);
    assert!(!queue.is_empty());
    assert_eq!(send(&queue), "\x13");
    assert_eq!(queue.unsent(), 3);
}

#[test]
fn a_full_queue_takes_no_more() {
    let queue = Queue::new();
    let much = vec![b'x'; OUTPUT_LIMIT + 1];
    assert_eq!(queue.write(&much), OUTPUT_LIMIT);
    assert_eq!(queue.write(b"y"), 0);
    // There is room for messages all the same, until they fill theirs.
    assert!(queue.begin());
    let taken = queue.say(&much);
    assert!(taken > 0 && queue.say(b"y") == 0);
    assert_eq!(send(&queue).len(), OUTPUT_LIMIT + taken);
}

#[test]
fn too_many_places_for_messages_are_refused() {
    let queue = Queue::new();
    let mut wanted = String::new();
    loop {
        queue.write(b"a");
        wanted.push('a');
        if !queue.begin() {
            break;
        }
        assert_eq!(queue.say(b"[]"), 2);
        wanted.push_str("[]");
    }
    // One that is sent makes room for another.
    let start: Vec<u8> = (0..4).filter_map(|_| queue.next()).collect();
    assert_eq!(start, b"a[]a");
    say(&queue, "[last]");
    assert_eq!(send(&queue), wanted[4..].to_string() + "[last]");
}

/// Random writes, messages and sends against a list of all that is to come.
#[test]
fn a_long_run_keeps_the_order() {
    let queue = Queue::new();
    let mut state = 7920_u64;
    let mut random = move |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let (mut wanted, mut sent) = (Vec::new(), Vec::new());
    for round in 0..200_000_u32 {
        let bytes = round.to_le_bytes();
        let bytes = &bytes[..random(4) as usize + 1];
        match random(5) {
            0 | 1 => wanted.extend_from_slice(&bytes[..queue.write(bytes)]),
            2 => {
                while !queue.begin() {
                    sent.extend(queue.next());
                }
                wanted.extend_from_slice(&bytes[..queue.say(bytes)]);
            }
            _ => sent.extend((0..random(6)).filter_map(|_| queue.next())),
        }
    }
    sent.extend(std::iter::from_fn(|| queue.next()));
    assert!(wanted.len() > 100_000);
    assert!(sent == wanted);
}
