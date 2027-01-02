//! The format of the log of `log-writes`, and the order of what is in it.

use abi::Errno;
use mapper::{Entry, LogWrites, Order, Places, Super};

fn drain<T>(order: &mut Order<T>) -> Vec<T> {
    std::iter::from_fn(|| order.take()).collect()
}

#[test]
fn a_line_has_two_devices() {
    let both = LogWrites {
        device: "7:0",
        log: "/dev/log",
    };
    assert_eq!(LogWrites::parse("7:0 /dev/log"), Ok(both));
    assert!(LogWrites::parse("7:0 7:1 and more").is_ok());
    for bad in ["", " ", "7:0"] {
        assert_eq!(LogWrites::parse(bad), Err(Errno::EINVAL), "{bad:?}");
    }
}

#[test]
fn a_mark_is_one_word_that_fits_its_block() {
    assert_eq!(LogWrites::mark("mark here", 512), Ok(&b"here"[..]));
    assert_eq!(LogWrites::mark("MARK here", 512), Ok(&b"here"[..]));
    let long = format!("mark {}", "x".repeat(5000));
    for (block, len) in [(512, 479), (4096, 4063)] {
        assert_eq!(LogWrites::mark(&long, block).map(<[u8]>::len), Ok(len));
    }
    for bad in ["", "mark", "mark two words", "here mark"] {
        assert_eq!(LogWrites::mark(bad, 512), Err(Errno::EINVAL), "{bad:?}");
    }
}

/// The bytes that `replay-log` of xfstests reads.
#[test]
fn records_are_little_endian_fields() {
    let start = Super {
        entries: 0x0102,
        block: 4096,
    };
    assert_eq!(
        start.bytes(),
        *b"rhswfsj\0\x01\0\0\0\0\0\0\0\x02\x01\0\0\0\0\0\0\0\x10\0\0"
    );
    let entry = Entry {
        block: 0x0304,
        blocks: 5,
        flags: Entry::FLUSH | Entry::FUA,
        mark: 6,
    };
    let mut bytes = [0; 32];
    (bytes[0], bytes[1], bytes[8], bytes[16], bytes[24]) = (4, 3, 5, 3, 6);
    assert_eq!(entry.bytes(), bytes);
}

#[test]
fn entries_follow_each_other_until_the_log_is_full() {
    let entry = |blocks, flags| Entry {
        block: 0,
        blocks,
        flags,
        mark: 0,
    };
    let mut places = Places::new(4096, 80);
    assert_eq!((places.entries(), places.last()), (0, 7));
    assert_eq!(places.add(&entry(2, 0)), Some(8));
    assert_eq!(places.add(&entry(1 << 60, Entry::DISCARD)), Some(32));
    assert_eq!(places.add(&entry(0, Entry::MARK)), Some(40));
    assert_eq!(places.add(&entry(2, 0)), Some(48));
    assert_eq!((places.entries(), places.last()), (4, 71));
    // Linux leaves the last block alone.
    assert_eq!(places.add(&entry(0, Entry::FLUSH)), None);
    assert_eq!(places.entries(), 4);
    assert_eq!(Places::new(512, 80).add(&entry(u64::MAX, 0)), None);
    assert_eq!(Places::new(4096, 80).add(&entry(1 << 62, 0)), None);
}

/// The example of Linux's own description: writes a, b and c begin, c and a
/// complete, a flush and the durable write d begin, b, the flush and d
/// complete.
#[test]
fn the_log_has_what_a_power_cut_leaves() {
    let mut order = Order::default();
    order.completed("c");
    order.completed("a");
    let flush = order.flush_begins();
    order.completed("b");
    assert_eq!(order.take(), None);
    order.flush_ends(flush, "flush");
    order.durable("d");
    assert_eq!(drain(&mut order), ["c", "a", "flush", "d"]);
    let flush = order.flush_begins();
    order.flush_ends(flush, "next flush");
    assert_eq!(drain(&mut order), ["b", "next flush"]);
}

/// A flush covers what completed before it began, also if one that began before
/// it is still on its way.
#[test]
fn the_flush_that_ends_first_covers_the_writes_of_others() {
    let mut order = Order::default();
    order.completed("a");
    let first = order.flush_begins();
    order.completed("b");
    let second = order.flush_begins();
    order.completed("c");
    order.flush_ends(second, "second");
    order.durable("mark");
    assert_eq!(drain(&mut order), ["a", "b", "second", "mark"]);
    order.flush_ends(first, "first");
    assert_eq!(drain(&mut order), ["first"]);
    let third = order.flush_begins();
    order.flush_ends(third, "third");
    assert_eq!(drain(&mut order), ["c", "third"]);
}

#[test]
fn a_durable_write_gets_ahead_and_the_end_takes_the_rest() {
    let mut order = Order::default();
    order.completed(1);
    order.durable(2);
    assert_eq!(drain(&mut order), [2]);
    order.release();
    assert_eq!(drain(&mut order), [1]);
}

/// Without room, what is held goes out early, but never as if a flush had
/// been for it that began before it.
#[test]
fn held_writes_make_room() {
    let mut order = Order::default();
    order.completed(1);
    order.pressed();
    order.completed(2);
    assert_eq!(drain(&mut order), [1, 2]);

    let first = order.flush_begins();
    let second = order.flush_begins();
    order.completed(3);
    assert_eq!(order.take(), None);
    order.flush_ends(first, 10);
    assert_eq!(drain(&mut order), [10]);
    order.flush_ends(second, 11);
    assert_eq!(drain(&mut order), [11, 3]);

    order.eased();
    order.completed(4);
    assert_eq!(order.take(), None);
}
