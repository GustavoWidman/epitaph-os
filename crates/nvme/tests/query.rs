//! The commands that a program may send, and those that it may not.

use nvme::Query;

const LOG: u8 = 0x02;
const IDENTIFY: u8 = 0x06;

/// Words 10 to 15 of a command that asks for `len` bytes of a log.
fn log(id: u32, len: u32) -> [u32; 6] {
    let count = len / 4 - 1;
    [count << 16 | id, count >> 16, 0, 0, 0, 0]
}

#[test]
fn a_query_goes_out_as_it_came_but_for_its_memory() {
    let query = Query::parse(LOG, u32::MAX, log(2, 512)).unwrap();
    assert_eq!(query.len(), 512);
    let command = query.command(0x2_0000_3000);
    assert_eq!(command.0[..2], [0x02, u32::MAX]);
    assert_eq!(command.0[2..10], [0, 0, 0, 0, 0x3000, 2, 0, 0]);
    assert_eq!(command.0[10..], log(2, 512));

    let query = Query::parse(IDENTIFY, 1, [0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!(query.len(), 4096);
    assert_eq!(query.command(0x5000).0[..2], [0x06, 1]);
}

#[test]
fn a_log_may_be_read_from_the_middle_and_leave_events_alone() {
    let mut words = log(1, 4096);
    words[0] |= 1 << 15;
    words[2] = 4096;
    assert_eq!(Query::parse(LOG, 0, words).unwrap().command(0).0[12], 4096);
}

#[test]
fn what_is_not_known_to_read_only_is_refused() {
    // Queues, features, aborts, firmware, formats, self-tests, vendors' own.
    for opcode in (0..=u8::MAX).filter(|opcode| ![LOG, IDENTIFY].contains(opcode)) {
        assert_eq!(Query::parse(opcode, 1, log(2, 512)), None, "{opcode:#x}");
    }
    let logs = (0..=255).filter(|&id| Query::parse(LOG, 1, log(id, 512)).is_some());
    assert_eq!(logs.collect::<Vec<_>>(), [1, 2, 3, 5, 6]);
    // What a log does with its own bits.
    assert_eq!(Query::parse(LOG, 1, log(2 | 1 << 8, 512)), None);
}

#[test]
fn a_query_ends_in_its_page() {
    assert!(Query::parse(LOG, 1, log(1, 4096)).is_some());
    assert_eq!(Query::parse(LOG, 1, log(1, 4100)), None);
    // The most that the two halves of the length can say.
    let mut words = log(1, 4);
    words[0] |= 0xffff << 16;
    words[1] = 0xffff;
    assert_eq!(Query::parse(LOG, 1, words), None);
}

#[test]
fn fields_that_mean_nothing_here_are_refused() {
    for (word, bit) in [(1, 16), (4, 0), (4, 23), (5, 0)] {
        let mut words = log(2, 512);
        words[word] |= 1 << bit;
        assert_eq!(Query::parse(LOG, 1, words), None, "bit {bit} of {word}");
    }
    for (word, bit) in [(0, 8), (2, 0), (3, 0), (5, 0)] {
        let mut words = [1, 0, 0, 0, 0, 0];
        words[word] |= 1 << bit;
        assert_eq!(
            Query::parse(IDENTIFY, 0, words),
            None,
            "bit {bit} of {word}"
        );
    }
}

#[test]
fn everyone_may_ask_what_reading_and_writing_take() {
    let structures = (0..=255).filter(|&structure| {
        let query = Query::parse(IDENTIFY, 1, [structure, 0, 0, 0, 0, 0]);
        query.unwrap().is_for_everyone()
    });
    assert_eq!(structures.collect::<Vec<_>>(), [0, 1, 5, 6, 8]);
    assert!(!Query::parse(LOG, 1, log(2, 512)).unwrap().is_for_everyone());
}
