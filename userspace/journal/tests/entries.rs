//! Decode the object stream without using the encoder's offset helpers.
use journal::format::{Encoder, Error, Layout};
use journal::hash::jenkins;
use unit::journal::Id;
use unit::manager::Clock;

fn new(key: u8, limit: u64) -> (Encoder, Vec<u8>) {
    let id = |n| Id::from_bytes([n; 16]).unwrap();
    let layout = Layout::new(id(key), id(2), id(3), limit, 4096).unwrap();
    let mut image = vec![0; layout.minimum()];
    layout.initialize(&mut image).unwrap();
    (Encoder::new(layout), image)
}

fn wide(bytes: &[u8], at: usize) -> usize {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize
}

fn small(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn chain(bytes: &[u8], root: usize, tail: usize) -> Vec<usize> {
    let mut array = wide(bytes, root);
    let mut entries = Vec::new();
    let mut slots = 4;
    while array != 0 {
        assert_eq!(bytes[array], 6);
        assert_eq!(wide(bytes, array + 8), 24 + 4 * slots);
        let next = wide(bytes, array + 16);
        let mut count = 0;
        for slot in 0..slots {
            let entry = small(bytes, array + 24 + 4 * slot);
            if entry != 0 {
                assert_eq!(count, slot);
                assert_eq!(bytes[entry], 3);
                entries.push(entry);
                count += 1;
            }
        }
        if next == 0 {
            assert_eq!(small(bytes, tail), array);
            assert_eq!(small(bytes, tail + 4), count);
        } else {
            assert!(next > array);
            assert_eq!(count, slots);
        }
        slots *= 2;
        array = next;
    }
    entries
}

const CLOCK: Clock = Clock {
    realtime: 100,
    monotonic: 25,
};
const BOOT: &[u8] = b"_BOOT_ID=03030303030303030303030303030303";

#[test]
fn every_reverse_index_agrees_with_a_physical_scan() {
    let (mut encoder, mut image) = new(1, 1 << 20);
    for i in 1..=70 {
        let message = format!("MESSAGE=message {i}");
        let category = format!("KIND={}", i % 2);
        let fields = [
            message.as_bytes(),
            b"KIND=all",
            category.as_bytes(),
            b"KIND=all",
            BOOT,
        ];
        let append = encoder.plan(&image, i * 2, CLOCK, fields).unwrap();
        image.resize(append.end().next_multiple_of(4096), 0);
        let cursor = encoder.publish(&mut image, append).unwrap();
        assert_eq!(
            cursor.xor,
            jenkins(message.as_bytes()) ^ jenkins(category.as_bytes()) ^ jenkins(BOOT)
        );
    }
    let mut objects = [0; 7];
    let mut entries = Vec::new();
    let mut data = Vec::new();
    let mut at = 272;
    loop {
        assert_eq!(at % 8, 0);
        let kind = image[at] as usize;
        objects[kind] += 1;
        let size = wide(&image, at + 8);
        if kind == 1 {
            data.push(at);
        } else if kind == 3 {
            assert_eq!(size, 64 + 4 * 4);
            assert_eq!(&image[at + 40..at + 56], &[3; 16]);
            assert_eq!(wide(&image, at + 16), 2 * (entries.len() + 1));
            let items: Vec<_> = (64..size)
                .step_by(4)
                .map(|i| small(&image, at + i))
                .collect();
            assert!(items.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(items.iter().all(|d| data.contains(d)));
            entries.push(at);
        }
        if at == wide(&image, 136) {
            break;
        }
        at += size.next_multiple_of(8);
    }
    assert_eq!(entries, chain(&image, 176, 256));
    assert_eq!(entries.len(), 70);
    for item in data {
        let mut reverse = vec![wide(&image, item + 40)];
        reverse.extend(chain(&image, item + 48, item + 64));
        assert_eq!(reverse.len(), wide(&image, item + 56));
        let found: Vec<_> = entries
            .iter()
            .copied()
            .filter(|entry| {
                (64..80)
                    .step_by(4)
                    .any(|i| small(&image, entry + i) == item)
            })
            .collect();
        assert_eq!(reverse, found);
    }
    assert_eq!(wide(&image, 96), image.len() - 272);
    assert_eq!(wide(&image, 144), objects.iter().sum());
    assert_eq!(wide(&image, 152), 70);
    assert_eq!(wide(&image, 160), 140);
    assert_eq!(wide(&image, 168), 2);
    assert_eq!(wide(&image, 184), 100);
    assert_eq!(wide(&image, 192), 100);
    assert_eq!(wide(&image, 200), 25);
    assert_eq!(wide(&image, 208), 74);
    assert_eq!(wide(&image, 216), 3);
    assert_eq!(wide(&image, 232), objects[6]);
    assert_eq!(wide(&image, 264), entries[69]);
    assert_eq!(&image[56..72], &[3; 16]);
}

#[test]
fn cursor_is_independent_of_file_key_and_keeps_duplicate_parity() {
    for key in [1, 9] {
        let (mut encoder, mut image) = new(key, 1 << 20);
        let fields = [BOOT, BOOT, b"A=1", b"A=1"];
        let append = encoder.plan(&image, 42, CLOCK, fields).unwrap();
        let cursor = encoder.publish(&mut image, append).unwrap();
        let boot = "03".repeat(16);
        assert_eq!(
            cursor.to_string(),
            format!("s={boot};i=2a;b={boot};m=19;t=64;x=0")
        );
        assert_eq!(wide(&image, 208), 2);
    }
}

#[test]
fn a_rejected_entry_leaves_no_partial_links() {
    let (mut encoder, mut image) = new(1, 53248);
    let append = encoder.plan(&image, 4, CLOCK, [BOOT]).unwrap();
    let stale = encoder.plan(&image, 6, CLOCK, [BOOT]).unwrap();
    encoder.publish(&mut image, append).unwrap();
    let before = image.clone();
    assert_eq!(encoder.publish(&mut image, stale), Err(Error::Invalid));
    assert!(matches!(
        encoder.plan(&image, 4, CLOCK, [BOOT]),
        Err(Error::Invalid)
    ));
    for clock in [
        Clock {
            monotonic: 24,
            ..CLOCK
        },
        Clock {
            realtime: 99,
            ..CLOCK
        },
    ] {
        assert!(matches!(
            encoder.plan(&image, 5, clock, [BOOT]),
            Err(Error::Regressed)
        ));
    }
    let big = format!("MESSAGE={}", "x".repeat(4096));
    assert!(matches!(
        encoder.plan(&image, 5, CLOCK, [BOOT, big.as_bytes()]),
        Err(Error::Full)
    ));
    assert_eq!(image, before);
}

#[test]
fn a_complete_entry_without_room_for_its_main_array_does_not_fit() {
    let (mut encoder, mut image) = new(1, 53248);
    let small = encoder
        .plan(&image, 1, CLOCK, [b"MESSAGE=".as_slice()])
        .unwrap();
    // Leave the last eight bytes of the first 40-byte array outside
    // the arena. The entry and all of its fields still fit.
    let len = image.len() - small.end();
    let message = format!("MESSAGE={}", "x".repeat(len + 8));
    assert!(matches!(
        encoder.plan(&image, 1, CLOCK, [message.as_bytes()]),
        Err(Error::Full)
    ));
    let exact = encoder
        .plan(&image, 1, CLOCK, [&message.as_bytes()[..len + 8]])
        .unwrap();
    assert_eq!(exact.end(), image.len());
    encoder.publish(&mut image, exact).unwrap();
    assert_eq!(wide(&image, 152), 1);
    assert_eq!(chain(&image, 176, 256), [wide(&image, 264)]);
}
