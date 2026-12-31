extern crate std;

use std::{format, string::String, vec, vec::Vec};

use crate::{Broken, Opener, Packer, PAGE};

type Page = [u8; PAGE];

/// Numbers in an order that each run has.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }
}

fn page_of(bytes: impl IntoIterator<Item = u8>) -> Page {
    let mut page = [0; PAGE];
    page.iter_mut()
        .zip(bytes)
        .for_each(|(own, byte)| *own = byte);
    page
}

const WORDS: [&str; 24] = [
    "the", "page", "of", "a", "disk", "which", "memory", "is", "in", "kernel", "that", "frame",
    "with", "and", "its", "bytes", "no", "place", "there", "each", "record", "to", "one", "never",
];

/// The pages that the blocks in the repository are of, by their names. What each
/// has must stay as it is.
fn known() -> Vec<(&'static str, Page)> {
    let mut rng = Rng(1);
    let mut text = String::new();
    while text.len() < PAGE {
        text += WORDS[rng.below(rng.0 as usize % 8 + 16)];
        text += [" ", " ", " ", " ", ", ", ". ", "\n"][rng.below(7)];
    }
    let mut lines = String::new();
    while lines.len() < PAGE {
        let (user, score) = (rng.below(100_000), rng.below(1000));
        lines += &format!("{{\"id\": {user}, \"name\": \"user-{user}\", \"score\": 0.{score}}}\n");
    }
    let places = (0..PAGE / 8).flat_map(|at| {
        let word = match at % 6 {
            0 => 0x7f3a_0000_0000 + rng.below(1 << 20) as u64 * 16,
            1 => at as u64,
            2 | 3 => 0,
            4 => 0x7f3a_1234_5678,
            _ => rng.below(300) as u64,
        };
        word.to_le_bytes()
    });
    let places = page_of(places.collect::<Vec<_>>());
    let floats = (0..PAGE / 8).flat_map(|_| (rng.below(1 << 20) as f64 / 977.0).to_le_bytes());
    let floats = page_of(floats.collect::<Vec<_>>());
    let mut sparse = [0; PAGE];
    (0..40).for_each(|_| sparse[rng.below(PAGE)] = rng.next() as u8);
    let mut twice = [0; PAGE];
    let (one, other) = twice.split_at_mut(PAGE / 2);
    one.iter_mut().for_each(|byte| *byte = rng.next() as u8);
    other.copy_from_slice(one);
    // Bytes that no other of the last ones is like, of few kinds.
    let digits = page_of((0..PAGE).map(|_| b'0' + rng.below(10) as u8));
    vec![
        ("text", page_of(text.into_bytes())),
        ("lines", page_of(lines.into_bytes())),
        ("places", places),
        ("floats", floats),
        ("sparse", sparse),
        ("twice", twice),
        ("digits", digits),
        (
            "short-period",
            page_of((0..PAGE).map(|at| b"abcde"[at % 5])),
        ),
        ("filled", [7; PAGE]),
    ]
}

/// What zstd 1.6.0 made of these pages, at the level that the name ends with.
macro_rules! blocks {
    ($($name:literal),* $(,)?) => {
        [$(($name, include_bytes!(concat!("../tests/blocks/", $name)).as_slice()),)*]
    };
}

fn blocks() -> Vec<(&'static str, &'static [u8])> {
    blocks![
        "text.-5",
        "text.1",
        "text.19",
        "lines.1",
        "places.1",
        "sparse.-5",
        "sparse.1",
        "sparse.9",
        "twice.1",
        "short-period.1",
        "filled.1",
        "digits.1",
        "digits.19",
    ]
    .to_vec()
}

fn tools() -> (Packer, Opener) {
    (
        Packer::new().expect("there is memory"),
        Opener::new().expect("there is memory"),
    )
}

/// A page with parts of others, repeats and noise.
fn mixed(rng: &mut Rng, known: &[(&str, Page)]) -> Page {
    let mut page = [0; PAGE];
    let mut at = 0;
    while at < PAGE {
        let len = (1 << rng.below(11)).min(PAGE - at);
        let from = rng.below(PAGE - len + 1);
        match rng.below(8) {
            0 => page[at..at + len].fill(rng.next() as u8),
            1 => {
                let noise = page[at..at + len].iter_mut();
                noise.for_each(|byte| *byte = rng.next() as u8);
            }
            2 | 3 if at > 0 => {
                let back = rng.below(at) + 1;
                (at..at + len).for_each(|at| page[at] = page[at - back]);
            }
            _ => {
                let (_, other) = &known[rng.below(known.len())];
                page[at..at + len].copy_from_slice(&other[from..from + len]);
            }
        }
        at += len;
    }
    page
}

fn packed(packer: &mut Packer, page: &Page) -> Vec<u8> {
    let mut out = vec![0; 2 * PAGE];
    let len = packer.pack(page, &mut out).expect("there is room");
    out.truncate(len);
    out
}

#[test]
#[ignore = "writes the pages that the blocks are made of"]
fn write_known_pages() {
    let to = std::env::temp_dir().join("zstd-pages");
    std::fs::create_dir_all(&to).expect("there is a place for them");
    for (name, page) in known() {
        std::fs::write(to.join(name), page).expect("there is a place for it");
    }
}

#[test]
fn opens_blocks_of_the_other_zstd() {
    let (_, mut opener) = tools();
    let known = known();
    for (name, block) in blocks() {
        let (of, _) = name.rsplit_once('.').expect("it has a level");
        let (_, wanted) = known.iter().find(|(name, _)| *name == of).expect("a page");
        let mut page = [0xaa; PAGE];
        assert_eq!(opener.open(block, &mut page), Ok(()), "{name}");
        assert!(page == *wanted, "{name} is another page");
    }
}

#[test]
fn opens_what_it_packs() {
    let (mut packer, mut opener) = tools();
    let known = known();
    let mut rng = Rng(2);
    let more: Vec<Page> = (0..3000).map(|_| mixed(&mut rng, &known)).collect();
    let mut out = [0; PAGE];
    for page in known.iter().map(|(_, page)| page).chain(&more) {
        let block = packed(&mut packer, page);
        assert_eq!(opener.open(&block, &mut out), Ok(()));
        assert!(out == *page);
        assert!(block.len() < PAGE + 16, "it came to {} bytes", block.len());
    }
}

#[test]
fn packs_about_as_well_as_the_other_zstd() {
    let (mut packer, _) = tools();
    let blocks = blocks();
    let mut long = Vec::new();
    for (name, page) in known() {
        let first = format!("{name}.1");
        let Some((_, other)) = blocks.iter().find(|(name, _)| *name == first) else {
            continue;
        };
        let (own, other) = (packed(&mut packer, &page).len(), other.len());
        if own > other * 11 / 10 + 8 {
            long.push((name, own, other));
        }
    }
    assert!(
        long.is_empty(),
        "the bytes of ours and of the other: {long:?}"
    );
}

#[test]
fn packs_where_there_is_room() {
    let (mut packer, mut opener) = tools();
    for (name, page) in known() {
        let whole = packed(&mut packer, &page).len();
        for room in (0..whole + 8).step_by(7).chain([whole + 8]) {
            let mut out = vec![0; room];
            let Some(len) = packer.pack(&page, &mut out) else {
                assert!(room < whole + 8, "{name} has no room in {room}");
                continue;
            };
            assert!(len >= whole, "{name} is shorter in {room}");
            let mut again = [0; PAGE];
            assert_eq!(opener.open(&out[..len], &mut again), Ok(()));
            assert!(again == page, "{name} is another page in {room}");
        }
    }
}

/// Reads a block with a few changes. It may be right by chance, but nothing else
/// may come of it than a whole page or that it is broken.
#[test]
fn damaged_blocks_are_a_page_or_broken() {
    let (mut packer, mut opener) = tools();
    let known = known();
    let mut rng = Rng(3);
    let mut all: Vec<Vec<u8>> = blocks().iter().map(|(_, block)| block.to_vec()).collect();
    all.extend(known.iter().map(|(_, page)| packed(&mut packer, page)));
    all.extend((0..50).map(|_| packed(&mut packer, &mixed(&mut rng, &known))));
    let mut broken = 0;
    for _ in 0..200_000 {
        let mut block = all[rng.below(all.len())].clone();
        for _ in 0..rng.below(4) + 1 {
            // Most of what there is to break is at the start.
            let end = if rng.below(2) == 0 { 64 } else { block.len() };
            let at = rng.below(end.min(block.len()));
            match rng.below(4) {
                0 => block[at] = rng.next() as u8,
                1 | 2 => block[at] ^= 1 << rng.below(8),
                _ => block.truncate(at + 1),
            }
        }
        broken += look(&mut opener, &block);
    }
    assert!(broken > 100_000, "only {broken} were found out");
}

#[test]
fn random_blocks_are_a_page_or_broken() {
    let (_, mut opener) = tools();
    let mut rng = Rng(4);
    let broken: usize = (0..200_000)
        .map(|_| {
            let most = 1 << rng.below(12);
            let len = rng.below(most);
            let mut block: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // Half of them begin with codes for as many literals as fit.
            if let (0, [first, second, third, ..]) = (rng.below(2), &mut block[..]) {
                *first = *first & 0xf0 | 2;
                *second &= 0x3f;
                *third &= 0x0f;
            }
            look(&mut opener, &block)
        })
        .sum();
    assert!(broken > 190_000, "only {broken} were found out");
}

/// 1 if `block` is broken.
fn look(opener: &mut Opener, block: &[u8]) -> usize {
    let mut page = [0; PAGE];
    match opener.open(block, &mut page) {
        Ok(()) => 0,
        Err(Broken) => 1,
    }
}

#[test]
fn a_block_has_a_whole_page() {
    let (_, mut opener) = tools();
    assert_eq!(look(&mut opener, &[]), 1);
    // No literal and no sequence, and one byte 4096 times.
    assert_eq!(look(&mut opener, &[0, 0]), 1);
    assert_eq!(look(&mut opener, &[0x0d, 0, 1, 7, 0]), 0);
    assert_eq!(look(&mut opener, &[0x0d, 0, 1, 7, 0, 0]), 1);
}
