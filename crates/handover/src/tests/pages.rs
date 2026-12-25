use std::collections::BTreeMap;

use crate::{
    page::{self, write_list, Handover, Page, Piece, Pieces, Place, LISTED},
    section::Sum,
    Error, PAGE_SIZE,
};

const PAGE: u64 = PAGE_SIZE as u64;
const AARCH64: u16 = 183;

fn handover() -> Handover {
    let place = |len, checksum, list| Place {
        sum: Sum { len, checksum },
        list,
    };
    Handover {
        machine: AARCH64,
        record: place(0x1234_5678, 0xaabb_ccdd, 0x4000_1000),
        bitmap: place(0x8_0000, 0x1122_3344, 0x4000_2000),
    }
}

/// These bytes are the same for all kernels, so the test has them in full.
#[test]
fn the_page_never_changes() {
    let mut page = [0xff; PAGE_SIZE];
    handover().write(&mut page);
    let mut wanted = b"EPIHAND\0".to_vec();
    wanted.extend([1, 0, 0, 0, 183, 0, 12, 0]);
    wanted.extend([0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0]);
    wanted.extend([0, 0x10, 0, 0x40, 0, 0, 0, 0]);
    wanted.extend([0xdd, 0xcc, 0xbb, 0xaa, 0, 0, 0, 0]);
    wanted.extend([0, 0, 8, 0, 0, 0, 0, 0]);
    wanted.extend([0, 0x20, 0, 0x40, 0, 0, 0, 0]);
    wanted.extend([0x44, 0x33, 0x22, 0x11, 0, 0, 0, 0]);
    wanted.extend(Sum::of(&wanted).checksum.to_le_bytes());
    wanted.resize(PAGE_SIZE, 0);
    assert!(page[..] == wanted[..]);
}

#[test]
fn the_page_comes_back_as_it_was() {
    let mut page = [0; PAGE_SIZE];
    handover().write(&mut page);
    assert_eq!(Handover::read(&page, AARCH64), Ok(handover()));
    let other = Handover::read(&page, 62).unwrap_err();
    assert_eq!(other.to_string(), "handover page: for another CPU");
    for at in 0..68 {
        page[at] ^= 0x10;
        assert!(Handover::read(&page, AARCH64).is_err(), "byte {at}");
        page[at] ^= 0x10;
    }
}

/// Lists by their addresses.
type Lists = BTreeMap<u64, Page>;

/// Lists `pieces` in as many pages as that takes, from address 1 page on.
fn lists(pieces: &[Piece]) -> Lists {
    let chunks = pieces.chunks(LISTED);
    let count = chunks.len() as u64;
    (1..)
        .zip(chunks)
        .map(|(number, chunk)| {
            let next = if number < count { number + 1 } else { 0 };
            let mut page = [0xff; PAGE_SIZE];
            write_list(chunk, next * PAGE, &mut page);
            (number * PAGE, page)
        })
        .collect()
}

fn read(lists: &Lists, len: u64) -> Result<Vec<Piece>, Error> {
    let place = Place {
        sum: Sum { len, checksum: 0 },
        list: PAGE,
    };
    Pieces::of(&place, |at| lists.get(&at)).collect()
}

fn pieces(count: u64) -> Vec<Piece> {
    let piece = |at| Piece {
        start: (at + 1) * 0x10_0000,
        len: (at % 3 + 1) * PAGE,
    };
    (0..count).map(piece).collect()
}

#[test]
fn lists_go_on_in_the_next_page() {
    for count in [1, 2, LISTED as u64, LISTED as u64 + 1, 1000] {
        let pieces = pieces(count);
        let lists = lists(&pieces);
        let len: u64 = pieces.iter().map(|piece| piece.len).sum();
        assert_eq!(read(&lists, len), Ok(pieces.clone()));
        assert_eq!(read(&lists, len - PAGE + 1), Ok(pieces.clone()));
        assert!(read(&lists, len + 1).is_err(), "too short");
        let place = Place {
            sum: Sum { len, checksum: 0 },
            list: PAGE,
        };
        let of_lists = page::lists(&place, pieces.len(), |at| lists.get(&at));
        assert!(of_lists.eq(lists.keys().copied()));
    }
    assert_eq!(read(&Lists::new(), 0), Ok(Vec::new()));
}

#[test]
fn damaged_lists_end() {
    let good = pieces(3);
    let len: u64 = good.iter().map(|piece| piece.len).sum();
    // The last piece goes a whole page past the end.
    assert!(read(&lists(&good), len - PAGE).is_err());
    let odd = |piece| {
        let mut pieces = good.clone();
        pieces[1] = piece;
        read(&lists(&pieces), len).unwrap_err().to_string()
    };
    let piece = |start, len| Piece { start, len };
    for bad in [
        piece(0, PAGE),
        piece(PAGE, 0),
        piece(5, PAGE),
        piece(PAGE, 5),
    ] {
        assert_eq!(odd(bad), "list of pieces: a piece that is no pages");
    }
    let far = piece(u64::MAX - PAGE + 1, PAGE);
    assert_eq!(odd(far), "list of pieces: a piece past the end of memory");

    // A list that leads to itself.
    let mut page = [0; PAGE_SIZE];
    write_list(&[], PAGE, &mut page);
    assert!(read(&Lists::from([(PAGE, page)]), len).is_err());

    // Nothing is at address 0, even if there is RAM.
    let mut page = [0; PAGE_SIZE];
    write_list(&good, 0, &mut page);
    let place = Place {
        sum: Sum { len, checksum: 0 },
        list: 0,
    };
    let mut pieces = Pieces::of(&place, |_| Some(&page));
    let error = pieces.next().unwrap().unwrap_err().to_string();
    assert_eq!(error, "list of pieces: no such list");
}
