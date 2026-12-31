use alloc::{boxed::Box, collections::BTreeMap, rc::Rc, vec, vec::Vec};
use core::cell::Cell;

use super::{
    row::{Piece, Row},
    *,
};

/// A frame that counts how many there are.
struct Counted(Box<[u8; PAGE]>, Rc<Cell<usize>>);

impl Counted {
    fn new(count: &Rc<Cell<usize>>) -> Self {
        count.set(count.get() + 1);
        // What was in memory before must not matter.
        Self(Box::new([0xa5; PAGE]), count.clone())
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.1.set(self.1.get() - 1);
    }
}

impl Frame for Counted {
    fn read(&self, at: usize, out: &mut [u8]) {
        out.copy_from_slice(&self.0[at..at + out.len()]);
    }

    fn write(&mut self, at: usize, data: &[u8]) {
        self.0[at..at + data.len()].copy_from_slice(data);
    }
}

/// Small numbers that look random and are the same each time.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() >> 16) as usize % end
    }
}

fn stream() -> Stream {
    let mut stream = Stream::new().unwrap();
    assert!(!stream.has_zstd());
    assert!(stream.add_zstd(Zstd::new().unwrap()).is_none() && stream.has_zstd());
    stream
}

/// A store with what it needs beside it.
struct Store {
    algorithm: Algorithm,
    shard: Shard<Counted>,
    stream: Stream,
    spare: Spare<Counted>,
    count: Rc<Cell<usize>>,
}

impl Store {
    fn new(pages: u32) -> Self {
        Self::with(pages, Algorithm::Lz4)
    }

    fn with(pages: u32, algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            shard: Shard::new(pages).unwrap(),
            stream: stream(),
            spare: Spare::new(),
            count: Rc::default(),
        }
    }

    fn write(&mut self, page: u32, data: &[u8; PAGE], room: usize) -> Result<(), Short> {
        while self.spare.lacks() {
            self.spare.give(Counted::new(&self.count));
        }
        let written = self.put(page, data, room);
        if written != Err(Short::List) {
            return written;
        }
        self.spare.lengthen().unwrap();
        self.put(page, data, room)
    }

    fn put(&mut self, page: u32, data: &[u8; PAGE], room: usize) -> Result<(), Short> {
        *self.stream.page() = *data;
        let mut whole;
        let what = match self.stream.pack(self.algorithm) {
            Packed::Filled(value) => What::Filled(value),
            Packed::Short(data) => What::Packed(data),
            Packed::Long(page) => {
                let mut frame = Counted::new(&self.count);
                frame.write(0, page);
                whole = Some(frame);
                What::Whole(&mut whole)
            }
        };
        self.shard.put(page, what, room, &mut self.spare)
    }

    fn read(&mut self, page: u32) -> Result<[u8; PAGE], Broken> {
        let got = self.shard.get(page, self.stream.packed())?;
        self.stream.open(got, self.algorithm).copied()
    }

    fn forget(&mut self, page: u32) -> bool {
        self.shard.forget(page, &mut self.spare)
    }

    /// How many frames the store has itself.
    fn frames(&mut self) -> usize {
        self.spare = Spare::new();
        self.count.get()
    }
}

/// A page of which `random` bytes are so, and the others a pattern.
fn page(numbers: &mut Random, random: usize) -> [u8; PAGE] {
    let first = numbers.next() as u8;
    let mut page = [0; PAGE];
    for (at, byte) in page.iter_mut().enumerate() {
        *byte = match at < random {
            true => numbers.next() as u8,
            false => first ^ (at % 7) as u8,
        };
    }
    page
}

#[test]
fn long_lists() {
    let mut row = Row::new(100_000).unwrap();
    let mut spare = None;
    let mut numbers = Random(3);
    let mut model = Vec::new();
    // Over the end of a group, there and back.
    for target in [100_000, 10, 70_000, 0] {
        while model.len() < target {
            if row.make_room(&mut spare) == Err(Short::List) {
                spare = Some(Piece::new().unwrap());
                row.make_room(&mut spare).unwrap();
                assert!(spare.is_none());
            }
            row.make_room(&mut spare).unwrap();
            row.push(model.len() as u32);
            model.push(model.len() as u32);
        }
        while model.len() > target {
            let at = numbers.below(model.len());
            assert_eq!(row.swap_remove(at), Some(model.swap_remove(at)));
        }
        assert_eq!(row.len(), model.len());
        let is_same = |at: usize| row.get(at) == model.get(at);
        assert!((0..=model.len()).all(is_same));
    }
    assert_eq!((row.pop(), row.swap_remove(0)), (None, None));

    // It is never longer than it was made for, but for the end of a group.
    let mut none = Row::<u32>::new(0).unwrap();
    spare = Some(Piece::new().unwrap());
    assert_eq!(none.make_room(&mut spare), Err(Short::Room));
}

#[test]
fn pages_come_back() {
    Algorithm::ALL.into_iter().for_each(come_back);
}

fn come_back(algorithm: Algorithm) {
    let mut numbers = Random(11);
    let mut stream = stream();
    for random in (0..=PAGE).step_by(37) {
        let data = page(&mut numbers, random);
        *stream.page() = data;
        let packed = match stream.pack(algorithm) {
            Packed::Filled(_) => panic!("the page is not the same all over"),
            Packed::Short(packed) => packed.to_vec(),
            Packed::Long(long) => {
                assert!(random > 3000 && *long == data);
                continue;
            }
        };
        assert!(random < 3300 && packed.len() <= LONGEST);
        stream.page().fill(0);
        stream.packed()[..packed.len()].copy_from_slice(&packed);
        let opened = stream.open(Got::Packed(packed.len()), algorithm);
        assert_eq!(opened, Ok(&data));
    }
}

#[test]
fn the_same_all_over() {
    const LZ4: Algorithm = Algorithm::Lz4;
    let mut stream = Stream::new().unwrap();
    assert_eq!(stream.pack(LZ4), Packed::Filled(0));
    for (at, byte) in stream.page().iter_mut().enumerate() {
        *byte = (at % 4) as u8;
    }
    let value = u32::from_le_bytes([0, 1, 2, 3]);
    assert_eq!(stream.pack(LZ4), Packed::Filled(value));
    let last = stream.open(Got::Filled(value), LZ4).unwrap()[PAGE - 4..].to_vec();
    assert_eq!(last, [0, 1, 2, 3]);
    stream.page()[PAGE - 1] = 0;
    assert!(matches!(stream.pack(LZ4), Packed::Short(_)));
}

#[test]
fn a_way_has_a_name() {
    for algorithm in Algorithm::ALL {
        let name = algorithm.name().as_bytes();
        assert_eq!(Algorithm::from_name(name), Some(algorithm));
    }
    assert_eq!(Algorithm::from_name(b"lz4hc"), None);
}

/// A page stays whole, and what is packed is refused.
#[test]
fn zstd_has_to_be_there() {
    let mut stream = Stream::new().unwrap();
    stream.page()[9] = 1;
    assert!(matches!(stream.pack(Algorithm::Zstd), Packed::Long(_)));
    assert_eq!(stream.open(Got::Packed(9), Algorithm::Zstd), Err(Broken));
}

/// What a disk has after any number of writes, discards and writes that found no
/// room is what a map of pages has.
#[test]
fn as_a_map_of_pages() {
    Algorithm::ALL.into_iter().for_each(is_a_map);
}

fn is_a_map(algorithm: Algorithm) {
    const PAGES: usize = 1500;
    let mut store = Store::with(PAGES as u32, algorithm);
    let mut model: BTreeMap<u32, [u8; PAGE]> = BTreeMap::new();
    let mut numbers = Random(5);
    let mut most = 0;
    for round in 0..60_000 {
        let at = numbers.below(PAGES) as u32;
        // Rounds in which it grows, and some in which it shrinks.
        let is_write = numbers.below(8) < if round / 10_000 % 2 == 0 { 6 } else { 2 };
        if is_write {
            let random = [0, 100, 1500, 3000, PAGE][numbers.below(5)];
            let random = numbers.below(random + 1);
            let data = match numbers.below(10) {
                0 => [numbers.next() as u8; PAGE],
                _ => page(&mut numbers, random),
            };
            let room = if numbers.below(8) == 0 { 0 } else { usize::MAX };
            match store.write(at, &data, room) {
                Ok(()) => {
                    model.insert(at, data);
                }
                Err(why) => assert_eq!((why, room), (Short::Room, 0)),
            }
        } else {
            assert_eq!(store.forget(at), model.remove(&at).is_some());
        }
        let look = numbers.below(PAGES) as u32;
        let there = model.get(&look).copied().unwrap_or([0; PAGE]);
        assert!(
            store.read(look) == Ok(there),
            "page {look} in round {round}"
        );
        most = most.max(store.shard.stored().frames);
    }
    assert!(most > 200, "{most}");
    for at in 0..PAGES as u32 {
        let there = model.get(&at).copied().unwrap_or([0; PAGE]);
        assert!(store.read(at) == Ok(there));
    }
    let stored = store.shard.stored();
    assert_eq!(stored.pages, model.len() as u64);
    // Its frames are full but for a part of one for each size, and the ends of
    // the objects.
    let in_use = stored.bytes + (stored.pages - stored.filled) * 68 + 51 * PAGE as u64;
    assert!(stored.frames * PAGE as u64 <= in_use, "{stored:?}");
    let of_table = PAGES.div_ceil(512);
    assert_eq!(store.frames(), stored.frames as usize + of_table);

    for at in 0..PAGES as u32 {
        store.forget(at);
    }
    let ever = store.shard.stored().whole_ever;
    let empty = Stored {
        whole_ever: ever,
        ..Stored::default()
    };
    assert_eq!(store.shard.stored(), empty);
    assert_eq!(store.frames(), of_table);
}

#[test]
fn needs_frames_and_room() {
    let mut store = Store::new(600);
    let mut numbers = Random(9);
    let data = page(&mut numbers, 1000);
    let packed = vec![1; 1000];
    let mut spare = Spare::new();
    let mut put = |spare: &mut _, page, room| {
        let what = What::Packed(&packed);
        store.shard.put(page, what, room, spare)
    };
    assert_eq!(put(&mut spare, 600, 9), Err(Short::Page));
    assert_eq!(put(&mut spare, 1, 0), Err(Short::Room));
    // One for the table, one for the object.
    spare.give(Counted::new(&Rc::default()));
    assert_eq!(put(&mut spare, 1, 9), Err(Short::Frames));
    spare.give(Counted::new(&Rc::default()));
    // The first object of its size starts a list, for which nothing is there
    // unless somebody asks.
    assert_eq!(put(&mut spare, 1, 9), Err(Short::List));
    spare.lengthen().unwrap();
    assert_eq!(put(&mut spare, 1, 9), Ok(()));
    // The next two objects of its size have room there.
    assert_eq!(put(&mut spare, 2, 0), Ok(()));
    assert_eq!(put(&mut spare, 3, 0), Ok(()));
    // Page 512 is in another part of the table.
    assert_eq!(put(&mut spare, 512, 9), Err(Short::Frames));
    assert_eq!(store.shard.stored().pages, 3);

    // A page that finds no room has what it had.
    store.write(7, &data, 9).unwrap();
    let long = page(&mut numbers, PAGE);
    assert_eq!(store.write(7, &long, 0), Err(Short::Room));
    assert!(store.read(7) == Ok(data));
    store.write(7, &long, 1).unwrap();
    assert!(store.read(7) == Ok(long));
}

#[test]
fn gives_all_frames_back() {
    let mut store = Store::new(3000);
    let mut numbers = Random(13);
    for at in 0..3000 {
        let random = numbers.below(PAGE + 1);
        let data = page(&mut numbers, random);
        store.write(at, &data, usize::MAX).unwrap();
    }
    let frames = store.frames();
    assert!(frames > 1000);
    let taken = core::iter::from_fn(|| store.shard.take_frame()).count();
    assert_eq!((taken, store.count.get()), (frames, 0));
}

/// Whatever becomes of the bytes in the store, a page that it gives is one or
/// is [`Broken`], and nothing fails for good.
#[test]
fn broken_bytes() {
    Algorithm::ALL.into_iter().for_each(is_whole_or_broken);
}

fn is_whole_or_broken(algorithm: Algorithm) {
    const PAGES: usize = 700;
    let mut numbers = Random(17);
    let mut broken = 0;
    for _ in 0..60 {
        let mut store = Store::with(PAGES as u32, algorithm);
        for at in 0..PAGES as u32 {
            let most = [200, 2000, PAGE][numbers.below(3)];
            let random = numbers.below(most);
            let data = page(&mut numbers, random);
            store.write(at, &data, usize::MAX).unwrap();
        }
        for _ in 0..300 {
            store.shard.damage(|frame| {
                let at = numbers.below(PAGE);
                let mut byte = [0];
                frame.read(at, &mut byte);
                frame.write(at, &[byte[0] ^ 1 << numbers.below(8)]);
                numbers.below(40) != 0
            });
        }
        for _ in 0..3000 {
            let at = numbers.below(PAGES) as u32;
            match numbers.below(4) {
                0 => {
                    let random = numbers.below(PAGE);
                    let data = page(&mut numbers, random);
                    if store.write(at, &data, usize::MAX).is_ok() {
                        broken += usize::from(store.read(at) != Ok(data));
                    }
                }
                1 => {
                    store.forget(at);
                    assert!(store.read(at) == Ok([0; PAGE]));
                }
                _ => broken += usize::from(store.read(at).is_err()),
            }
        }
    }
    assert!(broken > 1000, "{broken}");
}

/// Bytes that no page came to are not read past their end.
#[test]
fn packed_bytes_of_anybody() {
    let mut numbers = Random(19);
    let mut stream = Stream::new().unwrap();
    let mut good = 0;
    for _ in 0..200_000 {
        let random = numbers.below(300);
        *stream.page() = page(&mut numbers, random);
        let len = match stream.pack(Algorithm::Lz4) {
            Packed::Short(packed) => packed.len(),
            _ => continue,
        };
        for _ in 0..1 + numbers.below(4) {
            let at = numbers.below(len);
            stream.packed()[at] = numbers.next() as u8;
        }
        let len = numbers.below(len + 1) + numbers.below(2) * 7;
        good += usize::from(stream.open(Got::Packed(len), Algorithm::Lz4).is_ok());
    }
    assert!(good < 200_000);
    for algorithm in Algorithm::ALL {
        let opened = stream.open(Got::Packed(PAGE * 3), algorithm);
        assert_eq!(opened, Err(Broken));
    }
}

/// Another shard with the frames of `store`, which has none afterwards.
fn moved(mut store: Store, pages: u32) -> Store {
    let left = store.shard.leave();
    let mut frames = Vec::new();
    for list in List::all() {
        let places = store.shard.places(list);
        // In pieces, as a record has them.
        for from in (0..places).step_by(5) {
            let until = places.min(from + 5);
            store.shard.frames_at(list, from..until, |what, frame| {
                frames.push((list, what, Counted(frame.0.clone(), frame.1.clone())));
            });
        }
    }
    let count = store.count.clone();
    count.set(count.get() + frames.len());
    let stored = store.shard.stored();
    let mut new = Store::new(pages);
    for (list, what, frame) in frames {
        new.shard.take_again(list, what, frame).unwrap();
    }
    new.shard.go_on(&left).unwrap();
    assert_eq!(new.shard.stored(), stored);
    new.count = count;
    while store.shard.take_frame().is_some() {}
    new
}

#[test]
fn goes_on_with_its_frames() {
    const PAGES: u32 = 2000;
    let mut store = Store::new(PAGES);
    let mut numbers = Random(23);
    let mut model = BTreeMap::new();
    for _ in 0..4 {
        for _ in 0..2500 {
            // Some of the table stays empty.
            let at = numbers.below(PAGES as usize * 2 / 3) as u32;
            if numbers.below(3) == 0 {
                assert_eq!(store.forget(at), model.remove(&at).is_some());
                continue;
            }
            let random = numbers.below(PAGE + 1);
            let data = page(&mut numbers, random);
            store.write(at, &data, usize::MAX).unwrap();
            model.insert(at, data);
        }
        store = moved(store, PAGES);
        for at in 0..PAGES {
            let wanted = model.get(&at).copied().unwrap_or([0; PAGE]);
            assert!(store.read(at) == Ok(wanted), "{at}");
        }
    }
    let frames = store.frames();
    let taken = core::iter::from_fn(|| store.shard.take_frame()).count();
    assert_eq!((taken, store.count.get()), (frames, 0));
}

#[test]
fn a_frame_has_its_place() {
    let count = Rc::default();
    let frame = || Counted::new(&count);
    let mut store = Store::new(ENTRIES as u32 * 2);
    let mut take = |list, what| store.shard.take_again(list, what, frame());
    assert_eq!(take(List::Table, 1), Ok(()));
    for (list, what) in [
        (List::Table, 1),
        (List::Table, 2),
        (List::Objects(SIZES), 0),
    ] {
        assert_eq!(take(list, what), Err(Misplaced::Broken));
    }
    // More pages than the shard has.
    let whole = (0..200_000).find_map(|page| take(List::Whole, page).err());
    assert_eq!(whole, Some(Misplaced::Broken));

    // 65 objects of 64 bytes are in two frames.
    let left = |count| Left {
        stored: Stored::default(),
        objects: core::array::from_fn(|size| if size == 0 { count } else { 0 }),
    };
    let mut store = Store::new(100);
    for _ in 0..2 {
        store
            .shard
            .take_again(List::Objects(0), 0, frame())
            .unwrap();
    }
    assert_eq!(store.shard.go_on(&left(64)), Err(Broken));
    assert_eq!(store.shard.go_on(&left(129)), Err(Broken));
    assert_eq!(store.shard.go_on(&left(65)), Ok(()));
}

/// The bytes in the frames, with those of one more kernel in mind.
#[test]
fn the_form_of_all_kernels() {
    let mut store = Store::new(100);
    let write = |store: &mut Store, at, what: What<'_, Counted>| {
        while store.spare.lacks() {
            store.spare.give(Counted::new(&store.count));
        }
        store.spare.lengthen().unwrap();
        store.shard.put(at, what, 9, &mut store.spare).unwrap();
    };
    write(&mut store, 3, What::Filled(0x0102_0304));
    write(&mut store, 4, What::Packed(&[7; 70]));
    write(&mut store, 6, What::Packed(&[8; 100]));
    let mut whole = Some(Counted::new(&store.count));
    write(&mut store, 5, What::Whole(&mut whole));
    let bytes = |list, at: usize| {
        let mut bytes = Vec::new();
        store.shard.frames_at(list, 0..1, |_, frame| {
            bytes.extend_from_slice(&frame.0[at..at + 8]);
        });
        bytes
    };
    let table = [3, 4, 5, 6].map(|page| bytes(List::Table, page * 8));
    assert_eq!(table[0], [4, 3, 2, 1, 0, 0, 0, 0x40]);
    assert_eq!(table[1], [0, 0, 0, 0, 70, 0, 0, 0x80]);
    assert_eq!(table[2], [0, 0, 0, 0, 0, 0, 0, 0xc0]);
    assert_eq!(table[3], [1, 0, 0, 0, 100, 0, 0, 0x80]);
    // Both are of the second size, 128 bytes.
    assert_eq!(bytes(List::Objects(1), 0), [4, 0, 0, 0, 7, 7, 7, 7]);
    assert_eq!(bytes(List::Objects(1), 128), [6, 0, 0, 0, 8, 8, 8, 8]);
}

/// A page whose bytes are broken takes no other one with it.
#[test]
fn a_broken_page_is_alone() {
    const PAGES: u32 = 64;
    let mut numbers = Random(29);
    let pages: Vec<_> = (0..PAGES).map(|_| page(&mut numbers, 1000)).collect();
    let mut store = Store::new(PAGES);
    for (at, data) in (0..).zip(&pages) {
        store.write(at, data, usize::MAX).unwrap();
    }
    store.shard.damage(|table| {
        // The entry of page 9 has no such kind and length, that of page 11 is
        // of an object that is another page's, and that of page 13 of one that
        // is not there.
        table.write(9 * 8, &[0xff; 8]);
        let mut other = [0; 8];
        table.read(12 * 8, &mut other);
        table.write(11 * 8, &other);
        table.write(13 * 8, &[0xff; 4]);
        false
    });
    for (at, data) in (0..).zip(&pages) {
        let wanted = match at {
            9 | 11 | 13 => Err(Broken),
            _ => Ok(*data),
        };
        assert!(store.read(at) == wanted, "{at}");
    }
    // They can be written again.
    for at in [9, 11, 13] {
        store.write(at, &pages[0], usize::MAX).unwrap();
        assert!(store.read(at) == Ok(pages[0]), "{at}");
    }
}
