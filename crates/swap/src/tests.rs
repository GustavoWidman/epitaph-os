use alloc::vec;

use abi::Errno;

use super::*;

const UUID: [u8; 16] = *b"0123456789abcdef";

#[test]
fn header_of_mkswap() {
    let page = Header::write(1024, &[], UUID, b"swap");
    let header = Header::parse(&page, 1024, false).unwrap();
    assert_eq!(header.pages, 1024);
    assert_eq!(header.good(), 1023);
    assert_eq!(header.uuid, UUID);
    assert_eq!(header.label, b"swap");
}

#[test]
fn header_takes_the_shorter_size() {
    let page = Header::write(16, &[], UUID, b"");
    assert_eq!(Header::parse(&page, 1 << 20, false).unwrap().pages, 16);
    assert_eq!(Header::parse(&page, 15, false), Err(Errno::EINVAL));
}

#[test]
fn header_of_the_other_byte_order() {
    let mut page = Header::write(64, &[3, 5], UUID, b"");
    for at in [1024, 1028, 1032, 1536, 1540] {
        page[at..at + 4].reverse();
    }
    let header = Header::parse(&page, 64, false).unwrap();
    assert_eq!((header.pages, header.bad), (64, vec![3, 5]));
}

#[test]
fn headers_linux_refuses() {
    let good = Header::write(64, &[], UUID, b"");
    let mut old = good.clone();
    old[4086..].copy_from_slice(b"SWAP-SPACE");
    assert_eq!(Header::parse(&old, 64, false), Err(Errno::EINVAL));
    let mut version = good.clone();
    version[1024] = 2;
    assert_eq!(Header::parse(&version, 64, false), Err(Errno::EINVAL));
    let empty = Header::write(1, &[], UUID, b"");
    assert_eq!(Header::parse(&empty, 64, false), Err(Errno::EINVAL));
    let outside = Header::write(64, &[64], UUID, b"");
    assert_eq!(Header::parse(&outside, 64, false), Err(Errno::EINVAL));
    let header = Header::write(64, &[0], UUID, b"");
    assert_eq!(Header::parse(&header, 64, false), Err(Errno::EINVAL));
    let bad_file = Header::write(64, &[3], UUID, b"");
    assert_eq!(Header::parse(&bad_file, 64, true), Err(Errno::EINVAL));
    let all_bad = Header::write(3, &[1, 2], UUID, b"");
    assert_eq!(Header::parse(&all_bad, 3, false), Err(Errno::EINVAL));
}

#[test]
fn entries_survive_page_tables() {
    for entry in [
        Entry::new(0, 1),
        Entry::new(29, SLOTS - 1),
        Entry::new(7, 12345),
    ] {
        let pte = entry.pte();
        assert_eq!(pte & 1, 0, "present");
        assert_eq!(pte & (1 << 9), 0, "PROT_NONE on x86_64");
        assert_eq!(pte & (1 << 5 | 1 << 6), 0, "accessed or dirty on x86_64");
        assert_eq!(Entry::from_pte(pte), Some(entry));
        assert_eq!(Entry::from_pte(pte | 1 << 5 | 1 << 6), Some(entry));
        assert_eq!(Entry::from_note(entry.note()), Some(entry));
    }
    assert_eq!(Entry::from_pte(0), None);
    assert_eq!(Entry::from_pte(0x1000 | 1), None);
    assert_eq!(Entry::from_note(0), None);
}

#[test]
fn slots_go_out_in_order_and_skip_bad_ones() {
    let mut slots = Slots::new(8, &[2, 3]).unwrap();
    assert_eq!(slots.good(), 5);
    let taken: alloc::vec::Vec<u32> = (0..5).map(|pfn| slots.take(pfn, 0).unwrap()).collect();
    assert_eq!(taken, [1, 4, 5, 6, 7]);
    assert_eq!(slots.take(9, 0), None);
    assert_eq!(slots.used(), 5);
}

#[test]
fn a_slot_is_free_once_nothing_names_it_and_its_frame_went() {
    let mut slots = Slots::new(4, &[]).unwrap();
    let slot = slots.take(40, 7).unwrap();
    assert!(slots.add(slot) && slots.add(slot));
    slots.flushed(slot);
    assert!(slots.start_write(slot, 40));
    slots.end_write(slot, true);
    assert!(slots.get(slot).is_clean());
    assert_eq!(slots.forget(slot), None);
    assert_eq!(slots.remove(slot).1, None);
    let (state, owner) = slots.remove(slot);
    assert_eq!((state.count(), owner), (0, Some(7)));
    assert_eq!(slots.used(), 0);
    assert_eq!(slots.take(41, 0), Some(slot + 1));
}

#[test]
fn a_page_that_an_area_declines_may_go_later() {
    let mut slots = Slots::new(4, &[]).unwrap();
    let slot = slots.take(40, 7).unwrap();
    assert!(slots.add(slot));
    assert!(!slots.get(slot).is_ready(), "CPUs may store to it");
    slots.flushed(slot);
    assert!(slots.get(slot).is_ready());
    assert!(slots.start_write(slot, 40));
    assert!(!slots.get(slot).is_ready());
    slots.declined(slot);
    assert_eq!((slots.busy(), slots.good()), (0, 3));
    let state = slots.get(slot);
    assert!(state.is_ready() && !state.is_clean() && state.frame() == Some(40));
    assert!(slots.start_write(slot, 40));
    slots.end_write(slot, true);
    assert!(slots.get(slot).is_clean());
    // It is read, and leaves the area.
    slots.forget(slot);
    slots.start_read(slot, 41);
    assert_eq!(slots.end_read(slot, true), (None, None));
    slots.is_only_in_frame(slot);
    assert!(slots.get(slot).is_ready());
    assert_eq!(slots.remove(slot).1, None);
    assert_eq!(slots.forget(slot), Some(7));
}

#[test]
fn an_area_in_memory_is_spent_once_it_frees_next_to_nothing() {
    let note = |worth: &Worth, pages: u32, frames: u32, now: u64| {
        (0..pages).for_each(|at| worth.note(u32::from(at < frames), now));
    };
    let worth = Worth::default();
    assert!(!worth.is_spent(0));
    // Half a frame a page, and a row of pages that take one each.
    note(&worth, 1024, 512, 1);
    assert!(!worth.is_spent(1));
    note(&worth, 1023, 1023, 2);
    assert!(!worth.is_spent(2));
    note(&worth, 1, 1, 2);
    assert!(worth.is_spent(2) && worth.is_spent(1_000_000_001));
    assert!(!worth.is_spent(1_000_000_002));
    // A row that frees one frame in 16, and one that frees fewer.
    note(&worth, 1024, 960, 3);
    assert!(!worth.is_spent(3));
    note(&worth, 1024, 961, 4);
    assert!(worth.is_spent(4));
    note(&worth, 1024, 0, 5);
    assert!(!worth.is_spent(5));
    worth.rest(6);
    assert!(worth.is_spent(6));
    note(&worth, 1000, 1000, 7);
    worth.look_again();
    assert!(!worth.is_spent(7));
    note(&worth, 1023, 1023, 7);
    assert!(!worth.is_spent(7));
}

#[test]
fn a_slot_that_failed_is_never_given_out_again() {
    let mut slots = Slots::new(3, &[]).unwrap();
    let slot = slots.take(40, 0).unwrap();
    assert!(slots.add(slot));
    slots.flushed(slot);
    assert!(slots.start_write(slot, 40));
    slots.end_write(slot, false);
    assert!(!slots.get(slot).is_clean());
    slots.remove(slot);
    assert_eq!(slots.forget(slot), Some(0));
    assert!(slots.get(slot).is_bad());
    assert_eq!(slots.good(), 1);
    assert_eq!(slots.take(41, 0), Some(2));
    assert_eq!(slots.take(42, 0), None);
}

#[test]
fn reads_bring_what_follows() {
    let mut slots = Slots::new(16, &[6]).unwrap();
    for pfn in 0..8 {
        let slot = slots.take(pfn, 0).unwrap();
        assert!(slots.add(slot));
        slots.flushed(slot);
        assert!(slots.start_write(slot, pfn));
        slots.end_write(slot, true);
        slots.forget(slot);
    }
    slots.start_read(3, 99);
    let absent: alloc::vec::Vec<u32> = slots.absent(2, 10).collect();
    assert_eq!(absent, [2]);
    let absent: alloc::vec::Vec<u32> = slots.absent(4, 10).collect();
    assert_eq!(absent, [4, 5]);
    assert_eq!(slots.end_read(3, false), (Some(99), None));
    assert_eq!(slots.get(3).frame(), None);
}

#[test]
fn a_slot_is_written_once_its_pusher_flushed_and_only_from_its_frame() {
    let mut slots = Slots::new(4, &[]).unwrap();
    let slot = slots.take(40, 0).unwrap();
    assert!(slots.add(slot));
    assert!(slots.get(slot).is_held());
    assert!(!slots.start_write(slot, 40));
    slots.flushed(slot);
    assert!(!slots.start_write(slot, 41));
    assert!(slots.start_write(slot, 40));
    assert!(!slots.start_write(slot, 40));
    slots.end_write(slot, true);
    assert!(slots.get(slot).is_clean());
}

#[test]
fn a_slot_given_to_another_page_is_not_written_from_an_old_list() {
    // One slot only, so that the next page gets it.
    let mut slots = Slots::new(2, &[]).unwrap();
    let slot = slots.take(40, 0).unwrap();
    assert!(slots.add(slot));
    slots.flushed(slot);
    // A store fault takes the page back before it was written.
    slots.remove(slot);
    assert_eq!(slots.forget(slot), Some(0));
    assert_eq!(slots.take(50, 0), Some(slot));
    assert!(slots.add(slot));
    // The list that named it for frame 40 finds it held, then not its own.
    assert!(!slots.start_write(slot, 40));
    assert!(!slots.start_write(slot, 50));
    slots.flushed(slot);
    assert!(!slots.start_write(slot, 40));
    assert!(slots.start_write(slot, 50));
}

#[test]
fn a_read_that_fails_after_the_last_entry_went_frees_the_slot_and_its_charge() {
    let mut slots = Slots::new(4, &[]).unwrap();
    let slot = slots.take(40, 9).unwrap();
    assert!(slots.add(slot));
    slots.flushed(slot);
    assert!(slots.start_write(slot, 40));
    slots.end_write(slot, true);
    assert_eq!(slots.forget(slot), None);
    slots.start_read(slot, 60);
    assert_eq!(slots.remove(slot).1, None);
    assert_eq!(slots.end_read(slot, false), (Some(60), Some(9)));
    assert_eq!(slots.used(), 0);
}

#[test]
fn a_write_that_fails_after_the_last_entry_went_leaves_a_frame_nobody_names() {
    let mut slots = Slots::new(4, &[]).unwrap();
    let slot = slots.take(40, 9).unwrap();
    assert!(slots.add(slot));
    slots.flushed(slot);
    assert!(slots.start_write(slot, 40));
    assert_eq!(slots.remove(slot).1, None);
    slots.end_write(slot, false);
    let state = slots.get(slot);
    assert!(state.has_failed() && state.is_unnamed() && state.frame() == Some(40));
    assert_eq!(slots.forget(slot), Some(9));
    assert!(slots.get(slot).is_bad());
    assert_eq!(slots.used(), 0);
}

#[test]
fn named_and_busy_slots_are_counted() {
    let mut slots = Slots::new(8, &[]).unwrap();
    let first = slots.take(40, 0).unwrap();
    let second = slots.take(41, 0).unwrap();
    assert_eq!(slots.named(), 0);
    assert!(slots.add(first) && slots.add(first) && slots.add(second));
    assert_eq!(slots.named(), 2);
    slots.flushed(first);
    assert!(slots.start_write(first, 40));
    assert_eq!(slots.busy(), 1);
    slots.end_write(first, true);
    assert_eq!(slots.busy(), 0);
    slots.remove(first);
    assert_eq!(slots.named(), 2);
    slots.remove(first);
    slots.remove(second);
    assert_eq!(slots.named(), 0);
    let in_use: alloc::vec::Vec<u32> = slots.in_use(0..8).map(|(slot, _)| slot).collect();
    assert_eq!(in_use, [first, second]);
    assert_eq!(slots.in_use(second..8).count(), 1);
    assert_eq!(slots.in_use(5..20).count(), 0);
}

#[test]
fn slots_go_on_in_a_table_made_anew() {
    let mut old = Slots::new(100, &[5]).unwrap();
    let taken: vec::Vec<u32> = (0..6).map(|pfn| old.take(pfn, 9).unwrap()).collect();
    assert_eq!(taken, [1, 2, 3, 4, 6, 7]);
    for (at, &slot) in taken.iter().enumerate() {
        (0..=at).for_each(|_| assert!(old.add(slot)));
        old.flushed(slot);
        assert!(old.start_write(slot, at as u32));
        // One is named still when its write fails, and one no longer.
        old.end_write(slot, ![3, 4].contains(&slot));
    }
    (0..4).for_each(|_| _ = old.remove(4));
    assert_eq!(old.forget(4), Some(9));
    assert_eq!(old.entries(), 1 + 2 + 3 + 5 + 6);
    let lost: vec::Vec<u32> = old.lost(0..100, &[5]).collect();
    assert_eq!(lost, [3, 4]);
    assert_eq!(old.lost(4..200, &[5]).count(), 1);

    let mut new = Slots::new(100, &[5]).unwrap();
    assert_eq!(new.lost(0..100, &[5]).count(), 0);
    lost.iter().for_each(|&slot| assert!(new.lose(slot)));
    assert!(!new.lose(4) && !new.lose(0) && !new.lose(5) && !new.lose(100));
    assert_eq!(new.lost(0..100, &[5]).collect::<vec::Vec<_>>(), lost);
    for slot in [6, 1, 6] {
        let is_first = slot == 1 || new.get(slot).count() == 0;
        assert_eq!(new.go_on(slot, 9), Some(is_first));
    }
    for slot in [0, 3, 5, 100] {
        assert_eq!(new.go_on(slot, 9), None);
    }
    assert!(!new.lose(6));
    assert_eq!((new.used(), new.named(), new.entries()), (2, 2, 3));
    assert_eq!(new.good(), 100 - 4);
    // What goes out next is none of them, and they are free at the end.
    assert_eq!(new.take(50, 7), Some(2));
    assert_eq!(new.take(51, 7), Some(7));
    assert_eq!(new.remove(6).1, None);
    assert_eq!(new.remove(6).1, Some(9));
    assert_eq!(new.remove(1).1, Some(9));
}

/// The runs and the slots of a file whose extents start at the KiB `at` of the
/// disk and are `len` KiB long.
fn runs(wanted: u32, extents: &[(u64, u64)]) -> Result<(vec::Vec<(u32, u64)>, u32), Errno> {
    let mut runs = Runs::new(wanted);
    for &(at, len) in extents {
        runs.add(at << 10, len << 10)?;
    }
    runs.finish()
}

#[test]
fn slots_of_extents_on_pages() {
    assert_eq!(runs(8, &[(400, 32)]), Ok((vec![(0, 800)], 8)));
    let two = [(400, 16), (40, 16)];
    assert_eq!(runs(8, &two), Ok((vec![(0, 800), (4, 80)], 8)));
    // The header asks for fewer.
    assert_eq!(runs(6, &two), Ok((vec![(0, 800), (4, 80)], 6)));
    assert_eq!(runs(3, &two), Ok((vec![(0, 800)], 3)));
}

#[test]
fn slots_of_extents_between_pages() {
    // 401..433 has the pages 404..432.
    assert_eq!(runs(8, &[(401, 32)]), Ok((vec![(0, 808)], 7)));
    // An extent that has no whole page, and what follows it.
    let short = [(400, 16), (81, 6), (802, 10)];
    assert_eq!(runs(8, &short), Ok((vec![(0, 800), (4, 1608)], 6)));
    // Extents that are one on the disk.
    assert_eq!(runs(8, &[(401, 5), (406, 27)]), Ok((vec![(0, 808)], 7)));
}

#[test]
fn a_swap_file_needs_a_slot_beside_the_header() {
    for extents in [&[][..], &[(401, 6)], &[(400, 4)], &[(401, 10)]] {
        assert_eq!(runs(8, extents), Err(Errno::EINVAL), "{extents:?}");
    }
}

#[test]
fn balance_of_programs_and_files() {
    let split = |value| {
        let swappiness = Swappiness::new(value);
        (
            swappiness.before_files(1400),
            swappiness.from_mapped_files(1200),
        )
    };
    assert_eq!(split(0), (0, 1200));
    assert_eq!(split(15), (0, 900));
    assert_eq!(split(Swappiness::USUAL), (0, 0));
    assert_eq!(split(100), (400, 0));
    assert_eq!(split(Swappiness::MOST), (1400, 0));
    assert_eq!(split(u32::MAX), split(Swappiness::MOST));
    assert_eq!(Swappiness::new(200).before_files(u64::MAX), u64::MAX);
    let spares = [0, 1, 200].map(|value| Swappiness::new(value).spares_programs());
    assert_eq!(spares, [true, false, false]);
}
