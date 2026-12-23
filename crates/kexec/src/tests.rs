use epitaph_boot::{
    MEMORY_TYPE_BOOT_DATA as DATA, MEMORY_TYPE_KERNEL_IMAGE as IMAGE,
    MEMORY_TYPE_PAGE_TABLES as TABLES, UEFI_MEMORY_RUNTIME, UEFI_MEMORY_TYPE_ACPI_RECLAIM as ACPI,
    UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE as FIRMWARE, UEFI_MEMORY_TYPE_CONVENTIONAL as FREE,
    UEFI_MEMORY_TYPE_LOADER_DATA as LOADER, UEFI_MEMORY_TYPE_RUNTIME_SERVICES_DATA as RUNTIME,
    UEFI_MEMORY_WB,
};

use super::*;

/// A range by the numbers of its first page and of the one after its last.
fn range(memory_type: u32, start: u64, end: u64) -> EfiMemoryDescriptor {
    EfiMemoryDescriptor {
        memory_type,
        physical_start: start * PAGE_SIZE,
        page_count: end - start,
        attributes: UEFI_MEMORY_WB,
        ..Default::default()
    }
}

fn taken(memory_type: u32, start: u64, end: u64) -> Taken {
    Taken {
        memory_type,
        start: start * PAGE_SIZE,
        pages: end - start,
    }
}

#[test]
fn what_runtime_services_do_not_need_is_free() {
    let runtime = |memory_type, start, end| EfiMemoryDescriptor {
        attributes: UEFI_MEMORY_WB | UEFI_MEMORY_RUNTIME,
        ..range(memory_type, start, end)
    };
    let map = [
        range(ACPI, 100, 110),
        range(FREE, 0, 10),
        range(IMAGE, 10, 20),
        range(TABLES, 20, 21),
        range(LOADER, 21, 40),
        range(FIRMWARE, 50, 80),
        runtime(RUNTIME, 80, 85),
        // Firmware marks other ranges that its services use.
        runtime(FIRMWARE, 85, 90),
        range(FREE, 90, 100),
        range(FREE, 110, 110),
    ];
    let expected = [
        range(FREE, 0, 40),
        range(FREE, 50, 80),
        runtime(RUNTIME, 80, 85),
        runtime(FIRMWARE, 85, 90),
        range(FREE, 90, 100),
        range(ACPI, 100, 110),
    ];
    assert_eq!(without_kernels(map.into_iter()), expected);
}

#[test]
fn the_next_kernel_is_marked() {
    let map = [range(FREE, 0, 40), range(ACPI, 40, 50), range(FREE, 50, 60)];
    let edited = with_kernel(
        &map,
        vec![
            taken(DATA, 59, 60),
            taken(IMAGE, 0, 4),
            taken(IMAGE, 12, 13),
            taken(TABLES, 10, 11),
            taken(IMAGE, 11, 12),
        ],
    );
    let expected = [
        range(IMAGE, 0, 4),
        range(FREE, 4, 10),
        range(TABLES, 10, 11),
        range(IMAGE, 11, 13),
        range(FREE, 13, 40),
        range(ACPI, 40, 50),
        range(FREE, 50, 59),
        range(DATA, 59, 60),
    ];
    assert_eq!(edited.as_deref(), Ok(&expected[..]));
    // Which is all free again for the kernel after it.
    assert_eq!(without_kernels(expected.into_iter()), map);
}

#[test]
fn a_block_may_lie_in_two_ranges() {
    let other = |range| EfiMemoryDescriptor {
        attributes: 0,
        ..range
    };
    let map = [range(FREE, 0, 10), other(range(FREE, 10, 20))];
    let edited = with_kernel(&map, vec![taken(IMAGE, 8, 16)]);
    let expected = [
        range(FREE, 0, 8),
        range(IMAGE, 8, 10),
        other(range(IMAGE, 10, 16)),
        other(range(FREE, 16, 20)),
    ];
    assert_eq!(edited.as_deref(), Ok(&expected[..]));
}

#[test]
fn only_free_memory_can_be_taken() {
    let map = [range(FREE, 5, 10), range(ACPI, 10, 20), range(FREE, 20, 30)];
    for taken in [
        vec![taken(IMAGE, 12, 13)],
        vec![taken(IMAGE, 9, 21)],
        vec![taken(IMAGE, 4, 6)],
        vec![taken(IMAGE, 29, 31)],
        vec![taken(IMAGE, 40, 41)],
        vec![taken(IMAGE, 6, 8), taken(DATA, 7, 9)],
    ] {
        assert!(with_kernel(&map, taken.clone()).is_err(), "{taken:?}");
    }
}

#[test]
fn the_next_kernel_finds_a_place_for_its_notes() {
    use epitaph_boot::map::Layout;

    // 0x8000 frames, on which a kernel notes 0x80 pages, with 0x100 behind.
    let map = [
        range(FREE, 0, 0x80),
        range(ACPI, 0x80, 0x90),
        range(FREE, 0x90, 0x8000),
    ];
    let pages = |range: Range<u64>| range.start / PAGE_SIZE..range.end / PAGE_SIZE;
    let room = room_for_notes(&map, vec![taken(DATA, 0x1000, 0x1080)]).unwrap();
    assert_eq!(pages(room.clone()), 0x90..0x290);

    // Everything but that is in pieces, with each second page taken.
    let kernel: Vec<Taken> = (0..0x4000)
        .map(|page| taken(IMAGE, 2 * page, 2 * page + 1))
        .filter(|taken| !(0x80 * PAGE_SIZE..0x90 * PAGE_SIZE).contains(&taken.start))
        .collect();
    let outside = |taken: &Taken| !room.contains(&taken.start);
    let place = |taken: Vec<Taken>| {
        let map = with_kernel(&map, taken).unwrap();
        Layout::of(map.into_iter()).map(|layout| (layout.notes, layout.room))
    };
    assert!(place(kernel.clone()).is_err());
    let kernel = kernel.into_iter().filter(outside).collect();
    assert_eq!(place(kernel), Ok((0x90..0x110, 0x110..0x210)));
}

#[test]
fn room_for_the_notes_may_be_short() {
    // Enough for once with the room behind, then without, and then not even
    // for that.
    let map = |len: u64| [range(FREE, 0x100, 0x100 + len), range(ACPI, 0x1000, 0x8f80)];
    let room = |len| room_for_notes(&map(len), Vec::new());
    let first = 0x100 * PAGE_SIZE;
    assert_eq!(room(0x18f), Some(first..first + 0x18f * PAGE_SIZE));
    assert_eq!(room(0xc0), Some(first..first + 0x8f * PAGE_SIZE));
    assert_eq!(room(0x40), None);
}

#[test]
fn a_command_line_is_printable() {
    assert_eq!(command_line(b"a=1 \tb\xc3\xa9~\0rest\0"), b"a=1 ?b??~");
    assert_eq!(command_line(b""), b"");
}
