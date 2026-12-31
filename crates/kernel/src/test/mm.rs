use alloc::{
    alloc::{alloc, dealloc, realloc},
    boxed::Box,
    collections::BTreeMap,
    vec,
    vec::Vec,
};
use core::{alloc::Layout, arch::asm, hint::black_box, ptr::NonNull, slice, time::Duration};

use abi::Errno;
use epitaph_boot::map::FRAME_NOTE_SIZE;
use vfs::Page;

use super::{check, memory::Memory, storage::short_of_memory, Test, TestResult};
use crate::mm::{
    self, asked,
    frame::{self, FrameState, Purpose},
    paging::{self, PageFlags},
    stack::{KernelStack, LARGE_STACK_PAGES},
    PhysAddr, Row, VirtAddr, PAGE_SIZE,
};

pub(super) const TESTS: &[Test] = &[
    ("memory_routines", memory_routines),
    ("copied_keys", copied_keys),
    ("heap_churn", heap_churn),
    ("heap_objects", heap_objects),
    ("frame_blocks", frame_blocks),
    ("page_at_zero", page_at_zero),
    ("touched_notes", touched_notes),
    ("scattered_buffers", scattered_buffers),
    ("largest_buffers", largest_buffers),
    ("asked_memory", asked_memory),
    ("pages_in_rows", pages_in_rows),
    ("map_round_trip", map_round_trip),
    ("addresses_in_blocks", addresses_in_blocks),
    ("returns_memory", returns_memory),
    ("spared_stacks", spared_stacks),
    ("one_object_left", one_object_left),
    ("addresses_of_failed_stacks", addresses_of_failed_stacks),
    ("unshared_last_pages", unshared_last_pages),
    ("slabs_of_cached_pages", slabs_of_cached_pages),
];

/// `memcpy`, `memmove`, `memset` and `memcmp` of every length that takes a
/// path of its own, at every alignment, against a byte at a time, with the
/// bytes around them.
fn memory_routines() -> TestResult {
    const SPAN: usize = 1600;
    let lengths = || (0..=300).chain([511, 512, 513, 1000, 1024]);
    let fresh: Vec<u8> = (0..SPAN).map(|at| (at * 7 % 251) as u8).collect();
    let mut memory = fresh.clone();
    for len in lengths() {
        // Never from an address to one of the same alignment, where the bytes
        // are alike.
        for (from, to) in (0..16).map(|at| (64 + at, 64 + (7 * at + 3) % 16)) {
            memory.copy_from_slice(&fresh);
            memory[to..to + len].copy_from_slice(&fresh[from..from + len]);
            let copied = |at: usize| match at.checked_sub(to) {
                Some(offset) if offset < len => fresh[from + offset],
                _ => fresh[at],
            };
            check((0..SPAN).all(|at| memory[at] == copied(at)), "memcpy")?;
        }
        // Over itself, to both sides, by less and more than a block.
        for (from, to) in [1, 7, 8, 16, 33, 64, 100]
            .into_iter()
            .flat_map(|by| [(200, 200 + by), (200 + by, 200)])
        {
            memory.copy_from_slice(&fresh);
            memory.copy_within(from..from + len, to);
            let moved = |at: usize| match at.checked_sub(to) {
                Some(offset) if offset < len => fresh[from + offset],
                _ => fresh[at],
            };
            check((0..SPAN).all(|at| memory[at] == moved(at)), "memmove")?;
        }
        for (start, byte) in (64..80).zip([0, 0xa5].into_iter().cycle()) {
            memory.copy_from_slice(&fresh);
            memory[start..start + len].fill(byte);
            let set = |at: usize| match at.checked_sub(start) {
                Some(offset) if offset < len => byte,
                _ => fresh[at],
            };
            check((0..SPAN).all(|at| memory[at] == set(at)), "memset")?;
        }
        // One byte differs, or none, and those after the end do.
        for (from, to) in (0..8).map(|at| (64 + at, 64 + (3 * at + 1) % 8)) {
            memory.copy_from_slice(&fresh);
            memory[to..to + len].copy_from_slice(&fresh[from..from + len]);
            memory[to + len] = !fresh[from + len];
            check(memory[to..to + len] == fresh[from..from + len], "memcmp")?;
            for at in (0..len).filter(|at| len <= 64 || *at % 31 == 0) {
                for by in [1, 0x80] {
                    let (old, new) = (memory[to + at], memory[to + at].wrapping_add(by));
                    memory[to + at] = new;
                    let order = memory[to..to + len].cmp(&fresh[from..from + len]);
                    check(order == new.cmp(&old), "memcmp")?;
                    memory[to + at] = old;
                }
            }
        }
    }
    Ok(())
}

/// Copies so many bytes to the first address from the second.
type Copy = unsafe extern "C" fn(*mut u8, *const u8, usize);

unsafe extern "C" fn copy_block(to: *mut u8, from: *const u8, len: usize) {
    // SAFETY: the caller has the memory at both.
    let (to, from) = unsafe {
        (
            slice::from_raw_parts_mut(to, len),
            slice::from_raw_parts(from, len),
        )
    };
    to.copy_from_slice(from);
}

unsafe extern "C" fn copy_long_key(to: *mut u8, from: *const u8, len: usize) {
    // SAFETY: the caller has the memory at both.
    let (to, from) = unsafe {
        (
            slice::from_raw_parts_mut(to, len),
            slice::from_raw_parts(from, len),
        )
    };
    random::copy_long_key(to, from);
}

/// What is in the registers that `copy` may change once it has copied `from`.
fn registers_after(copy: Copy, to: &mut [u8], from: &[u8]) -> [u64; 18] {
    assert_eq!(to.len(), from.len());
    let mut registers = [0; 18];
    // SAFETY: there is memory at both, and room for every register.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "blr {copy}",
            "stp x0, x1, [x20]",
            "stp x2, x3, [x20, #16]",
            "stp x4, x5, [x20, #32]",
            "stp x6, x7, [x20, #48]",
            "stp x8, x9, [x20, #64]",
            "stp x10, x11, [x20, #80]",
            "stp x12, x13, [x20, #96]",
            "stp x14, x15, [x20, #112]",
            "stp x16, x17, [x20, #128]",
            copy = in(reg) copy,
            in("x20") registers.as_mut_ptr(),
            inout("x0") to.as_mut_ptr() => _,
            inout("x1") from.as_ptr() => _,
            inout("x2") from.len() => _,
            clobber_abi("C"),
        );
    }
    // SAFETY: as above.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "call {copy}",
            "mov [r12], rax",
            "mov [r12 + 8], rcx",
            "mov [r12 + 16], rdx",
            "mov [r12 + 24], rsi",
            "mov [r12 + 32], rdi",
            "mov [r12 + 40], r8",
            "mov [r12 + 48], r9",
            "mov [r12 + 56], r10",
            "mov [r12 + 64], r11",
            copy = in(reg) copy,
            in("r12") registers.as_mut_ptr(),
            inout("rdi") to.as_mut_ptr() => _,
            inout("rsi") from.as_ptr() => _,
            inout("rdx") from.len() => _,
            clobber_abi("C"),
        );
    }
    registers
}

/// A copy of a block leaves some of it in registers. That of a key leaves
/// nothing there, however long it is.
fn copied_keys() -> TestResult {
    // No byte is a zero, as every address and every number has some, or a 255.
    let key: Vec<u8> = (0..4200).map(|at| (at * 7 % 251) as u8 + 1).collect();
    let mut room = vec![0; key.len()];
    for len in (8..=300).chain([511, 512, 1000, 4096]) {
        for start in [0, 3, 8] {
            let from = &key[start..start + len];
            let to = &mut room[5 * start % 16..][..len];
            let mut is_left_by = |copy| {
                let registers = registers_after(copy, to, from);
                registers
                    .iter()
                    .any(|word| from.windows(8).any(|bytes| *bytes == word.to_ne_bytes()))
            };
            check(is_left_by(copy_block), "a copied block is in no register")?;
            check(!is_left_by(copy_long_key), "a register has a part of a key")?;
            check(*to == *from, "a key is copied to something else")?;
        }
    }
    Ok(())
}

/// Compares the memory of the machine in up to ten rounds, of which one that
/// finds it as it should be is enough: another thread may take or give back
/// some beside a round, but not beside each. What a test keeps is missing after
/// each. Any other error of `round` ends this at once.
fn in_one_round(mut round: impl FnMut() -> Result<TestResult, &'static str>) -> TestResult {
    let mut found = Ok(());
    for _ in 0..10 {
        found = round()?;
        if found.is_ok() {
            break;
        }
    }
    found
}

fn returns_memory() -> TestResult {
    // The first mapping in the dynamic region allocates intermediate tables
    // that stay for good, so it runs before the baseline is taken.
    map_round_trip()?;
    in_one_round(|| {
        let before = Memory::at_rest()?;

        heap_churn()?;
        heap_objects()?;
        frame_blocks()?;
        pages_in_rows()?;
        map_round_trip()?;

        Ok(before.is_back())
    })
}

/// One object that a test leaves in a slab of its own is a leak. The page of
/// that slab is none if as many objects are there as before.
fn one_object_left() -> TestResult {
    let new = || black_box(Box::new([0u64; 40]));
    in_one_round(|| {
        let old = new();
        let before = Memory::at_rest()?;
        // The first ones go to slabs that have room, and the last to a new one.
        let mut taken: Vec<_> = (0..1000).map(|_| new()).collect();
        let last = taken.pop();
        drop(taken);
        let is_seen = before.missing().is_some();
        drop(old);
        let with_as_many = before.is_back();
        drop(last);
        Ok(check(is_seen, "an object left behind was not seen").and(with_as_many))
    })
}

fn heap_churn() -> TestResult {
    let boxes: Vec<Box<[u64; 4]>> = (0..2000u64).map(|i| Box::new([i; 4])).collect();
    check(
        boxes
            .iter()
            .enumerate()
            .all(|(i, b)| b.iter().all(|&v| v == i as u64)),
        "boxed values changed",
    )?;
    drop(boxes);

    for round in 0..4u8 {
        let sizes = [
            1,
            8,
            24,
            100,
            500,
            1000,
            1024,
            1025,
            3000,
            4096,
            10_000,
            70_000,
            1 << 20,
        ];
        let buffers: Vec<Vec<u8>> = sizes
            .iter()
            .enumerate()
            .map(|(i, &size)| vec![round.wrapping_add(i as u8); size])
            .collect();
        for (i, buffer) in buffers.iter().enumerate() {
            let expected = round.wrapping_add(i as u8);
            check(
                buffer[0] == expected && buffer[buffer.len() - 1] == expected,
                "mixed-size buffer changed",
            )?;
        }
    }

    let mut grown = Vec::new();
    for value in 0..200_000u64 {
        grown.push(value);
    }
    check(
        grown.iter().sum::<u64>() == 199_999 * 200_000 / 2,
        "grown vector lost elements",
    )?;
    drop(grown);

    let mut map = BTreeMap::new();
    for key in 0..5000u64 {
        map.insert(key * 7919 % 10_007, key);
    }
    check(map.len() == 5000, "map lost entries")?;
    for key in 0..2500u64 {
        map.remove(&(key * 7919 % 10_007));
    }
    check(
        map.len() == 2500 && map.get(&(4999 * 7919 % 10_007)) == Some(&4999),
        "map removal went wrong",
    )?;
    drop(map);

    for round in 0..32u8 {
        let buffer = vec![round; 1 << 20];
        check(
            buffer[0] == round && buffer[(1 << 20) - 1] == round,
            "large buffer changed",
        )?;
    }
    let largest = vec![7u8; PAGE_SIZE << frame::MAX_ORDER];
    check(largest[largest.len() - 1] == 7, "largest buffer changed")
}

/// Objects of every size the heap has slabs for lie where their alignment
/// wants them and keep to themselves, and one that grows keeps its contents.
fn heap_objects() -> TestResult {
    const LARGEST: usize = 3 * PAGE_SIZE / 2;
    for align in (0..=PAGE_SIZE.ilog2()).map(|bits| 1usize << bits) {
        let sizes = (1..LARGEST).step_by(if align <= 16 { 13 } else { 190 });
        let mut objects = Vec::new();
        for (number, size) in sizes.flat_map(|size| [size; 3]).enumerate() {
            let layout = Layout::from_size_align(size, align).map_err(|_| "no such layout")?;
            // SAFETY: the size is not zero.
            let at = unsafe { alloc(layout) };
            check(!at.is_null(), "no memory for an object")?;
            check(at.addr().is_multiple_of(align), "an object is misaligned")?;
            // SAFETY: the object is the test's.
            unsafe { at.write_bytes(number as u8, size) };
            objects.push((at, layout));
        }
        for (number, (at, layout)) in objects.iter_mut().enumerate() {
            let grown = layout.size() + 100;
            // SAFETY: the object came from `alloc` with the layout, and
            // `realloc` keeps its contents.
            let same = unsafe {
                *at = realloc(*at, *layout, grown);
                check(!at.is_null(), "no memory for an object that grows")?;
                (0..layout.size()).all(|byte| at.add(byte).read() == number as u8)
            };
            check(same, "an object changed")?;
            *layout = Layout::from_size_align(grown, align).map_err(|_| "no such layout")?;
        }
        for (at, layout) in objects {
            // SAFETY: as above.
            unsafe { dealloc(at, layout) };
        }
    }
    Ok(())
}

fn frame_blocks() -> TestResult {
    let mut blocks = Vec::new();
    for order in [0, 1, 2, 5, 8, frame::MAX_ORDER] {
        for copy in 0..3u8 {
            let block = frame::alloc_frames(order).ok_or("frame allocation failed")?;
            check(
                block.as_u64() % (PAGE_SIZE << order) as u64 == 0,
                "block is misaligned",
            )?;
            let info = frame::page_info(block);
            check(
                info.state() == FrameState::Allocated
                    && info.order() == order
                    && info.refcount() == 1,
                "allocated block has wrong metadata",
            )?;
            let bytes = (PAGE_SIZE << order) as u64;
            let marker = order as u8 * 16 + copy;
            unsafe {
                block.to_virt().as_ptr::<u8>().write(marker);
                PhysAddr::new(block.as_u64() + bytes - 1)
                    .to_virt()
                    .as_ptr::<u8>()
                    .write(marker);
            }
            blocks.push((block, order, marker));
        }
    }

    for &(block, order, marker) in &blocks {
        let last = PhysAddr::new(block.as_u64() + (PAGE_SIZE << order) as u64 - 1);
        let intact = unsafe {
            block.to_virt().as_ptr::<u8>().read() == marker
                && last.to_virt().as_ptr::<u8>().read() == marker
        };
        check(intact, "blocks overlap")?;
    }

    for (index, (block, order, _)) in blocks.into_iter().enumerate() {
        if index % 2 == 0 {
            frame::free_frames(block, order);
        } else {
            frame::page_info(block).get();
            frame::put_frames(block);
            check(
                frame::page_info(block).refcount() == 1,
                "shared block lost its owner",
            )?;
            frame::put_frames(block);
        }
    }
    Ok(())
}

/// All pages of the notes on frames are touched if there is time, and none once
/// it is over. The notes stay as they are.
fn touched_notes() -> TestResult {
    let block = frame::alloc_frames(0).ok_or("frame allocation failed")?;
    let info = frame::page_info(block);
    let all = frame::touch_notes(Duration::MAX);
    let is_same = info.refcount() == 1 && info.state() == FrameState::Allocated;
    frame::put_frames(block);
    check(is_same, "a note changed")?;
    check(all.done == all.pages, "not all were touched")?;
    let frames = mm::stats().total_bytes as usize / PAGE_SIZE;
    check(
        all.pages * PAGE_SIZE >= frames * FRAME_NOTE_SIZE,
        "there are more",
    )?;
    let none = frame::touch_notes(Duration::ZERO);
    check(none.done == 0, "touched after the time was over")
}

/// Nobody can get the page at address 0, which stands for none.
fn page_at_zero() -> TestResult {
    let map = mm::memory_map(mm::boot_info());
    if !epitaph_boot::map::is_ram(map, 0, PAGE_SIZE as u64) {
        return Ok(());
    }
    let state = frame::page_info(PhysAddr::new(0)).state();
    check(
        state == FrameState::Reserved,
        "the allocator has the page at address 0",
    )
}

/// Runs `work` while every free block of memory is a single frame, so that
/// the heap makes large buffers of those.
pub(super) fn in_single_frames<T>(work: impl FnOnce() -> T) -> T {
    let mut held = Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE / 2);
    for order in (1..=frame::MAX_ORDER).rev() {
        while let Some(block) = frame::alloc_row(order, frame::Purpose::Kernel) {
            for pair in (0..1 << order).step_by(2) {
                frame::free_frames(PhysAddr::from_pfn(block.pfn() + pair), 0);
                held.push(PhysAddr::from_pfn(block.pfn() + pair + 1));
            }
        }
    }
    let result = work();
    for frame in held {
        frame::free_frames(frame, 0);
    }
    result
}

/// The heap makes large buffers while every free block is a single frame,
/// and gives their memory back.
fn scattered_buffers() -> TestResult {
    const PAGES: usize = 36;
    const LEN: usize = PAGES * PAGE_SIZE - 100;
    // Every second frame of each block stays in use, so none of the others
    // finds its neighbour.
    let mut held = Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE / 2);
    for order in (1..=frame::MAX_ORDER).rev() {
        while let Some(block) = frame::alloc_row(order, frame::Purpose::Kernel) {
            for pair in (0..1 << order).step_by(2) {
                frame::free_frames(PhysAddr::from_pfn(block.pfn() + pair), 0);
                held.push(PhysAddr::from_pfn(block.pfn() + pair + 1));
            }
        }
    }
    let result = use_scattered_buffers(LEN);
    for frame in held {
        frame::free_frames(frame, 0);
    }
    result?;
    let buffer = vec![1u8; LEN];
    check(!mm::is_scattered(&buffer), "a block is free, and not used")
}

/// With only those pages left that are for the kernel alone, it gets a buffer
/// of more than a page for itself but none at a program's size, which gets one
/// of a page.
fn asked_memory() -> TestResult {
    const LEN: usize = 3 * PAGE_SIZE - 100;
    let mut grown: Vec<u8> = asked::filled(7, 2 * PAGE_SIZE).map_err(|_| "no memory for a list")?;
    let (refused, grew, has_room, page, own) = short_of_memory(|| {
        let refused = asked::room::<u8>(LEN).err();
        let grew = ::asked::push(&mut grown, 7);
        // Pages in the cache of this CPU, more than the buffer has.
        let cached: [_; 16] = core::array::from_fn(|_| frame::alloc_frame(Purpose::Kernel));
        for frame in cached.into_iter().flatten() {
            frame::free_frames(frame, 0);
        }
        let has_room = asked::has_room(LEN);
        let page = asked::filled(7u8, PAGE_SIZE).map(|page| page.len());
        let own = Vec::<u8>::new().try_reserve_exact(LEN);
        (refused, grew, has_room, page, own)
    })?;
    check(
        refused == Some(Errno::ENOMEM),
        "the last pages went to a program",
    )?;
    check(
        grew == Err(Errno::ENOMEM) && grown.len() == 2 * PAGE_SIZE,
        "a list of a program's grew into the last pages",
    )?;
    check(!has_room, "pages of a CPU's cache passed for room")?;
    check(page == Ok(PAGE_SIZE), "a page at a program's size")?;
    check(own.is_ok(), "the kernel did not get its last pages")?;

    let buffer = asked::filled(7u8, LEN).map_err(|_| "no memory for a buffer")?;
    check(
        buffer.len() == LEN && buffer.iter().all(|&byte| byte == 7),
        "a filled buffer",
    )?;
    let mut list = asked::list(5000, 0u64..).map_err(|_| "no memory for a list")?;
    check(list.capacity() == 5000, "the room of a list")?;
    asked::grow(&mut list, 1).map_err(|_| "no memory for more")?;
    check(
        list.capacity() == 10000 && list.iter().copied().eq(0..5000),
        "a list that grew",
    )
}

fn use_scattered_buffers(len: usize) -> TestResult {
    let mut before = 0;
    // The first round allocates the page tables, which stay. Another CPU may
    // take a page in a later one, but not in each.
    for round in 0..10 {
        let mut buffers: Vec<Vec<u8>> = (0..20u8).map(|number| vec![number; len]).collect();
        check(
            buffers.iter().all(|buffer| mm::is_scattered(buffer)),
            "a buffer is a block",
        )?;
        for (number, buffer) in buffers.iter_mut().enumerate() {
            buffer[len - 1] = number as u8 + 100;
            check(
                buffer[..len - 1].iter().all(|&byte| byte == number as u8),
                "two buffers overlap",
            )?;
        }
        let part = &buffers[7][5000..5000 + 2 * PAGE_SIZE];
        let runs: Vec<(PhysAddr, usize)> = mm::physical_runs(part).collect();
        let lengths: Vec<usize> = runs.iter().map(|&(_, len)| len).collect();
        check(
            lengths == [2 * PAGE_SIZE - 5000, PAGE_SIZE, 5000 - PAGE_SIZE],
            "the runs of a buffer",
        )?;
        for (phys, len) in runs {
            // SAFETY: the memory is the test's, and only read.
            let seen = unsafe { core::slice::from_raw_parts(phys.to_virt().as_ptr::<u8>(), len) };
            check(seen.iter().all(|&byte| byte == 7), "a run is elsewhere")?;
        }
        // A buffer that grows moves, with what is in it.
        let mut grown = buffers.swap_remove(3);
        grown.resize(3 * len, 9);
        check(
            grown[..len - 1].iter().all(|&byte| byte == 3) && grown[len..] == vec![9; 2 * len],
            "a buffer that grew",
        )?;
        drop((buffers, grown));
        let free = mm::stats().free_bytes;
        if round > 1 && free >= before {
            return Ok(());
        }
        before = free;
    }
    Err("buffers kept their memory")
}

/// Buffers that are larger than any block, next to small ones, as queues that
/// grow need them.
fn largest_buffers() -> TestResult {
    const MIB: usize = 1 << 20;
    const SIZES: [usize; 4] = [9 * MIB, 8 * MIB, 33 * MIB + 5, 5 * MIB];
    for _ in 0..2 {
        let mut buffers: Vec<Vec<u8>> = (1..)
            .zip(SIZES)
            .map(|(fill, len)| vec![fill; len])
            .collect();
        // One that comes where another was.
        buffers[1] = vec![2; 17 * MIB];
        for (fill, buffer) in (1..).zip(&buffers) {
            let ends = [
                buffer[0],
                buffer[buffer.len() / 2],
                buffer[buffer.len() - 1],
            ];
            check(ends == [fill; 3], "two large buffers overlap")?;
        }
    }
    let mut queue = alloc::collections::VecDeque::new();
    (0..1_100_000u64).for_each(|number| queue.push_back([number; 2]));
    check(
        (0..).zip(&queue).all(|(number, held)| *held == [number; 2]),
        "a queue that grew",
    )
}

/// A file's pages lie next to each other from the first index that starts a
/// row, and each is a block of its own.
fn pages_in_rows() -> TestResult {
    let mut row = Row::default();
    let mut pages = Vec::new();
    // The last row has pages to spare.
    for index in 3..60 {
        pages.push(row.page(index, 70).map_err(|_| "no page")?);
    }
    let frame = |page: &Page| PhysAddr::from_direct(page.as_ptr() as u64);
    for (index, pair) in (3..).zip(pages.windows(2)) {
        // Neither of the two is in a row, or each is in another.
        if index < 16 || index % 16 == 15 {
            continue;
        }
        check(
            frame(&pair[0]).as_u64() + PAGE_SIZE as u64 == frame(&pair[1]).as_u64(),
            "two pages of a row are apart",
        )?;
    }
    for (number, page) in pages.iter().enumerate() {
        let info = frame::page_info(frame(page));
        check(
            info.state() == FrameState::Allocated && info.order() == 0 && info.refcount() == 1,
            "a page is not a block of its own",
        )?;
        // SAFETY: the page is the test's.
        unsafe { page.as_ptr().write_bytes(number as u8, PAGE_SIZE) };
    }
    // Every other one goes first, so that none goes with its neighbour.
    let mut left = Vec::new();
    for (number, page) in pages.into_iter().enumerate() {
        if number % 2 == 0 {
            left.push((number, page));
        }
    }
    for (number, page) in &left {
        // SAFETY: as above.
        let byte = unsafe { page.as_ptr().add(PAGE_SIZE - 1).read() };
        check(byte == *number as u8, "two pages overlap")?;
    }
    Ok(())
}

fn map_round_trip() -> TestResult {
    let root = paging::kernel_root();
    let frame = frame::alloc_zeroed_frames(0).ok_or("frame allocation failed")?;
    let virt = paging::reserve_kernel_pages(1).map_err(|_| "dynamic region exhausted")?;
    paging::map(root, virt, frame, PageFlags::READ | PageFlags::WRITE).map_err(|_| "map failed")?;
    check(
        paging::translate(root, virt) == Some(frame),
        "mapping translates elsewhere",
    )?;

    let message = b"written through the dynamic region";
    unsafe {
        virt.as_ptr::<u8>()
            .copy_from_nonoverlapping(message.as_ptr(), message.len())
    };
    let seen =
        unsafe { core::slice::from_raw_parts(frame.to_virt().as_ptr::<u8>(), message.len()) };
    check(seen == message, "direct map disagrees with the mapping")?;

    check(
        paging::unmap(root, virt) == Ok(frame),
        "unmap returned another frame",
    )?;
    check(
        paging::translate(root, virt).is_none(),
        "page still mapped after unmap",
    )?;
    check(
        paging::translate(root, VirtAddr::new(virt.as_u64() + PAGE_SIZE as u64)).is_none(),
        "guard page is mapped",
    )?;
    frame::free_frames(frame, 0);
    Ok(())
}

/// The physical address of what a block maps is found as that of what a page
/// maps is. The direct map consists of blocks, and so does the kernel itself
/// where the loader got memory that is aligned like its addresses.
fn addresses_in_blocks() -> TestResult {
    // The second page is never at the start of a block.
    let frames = frame::alloc_zeroed_frames(1).ok_or("frame allocation failed")?;
    let found = [0, 5, PAGE_SIZE as u64, 2 * PAGE_SIZE as u64 - 1]
        .into_iter()
        .all(|offset| {
            let virt = VirtAddr::new(frames.to_virt().as_u64() + offset);
            let phys = PhysAddr::new(frames.as_u64() + offset);
            paging::translate(paging::kernel_root(), virt) == Some(phys)
        });
    frame::free_frames(frames, 1);
    check(found, "the direct map translates elsewhere")
}

/// A page for the kernel, taken when only those are left that are not for
/// programs, brings none of them into the cache of the CPU, from which a
/// program would get it.
fn unshared_last_pages() -> TestResult {
    let (own, others) = short_of_memory(|| {
        let empty: Vec<_> = core::iter::from_fn(|| frame::alloc_frame(Purpose::Program)).collect();
        let own = frame::alloc_frame(Purpose::Kernel);
        let others = frame::alloc_frame(Purpose::Program);
        for frame in empty.into_iter().chain(own).chain(others) {
            frame::free_frames(frame, 0);
        }
        (own.is_some(), others.is_some())
    })?;
    check(own, "the kernel did not get one of its last pages")?;
    check(!others, "a program got one of the kernel's last pages")
}

/// With no page in the free lists the heap makes slabs of those in the cache
/// of the CPU, one after the other until there are none.
fn slabs_of_cached_pages() -> TestResult {
    const PAGES: usize = 4;
    let layout = Layout::new::<[u64; 25]>();
    let mut objects = Vec::with_capacity(4 * frame::PROMISED);
    let cached: [_; PAGES] = core::array::from_fn(|_| frame::alloc_frame(Purpose::Kernel));
    for frame in cached.into_iter().flatten() {
        frame::free_frames(frame, 0);
    }
    while objects.len() < objects.capacity() {
        let Some(object) = NonNull::new(mm::alloc_at_hand(layout).cast::<[u64; 25]>()) else {
            break;
        };
        // SAFETY: the object is new, and has room for the array.
        unsafe { object.write([objects.len() as u64; 25]) };
        objects.push(object);
    }
    let (count, most) = (objects.len(), objects.capacity());
    let mut overlap = false;
    for (index, object) in objects.into_iter().enumerate() {
        // SAFETY: the object was written above, and nobody else has it.
        unsafe {
            overlap |= object.read() != [index as u64; 25];
            dealloc(object.as_ptr().cast(), layout);
        }
    }
    check(!overlap, "two objects overlap")?;
    check(count >= PAGES, "the pages of the CPU made no slabs")?;
    check(count < most, "slabs of more pages than a CPU has")
}

/// The threads of programs leave memory for the kernel's own.
fn spared_stacks() -> TestResult {
    let has_room = |purpose| KernelStack::new(LARGE_STACK_PAGES, purpose).is_ok();
    let found = short_of_memory(|| [Purpose::Contents, Purpose::Kernel].map(has_room))?;
    check(!found[0], "a program's thread took of the kernel's memory")?;
    check(found[1], "the kernel had no memory for a thread of its own")
}

/// A stack that there is no memory for leaves its addresses to others.
fn addresses_of_failed_stacks() -> TestResult {
    /// As no other stack has, so that nobody else takes the addresses.
    const PAGES: usize = LARGE_STACK_PAGES + 3;
    let [first, second] = short_of_memory(|| {
        [(); 2].map(|()| {
            let failed = KernelStack::new(PAGES, Purpose::Contents).is_err();
            let start = paging::reserve_kernel_pages(PAGES + 1).ok()?;
            paging::free_kernel_pages(start, PAGES + 1);
            failed.then_some(start)
        })
    })?;
    check(first.is_some(), "a stack did not fail")?;
    check(first == second, "the addresses of a failed stack are lost")
}
