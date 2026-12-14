use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};

use super::{check, Test, TestResult};
use crate::mm::{
    self,
    frame::{self, FrameState},
    paging::{self, PageFlags},
    PhysAddr, VirtAddr, PAGE_SIZE,
};

pub(super) const TESTS: &[Test] = &[
    ("heap_churn", heap_churn),
    ("frame_blocks", frame_blocks),
    ("map_round_trip", map_round_trip),
    ("returns_memory", returns_memory),
];

fn returns_memory() -> TestResult {
    // The first mapping in the dynamic region allocates intermediate tables
    // that stay for good, so it runs before the baseline is taken.
    map_round_trip()?;
    let baseline = mm::settled_stats().free_bytes;

    heap_churn()?;
    frame_blocks()?;
    map_round_trip()?;

    if mm::settled_stats().free_bytes != baseline {
        return Err("free memory did not return to its starting value");
    }
    Ok(())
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
