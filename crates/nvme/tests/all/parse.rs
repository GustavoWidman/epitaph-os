//! What a controller returns, well formed and hostile, and the memory
//! lists a driver hands it.

use nvme::{
    active_namespaces, controller, dataset_range, describe, granted_queues,
    host::{pages, Block},
    namespace, Capabilities, Command, HostMemory, Identify, Identity, Names, Namespace, PAGE,
};

/// An identify namespace page of `blocks` blocks of `1 << shift` bytes.
fn namespace_page(blocks: u64, shift: u8) -> [u8; 4096] {
    let mut page = [0; 4096];
    page[..8].copy_from_slice(&blocks.to_le_bytes());
    page[130] = shift;
    page
}

#[test]
fn the_capability_register_gives_the_controllers_limits() {
    // 2048 entries, 7.5 s, a stride of 16 bytes, the NVM command set.
    let cap = Capabilities(2047 | 15 << 24 | 2 << 32 | 1 << 37);
    assert_eq!(cap.max_entries(), 2048);
    assert_eq!(cap.ready_timeout_ms(), 7500);
    assert_eq!(cap.doorbell_stride(), 16);
    assert!(cap.usable());
    assert!(!Capabilities(cap.0 | 1 << 48).usable());
    assert!(!Capabilities(0).usable());
    assert_eq!(Capabilities(u64::MAX).max_entries(), 65536);
}

#[test]
fn commands_put_their_fields_where_the_specification_does() {
    let write = Command::write(7, 0x1_0000_0002, 8, true).with_memory([0x1000, 0x2_0000_3000]);
    assert_eq!(write.0[..2], [0x01, 7]);
    assert_eq!(write.0[6..10], [0x1000, 0, 0x3000, 2]);
    assert_eq!(write.0[10..13], [2, 1, 7 | 1 << 30]);
    assert_eq!(Command::read(7, 0, 1).0[12], 0);
    let list = Command::identify(Identify::NamespacesAfter(9), 0x5000);
    assert_eq!((list.0[1], list.0[10]), (9, 2));
    let cq = Command::create_completion_queue(3, 256, 0x8000, 2);
    assert_eq!(cq.0[10..12], [255 << 16 | 3, 2 << 16 | 3]);
    let sq = Command::create_submission_queue(3, 256, 0x9000);
    assert_eq!(sq.0[10..12], [255 << 16 | 3, 3 << 16 | 1]);
    assert_eq!(Command::set_queue_count(4).0[11], 3 << 16 | 3);
    assert_eq!(granted_queues(1 << 16 | 7), 2);
    assert_eq!(granted_queues(u32::MAX), 65536);
    assert_eq!(dataset_range(5, 9), [9 << 32, 5]);
}

#[test]
fn identify_controller_gives_limits_and_features() {
    let mut page = [0u8; 4096];
    assert_eq!(controller(&page).max_transfer, None);
    page[77] = 7;
    page[88..92].copy_from_slice(&2_500_000u32.to_le_bytes());
    page[520] = 0b100;
    page[525] = 0b111;
    page[528] = 3;
    let found = controller(&page);
    assert_eq!(found.max_transfer, Some(512 << 10));
    assert_eq!(found.shutdown_ms, 2500);
    assert!(found.deallocate && found.write_cache);
    assert_eq!(found.atomic_blocks, 4);
    // An order no transfer reaches is no limit, not an overflow.
    for order in [51, 52, 63, 64, 255] {
        page[77] = order;
        let max = controller(&page).max_transfer;
        assert!(max.is_none() || max == Some(1 << 63), "{order}: {max:?}");
    }
    let _ = controller(&[0xff; 4096]);
}

#[test]
fn namespace_lists_end_where_they_stop_counting_up() {
    let mut page = [0u8; 4096];
    assert_eq!(active_namespaces(&page), []);
    for (slot, id) in [1u32, 2, 9, 9, 10].into_iter().enumerate() {
        page[slot * 4..][..4].copy_from_slice(&id.to_le_bytes());
    }
    assert_eq!(active_namespaces(&page), [1, 2, 9]);
    assert_eq!(active_namespaces(&[0xff; 4096]), [u32::MAX]);
}

#[test]
fn a_namespace_is_read_in_the_format_it_uses() {
    let mut page = namespace_page(1000, 9);
    let want = Namespace {
        blocks: 1000,
        block_shift: 9,
        preferred_write: 1,
        atomic_blocks: None,
        write_protected: false,
    };
    assert_eq!(namespace(&page), Ok(want));
    // The second of two formats, with the optional figures.
    (page[25], page[26], page[134]) = (1, 1, 12);
    (page[24], page[36], page[64], page[99]) = (0b10010, 1, 7, 1);
    assert_eq!(
        namespace(&page),
        Ok(Namespace {
            block_shift: 12,
            preferred_write: 8,
            atomic_blocks: Some(2),
            write_protected: true,
            ..want
        })
    );
}

#[test]
fn a_namespace_that_makes_no_sense_is_refused() {
    assert!(namespace(&namespace_page(0, 9)).is_err());
    for shift in [0, 8, 13, 64, 255] {
        assert!(namespace(&namespace_page(8, shift)).is_err(), "{shift}");
    }
    assert!(namespace(&namespace_page(u64::MAX, 12)).is_err());
    let mut unlisted = namespace_page(8, 9);
    unlisted[26] = 0x6f;
    assert!(namespace(&unlisted).is_err());
    unlisted[25] = 255;
    assert!(namespace(&unlisted).is_err());
    let mut metadata = namespace_page(8, 9);
    metadata[128] = 8;
    assert!(namespace(&metadata).is_err());
    let mut protected = namespace_page(8, 9);
    protected[29] = 1;
    assert!(namespace(&protected).is_err());
    assert!(namespace(&[0xff; 4096]).is_err());
}

#[test]
fn memory_is_described_page_by_page() {
    let mut list = [0u64; 4];
    let at = 0xabc0_0000;
    let mut of = |pieces: &[(u64, u32)]| {
        list.fill(0);
        let pointers = describe(pieces.iter().copied(), &mut list, at);
        (pointers, list)
    };
    assert_eq!(of(&[(0x1200, 512)]).0, Some([0x1200, 0]));
    assert_eq!(of(&[(0x1000, 4096)]).0, Some([0x1000, 0]));
    // Two pages go in the pointers themselves.
    assert_eq!(of(&[(0x1e00, 1024)]).0, Some([0x1e00, 0x2000]));
    assert_eq!(
        of(&[(0x1000, 4096), (0x9000, 512)]).0,
        Some([0x1000, 0x9000])
    );
    // More go through the list.
    let (pointers, list) = of(&[(0x1e00, 512), (0x7000, 8192), (0x3000, 100)]);
    assert_eq!(pointers, Some([0x1e00, at]));
    assert_eq!(list, [0x7000, 0x8000, 0x3000, 0]);
}

#[test]
fn memory_with_a_gap_or_too_many_pages_is_refused() {
    let mut list = [0u64; 2];
    let mut of = |pieces: &[(u64, u32)]| describe(pieces.iter().copied(), &mut list, 0);
    assert_eq!(of(&[(0x1000, 512), (0x2000, 4096)]), None);
    assert_eq!(of(&[(0x1000, 4096), (0x2200, 512)]), None);
    assert_eq!(of(&[(0x1000, 4 * PAGE as u32)]), None);
    assert!(of(&[(0x1000, 3 * PAGE as u32)]).is_some());
    assert_eq!(of(&[]), None);
    assert_eq!(of(&[(u64::MAX, 512)]), None);
}

#[test]
fn a_controller_says_what_it_is() {
    let mut page = [b' '; 4096];
    page[..2].copy_from_slice(&0x1b36u16.to_le_bytes());
    page[4..8].copy_from_slice(b"S-01");
    page[24..38].copy_from_slice(b"QEMU NVMe Ctrl");
    page[64..69].copy_from_slice(b"9.1.0");
    page[78..80].copy_from_slice(&3u16.to_le_bytes());
    page[10] = b'\n';
    let found = Identity::read(&page);
    assert_eq!((found.vendor, found.id), (0x1b36, 3));
    assert_eq!(found.serial, format!("{:20}", "S-01"));
    assert_eq!(found.model, format!("{:40}", "QEMU NVMe Ctrl"));
    assert_eq!(found.revision, "9.1.0   ");
    assert_eq!(
        Names::default().best(&found, 2),
        "nvme.1b36-532d3031-51454d55204e564d65204374726c-00000002"
    );
}

#[test]
fn a_namespace_goes_by_its_best_name() {
    let on = Identity::read(&[0; 4096]);
    let mut page = [0u8; 4096];
    page[120..128].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut names = Names::read(&page);
    assert_eq!(names.best(&on, 1), "eui.0102030405060708");
    let mut list = [0u8; 4096];
    list[..4].copy_from_slice(&[2, 16, 0, 0]);
    list[4..20].fill(0xab);
    names.add(&list);
    assert_eq!(names.best(&on, 1), format!("eui.{}", "ab".repeat(16)));
    // An unknown kind and one of another length are passed over.
    list[20..24].copy_from_slice(&[9, 3, 0, 0]);
    list[27..31].copy_from_slice(&[1, 2, 0, 0]);
    list[33..37].copy_from_slice(&[3, 16, 0, 0]);
    list[37..53].copy_from_slice(&core::array::from_fn::<u8, 16, _>(|at| at as u8));
    names.add(&list);
    assert_eq!(names.eui64, [1, 2, 3, 4, 5, 6, 7, 8]);
    let best = names.best(&on, 1);
    assert_eq!(best, "uuid.00010203-0405-0607-0809-0a0b0c0d0e0f");
}

#[test]
fn hostile_lists_of_names_end() {
    for seed in 0..=255u8 {
        let page = core::array::from_fn(|at| (at as u8).wrapping_mul(seed).wrapping_add(seed));
        let mut names = Names::read(&page);
        names.add(&page);
        let _ = names.best(&Identity::read(&page), u32::MAX);
    }
}

/// An allocator that has so many blocks of each order.
fn having(mut blocks: Vec<usize>) -> impl FnMut(usize) -> Option<u64> {
    let mut next = 1 << 32;
    move |order| {
        let left = blocks.get_mut(order)?;
        *left = left.checked_sub(1)?;
        next += PAGE << 11;
        Some(next)
    }
}

#[test]
fn host_memory_is_what_the_controller_asks_for_or_what_there_is() {
    let mut page = [0u8; 4096];
    assert_eq!(controller(&page).host_memory, HostMemory::default());
    page[272..276].copy_from_slice(&16384u32.to_le_bytes());
    page[276..280].copy_from_slice(&1000u32.to_le_bytes());
    page[332..336].copy_from_slice(&3u32.to_le_bytes());
    page[336..338].copy_from_slice(&20u16.to_le_bytes());
    let wanted = controller(&page).host_memory;
    let orders = |blocks: Vec<Block>| blocks.iter().map(|block| block.order).collect::<Vec<_>>();

    // 64 MiB in blocks of 4 MiB, or no more than half of that.
    let blocks = wanted.gather(1 << 20, 10, having(vec![100; 11]));
    assert!(wanted.suffices(&blocks));
    assert_eq!(orders(blocks), [10; 16]);
    let blocks = wanted.gather(8192 + 3, 10, having(vec![100; 11]));
    assert_eq!(orders(blocks), [10; 8]);

    // The largest there are, none below 3 pages, and 20 at most.
    let blocks = wanted.gather(1 << 20, 10, having(vec![9, 9, 9, 0, 0, 0, 0, 0, 0, 3, 1]));
    assert_eq!(pages(&blocks), 1024 + 3 * 512 + 9 * 4);
    assert_eq!(orders(blocks)[..5], [10, 9, 9, 9, 2]);
    let blocks = wanted.gather(1 << 20, 10, having(vec![100, 100, 100]));
    assert_eq!(blocks.len(), 20);
    assert!(!wanted.suffices(&blocks));

    // Too little is as good as none.
    let mut asked = false;
    let blocks = wanted.gather(999, 10, |_| {
        asked = true;
        None
    });
    assert!(blocks.is_empty() && !asked && !wanted.suffices(&blocks));
    assert!(!HostMemory::default().suffices(&[]));

    // A controller may say anything.
    for value in [1, u32::MAX / 2 + 2, u32::MAX] {
        let wild = HostMemory {
            preferred: value,
            least: 0,
            least_block: value,
            most_blocks: 0,
        };
        let blocks = wild.gather(u64::MAX, 10, having(vec![1; 11]));
        assert!(blocks.len() <= 1);
    }
}

#[test]
fn memory_is_lent_and_taken_back_by_a_feature() {
    let blocks =
        [(0x1_0000_0000, 10), (0x40_0000, 2)].map(|(address, order)| Block { address, order });
    assert_eq!(blocks[0].entry(), [0x1_0000_0000, 1024]);
    let lend = Command::lend_memory(&blocks, 0x2_0000_3000, false);
    assert_eq!(lend.0[0] & 0xff, 0x09);
    assert_eq!(lend.0[10..], [0x0d, 1, 1028, 0x3000, 2, 2]);
    assert_eq!(Command::lend_memory(&blocks, 0, true).0[11], 3);
    assert_eq!(Command::take_memory_back().0[10..], [0x0d, 0, 0, 0, 0, 0]);
}
