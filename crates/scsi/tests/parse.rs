//! What a target answers, well formed and hostile.

use scsi::{
    block_limits, caching, capacity_10, capacity_16, identity, is_disk, luns, luns_len, outcome,
    provisioning, sense, vpd_has, Addressing, BlockLimits, Caching, Capacity, Outcome, Sense,
    Unmap, VPD_BLOCK_LIMITS, VPD_PROVISIONING,
};

const CHECK_CONDITION: u8 = 2;

fn fixed(key: u8, code: u8, qualifier: u8) -> Vec<u8> {
    let mut data = vec![0; 18];
    (data[0], data[2], data[7]) = (0x70, key, 10);
    (data[12], data[13]) = (code, qualifier);
    data
}

fn lun_list(claimed: u32, entries: &[[u8; 8]]) -> Vec<u8> {
    let mut data = claimed.to_be_bytes().to_vec();
    data.extend([0; 4]);
    data.extend(entries.concat());
    data
}

#[test]
fn commands_put_their_fields_where_the_standard_does() {
    let lba = 0x0102_0304_0506_0708;
    assert_eq!(
        scsi::read(Addressing::Sixteen, lba, 0x0a0b_0c0d),
        [0x88, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0xa, 0xb, 0xc, 0xd, 0, 0]
    );
    assert_eq!(
        scsi::write(Addressing::Sixteen, 1, 2, true),
        [0x8a, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0]
    );
    assert_eq!(
        scsi::write(Addressing::Ten, 0x0102_0304, 0x0506, false)[..10],
        [0x2a, 0, 1, 2, 3, 4, 0, 5, 6, 0]
    );
    let list = scsi::unmap_list(0x1_0000_0000, 8);
    assert_eq!(
        list,
        [0, 22, 0, 16, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0]
    );
    assert_eq!(scsi::unmap()[7..9], [0, 24]);
}

#[test]
fn lists_the_units_of_each_addressing_method_it_knows() {
    let data = lun_list(
        48,
        &[
            [0x41, 2, 0, 0, 0, 0, 0, 0], // flat, 258
            [0, 3, 0, 0, 0, 0, 0, 0],    // peripheral, 3
            [0, 0, 0, 0, 0, 0, 0, 0],
            [0, 3, 0, 0, 0, 0, 0, 0],    // again
            [0xc1, 1, 0, 0, 0, 0, 0, 0], // a well-known unit
            [0, 1, 0, 5, 0, 0, 0, 0],    // behind a second level
        ],
    );
    assert_eq!(luns(&data), [0, 3, 258]);
    assert_eq!(luns_len(&data), Some(56));
}

#[test]
fn a_lun_list_that_claims_more_than_it_sent_is_cut() {
    let data = lun_list(u32::MAX, &[[0, 1, 0, 0, 0, 0, 0, 0]]);
    assert_eq!(luns(&data), [1]);
    assert_eq!(luns_len(&data), None);
    assert_eq!(luns(&data[..15]), []);
    assert_eq!(luns(&data[..3]), []);
    assert_eq!(luns(&lun_list(7, &[[0; 8]])), []);
}

#[test]
fn capacity_reads_sizes_and_refuses_what_overflows() {
    let mut data = [0u8; 32];
    data[..8].copy_from_slice(&0x1_0000_0000u64.to_be_bytes());
    data[8..12].copy_from_slice(&512u32.to_be_bytes());
    (data[13], data[14]) = (3, 0x80);
    let want = Capacity {
        blocks: 0x1_0000_0001,
        block_size: 512,
        physical_block_size: 4096,
        provisioning: true,
    };
    assert_eq!(capacity_16(&data), Some(want));
    assert_eq!(
        capacity_16(&data[..12]),
        Some(Capacity {
            physical_block_size: 512,
            provisioning: false,
            ..want
        })
    );
    assert_eq!(capacity_16(&data[..11]), None);
    data[..8].fill(0xff);
    assert_eq!(capacity_16(&data), None);

    assert_eq!(
        capacity_10(&[0, 0, 0, 9, 0, 0, 2, 0]).map(|c| (c.blocks, c.block_size)),
        Some((10, 512))
    );
    assert_eq!(capacity_10(&[0xff, 0xff, 0xff, 0xff, 0, 0, 2, 0]), None);
    assert_eq!(capacity_10(&[0, 0, 0, 9]), None);
}

#[test]
fn product_data_pages_are_cut_to_what_arrived() {
    let mut limits = vec![0, VPD_BLOCK_LIMITS, 0, 60];
    limits.resize(64, 0);
    limits[8..12].copy_from_slice(&2048u32.to_be_bytes());
    limits[20..24].copy_from_slice(&4096u32.to_be_bytes());
    limits[24..28].copy_from_slice(&1u32.to_be_bytes());
    limits[28..32].copy_from_slice(&8u32.to_be_bytes());
    limits[36..44].copy_from_slice(&7u64.to_be_bytes());
    let want = BlockLimits {
        max_transfer: 2048,
        max_unmap: 4096,
        max_unmap_ranges: 1,
        unmap_granularity: 8,
        max_write_same: 7,
    };
    assert_eq!(block_limits(&limits), want);
    assert_eq!(
        block_limits(&limits[..26]),
        BlockLimits {
            max_unmap_ranges: 0,
            unmap_granularity: 0,
            max_write_same: 0,
            ..want
        }
    );
    limits[1] = VPD_PROVISIONING;
    assert_eq!(block_limits(&limits), BlockLimits::default());

    assert_eq!(
        provisioning(&[0, 0xb2, 0, 4, 0, 0xe0, 0, 0]),
        Some(Unmap::List)
    );
    assert_eq!(
        provisioning(&[0, 0xb2, 0, 4, 0, 0x40, 0, 0]),
        Some(Unmap::WriteSame)
    );
    assert_eq!(provisioning(&[0, 0xb2, 0, 4, 0, 0, 0, 0]), None);
    assert_eq!(provisioning(&[0, 0xb2, 0xff, 0xff]), None);

    assert!(vpd_has(&[0, 0, 0, 3, 0, 0x83, 0xb0], VPD_BLOCK_LIMITS));
    assert!(!vpd_has(&[0, 0, 0, 2, 0, 0x83, 0xb0], VPD_BLOCK_LIMITS));
    assert!(!vpd_has(&[0, 0, 0xff, 0xff], VPD_BLOCK_LIMITS));
    assert!(is_disk(&[0, 0]) && !is_disk(&[0x7f]) && !is_disk(&[5]) && !is_disk(&[]));
}

#[test]
fn inquiry_data_names_the_unit() {
    let mut data = vec![0; 8];
    data.extend(b"QEMU    QEMU HARDDISK   2.5+");
    let found = identity(&data);
    assert_eq!(
        [&*found.vendor, &*found.model, &*found.revision],
        ["QEMU    ", "QEMU HARDDISK   ", "2.5+"]
    );
    data[10] = b'\n';
    data.truncate(20);
    let cut = identity(&data);
    assert_eq!(
        [&*cut.vendor, &*cut.model, &*cut.revision],
        ["QE U    ", "", ""]
    );
}

#[test]
fn the_caching_page_is_found_behind_descriptors_and_other_pages() {
    let mut data = vec![0, 0, 0, 0x10, 0, 0, 0, 8];
    data.extend([0xaa; 8]);
    data.extend([0x01, 2, 0, 0]);
    data.extend([0x48, 1, 0, 1, 0xff]);
    data.extend([0x88, 18, 0x04]);
    data.resize(data.len() + 17, 0);
    data[1] = (data.len() - 2) as u8;
    let want = Caching {
        write_protected: false,
        write_cache: Some(true),
        fua: true,
    };
    assert_eq!(caching(&data), Some(want));

    let without = |caching: Option<Caching>| caching.unwrap().write_cache;
    assert_eq!(without(caching(&data[..27])), None);
    // A descriptor length past the end, and a page that never ends.
    let mut far = data.clone();
    far[6..8].fill(0xff);
    assert_eq!(without(caching(&far)), None);
    assert_eq!(
        without(caching(&[0, 12, 0, 0x80, 0, 0, 0, 0, 0x41, 0, 0xff, 0xff])),
        None
    );
    assert_eq!(caching(&[0, 1, 0]), None);
}

#[test]
fn sense_decides_whether_a_command_goes_out_again() {
    let check = |data: &[u8]| outcome(CHECK_CONDITION, data);
    assert_eq!(check(&fixed(6, 0x29, 0)), Outcome::Retry);
    assert_eq!(check(&fixed(0xb, 0, 6)), Outcome::Retry);
    assert_eq!(check(&fixed(2, 4, 1)), Outcome::Busy);
    assert_eq!(check(&fixed(2, 0x3a, 0)), Outcome::Failed);
    assert_eq!(check(&fixed(3, 0x11, 0)), Outcome::Failed);
    assert_eq!(check(&fixed(5, 0x20, 0)), Outcome::Unsupported);
    assert_eq!(check(&fixed(1, 0x17, 0)), Outcome::Done);
    assert_eq!(check(&[0x72, 6, 0x29, 0]), Outcome::Retry);
    assert_eq!(
        sense(&[0x73, 3, 0x0c, 2]),
        Some(Sense {
            key: 3,
            code: 0x0c,
            qualifier: 2,
            deferred: true
        })
    );
    assert_eq!(check(&[0x73, 3, 0x0c, 2]), Outcome::LostWrite);
    assert_eq!(check(&[0x73, 1, 0, 0]), Outcome::Retry);
    // Cut short, empty or not sense data at all.
    assert_eq!(check(&[0x70, 0, 3]), Outcome::Failed);
    assert_eq!(check(&[0x70]), Outcome::Retry);
    assert_eq!(check(&[]), Outcome::Retry);
    assert_eq!(check(&[0x7f; 96]), Outcome::Retry);
    assert_eq!(outcome(0, &[]), Outcome::Done);
    assert_eq!(outcome(0x28, &[]), Outcome::Busy);
    assert_eq!(outcome(0x18, &[]), Outcome::Failed);
}

#[test]
fn no_answer_panics_at_any_length() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for round in 0..20_000 {
        let data: Vec<u8> = (0..round % 120)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                // Small values too, so that lengths and page codes hit.
                (state >> 32) as u8 & [0xff, 0x0f, 0x03, 0xb2][round % 4]
            })
            .collect();
        let listed = luns(&data);
        assert!(listed.len() <= data.len() / 8);
        assert!(listed.iter().all(|&lun| lun < 1 << 14));
        let _ = (luns_len(&data), is_disk(&data), identity(&data));
        let _ = capacity_10(&data);
        let _ = (capacity_16(&data), block_limits(&data), caching(&data));
        let _ = (provisioning(&data), vpd_has(&data, 0xb0), sense(&data));
        let _ = outcome(CHECK_CONDITION, &data);
    }
}
