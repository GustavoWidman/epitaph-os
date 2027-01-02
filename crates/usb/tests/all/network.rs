use usb::{
    cdc::{self, Notification, Protocol},
    descriptor::Configuration,
    ncm::Parameters,
    rndis,
};

fn parameters(wide: bool) -> [u8; 28] {
    [
        28,
        0,
        1 + u8::from(wide),
        0,
        0,
        64,
        0,
        0,
        8,
        0,
        4,
        0,
        4,
        0,
        0,
        0,
        0,
        64,
        0,
        0,
        8,
        0,
        4,
        0,
        4,
        0,
        3,
        0,
    ]
}
#[test]
fn aggregate_and_validate_both_formats() {
    for wide in [false, true] {
        let p = Parameters::parse(&parameters(wide)).unwrap();
        let frames: [&[u8]; 4] = [&[0; 1514], &[7; 61], &[255; 180], &[2; 14]];
        let (block, n) = p.output.build(65535, frames.into_iter()).unwrap();
        assert_eq!(n, 3);
        let ranges = p.input.frames(&block).unwrap();
        assert_eq!(ranges.len(), n);
        for (r, frame) in ranges.iter().zip(frames) {
            assert_eq!((r.start + 14) % 8, 4);
            assert_eq!(&block[r.clone()], frame);
        }
        for len in 0..block.len() {
            assert!(p.input.frames(&block[..len]).is_none())
        }
        let width = if wide { 4 } else { 2 };
        let table = block.len() - 12 * width;
        let entry = table + 4 * width;
        let mut odd = block.clone();
        let last = ranges[2].start + 1..ranges[2].end;
        odd[entry + 4 * width..entry + 5 * width]
            .copy_from_slice(&last.start.to_le_bytes()[..width]);
        odd[entry + 5 * width..entry + 6 * width]
            .copy_from_slice(&last.len().to_le_bytes()[..width]);
        assert_eq!(p.input.frames(&odd).unwrap()[2], last);
        let next = table + if wide { 8 } else { 6 };
        for (pos, value) in [
            (8, 0),
            (8, usize::MAX),
            (8 + width, 0),
            (8 + width, usize::MAX),
            (next, table),
            (next, table + 4),
            (next, usize::MAX),
            (entry, table),
            (entry, 0),
            (entry, usize::MAX),
            (entry, ranges[1].start),
            (entry + width, 0),
            (entry + width, usize::MAX),
            (entry + 6 * width, 14),
        ] {
            let mut bad = block.clone();
            bad[pos..pos + width].copy_from_slice(&value.to_le_bytes()[..width]);
            assert!(p.input.frames(&bad).is_none(), "{pos} {value}");
        }
        let mut bad = parameters(wide);
        bad[4..8].fill(0);
        assert!(Parameters::parse(&bad).is_none());
        bad[4..8].fill(255);
        assert_eq!(Parameters::parse(&bad).unwrap().input.size(), 32768);
        bad[20] = 0;
        assert!(Parameters::parse(&bad).is_none());
    }
}

#[test]
fn packet_lengths_and_responses() {
    let mut msg = rndis::header(60).unwrap().to_vec();
    msg.extend([7; 60]);
    assert_eq!(rndis::frames(&msg.repeat(2)).unwrap(), [44..104, 148..208]);
    for n in 0..msg.len() {
        assert!(rndis::frames(&msg[..n]).is_none())
    }
    for at in [4, 8, 12] {
        for value in [0, 255] {
            let mut bad = msg.clone();
            bad[at..at + 4].fill(value);
            assert!(rndis::frames(&bad).is_none())
        }
    }
    for at in [16, 28] {
        let mut bad = msg.clone();
        bad[at] = 36;
        bad[at + 4] = 1;
        assert!(rndis::frames(&bad).is_none());
        bad[at..at + 4].fill(255);
        assert!(rndis::frames(&bad).is_none());
    }
    let mut answer: Vec<_> = [0x80000004u32, 28, 17, 0, 4, 16, 92]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    assert_eq!(rndis::response(&answer, 4, 17), Some(&[92, 0, 0, 0][..]));
    assert!(rndis::response(&answer, 4, 18).is_none());
    answer[20..24].fill(255);
    assert!(rndis::response(&answer, 4, 17).is_none());
}

#[test]
fn notifications_and_addresses() {
    let rate = [0xa1, 0x2a, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0, 2, 0, 0, 0];
    for n in 0..rate.len() {
        assert_eq!(cdc::notification(&rate[..n]), None)
    }
    assert_eq!(
        cdc::notification(&rate),
        Some(Notification::Speed { down: 1, up: 2 })
    );
    assert_eq!(
        cdc::notification(&[0xa1, 0, 1, 0, 1, 0, 0, 0]),
        Some(Notification::Carrier(true))
    );
    assert_eq!(cdc::mac("5254001234Fe"), Some([82, 84, 0, 18, 52, 254]));
    for bad in [
        "5254",
        "010000000000",
        "000000000000",
        "5254001234æ",
        "5254001234+2",
    ] {
        assert_eq!(cdc::mac(bad), None)
    }
}
#[test]
fn select_the_data_alternate_named_by_the_union() {
    let mut b = [
        9, 2, 0, 0, 2, 7, 0, 128, 1, 9, 4, 2, 0, 1, 2, 6, 0, 0, 5, 36, 6, 2, 5, 13, 36, 15, 3, 0,
        0, 0, 0, 234, 5, 0, 0, 0, 7, 5, 129, 3, 16, 0, 1, 9, 4, 5, 0, 0, 10, 0, 0, 0, 9, 4, 5, 1,
        2, 10, 0, 0, 0, 7, 5, 130, 2, 64, 0, 0, 7, 5, 2, 2, 64, 0, 0,
    ];
    b[2] = b.len() as u8;
    for (subclass, protocol) in [(6, Protocol::Ecm), (13, Protocol::Ncm)] {
        b[15] = subclass;
        let f = cdc::find(Configuration::parse(&b).unwrap()).unwrap();
        assert_eq!(f.protocol, protocol);
        assert_eq!((f.data.number, f.data.alternate, f.mac), (5, 1, 3));
    }
    b[22] = 6;
    assert!(cdc::find(Configuration::parse(&b).unwrap()).is_none());
}

#[test]
fn next_table_can_follow_but_never_alias_a_frame_or_another_table() {
    for wide in [false, true] {
        let p = Parameters::parse(&parameters(wide)).unwrap();
        let mut block = vec![0; 256];
        let width = if wide { 4 } else { 2 };
        let put = |b: &mut [u8], at: usize, n: u32| {
            b[at..at + width].copy_from_slice(&n.to_le_bytes()[..width])
        };
        block[..4].copy_from_slice(if wide { b"ncmh" } else { b"NCMH" });
        block[4] = (8 + 2 * width) as u8;
        put(&mut block, 8, 256);
        put(&mut block, 8 + width, 128);
        let next = if wide { 8 } else { 6 };
        for (table, frame) in [(128, 22), (192, 78)] {
            block[table..table + 4].copy_from_slice(if wide { b"ncm0" } else { b"NCM0" });
            block[table + 4] = (8 * width) as u8;
            put(&mut block, table + 4 * width, frame);
            put(&mut block, table + 5 * width, 48);
        }
        put(&mut block, 128 + next, 192);
        assert_eq!(p.input.frames(&block).unwrap(), [22..70, 78..126]);
        for target in [24, 128, 132, 192, 252] {
            put(&mut block, 192 + next, target);
            assert!(p.input.frames(&block).is_none());
        }
    }
}

#[test]
fn rndis_control_and_media_messages() {
    let init = rndis::command(rndis::INITIALIZE, 1, 0, 0);
    assert_eq!(init.len(), 24);
    assert_eq!(init[20..], (rndis::RECEIVE as u32).to_le_bytes());
    let filter = rndis::command(rndis::SET, 2, rndis::FILTER, 13);
    assert_eq!(filter[20..24], 20u32.to_le_bytes());
    assert_eq!(filter[28..], 13u32.to_le_bytes());
    let mut status: Vec<_> = [7u32, 20, 0x4001000b, 0, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    for n in 0..status.len() {
        assert_eq!(rndis::indication(&status[..n]), None)
    }
    assert_eq!(rndis::indication(&status), Some(true));
    status[8] = 12;
    assert_eq!(rndis::indication(&status), Some(false));
    status[12..16].fill(255);
    assert_eq!(rndis::indication(&status), None);
}
