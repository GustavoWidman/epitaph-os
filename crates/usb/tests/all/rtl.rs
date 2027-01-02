use std::collections::BTreeMap;
use usb::{
    rtl::{self, Chip, Io, Offload, Registers},
    Setup,
};

#[derive(Default)]
struct Script {
    cells: BTreeMap<(u8, u16), u8>,
    writes: Vec<(u8, u16, u8)>,
    stuck: bool,
    short: bool,
    ms: u64,
}
impl Script {
    fn new(revision: u16) -> Self {
        let mut s = Self::default();
        for (addr, bytes) in [
            (0xe612, &revision.to_le_bytes()[..]),
            (0xe004, &[2]),
            (0xe84f, &[0x82]),
            (0xe85a, &[0x80]),
            (0xc000, &[2, 4, 6, 8, 10, 12]),
        ] {
            for (i, v) in bytes.iter().enumerate() {
                s.cells.insert((1, addr + i as u16), *v);
            }
        }
        s
    }
    fn get(&self, bank: u8, addr: u16) -> u8 {
        *self.cells.get(&(bank, addr)).unwrap_or(&0)
    }
}
impl Io for Script {
    fn delay_ms(&mut self, ms: u64) {
        self.ms += ms;
    }
    fn control(&mut self, setup: Setup, bytes: &mut [u8; 4]) -> Option<usize> {
        let [kind, 5, lo, hi, lanes, bank, 4, 0] = setup.0 else {
            panic!("bad vendor request")
        };
        assert!(bank <= 1);
        assert!(matches!(kind, 0xc0 | 0x40));
        assert_eq!(lanes == 0, kind == 0xc0);
        assert_eq!(lanes & 15, lanes >> 4);
        let base = u16::from_le_bytes([lo, hi]);
        assert_eq!(base & 3, 0);
        if self.short {
            return Some(3);
        }
        for (i, byte) in bytes.iter_mut().enumerate() {
            let addr = base + i as u16;
            if kind == 0xc0 {
                *byte = self.get(bank, addr);
            } else if lanes & (1 << i) != 0 {
                self.writes.push((bank, addr, *byte));
                let reset = bank == 1 && addr == 0xe813 && *byte == 16;
                self.cells
                    .insert((bank, addr), if reset && !self.stuck { 0 } else { *byte });
            }
        }
        Some(4)
    }
}

#[test]
fn start_and_link() {
    for (rev, chip) in [
        (0x4c10, Chip::Fast),
        (0x5c20, Chip::Gigabit),
        (0x6010, Chip::GigabitB),
        (0x7020, Chip::TwoFive),
        (0x7410, Chip::TwoFiveB),
    ] {
        let mut hw = Registers(Script::new(rev));
        assert_eq!(hw.start(false), Some((chip, [2, 4, 6, 8, 10, 12])));
        let s = &hw.0;
        assert_eq!(s.get(1, 0xe85a), 0x80);
        assert_eq!(s.get(1, 0xe813), 12);
        assert_eq!(s.get(1, 0xe84f), 2);
        assert_eq!(s.get(1, 0xb401), 0x12);
        assert_eq!(s.get(1, 0xb413), if chip == Chip::Fast { 0 } else { 2 });
        assert_eq!(s.get(1, 0xb5d4), if rev >= 0x7000 { 128 } else { 0 });
        assert_eq!(s.writes.contains(&(1, 0xe813, 16)), chip != Chip::TwoFive);
        assert_eq!(s.writes.contains(&(0, 0xd406, 8)), chip == Chip::TwoFive);
        let writes = hw.0.writes.len();
        hw.set_address([2, 0xde, 0xad, 0xbe, 0xef, 1]).unwrap();
        let address: Vec<u8> = (0xc000..0xc006).map(|at| hw.0.get(1, at)).collect();
        assert_eq!(address, [2, 0xde, 0xad, 0xbe, 0xef, 1]);
        // Nothing beside it is written, between unlocking and locking.
        let writes = &hw.0.writes[writes..];
        assert_eq!(writes.len(), 8);
        assert_eq!((writes[0], writes[7]), ((1, 0xe81c, 0xc0), (1, 0xe81c, 0)));
        hw.filter(true, false).unwrap();
        assert_eq!(hw.0.get(1, 0xc010), 15);
        assert_eq!(hw.0.get(1, 0xcd07), 255);
        hw.filter(false, false).unwrap();
        assert_eq!(hw.0.get(1, 0xc010), 10);
        assert_eq!(hw.0.get(1, 0xcd07), 0);
        assert_eq!(hw.link(), Some((0, false)));
        for (bits, rate) in [(6u16, 10), (10, 100), (18, 1000), (1026, 2500)] {
            hw.0.cells.insert((1, 0xe908), bits as u8 | 1);
            hw.0.cells.insert((1, 0xe909), (bits >> 8) as u8);
            assert_eq!(hw.link(), Some((rate, true)));
        }
    }
}

#[test]
fn stop_on_transport_error_or_reset_timeout() {
    let mut hw = Registers(Script::new(0x5c10));
    hw.0.short = true;
    assert_eq!(hw.start(false), None);
    assert!(hw.0.writes.is_empty());
    hw.0.short = false;
    hw.0.stuck = true;
    assert_eq!(hw.start(false), None);
    assert_eq!(hw.0.ms, 500);
    assert!(!hw.0.writes.contains(&(1, 0xe813, 12)));
    assert_eq!(Registers(Script::new(0xffff)).start(false), None);
}

#[test]
fn tx_aggregation_and_segmentation() {
    let mut b = Vec::new();
    let mut o = Offload {
        tcp: false,
        ipv4: true,
        offset: 34,
        mss: 0,
    };
    rtl::reserve(&mut b, 61, Some(o)).unwrap().fill(42);
    rtl::reserve(&mut b, 60, None).unwrap().fill(7);
    assert_eq!(b[..4], 0xc000003du32.to_le_bytes());
    assert_eq!(b[4..8], 0xa0440000u32.to_le_bytes());
    assert_eq!(b[69..72], [0; 3]);
    assert_eq!(b[72..76], 0xc000003cu32.to_le_bytes());
    o.mss = 1440;
    assert!(rtl::reserve(&mut b, 32000, Some(o)).is_none());
    b.clear();
    assert!(rtl::reserve(&mut b, 32000, Some(o)).is_none());
    o.tcp = true;
    o.ipv4 = false;
    o.offset = 54;
    rtl::reserve(&mut b, 32000, Some(o)).unwrap();
    assert_eq!(b[..4], (0xc8000000u32 | 54 << 18 | 32000).to_le_bytes());
    assert_eq!(b[4..8], (1440u32 << 17).to_le_bytes());
    assert!(rtl::reserve(&mut b, 60, None).is_none());
    assert_eq!(b.len(), 32008);
    o.offset = 128;
    assert!(rtl::reserve(&mut Vec::new(), 1500, Some(o)).is_none());
}

#[test]
fn rx_alignment_fcs_and_checksum_errors() {
    let mut b = vec![0; 96 + 24 + 64];
    b[0] = 65;
    b[96] = 64;
    b[4..8].copy_from_slice(&((1u32 << 19) | (1 << 22)).to_le_bytes());
    assert_eq!(rtl::frames(&b).unwrap(), [24..85, 120..180]);
    assert!(rtl::verified(&b, 24));
    assert!(!rtl::verified(&b, 120));
    b[10] = 32;
    assert!(!rtl::verified(&b, 24));
    for len in 97..b.len() {
        assert!(rtl::frames(&b[..len]).is_none())
    }
    for n in [0u16, 1, 17, 1523, 65535] {
        b[96..98].copy_from_slice(&n.to_le_bytes());
        assert!(rtl::frames(&b).is_none());
    }
}

#[test]
fn native_interface_needs_matching_vendor_product_and_endpoints() {
    let mut b = [
        9, 2, 39, 0, 1, 1, 0, 128, 1, 9, 4, 0, 0, 3, 255, 255, 0, 0, 7, 5, 0x81, 2, 0, 2, 0, 7, 5,
        2, 2, 0, 2, 0, 7, 5, 0x83, 3, 8, 0, 4,
    ];
    let find = |bytes: &[u8], vendor, product| {
        rtl::find(
            usb::descriptor::Configuration::parse(bytes).unwrap(),
            vendor,
            product,
        )
    };
    assert!(find(&b, 1, 0x8153).is_none());
    assert!(find(&b, 0x0bda, 0x8157).is_none());
    for product in [0x8152, 0x8153, 0x8156] {
        let f = find(&b, 0x0bda, product).unwrap();
        assert_eq!(f.protocol.driver(), "r8152");
        assert_eq!(f.input.address, 0x81);
        assert_eq!(f.output.address, 2);
    }
    b[27] = 0x82;
    assert!(find(&b, 0x0bda, 0x8156).is_none());
}
