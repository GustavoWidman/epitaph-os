use std::cell::Cell;
use usb::{descriptor::*, xhci::*};
struct Ram([Cell<u32>; 2048]);
impl Memory for Ram {
    fn load(&self, offset: usize) -> u32 {
        self.0[offset / 4].get()
    }
    fn store(&self, offset: usize, value: u32) {
        self.0[offset / 4].set(value)
    }
}
#[test]
fn link_and_event_cycles() {
    let m = Ram(std::array::from_fn(|_| Cell::new(0)));
    let mut tx = Producer::new(4096, 8).unwrap();
    let mut rx = Cursor::new(8).unwrap();
    for i in 0..1000 {
        let td = [Trb::new(1, i, 0, CHAIN), Trb::new(1, i + 1, 0, IOC)];
        let pending = tx.submit(&m, &td).unwrap();
        for j in 0..2 {
            let ptr = 4096 + (((i * 2 + j) % 7) * 16);
            let event = Trb::new(32, ptr, 1 << 24, 0);
            assert_eq!(pending.index(event), Some(j as usize));
            for pointer in [
                0,
                ptr + 1,
                4096 + 7 * 16,
                4096 + ((i * 2 + 2) % 7) * 16,
                u64::MAX,
            ] {
                assert_eq!(pending.index(Trb { pointer, ..event }), None);
            }
            for status in [0, 30 << 24, 255 << 24] {
                assert_eq!(pending.index(Trb { status, ..event }), None);
            }
            assert_eq!(rx.consume(&m, 4096).unwrap().pointer, i + j);
        }
        assert!(rx.consume(&m, 4096).is_none());
    }
    let m = Ram(std::array::from_fn(|_| Cell::new(0)));
    let mut events = Cursor::new(8).unwrap();
    for i in 0..100 {
        assert!(events.event(&m).is_none());
        m.store(i % 8 * 16 + 12, 32 << 10 | 1 ^ ((i / 8) % 2) as u32);
        assert_eq!(events.event(&m).unwrap().kind(), 32);
    }
}
#[test]
fn a_cancelled_command_does_nothing() {
    let memory = Ram(std::array::from_fn(|_| Cell::new(0)));
    let mut commands = Producer::new(4096, 8).unwrap();
    let mut controller = Cursor::new(8).unwrap();
    // Both values of the cycle bit.
    for slot in 1..20 {
        let address = Trb::command(trb::ADDRESS_DEVICE, slot, 0, 0x8000);
        commands
            .submit(&memory, &[address])
            .unwrap()
            .cancel(&memory);
        let disable = Trb::command(trb::DISABLE_SLOT, slot, 0, 0);
        commands.submit(&memory, &[disable]).unwrap();
        let first = controller.consume(&memory, 4096).unwrap();
        assert_eq!((first.kind(), first.pointer), (trb::NO_OP_COMMAND, 0));
        let second = controller.consume(&memory, 4096).unwrap();
        assert_eq!((second.kind(), second.slot()), (trb::DISABLE_SLOT, slot));
        assert!(controller.consume(&memory, 4096).is_none());
    }
}
#[test]
fn contexts_and_boundaries() {
    for wide in [true, false] {
        let m = Ram(std::array::from_fn(|_| Cell::new(0)));
        Layout(wide).write(&m, 32, &endpoint(6, 512, 0, 0, 0, 0x123456781));
        assert_eq!(m.load(if wide { 2056 } else { 1032 }), 0x23456781);
    }
    let td = normal([(0xffff, 65538)].into_iter(), 65538, 512).unwrap();
    assert_eq!(
        td.iter().map(|t| t.status & 0x1ffff).collect::<Vec<_>>(),
        [1, 65536, 1]
    );
    let regs = [
        0,
        1 | 2 << 8,
        0,
        0x03200002,
        0x20425355,
        0x10000401,
        2,
        20 << 16 | 3 << 4 | 6,
    ];
    let caps = capabilities(4, 32, |i| regs[i / 4]).unwrap();
    assert!(matches!(caps[0], Capability::Legacy(4)));
    assert!(matches!(caps[1],Capability::Protocol{rates,..} if rates[6]==20_000_000));
}
#[test]
fn untrusted_lengths() {
    let config = [
        9, 2, 31, 0, 1, 1, 0, 128, 25, 9, 4, 0, 0, 1, 3, 1, 1, 0, 7, 5, 129, 3, 8, 0, 10, 6, 48, 0,
        0, 8, 0,
    ];
    assert_eq!(Configuration::parse(&config).unwrap().items.count(), 2);
    for n in 0..config.len() {
        assert!(Configuration::parse(&config[..n]).is_none())
    }
    // One wrong count, and one endpoint without room for a packet.
    let mut sloppy = config;
    sloppy[4] = 2;
    assert_eq!(Configuration::parse(&sloppy).unwrap().items.count(), 2);
    sloppy[22] = 0;
    let items = Configuration::parse(&sloppy).unwrap().items;
    assert!(matches!(
        items.collect::<Vec<_>>()[..],
        [
            Descriptor::Interface(_),
            Descriptor::Other(_),
            Descriptor::Other(_)
        ]
    ));
    let mut seed = 0xd00418u32;
    for i in 0..20000 {
        let mut b = [0u8; 128];
        for byte in &mut b {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (seed >> 24) as u8;
        }
        if i % 2 == 0 {
            b[..31].copy_from_slice(&config);
            b[seed as usize % 31] ^= (seed >> 8) as u8;
        }
        let b = &b[..i % 129];
        let _ = (
            Device::parse(b),
            Hub::parse(b),
            Configuration::parse(b),
            string(b),
            bos(b).map(Iterator::count),
        );
        let _ = capabilities(4, b.len(), |i| {
            u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
        });
    }
}

#[test]
fn superspeed_port_changes_and_warm_reset() {
    use usb::{port, Setup};
    for (bit, selector) in [16, 17, 18, 19, 20, 29, 25, 26].into_iter().enumerate() {
        assert_eq!(port::change(bit as u16, true), selector);
        assert_eq!(port::change(bit as u16, false), 16 + bit as u16);
    }
    assert_eq!(
        Setup::set_port_feature(7, port::BH_RESET).0,
        [0x23, 3, 28, 0, 7, 0, 0, 0]
    );
    assert_eq!(
        Setup::clear_port_feature(7, port::C_BH_RESET).0,
        [0x23, 1, 29, 0, 7, 0, 0, 0]
    );
    for state in 0..16 {
        assert_eq!(port::needs_warm_reset(state << 5), matches!(state, 6 | 10));
    }
}

#[test]
fn clearing_a_running_bulk_pipe_reinstalls_only_that_endpoint() {
    for wide in [false, true] {
        let layout = Layout(wide);
        let output = Ram(std::array::from_fn(|_| Cell::new(0)));
        let input = Ram(std::array::from_fn(|_| Cell::new(0)));
        layout.write(&output, 0, &[7 << 27, 42, 17, u32::MAX]);
        layout.write(&output, 5, &[2, 0x4000036, 1, 0, 512]);
        assert_eq!(layout.state(&output, 5), state::HALTED);
        layout.write(&output, 5, &[1]);
        assert_eq!(layout.state(&output, 5), state::RUNNING);
        let command = layout.reset_toggle(&input, &output, 0x1000, 2, 5, 0x123456781);
        assert_eq!(command, Trb::command(12, 2, 0, 0x1000));
        assert_eq!((input.load(0), input.load(4)), (32, 33));
        assert_eq!(input.load(layout.offset(1)), 7 << 27);
        assert_eq!(input.load(layout.offset(1) + 12), 0);
        for (index, word) in [0, 0x4000036, 0x23456781, 1, 512].into_iter().enumerate() {
            assert_eq!(input.load(layout.offset(6) + 4 * index), word);
        }
    }
}

#[test]
fn fragmented_megabyte_wraps_the_bulk_ring() {
    let memory = Ram(std::array::from_fn(|_| Cell::new(0)));
    let mut ring = Producer::new(0x10000, BULK_ENTRIES).unwrap();
    let mut cursor = Cursor::new(BULK_ENTRIES).unwrap();
    let data = normal((0..256).map(|page| (page * 8192, 4096)), 1 << 20, 1024).unwrap();
    assert_eq!(data.len(), 256);
    for _ in 0..4 {
        ring.submit(&memory, &data).unwrap();
        for trb in &data {
            assert_eq!(
                cursor.consume(&memory, 0x10000).unwrap().pointer,
                trb.pointer
            );
        }
    }
}

#[test]
fn queued_short_packets_across_the_link() {
    let memory = Ram(std::array::from_fn(|_| Cell::new(0)));
    let mut producer = Producer::new(4096, 8).unwrap();
    let mut device = Cursor::new(8).unwrap();
    let td = normal([(0xfff0, 48), (0x44000, 80)].into_iter(), 128, 64).unwrap();
    assert_eq!(td.len(), 3);
    assert_eq!(
        td.iter().map(|t| (t.status >> 17) & 31).collect::<Vec<_>>(),
        [2, 2, 0]
    );
    assert_eq!(
        td.iter().map(|t| t.control & IOC).collect::<Vec<_>>(),
        [0, 0, IOC]
    );
    for batch in 0..64 {
        let a = producer.submit(&memory, &td).unwrap();
        let b = producer.submit(&memory, &td).unwrap();
        for i in 0..6 {
            let slot = (batch * 6 + i) % 7;
            let event = Trb::new(trb::TRANSFER_EVENT, 4096 + 16 * slot, 13 << 24 | 5, 0);
            let (own, other) = if i < 3 { (a, b) } else { (b, a) };
            assert!(other.index(event).is_none());
            let n = (i % 3) as usize;
            assert_eq!(own.residual(event, &td), Some([117, 85, 5][n]));
            let invalid = Trb {
                status: 13 << 24 | 129,
                ..event
            };
            assert!(own.residual(invalid, &td).is_none());
            assert_eq!(
                device.consume(&memory, 4096).unwrap().pointer,
                td[n].pointer
            );
        }
        assert!(device.consume(&memory, 4096).is_none());
    }
}
