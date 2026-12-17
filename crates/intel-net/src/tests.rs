use super::{descriptor::*, registers::*, *};
use core::cell::RefCell;
extern crate std;
use std::collections::BTreeMap;

#[derive(Default)]
struct Fake {
    regs: RefCell<BTreeMap<usize, u32>>,
    checksum: u16,
}

impl Io for Fake {
    fn read(&self, r: usize) -> u32 {
        self.regs.borrow().get(&r).copied().unwrap_or(0)
    }

    fn write(&self, r: usize, v: u32) {
        let value = match r {
            EERD => {
                let data = match v >> 2 {
                    0 => 2,
                    63 => self.checksum,
                    _ => 0,
                };
                v | READ_DONE | (u32::from(data) << 16)
            }
            CTRL => v & !RESET,
            _ => v,
        };
        self.regs.borrow_mut().insert(r, value);
    }

    fn delay(&self, _: u32) {}
}

#[test]
fn only_the_oldest_chain_can_release_buffers() {
    let mut ring = Ring::default();
    for _ in 0..3 {
        let head = ring.head();
        for _ in 1..COUNT {
            assert!(ring.push().is_some())
        }
        assert!(ring.push().is_none());
        assert!(!ring.complete(COUNT, 0, true));
        assert!(!ring.complete(head, COUNT, true));
        assert!(!ring.complete((head + 1) % COUNT, (head + 1) % COUNT, true));
        assert!(!ring.complete(head, head, false));
        assert!(!ring.complete(head, ring.tail(), true));
        assert!(ring.complete(head, (ring.tail() + COUNT - 1) % COUNT, true));
        assert_eq!(ring.free(), COUNT - 1);
    }
}

#[test]
fn hostile_receive() {
    assert!(Receive::read(0, 64, BUFFER).is_none());
    for n in [0, 4097, 65535] {
        assert!(!Receive::read(3, n, BUFFER).unwrap().valid);
    }
    assert!(!Receive::read(3 | (1 << 31), 100, BUFFER).unwrap().valid);
    assert!(Receive::legacy(64, 35, BUFFER).unwrap().checked);
    assert!(!Receive::legacy(64, 35 | (1 << 13), BUFFER).unwrap().checked);
    let frame = Receive::read(35, 64 | (12 << 16), BUFFER).unwrap();
    assert!(frame.checked && frame.end && frame.valid && frame.length == 64);
}

#[test]
fn tcp_contexts() {
    let mut c = Context {
        mac: 14,
        ip: 20,
        transport: 20,
        ipv4: true,
        tcp: true,
        mss: 1448,
    };
    assert_eq!(
        c.encode(true, 4054),
        Some([7188, 0, 0x20200c00, 1448 << 16 | 20 << 8])
    );
    assert_eq!(
        c.encode(false, 4054),
        Some([0x21180e, 0x3222, 0x27000fa0, 1448 << 16 | 54 << 8])
    );
    assert_eq!(
        data(true, Some(c), 4054, 1 << 40, 54, false),
        [0, 256, 0xa2300036, 4000 << 14 | 768]
    );
    c.ipv4 = false;
    c.ip = 40;
    assert_eq!(c.encode(true, 4074).unwrap()[2], 0x20200800);
    assert_eq!(c.encode(false, 4074).unwrap()[1], 0x4636);
    assert_eq!(
        data(false, Some(c), 4074, 4, 100, true),
        [4, 0, 0x2f100064, 512]
    );
    assert_eq!(data(false, None, 60, 4, 60, true), [4, 0, 0x0b00003c, 0]);
    assert!(c.encode(true, 73).is_none());
    assert_eq!(without_length(1234, 234), 1000);
}

#[test]
fn checksum_and_reset() {
    let mut io = Fake::default();
    assert!(eeprom(&io).is_err());
    io.checksum = NVM_SUM - 2;
    assert_eq!(eeprom(&io), Ok([2, 0, 0, 0, 0, 0]));
    let m = &MODELS[0];
    assert!(m.reset(&io).is_err());
    io.write(EECD, AUTO_READ);
    m.reset(&io).unwrap();
    m.configure(&io, m.address(&io).unwrap(), 2, &[1; 10]);
    assert_eq!(io.read(RETA), 0x80008000);
    m.queue(&io, 1, 4096, 8192).unwrap();
    assert_eq!(io.read(rx(1) + TAIL), 255);
    let irq = Interrupts::new(m, 4, 5);
    irq.enable(&io);
    assert_eq!(io.read(IVAR_74), 0x800cba98);
    assert_eq!(io.read(EIAC_74), (RXQ | TXQ) * 3);
}

#[test]
fn firmware_and_link() {
    let io = Fake::default();
    let m = MODELS.iter().find(|m| m.layout == Sunrise).unwrap();
    io.write(FWSM, FW_VALID | ULP_DONE);
    assert!(m.negotiate(&io).is_err());
    assert_eq!(io.read(H2ME) & ENFORCE, 0);
    io.write(FWSM, 0);
    assert!(m.negotiate(&io).is_err());
    assert_eq!(io.read(EXTCNF) & SWFLAG, 0);
    assert_eq!(m.link(0), None);
    let igc = MODELS.last().unwrap();
    assert_eq!(
        igc.link(UP | FULL | GIGABIT | MULTIGIG),
        Some(Link {
            speed: 2500,
            full: true
        })
    );
    let irq = Interrupts::new(igc, 8, 5);
    irq.enable(&io);
    assert_eq!(io.read(IVAR), 0x81818080);
}
