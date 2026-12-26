use super::{descriptor::*, registers::*, *};
use core::cell::{Cell, RefCell};
extern crate std;
use std::{collections::BTreeMap, vec::Vec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Read(usize),
    Write(usize, u32),
    Delay(u32),
    Pci(u16, u16),
    Warning(&'static str),
}
use Event::*;

#[derive(Default)]
struct Fake {
    regs: RefCell<BTreeMap<usize, u32>>,
    checksum: u16,
    events: RefCell<Vec<Event>>,
    silent: Cell<u32>,
    chipset: bool,
    stuck: bool,
    stuck_queue: bool,
    mdio: bool,
    pll_bad: Cell<bool>,
    phy_errors: Cell<bool>,
}

impl Io for Fake {
    fn read(&self, r: usize) -> u32 {
        assert_eq!(self.silent.get(), 0, "register read during reset");
        self.events.borrow_mut().push(Read(r));
        if self.stuck_queue && r == rx(0) + DCTL {
            return QUEUE_ENABLE;
        }
        self.regs.borrow().get(&r).copied().unwrap_or(0)
    }

    fn write(&self, r: usize, v: u32) {
        self.events.borrow_mut().push(Write(r, v));
        let value = match r {
            MDIC if self.mdio => {
                let reg = (v >> 16) as u16 & 31;
                let data = if self.phy_errors.get() && matches!(reg, RECEIVE_ERRORS | GIG_STATUS) {
                    65535
                } else if self.pll_bad.get() && (v >> 16) & 31 == u32::from(PLL_FREQUENCY) {
                    255
                } else {
                    0
                };
                v | PHY_READY | data
            }
            EERD => {
                let data = match v >> 2 {
                    0 => 2,
                    63 => self.checksum,
                    _ => 0,
                };
                v | READ_DONE | (u32::from(data) << 16)
            }
            CTRL if v & RESET != 0 => {
                if self.chipset {
                    self.silent.set(20_000);
                }
                if self.stuck {
                    v
                } else {
                    v & !(RESET | PHY_RESET)
                }
            }
            _ => v,
        };
        self.regs.borrow_mut().insert(r, value);
    }

    fn delay(&self, us: u32) {
        self.events.borrow_mut().push(Delay(us));
        self.silent.set(self.silent.get().saturating_sub(us));
    }

    fn pci_read(&self, offset: u16) -> u16 {
        assert_eq!(self.silent.get(), 0);
        if offset == PCI_LTR {
            4095
        } else {
            0
        }
    }

    fn pci_write(&self, offset: u16, value: u16) {
        self.events.borrow_mut().push(Pci(offset, value));
        if offset == PMCSR && value == 0 {
            self.pll_bad.set(false);
        }
    }

    fn warning(&self, msg: &'static str) {
        self.events.borrow_mut().push(Warning(msg));
    }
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
}

#[test]
fn headers_of_segments_leave_the_lengths_to_the_card() {
    let mut context = Context {
        mac: 14,
        ip: 20,
        transport: 20,
        ipv4: true,
        tcp: true,
        mss: 1448,
    };
    let whole = || {
        let mut head = [7u8; 60];
        head[36..38].copy_from_slice(&1254u16.to_be_bytes());
        head[56..58].copy_from_slice(&1254u16.to_be_bytes());
        head
    };
    let mut wanted = whole();
    wanted[2..4].fill(0);
    wanted[10..12].fill(0);
    wanted[36..38].copy_from_slice(&1000u16.to_be_bytes());
    let mut head = whole();
    context.leave_lengths(&mut head, 20 + 254);
    assert_eq!(head, wanted);

    context.ipv4 = false;
    context.ip = 40;
    let mut wanted = whole();
    wanted[4..6].fill(0);
    wanted[56..58].copy_from_slice(&1000u16.to_be_bytes());
    let mut head = whole();
    context.leave_lengths(&mut head, 40 + 254);
    assert_eq!(head, wanted);

    context.mss = 0;
    let mut head = whole();
    context.leave_lengths(&mut head, 40 + 254);
    assert_eq!(head, whole());
}

#[test]
fn checksum_and_reset() {
    let mut io = Fake::default();
    assert!(eeprom(&io).is_err());
    io.checksum = NVM_SUM - 2;
    assert_eq!(eeprom(&io), Ok([2, 0, 0, 0, 0, 0]));
    let m = &MODELS[0];
    io.stuck = true;
    assert!(m.reset(&io).is_err());
    io.stuck = false;
    m.reset(&io).unwrap();
    assert!(io
        .events
        .borrow()
        .contains(&Warning("NVM auto-read timed out")));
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
    assert_ne!(io.read(RFCTL) & DISABLE_ACK_INTERRUPT, 0);
    io.write(ICR, OTHER | RXQ | LSC);
    assert!(irq.link_changed(&io));
    assert_eq!(io.read(ICS), RXQ);
    io.write(ICR, OTHER);
    assert!(!irq.link_changed(&io));
}

#[test]
fn firmware_and_link() {
    let io = Fake::default();
    let m = MODELS.iter().find(|m| m.layout == Sunrise).unwrap();
    io.write(FWSM, FW_VALID | ULP_DONE);
    assert!(m.negotiate(&io).is_err());
    assert_eq!(io.read(H2ME) & ENFORCE, 0);
    io.write(FWSM, RESET_ALLOWED);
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

#[test]
fn multigig_uses_the_advanced_register_window_for_all_queues() {
    let m = MODELS.last().unwrap();
    let io = Fake::default();
    m.queue(&io, 0, 4096, 8192).unwrap();
    assert_eq!(io.read(rx_advanced(0)), 4096);
    assert_eq!(io.read(tx_advanced(0)), 8192);
    assert_eq!(io.read(rx(0)), 0);
    assert_eq!(io.read(rx_advanced(0) + SPLIT) & ONE_BUFFER, ONE_BUFFER);
    assert_eq!(io.read(rx_advanced(0) + TAIL), 255);
    m.stop(&io, 1).unwrap();
    assert_eq!(io.read(tx_advanced(0) + DCTL) & QUEUE_ENABLE, 0);
}

#[test]
fn single_msi_and_column_routing() {
    let chipset = MODELS.iter().find(|m| m.layout == Chipset).unwrap();
    let io = Fake::default();
    let irq = Interrupts::new(chipset, 8, 0);
    irq.enable(&io);
    assert_eq!(irq.pairs, 1);
    assert_eq!(io.read(IMS), LSC | RX_TIMER);
    irq.transmit(&io, 0, true);
    assert_eq!(io.read(IMS), TX_WRITEBACK);
    let server = MODELS.iter().find(|m| m.layout == DualPort).unwrap();
    let irq = Interrupts::new(server, 8, 10);
    irq.enable(&io);
    assert_eq!(io.read(IVAR + 4), 0x8181);
    assert_eq!(io.read(IVAR_MISC), 0x8800);
    assert_eq!(io.read(EIAC), 511);
}

#[test]
fn ordered_bringup_and_shutdown() {
    for m in MODELS {
        let io = Fake {
            chipset: m.integrated(),
            mdio: true,
            ..Fake::default()
        };
        io.write(FWSM, RESET_ALLOWED);
        io.write(STATUS, LAN_INIT);
        io.write(EECD, AUTO_READ);
        io.write(PHY_PM, PHY_READY_225);
        io.write(RXPBS, if m.layout == DualPort { 34 } else { 0 });
        io.write(RAL, 2);
        io.write(RAH, ADDRESS_VALID);
        m.reset(&io).unwrap();
        let mac = m.address(&io).unwrap();
        m.negotiate(&io).unwrap();
        m.configure(&io, mac, 1, &[0; 10]);
        m.queue(&io, 0, 4096, 8192).unwrap();
        m.start(&io, false);
        m.set_address(&io, [2, 0xde, 0xad, 0xbe, 0xef, 1]);
        assert_eq!(m.address(&io), Ok([2, 0xde, 0xad, 0xbe, 0xef, 1]));
        let link = m.link(UP | FULL | GIGABIT);
        m.update_link(&io, link).unwrap();
        assert_ne!(io.read(FCRTH), 0);
        if m.integrated() {
            assert_ne!(io.read(TARC) & TARC_PCH, 0);
            assert_eq!(
                io.read(tx(1) + DCTL) & TX_COUNT_DESCRIPTORS,
                TX_COUNT_DESCRIPTORS
            );
            assert_eq!(io.read(RFCTL) & DISABLE_STORAGE, DISABLE_STORAGE);
            if m.layout != Lewisville {
                assert_ne!(io.read(PBECCSTS) & ECC_ENABLE, 0);
                let request = io.read(LTRV);
                assert_ne!(request & LTR_REQUEST, 0);
                assert_ne!(request & LTR_VALUE, 0);
                m.update_link(&io, None).unwrap();
                assert_eq!(io.read(LTRV), SEND_LTR);
            }
        }
        m.stop(&io, 1).unwrap();
        let events = io.events.borrow();
        let pos = |event| events.iter().position(|e| *e == event).unwrap();
        let rst = events
            .iter()
            .position(|e| matches!(e,Write(CTRL,bits) if bits&RESET!=0))
            .unwrap();
        assert!(pos(Write(IMC, u32::MAX)) < rst);
        assert!(pos(Write(TCTL, PAD)) < rst);
        if m.integrated() {
            assert_eq!(events[rst + 1], Delay(20_000));
            assert!(matches!(events[rst],Write(CTRL,v) if v&PHY_RESET!=0));
        }
        let phy = match m.layout {
            MultiGig => 0,
            _ if m.integrated() => 2,
            _ => 1,
        };
        let mdio = pos(Write(MDIC, PHY_READ | (phy << 21)));
        let base = pos(Write(m.rx(0), 4096));
        let tail = pos(Write(m.rx(0) + TAIL, 255));
        let enable = events
            .iter()
            .position(|e| matches!(e,Write(RCTL,v) if v&ENABLE!=0))
            .unwrap();
        assert!(
            rst < mdio && mdio < base && base < tail && tail < enable,
            "{}",
            m.name
        );
        assert!(events[enable..].contains(&Write(RCTL, 0)));
        if m.advanced() {
            assert!(events[rst..mdio].contains(&Write(SW_FW_SYNC, PHY_LOCK[0])));
            assert!(events[mdio..base].contains(&Write(SW_FW_SYNC, 0)));
        }
    }
}

#[test]
fn reset_recovers_but_shutdown_reports_failed_drain() {
    let m = MODELS.iter().find(|m| m.layout == DualPort).unwrap();
    let io = Fake {
        stuck_queue: true,
        ..Fake::default()
    };
    assert_eq!(m.stop(&io, 1), Err("queue did not stop"));
    m.reset(&io).unwrap();
    assert!(io.events.borrow().contains(&Warning("queue did not stop")));
    io.write(STATUS, MASTER_ACTIVE);
    assert!(m.stop(&io, 1).is_err());
    m.reset(&io).unwrap();
    assert!(io
        .events
        .borrow()
        .contains(&Warning("PCIe master did not drain")));
}

#[test]
fn ownership_covers_the_port_and_releases_on_error() {
    let m = MODELS.iter().find(|m| m.layout == Server).unwrap();
    let io = Fake::default();
    io.write(STATUS, 3 << PORT_SHIFT);
    let busy = PHY_LOCK[3] << 16;
    io.write(SW_FW_SYNC, busy);
    assert!(m.negotiate(&io).is_err());
    assert_eq!(io.read(SW_FW_SYNC), busy);
    assert!(!io
        .events
        .borrow()
        .iter()
        .any(|e| matches!(e, Write(MDIC, _))));
    io.write(SW_FW_SYNC, PHY_LOCK[1]);
    assert!(m.negotiate(&io).is_err());
    assert!(io
        .events
        .borrow()
        .contains(&Write(SW_FW_SYNC, PHY_LOCK[1] | PHY_LOCK[3])));
    assert_eq!(io.read(SW_FW_SYNC), PHY_LOCK[1]);
    assert!(m.address(&io).is_err());
    assert!(io
        .events
        .borrow()
        .contains(&Write(SW_FW_SYNC, PHY_LOCK[1] | EEPROM_LOCK)));
    assert_eq!(io.read(SW_FW_SYNC), PHY_LOCK[1]);
}

#[test]
fn pll_cycle_restores_the_internal_autoload_word() {
    let m = MODELS.iter().find(|m| m.layout == SinglePort).unwrap();
    let io = Fake {
        mdio: true,
        ..Fake::default()
    };
    io.pll_bad.set(true);
    io.write(INVM, 1 | (PLL_WORD << 9) | (42 << 16));
    io.write(MDIC_CONFIG, EXTERNAL_MDIO);
    m.negotiate(&io).unwrap();
    let events = io.events.borrow();
    assert!(events.contains(&Pci(PMCSR, D3)));
    assert!(events.contains(&Pci(PMCSR, 0)));
    assert!(events.contains(&Write(AUTOLOAD_BUS, (PLL_WORD << 4) | (42 << 16))));
    assert!(events.contains(&Write(MDIC_CONFIG, EXTERNAL_MDIO)));
}

#[test]
fn interrupt_spacing_follows_the_receive_batch() {
    assert_eq!(interval(BULK_INTERVAL, 1, 4096), INTERVAL);
    assert_eq!(interval(BULK_INTERVAL, 16, 16 * 64), INTERVAL);
    assert_eq!(interval(INTERVAL, 4, 4096), STREAM_INTERVAL);
    assert_eq!(interval(STREAM_INTERVAL, 9, 12 * 1024), BULK_INTERVAL);
    assert_eq!(interval(BULK_INTERVAL, 4, 4096), BULK_INTERVAL);

    let io = Fake::default();
    Interrupts::new(&MODELS[0], 4, 5).moderate(&io, 1, BULK_INTERVAL);
    assert_eq!(io.read(EITR_74 + 4), BULK_INTERVAL);
    Interrupts::new(MODELS.last().unwrap(), 4, 5).moderate(&io, 2, STREAM_INTERVAL);
    assert_eq!(io.read(EITR + 8), STREAM_INTERVAL | PRESERVE_COUNTER);
    Interrupts::new(&MODELS[1], 4, 0).moderate(&io, 0, BULK_INTERVAL);
    assert_eq!(io.read(ITR), BULK_INTERVAL);
}

#[test]
fn overruns_cannot_keep_a_cpu_in_interrupts() {
    for entries in [3, 5] {
        let io = Fake::default();
        let irq = Interrupts::new(&MODELS[0], 2, entries);
        irq.enable(&io);
        assert_eq!(io.read(EITR_74 + 4 * irq.other()), LONGEST_INTERVAL);
        for queue in 0..irq.other() {
            assert_eq!(io.read(EITR_74 + 4 * queue), INTERVAL);
        }
    }
}

#[test]
fn watchdog_requires_two_consecutive_phy_failures() {
    let m = &MODELS[0];
    let io = Fake {
        mdio: true,
        ..Fake::default()
    };
    let mut previous = false;
    for (saturated, reboot) in [(true, false), (false, false), (true, false), (true, true)] {
        io.phy_errors.set(saturated);
        assert_eq!(m.phy_hung(&io, &mut previous), reboot);
        assert_eq!(io.read(EXTCNF) & SWFLAG, 0);
    }
}

#[test]
fn k1_tracks_speed_and_carrier() {
    let io = Fake {
        mdio: true,
        ..Fake::default()
    };
    io.write(FWSM, RESET_ALLOWED);
    let lv = MODELS.iter().find(|m| m.layout == Lewisville).unwrap();
    let lp = MODELS.iter().find(|m| m.layout == LowPower).unwrap();
    let slow = lv.link(UP);
    let fast = lv.link(UP | FAST);
    let gig = lv.link(UP | GIGABIT | FULL);
    lv.update_link(&io, slow).unwrap();
    assert_eq!(io.read(FEXTNVM4) & BEACON_MASK, BEACON_16US);
    assert_eq!(io.read(TIPG) & GAP_MASK, 255);
    for link in [fast, gig] {
        io.events.borrow_mut().clear();
        lv.update_link(&io, link).unwrap();
        let page = PHY_WRITE | (1 << 21) | (u32::from(PHY_PAGE) << 16);
        assert!(io
            .events
            .borrow()
            .contains(&Write(MDIC, page | (u32::from(POWER_CONTROL.0) << 5))));
    }
    lp.update_link(&io, gig).unwrap();
    assert_ne!(io.read(FEXTNVM6) & REQUEST_PLL, 0);
    lp.update_link(&io, None).unwrap();
    assert_eq!(io.read(FEXTNVM6) & REQUEST_PLL, 0);
    lp.update_link(&io, slow).unwrap();
    assert_ne!(io.read(FEXTNVM6) & EXTEND_K1, 0);
    lp.update_link(&io, fast).unwrap();
    assert_eq!(io.read(FEXTNVM6) & EXTEND_K1, 0);
}
