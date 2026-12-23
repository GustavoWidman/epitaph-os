use crate::{registers::*, Family, Layout, Model, BYTES, COUNT};

pub trait Io {
    fn read(&self, register: usize) -> u32;
    fn write(&self, register: usize, value: u32);
    fn delay(&self, micros: u32);
    fn pci_read(&self, offset: u16) -> u16;
    fn pci_write(&self, offset: u16, value: u16);
    fn warning(&self, message: &'static str);
    fn change(&self, register: usize, clear: u32, set: u32) {
        self.write(register, (self.read(register) & !clear) | set);
    }

    fn wait(&self, reg: usize, mask: u32, want: u32, tries: u32, us: u32) -> bool {
        for _ in 0..tries {
            if self.read(reg) & mask == want {
                return true;
            }
            self.delay(us);
        }
        false
    }

    fn flush(&self) {
        self.read(STATUS);
    }
}
pub(crate) type Result<T> = core::result::Result<T, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub speed: u32,
    pub full: bool,
}

impl Model {
    /// Decode speed and duplex only while STATUS reports carrier.
    pub fn link(&self, status: u32) -> Option<Link> {
        if status == u32::MAX || status & UP == 0 {
            return None;
        }
        let speed = if status & GIGABIT != 0 {
            if self.family == Family::Igc && status & MULTIGIG != 0 {
                2500
            } else {
                1000
            }
        } else if status & FAST != 0 {
            100
        } else {
            10
        };
        Some(Link {
            speed,
            full: status & FULL != 0,
        })
    }

    /// Mask interrupts, stop all active queues and check for outstanding DMA.
    pub fn stop(&self, io: &impl Io, queues: usize) -> Result<()> {
        let mut result = Ok(());
        io.write(IMC, u32::MAX);
        if self.advanced() {
            io.write(EIMC, u32::MAX);
            for q in 0..queues {
                for base in [self.rx(q), self.tx(q)] {
                    io.write(
                        base + DCTL,
                        if base == self.tx(q) && self.family == Family::Igc {
                            SOFTWARE_FLUSH
                        } else {
                            0
                        },
                    );
                    if !io.wait(base + DCTL, QUEUE_ENABLE, 0, 100, 100) {
                        result = Err("queue did not stop");
                    }
                }
            }
        }
        io.write(RCTL, 0);
        io.write(TCTL, PAD);
        io.flush();
        io.delay(10_000);
        io.change(CTRL, 0, MASTER_DISABLE);
        if !io.wait(STATUS, MASTER_ACTIVE, 0, 800, 100) {
            return Err("PCIe master did not drain");
        }
        result
    }

    /// Reset even when a wedged queue will not stop. No ring storage can
    /// be released until the controller acknowledges the reset.
    pub fn reset(&self, io: &impl Io) -> Result<()> {
        if let Err(why) = self.stop(io, self.queues) {
            io.warning(why);
        }
        self.partition(io);
        let pch = self.integrated();
        let reset_phy = pch && io.wait(FWSM, RESET_ALLOWED, RESET_ALLOWED, 31, 10_000);
        let gate = reset_phy && self.layout == Layout::Lewisville && io.read(FWSM) & FW_VALID == 0;
        if gate {
            io.change(EXTCNF, 0, GATE_CONFIG);
        }
        let reset = || {
            io.change(
                CTRL,
                PHY_RESET,
                RESET | if reset_phy { PHY_RESET } else { 0 },
            );
            // Even a posted-write flush can hang the chipset in this window.
            io.delay(if pch { 20_000 } else { 5_000 });
            if !io.wait(CTRL, RESET, 0, 100, 100) {
                return Err("controller reset timed out");
            }
            Ok(())
        };
        let result = if self.advanced() {
            reset()
        } else {
            self.owned(io, false, reset)
        };
        if reset_phy && result.is_ok() {
            if self.layout == Layout::Lewisville {
                io.change(FEXTNVM3, PHY_COUNTER, PHY_50MS);
            }
            if !io.wait(STATUS, LAN_INIT, LAN_INIT, 1500, 100) {
                io.warning("LAN initialization did not complete");
            }
            io.change(STATUS, LAN_INIT, 0);
            io.delay(10_000);
        }
        if gate {
            io.change(EXTCNF, GATE_CONFIG, 0);
        }
        result?;
        if !pch && !io.wait(EECD, AUTO_READ, AUTO_READ, 10, 1000) {
            // Flashless boards may never set AUTO_RD. Validate RAR0 or the
            // EEPROM contents before registering an interface.
            io.warning("NVM auto-read timed out");
        }
        io.write(IMC, u32::MAX);
        io.read(ICR);
        io.change(CTRL_EXT, 0, DRIVER_LOADED);
        io.change(
            CTRL,
            MASTER_DISABLE | VLAN_STRIP | FORCE_SPEED_DUPLEX | PHY_RESET,
            AUTO_SPEED | LINK_UP,
        );
        if !self.advanced() {
            self.legacy_bits(io);
        } else {
            io.change(RFCTL, 0, IPV6_EX_DISABLE);
        }
        self.flow_control(io);
        Ok(())
    }

    /// Reserve room for two jumbo transmits on 82574. The split takes
    /// effect at reset and stays fixed across changes of interface MTU.
    fn partition(&self, io: &impl Io) {
        match self.layout {
            Layout::Desktop => {
                io.write(PBA, 32);
                let space = io.read(PBA);
                let needed = ((self.mtu + 18 + 16) * 2).div_ceil(1024) as u32;
                let rx = (space & 65535).saturating_sub(needed.saturating_sub(space >> 16));
                io.write(PBA, rx.max((self.mtu as u32 + 22).div_ceil(1024)));
            }
            Layout::SinglePort | Layout::MultiGig => {
                io.write(RXPBS, RX_34K);
                io.write(TXPBS, TX_20K);
            }
            _ if self.integrated() => io.write(PBA, 26),
            _ => {}
        }
    }

    /// Set pause thresholds below the space a frame already on the wire
    /// can consume. Link negotiation decides which directions use pause.
    fn flow_control(&self, io: &impl Io) {
        let frame = self.mtu as u32 + 22;
        let (low, high) = if self.integrated() {
            io.write(REFRESH, 65535);
            (PCH_LOW, PCH_HIGH)
        } else if self.advanced() {
            let kib = match self.layout {
                Layout::DualPort => io.read(RXPBS) & 127,
                Layout::Server | Layout::I350 => RX_82580_KIB
                    .get(io.read(RXPBS) as usize)
                    .copied()
                    .unwrap_or(0),
                _ => 34,
            };
            let high = (kib * 1024).saturating_sub(frame + MAX_JUMBO) & !15;
            (high.saturating_sub(16), high)
        } else {
            let bytes = (io.read(PBA) & 65535) * 1024;
            let high = (bytes * 9 / 10).min(bytes.saturating_sub(frame)) & !7;
            (high.saturating_sub(8), high)
        };
        if !self.integrated() {
            io.write(FCAL, PAUSE_LOW);
            io.write(FCAH, PAUSE_HIGH);
            io.write(FCT, PAUSE_TYPE);
        }
        io.write(FCTTV, 65535);
        io.write(FCRTL, if low > 0 { low | XON } else { 0 });
        io.write(FCRTH, high);
    }

    /// Prefer the first receive address, including firmware port overrides.
    pub fn address(&self, io: &impl Io) -> Result<[u8; 6]> {
        // RAR0 includes the port number and any alternate address loaded by
        // firmware. PCH flash and flashless parts have no standard EERD.

        let high = io.read(RAH);
        let low = io.read(RAL).to_le_bytes();
        let loaded = [
            low[0],
            low[1],
            low[2],
            low[3],
            high as u8,
            (high >> 8) as u8,
        ];
        if high & ADDRESS_VALID != 0 && unicast(loaded) {
            return Ok(loaded);
        }
        if self.integrated() {
            return Err("no address loaded from chipset flash");
        }
        self.owned(io, true, || eeprom(io))
    }

    /// Receive the frames to `mac` in the first address filter, whether or
    /// not the queues run. Some bridges merge writes that are not flushed.
    pub fn set_address(&self, io: &impl Io, mac: [u8; 6]) {
        io.write(RAL, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        io.flush();
        io.write(
            RAH,
            ADDRESS_VALID | u32::from(u16::from_le_bytes([mac[4], mac[5]])),
        );
        io.flush();
    }

    /// Set address filters, checksum reporting and RSS before enabling queues.
    pub fn configure(&self, io: &impl Io, mac: [u8; 6], queues: usize, key: &[u32; 10]) {
        self.set_address(io, mac);
        io.write(RXCSUM, CHECKSUM);
        if self.advanced() {
            if self.layout == Layout::MultiGig && io.read(MANC) & RECEIVE_TCO != 0 {
                // Discard stale management traffic before any RX queue owns
                // buffers. Reject all lengths while pulsing the receiver.
                let filter = io.read(RFCTL);
                io.write(RFCTL, filter & !LENGTH_ERROR_FILTER);
                io.write(RLPML, 0);
                io.write(RCTL, LONG_PACKET);
                io.write(RCTL, LONG_PACKET | ENABLE);
                io.flush();
                io.delay(2000);
                io.write(RCTL, 0);
                io.flush();
                io.write(RFCTL, filter);
            }
            io.write(RLPML, (self.mtu + 22) as u32);
        } else {
            // An ACK already raises its queue interrupt. The extra ACK
            // cause would send the same packet to the link vector too.
            io.change(
                RFCTL,
                0,
                EXTENDED_RX | DISABLE_STORAGE | DISABLE_ACK_INTERRUPT,
            );
        }
        if queues > 1 {
            for (i, &v) in key.iter().enumerate() {
                io.write(RSSRK + i * 4, v);
            }
            let shift = if self.advanced() { 0 } else { 7 };
            for i in 0..32 {
                let word = core::array::from_fn(|b| (((4 * i + b) % queues) as u8) << shift);
                io.write(RETA + i * 4, u32::from_le_bytes(word));
            }
            io.write(
                MRQC,
                RSS_FIELDS | if self.advanced() { 2 | RSS_UDP } else { 1 },
            );
        } else {
            io.write(MRQC, 0);
        }
        io.write(TIPG, COPPER_GAP);
    }

    /// Program a queue pair and publish the first receive buffers.
    pub fn queue(&self, io: &impl Io, index: usize, receive: u64, send: u64) -> Result<()> {
        for (base, address, thresholds) in [
            (self.tx(index), send, TX_THRESHOLDS),
            (self.rx(index), receive, RX_THRESHOLDS),
        ] {
            io.write(base, address as u32);
            io.write(base + BASE_HIGH, (address >> 32) as u32);
            io.write(base + LENGTH, BYTES as u32);
            io.write(base + HEAD, 0);
            io.write(base + TAIL, 0);
            if self.advanced() {
                if base == self.rx(index) {
                    io.write(
                        base + SPLIT,
                        ONE_BUFFER | DROP_FULL | (BUFFER / 1024) as u32,
                    );
                }
                io.write(base + DCTL, thresholds | QUEUE_ENABLE);
                if !io.wait(base + DCTL, QUEUE_ENABLE, QUEUE_ENABLE, 100, 100) {
                    return Err("queue did not enable");
                }
            } else {
                let count = if base == self.tx(index) {
                    TX_COUNT_DESCRIPTORS
                } else {
                    0
                };
                io.write(base + DCTL, thresholds | DESCRIPTOR_UNITS | count);
            }
        }
        io.write(self.rx(index) + TAIL, (COUNT - 1) as u32);
        Ok(())
    }

    /// Enable transmission and reception with the requested unicast filter.
    pub fn start(&self, io: &impl Io, promiscuous: bool) {
        io.write(
            TCTL,
            ENABLE | PAD | COLLISION_THRESHOLD | COLLISION_DISTANCE | RETRANSMIT_LATE,
        );
        let mut control = ENABLE | BROADCAST | MULTICAST_PROMISC | STRIP_CRC;
        if !self.advanced() {
            control |= SIZE_4096;
        }
        if self.mtu > 1500 {
            control |= LONG_PACKET;
        }
        if promiscuous {
            control |= UNICAST_PROMISC;
        }
        io.write(RCTL, control);
        io.flush();
    }
}

fn unicast(mac: [u8; 6]) -> bool {
    mac[0] & 1 == 0 && mac != [0; 6]
}

pub fn eeprom(io: &impl Io) -> Result<[u8; 6]> {
    let mut sum = 0u16;
    let mut mac = [0; 6];
    for i in 0..NVM_WORDS {
        io.write(EERD, READ_START | ((i as u32) << 2));
        if !io.wait(EERD, READ_DONE, READ_DONE, 200, 5) {
            return Err("EEPROM read timed out");
        }
        let word = (io.read(EERD) >> 16) as u16;
        sum = sum.wrapping_add(word);
        if i < 3 {
            mac[i * 2..i * 2 + 2].copy_from_slice(&word.to_le_bytes());
        }
    }
    if sum != NVM_SUM {
        return Err("bad EEPROM checksum");
    }
    if !unicast(mac) {
        return Err("invalid Ethernet address");
    }
    Ok(mac)
}
