use crate::{registers::*, Family, Layout, Model, BYTES, COUNT};

pub trait Io {
    fn read(&self, register: usize) -> u32;
    fn write(&self, register: usize, value: u32);
    fn delay(&self, micros: u32);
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
type Result<T> = core::result::Result<T, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub speed: u32,
    pub full: bool,
}

impl Model {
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

    pub fn stop(&self, io: &impl Io, queues: usize) -> Result<()> {
        io.write(IMC, u32::MAX);
        if self.advanced() {
            io.write(EIMC, u32::MAX);
            for q in 0..queues {
                for base in [rx(q), tx(q)] {
                    io.write(base + DCTL, 0);
                    if !io.wait(base + DCTL, QUEUE_ENABLE, 0, 100, 100) {
                        return Err("queue did not stop");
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
        Ok(())
    }

    pub fn reset(&self, io: &impl Io) -> Result<()> {
        self.stop(io, self.queues)?;
        self.owned(io, || {
            io.change(CTRL, 0, RESET);
            io.flush();
            io.delay(if self.integrated() { 20_000 } else { 5_000 });
            if !io.wait(CTRL, RESET, 0, 100, 100) {
                return Err("controller reset timed out");
            }
            Ok(())
        })?;
        // 82576 emulation leaves AUTO_RD clear. Require a valid, checksummed
        // EEPROM there before accepting a missing auto-read indication.
        if !self.integrated()
            && !io.wait(EECD, AUTO_READ, AUTO_READ, 10, 1000)
            && !(self.layout == Layout::DualPort && eeprom(io).is_ok())
        {
            return Err("NVM auto-read timed out");
        }
        io.write(IMC, u32::MAX);
        io.read(ICR);
        io.change(CTRL_EXT, 0, DRIVER_LOADED);
        io.change(
            CTRL,
            MASTER_DISABLE | VLAN_STRIP | FORCE_SPEED_DUPLEX,
            AUTO_SPEED | LINK_UP,
        );
        if self.layout == Layout::Sunrise {
            // Two outstanding transactions avoid the SPT/KBL transmit hang.
            io.change(TARC, REQUEST_MASK, TWO_REQUESTS);
        }
        Ok(())
    }

    pub fn address(&self, io: &impl Io) -> Result<[u8; 6]> {
        // RAR0 includes the port number and any alternate address loaded by
        // firmware. PCH flash and flashless parts have no standard EERD.
        self.owned(io, || {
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
            eeprom(io)
        })
    }

    fn owned<T>(&self, io: &impl Io, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        if !self.integrated() {
            return operation();
        }
        if !io.wait(EXTCNF, SWFLAG, 0, 100, 1000) {
            return Err("firmware owns PHY");
        }
        io.change(EXTCNF, 0, SWFLAG);
        if !io.wait(EXTCNF, SWFLAG, SWFLAG, 100, 1000) {
            return Err("PHY semaphore denied");
        }
        let result = operation();
        io.change(EXTCNF, SWFLAG, 0);
        result
    }

    pub fn negotiate(&self, io: &impl Io) -> Result<()> {
        let integrated = self.integrated();
        let managed = integrated && io.read(FWSM) & FW_VALID != 0;
        let ulp = matches!(self.layout, Layout::Sunrise) || self.name == "I218";
        if managed && ulp {
            io.change(H2ME, ULP, ENFORCE);
            let awake = io.wait(FWSM, ULP_DONE, 0, 250, 10_000);
            io.change(H2ME, ENFORCE, 0);
            if !awake {
                return Err("management engine did not exit ULP");
            }
        }
        // The management engine owns negotiation on managed ports.
        if managed {
            return Ok(());
        }
        self.owned(io, || {
            if ulp {
                let result = exit_ulp(io);
                let restored = mdio(io, 1, PHY_PAGE, Some(0));
                result?;
                restored?;
            }
            let phy = if integrated { 2 } else { 1 };
            let mode = mdio(io, phy, PHY_CONTROL, None)?;
            if mode == u16::MAX {
                return Err("no copper PHY");
            }
            if mode & (POWER_DOWN | ISOLATE | NEGOTIATE) != NEGOTIATE || io.read(STATUS) & UP == 0 {
                mdio(
                    io,
                    phy,
                    PHY_CONTROL,
                    Some((mode & !(POWER_DOWN | ISOLATE)) | NEGOTIATE | RESTART),
                )?;
            }
            Ok(())
        })
    }

    pub fn latency(&self, io: &impl Io, up: bool) {
        if self.layout == Layout::Sunrise {
            // Ask for minimum service latency while linked. Withdraw both
            // snooped and non-snooped requests when the cable goes away.
            let request = if up { LTR_REQUEST } else { 0 };
            io.write(LTRV, SEND_LTR | request | (request << 16));
        }
    }

    pub fn configure(&self, io: &impl Io, mac: [u8; 6], queues: usize, key: &[u32; 10]) {
        io.write(RAL, u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]));
        io.write(
            RAH,
            ADDRESS_VALID | u32::from(u16::from_le_bytes([mac[4], mac[5]])),
        );
        io.write(RXCSUM, CHECKSUM);
        if self.advanced() {
            io.write(RLPML, (self.mtu + 22) as u32);
        } else {
            io.change(RFCTL, 0, EXTENDED_RX | DISABLE_STORAGE);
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

    pub fn queue(&self, io: &impl Io, index: usize, receive: u64, send: u64) -> Result<()> {
        for (base, address, thresholds) in [
            (tx(index), send, TX_THRESHOLDS),
            (rx(index), receive, RX_THRESHOLDS),
        ] {
            io.write(base, address as u32);
            io.write(base + BASE_HIGH, (address >> 32) as u32);
            io.write(base + LENGTH, BYTES as u32);
            io.write(base + HEAD, 0);
            io.write(base + TAIL, 0);
            if self.advanced() {
                if base == rx(index) {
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
                io.write(base + DCTL, thresholds | DESCRIPTOR_UNITS);
            }
        }
        io.write(rx(index) + TAIL, (COUNT - 1) as u32);
        Ok(())
    }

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

fn mdio(io: &impl Io, phy: u32, reg: u16, write: Option<u16>) -> Result<u16> {
    let command = write.map_or(PHY_READ, |value| PHY_WRITE | u32::from(value));
    io.write(MDIC, command | (phy << 21) | (u32::from(reg) << 16));
    if !io.wait(MDIC, PHY_READY, PHY_READY, 640, 50) {
        return Err("MDIO timed out");
    }
    let reply = io.read(MDIC);
    if reply & PHY_ERROR != 0 || (reply >> 16) & 31 != u32::from(reg) {
        return Err("MDIO failed");
    }
    Ok(reply as u16)
}

fn exit_ulp(io: &impl Io) -> Result<()> {
    for ((page, reg), clear, set) in [
        (SMB_CONTROL, SMB_FORCE, 0),
        (POWER_CONTROL, 0, K1),
        (ULP_CONTROL, ULP_OPTIONS, 0),
    ] {
        mdio(io, 1, PHY_PAGE, Some(page << 5))?;
        let value = (mdio(io, 1, reg, None)? & !clear) | set;
        mdio(io, 1, reg, Some(value))?;
        if page == SMB_CONTROL.0 {
            io.change(CTRL_EXT, FORCE_SMBUS, 0);
        }
        if page == ULP_CONTROL.0 {
            mdio(io, 1, reg, Some(value | ULP_START))?;
        }
    }
    io.change(FEXTNVM7, SMB_PERST, 0);
    Ok(())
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
