//! Class control requests run on the worker. RNDIS command completions
//! share the response queue with unsolicited media changes.
use super::{Card, Function, Peripheral, Protocol, Result, Setup};
use ::usb::{
    cdc::{self, Notification},
    ncm, rndis, rtl, speed,
};
use alloc::{vec, vec::Vec};
use core::sync::atomic::Ordering;
use net::wire::ethernet::Mac;

impl rtl::Io for &Peripheral {
    fn control(&mut self, setup: Setup, bytes: &mut [u8; 4]) -> Option<usize> {
        Peripheral::control(self, setup, bytes).ok()
    }
    fn delay_ms(&mut self, ms: u64) {
        super::super::delay(ms)
    }
}

pub(super) struct Control<'a> {
    pub dev: &'a Peripheral,
    pub f: Function,
    id: u32,
    pub ncm: Option<ncm::Parameters>,
    pub carrier: bool,
    pub speed: u32,
}
impl<'a> Control<'a> {
    pub fn new(dev: &'a Peripheral, f: Function) -> Self {
        Self {
            dev,
            f,
            id: 0,
            ncm: None,
            carrier: true,
            speed: 0,
        }
    }
    fn request(&self, input: bool, code: u8, value: u16, buf: &mut [u8]) -> Result<usize> {
        let setup = Setup::new(
            if input { 0xa1 } else { 0x21 },
            code,
            value,
            self.f.control.into(),
            buf.len() as u16,
        );
        self.dev.control(setup, buf)
    }
    fn reply(&mut self) -> Result<Vec<u8>> {
        let mut b = vec![0; 1024];
        let n = self.request(true, 1, 0, &mut b)?;
        b.truncate(n);
        if let Some(up) = rndis::indication(&b) {
            self.carrier = up
        }
        Ok(b)
    }
    pub fn command(&mut self, kind: u32, oid: u32, value: u32) -> Result<Vec<u8>> {
        self.id = self.id.wrapping_add(1).max(1);
        let mut msg = rndis::command(kind, self.id, oid, value);
        if self.request(false, 0, 0, &mut msg)? != msg.len() {
            return Err("short RNDIS command".into());
        }
        for _ in 0..10 {
            let bytes = self.reply()?;
            if let Some(data) = rndis::response(&bytes, kind, self.id) {
                return Ok(data.to_vec());
            }
            super::super::delay(10);
        }
        Err("invalid RNDIS response".into())
    }
    fn query(&mut self, oid: u32) -> Option<u32> {
        Some(u32::from_le_bytes(
            self.command(rndis::QUERY, oid, 0).ok()?.try_into().ok()?,
        ))
    }
    pub fn start(&mut self, rate: u32) -> Result<[u8; 6]> {
        let f = self.f;
        if f.protocol == Protocol::Realtek {
            let mut regs = rtl::Registers(self.dev);
            let (_, mac) = regs
                .start(rate <= speed::FULL_KBPS)
                .ok_or("Realtek initialization failed")?;
            self.carrier = false;
            return Ok(mac);
        }
        if f.protocol == Protocol::Ncm {
            let mut buf = [0; 28];
            let n = self.request(true, 0x80, 0, &mut buf)?;
            let params = ncm::Parameters::parse(&buf[..n]).ok_or("bad NTB parameters")?;
            // A fixed NTB16 function need not implement SET_NTB_FORMAT.
            if params.input.wide() || buf[2] & 3 == 3 {
                self.request(false, 0x84, u16::from(params.input.wide()), &mut [])?;
            }
            if f.capabilities & 16 != 0 {
                self.request(false, 0x8a, 0, &mut [])?;
            }
            let mut size = (params.input.size() as u32).to_le_bytes();
            if self.request(false, 0x86, 0, &mut size)? != 4 {
                return Err("short SET_NTB_INPUT_SIZE".into());
            }
            self.ncm = Some(params);
        }
        if f.data.alternate != 0 {
            self.dev.control(
                Setup::set_interface(f.data.number, f.data.alternate),
                &mut [],
            )?;
        }
        if f.protocol == Protocol::Rndis {
            self.command(rndis::INITIALIZE, 0, 0)?;
            let addr = self.command(rndis::QUERY, rndis::ADDRESS, 0)?;
            self.speed = self.query(rndis::SPEED).unwrap_or(0) / 10000;
            self.carrier = self.query(rndis::MEDIA).unwrap_or(0) == 0;
            return addr
                .try_into()
                .ok()
                .and_then(cdc::valid_mac)
                .ok_or("bad RNDIS address".into());
        }
        self.dev
            .string(f.mac)
            .and_then(|s| cdc::mac(&s))
            .ok_or("bad CDC Ethernet address".into())
    }
    pub fn filter(&mut self, mode: u16) -> Result<()> {
        if self.f.protocol == Protocol::Realtek {
            rtl::Registers(self.dev)
                .filter(mode & 1 != 0, mode & 2 != 0)
                .ok_or("Realtek packet filter failed")?;
        } else if self.f.protocol == Protocol::Rndis {
            let filter =
                1 | 8 | if mode & 1 != 0 { 32 } else { 0 } | if mode & 2 != 0 { 4 } else { 0 };
            self.command(rndis::SET, rndis::FILTER, filter)?;
        } else if self.f.protocol == Protocol::Ecm || self.f.capabilities & 1 != 0 {
            self.request(false, 0x43, 4 | 8 | mode, &mut [])?;
        }
        Ok(())
    }
    /// Has a Realtek adapter receive the frames to `mac`.
    pub fn address(&mut self, mac: Mac) -> Result<()> {
        rtl::Registers(self.dev)
            .set_address(mac.0)
            .ok_or("Realtek address change failed".into())
    }
    pub fn status(&mut self, b: &[u8], card: &Card) {
        if self.f.protocol == Protocol::Realtek {
            let Some((speed, full)) = rtl::Registers(self.dev).link() else {
                return;
            };
            self.speed = speed;
            self.carrier = speed != 0;
            card.full.store(full, Ordering::Release);
        } else if self.f.protocol == Protocol::Rndis {
            if b == [1, 0, 0, 0, 0, 0, 0, 0] || b == [0xa1, 1, 0, 0, self.f.control, 0, 0, 0] {
                // A notification for a reply already consumed by command()
                // must not generate another command and another notification.
                if !self
                    .reply()
                    .is_ok_and(|bytes| rndis::indication(&bytes).is_some())
                {
                    return;
                }
                if let Some(rate) = self.query(rndis::SPEED) {
                    self.speed = rate / 10000;
                }
            }
        } else {
            match cdc::notification(b) {
                Some(Notification::Carrier(up)) => self.carrier = up,
                Some(Notification::Speed { down, .. }) => self.speed = down / 1_000_000,
                None => return,
            }
        }
        card.speed.store(self.speed, Ordering::Release);
        if let Some(port) = card.port.get().and_then(|p| p.upgrade()) {
            port.set_carrier(self.carrier)
        }
    }
}
