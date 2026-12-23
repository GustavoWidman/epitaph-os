//! RTL8152, RTL8153 and RTL8156. The USB and PLA banks use four-byte
//! control transfers. The PLA also contains a window onto the PHY.
mod packet;
use crate::{cdc, Setup};
pub use packet::{frames, reserve, verified, Offload, RECEIVE};

pub trait Io {
    fn control(&mut self, setup: Setup, bytes: &mut [u8; 4]) -> Option<usize>;
    fn delay_ms(&mut self, ms: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chip {
    Fast,
    Gigabit,
    GigabitB,
    TwoFive,
    TwoFiveB,
}

#[derive(Clone, Copy)]
struct Reg(u16, u16, u16);
const fn pla(addr: u16) -> Reg {
    Reg(0x100, addr, 2)
}
const fn usb(addr: u16) -> Reg {
    Reg(0, addr, 2)
}
impl Reg {
    const fn byte(self) -> Self {
        Self(self.0, self.1, 1)
    }
    const fn dword(self) -> Self {
        Self(self.0, self.1, 4)
    }
}
const COMMAND: Reg = pla(0xe813).byte();
const OOB: Reg = pla(0xe84f).byte();
const GATE: Reg = pla(0xe85a);
const ADDRESS: Reg = pla(0xc000);
const ADDRESS_REST: Reg = pla(0xc004);
const RX_MODE: Reg = pla(0xc010);
const CONFIG_LOCK: Reg = pla(0xe81c).byte();
const USB_CTRL: Reg = usb(0xd406);
const BMU: Reg = usb(0xd4b0);
const PHY_WINDOW: Reg = pla(0xe86c);

pub struct Registers<I>(pub I);
impl<I: Io> Registers<I> {
    fn access(&mut self, Reg(bank, addr, width): Reg, value: Option<u32>) -> Option<u32> {
        let shift = addr & 3;
        let mask = (1u16 << width) - 1;
        // Each nibble enables the lanes of the first or last dword.
        let (kind, index) = match value {
            None => (0xc0, bank),
            Some(_) => (0x40, bank | ((mask * 0x11) << shift)),
        };
        let mut bytes = (value.unwrap_or(0) << (8 * shift)).to_le_bytes();
        let setup = Setup::new(kind, 5, addr & !3, index, 4);
        if self.0.control(setup, &mut bytes)? != 4 {
            return None;
        }
        Some((u32::from_le_bytes(bytes) >> (8 * shift)) & (u32::MAX >> (8 * (4 - width))))
    }
    fn read(&mut self, r: Reg) -> Option<u32> {
        self.access(r, None)
    }
    fn write(&mut self, r: Reg, v: u32) -> Option<()> {
        self.access(r, Some(v)).map(|_| ())
    }
    fn change(&mut self, r: Reg, clear: u32, set: u32) -> Option<()> {
        let v = self.read(r)?;
        self.write(r, v & !clear | set)
    }
    fn wait(&mut self, r: Reg, mask: u32, wanted: u32) -> Option<()> {
        for _ in 0..100 {
            if self.read(r)? & mask == wanted {
                return Some(());
            }
            self.0.delay_ms(5);
        }
        None
    }
    fn reset(&mut self, chip: Chip) -> Option<()> {
        if chip == Chip::TwoFive {
            // The first 2.5 Gb/s MAC has separate TX and RX reset paths.
            self.change(COMMAND, 4, 0)?;
            self.change(BMU, 1, 0)?;
            self.change(USB_CTRL, 0, 8)?;
            self.change(COMMAND, 8, 0)?;
            self.change(BMU, 0, 1)?;
            self.change(USB_CTRL, 8, 0)
        } else {
            self.write(COMMAND, 16)?;
            self.wait(COMMAND, 16, 0)
        }
    }
    pub fn start(&mut self, full_speed: bool) -> Option<(Chip, [u8; 6])> {
        let chip = match self.read(pla(0xe612))? & 0x7cf0 {
            0x4c00 | 0x4c10 | 0x4800 => Chip::Fast,
            0x5c00 | 0x5c10 | 0x5c20 | 0x5c30 => Chip::Gigabit,
            0x6000 | 0x6010 | 0x6400 => Chip::GigabitB,
            0x7010 | 0x7020 | 0x7030 => Chip::TwoFive,
            0x7400 | 0x7410 | 0x7420 => Chip::TwoFiveB,
            _ => return None,
        };
        let fast = chip == Chip::Fast;
        let multi = matches!(chip, Chip::TwoFive | Chip::TwoFiveB);
        if fast {
            self.write(PHY_WINDOW, 0x2000)?;
            self.write(pla(0xb010), 0x0310)?; // leave ALDPS power saving
            self.0.delay_ms(20);
            self.change(usb(0xd800), 0x100, 0)?;
            self.change(usb(0xd432), 1, 0)?;
            self.change(pla(0xe84c), 0, 0xc0)?;
        } else {
            self.wait(pla(0xe004), 2, 2)?; // autoload
            self.change(usb(0xd80a), 9, 0)?;
            self.change(usb(0xd81a), 1, 0)?;
            self.write(PHY_WINDOW, 0xa000)?;
            self.change(pla(0xb430), 4, 0)?;
        }
        self.change(GATE, 0, 8)?;
        self.change(RX_MODE, 15, 0)?;
        if fast {
            self.write(pla(0xe81c).byte(), 0)?;
            self.write(COMMAND, 0)?;
        } else {
            self.reset(chip)?;
            self.change(BMU, 3, 0)?;
            self.change(BMU, 0, 3)?;
        }
        self.change(OOB, 0x80, 0)?;
        self.change(pla(0xe8de), 0x4000, 0)?;
        if multi {
            self.change(pla(0xc012), 0xc0, 0)?; // retain both VLAN tags
            self.write(pla(0xe615).byte(), 192)?;
            self.write(pla(0xe618), 8)?;
            self.write(pla(0xe61a), 128)?;
            self.change(pla(0xc0a2), 0xfff, 8)?;
            self.change(pla(0xe0cc), 1 << 14, 0)?;
            self.change(usb(0xd32a), 0x300, 0)?;
            self.write(usb(0xd40c).dword(), 0x00600400)?;
            if chip == Chip::TwoFive {
                self.change(usb(0xd4b4), 0, 2)?;
            } else {
                self.change(usb(0xd4ee), 0x1ff, 0)?;
            }
        } else {
            // Rebuild the on-chip FIFO list when leaving out-of-band mode.
            self.wait(OOB, 2, 2)?;
            self.change(pla(0xe8de), 0, 0x8000)?;
            self.wait(OOB, 2, 2)?;
            self.change(pla(0xe854), 0x40, 0)?;
            self.change(pla(0xe610), 0, 0x80)?;
            self.reset(chip)?;
            self.write(pla(0xc0a0).dword(), 0x80002)?;
            self.write(pla(0xe618).dword(), 0x01000008)?;
            if fast {
                let (low, high) = if full_speed {
                    (0x60, 0x78)
                } else {
                    (0x38, 0x48)
                };
                self.write(pla(0xc0a4).dword(), low)?;
                self.write(pla(0xc0a8).dword(), high)?;
                self.write(usb(0xd40a).byte(), 3)?;
                self.write(usb(0xd40c).dword(), 0x7a120180)?;
                self.write(usb(0xd434).dword(), 0x101)?;
            } else {
                self.write(pla(0xc0a4), 0xa0)?;
                self.write(pla(0xc0a8), 0x110)?;
                self.write(pla(0xe615).byte(), 192)?;
            }
        }
        self.write(pla(0xc016), 1522)?;
        self.change(USB_CTRL, 0x90, 0)?;
        if !fast {
            // Leave room for a final frame, descriptor and alignment.
            let unit = if chip == Chip::Gigabit { 4 } else { 8 };
            self.write(usb(0xd42e), (RECEIVE as u32 - 1554) / unit)?;
            self.write(usb(0xd42c), if multi { 80 } else { 16 })?;
            if chip != Chip::Gigabit {
                self.write(usb(0xd432), 8)?;
            }
        }
        let mut addr = [0; 6];
        addr[..4].copy_from_slice(&self.read(pla(0xc000).dword())?.to_le_bytes());
        addr[4..].copy_from_slice(&(self.read(pla(0xc004))? as u16).to_le_bytes());
        let addr = cdc::valid_mac(addr)?;
        // MII autonegotiation. Advertise only the speeds the MAC supports.
        self.write(PHY_WINDOW, 0xa000)?;
        self.change(pla(0xb408), 0, 0x1e1)?;
        if !fast {
            self.change(pla(0xb412), 0x100, 0x200)?;
        }
        if multi {
            self.change(pla(0xb5d4), 0, 0x80)?;
        }
        self.write(pla(0xb400), 0x1200)?;
        self.change(pla(0xc0b4), 1, 0)?;
        self.change(pla(0xc0b4), 0, 1)?;
        self.change(COMMAND, 0, 12)?;
        if !matches!(chip, Chip::Fast | Chip::Gigabit) {
            self.write(usb(0xd437).byte(), 3)?;
        }
        self.change(GATE, 8, 0)?;
        Some((chip, addr))
    }

    pub fn filter(&mut self, promiscuous: bool, multicast: bool) -> Option<()> {
        let all = promiscuous || multicast;
        let hash = if all { u32::MAX } else { 0 };
        self.write(pla(0xcd00).dword(), hash)?;
        self.write(pla(0xcd04).dword(), hash)?;
        self.change(
            RX_MODE,
            15,
            10 | u32::from(promiscuous) | (u32::from(all) << 2),
        )
    }
    /// Receives the frames to `mac`, in registers that are locked otherwise.
    pub fn set_address(&mut self, mac: [u8; 6]) -> Option<()> {
        let [a, b, c, d, e, f] = mac;
        self.write(CONFIG_LOCK, 0xc0)?;
        self.write(ADDRESS.dword(), u32::from_le_bytes([a, b, c, d]))?;
        self.write(ADDRESS_REST, u16::from_le_bytes([e, f]).into())?;
        self.write(CONFIG_LOCK, 0)
    }
    pub fn link(&mut self) -> Option<(u32, bool)> {
        let status = self.read(pla(0xe908))?;
        let speed = if status & 2 == 0 {
            0
        } else {
            match status & 0x41c {
                0x400 => 2500,
                16 => 1000,
                8 => 100,
                4 => 10,
                _ => 0,
            }
        };
        Some((speed, status & 1 != 0))
    }
}

/// A native Realtek configuration has a single vendor interface. Do
/// not match other adapters merely because their endpoints look alike.
pub fn find(
    config: crate::descriptor::Configuration<'_>,
    vendor: u16,
    product: u16,
) -> Option<cdc::Function> {
    use crate::{descriptor::Descriptor, endpoint};
    if vendor != 0x0bda || !matches!(product, 0x8152 | 0x8153 | 0x8156) {
        return None;
    }
    let mut items = config.items;
    let data = items.find_map(|item| match item {
        Descriptor::Interface(i) if i.class == 255 && i.alternate == 0 => Some(i),
        _ => None,
    })?;
    let (mut input, mut output, mut status) = (None, None, None);
    for item in items {
        match item {
            Descriptor::Interface(_) => break,
            Descriptor::Endpoint(ep) => match (ep.kind, ep.input()) {
                (endpoint::BULK, true) => input = Some(ep),
                (endpoint::BULK, false) => output = Some(ep),
                (endpoint::INTERRUPT, true) => status = Some(ep),
                _ => {}
            },
            _ => {}
        }
    }
    let input = input?;
    if status.is_some_and(|e| e.address == input.address) {
        return None;
    }
    Some(cdc::Function {
        protocol: cdc::Protocol::Realtek,
        control: data.number,
        data,
        input,
        output: output?,
        status,
        mac: 0,
        segment: 1518,
        capabilities: 0,
    })
}
