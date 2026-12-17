//! Ethernet functions can occupy two interfaces of a composite device.
//! The union descriptor names the data interface, not necessarily the next one.
use crate::{
    descriptor::{Configuration, Descriptor, Endpoint, Interface},
    endpoint,
};

/// Network functions, least preferred first. Realtek's own interface ranks
/// below ECM, which those adapters also offer, as it has not run on one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Rndis,
    Realtek,
    Ecm,
    Ncm,
}

impl Protocol {
    pub fn driver(self) -> &'static str {
        match self {
            Self::Realtek => "r8152",
            Self::Ecm => "cdc_ether",
            Self::Ncm => "cdc_ncm",
            Self::Rndis => "rndis_host",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Function {
    pub protocol: Protocol,
    pub control: u8,
    pub data: Interface,
    pub mac: u8,
    pub segment: u16,
    pub status: Option<Endpoint>,
    pub input: Endpoint,
    pub output: Endpoint,
    pub capabilities: u8,
}

pub fn find(config: Configuration<'_>) -> Option<Function> {
    let mut items = config.items;
    let mut best = None;
    while let Some(item) = items.next() {
        let Descriptor::Interface(i) = item else {
            continue;
        };
        if i.alternate != 0 {
            continue;
        }
        let protocol = match (i.class, i.subclass, i.protocol) {
            (2, 6, 0) => Protocol::Ecm,
            (2, 13, 0) => Protocol::Ncm,
            (2, 2, 255) | (0xe0, 1, 3) | (0xef, 4, 1) => Protocol::Rndis,
            _ => continue,
        };
        let mut data = None;
        let mut mac = 0;
        let mut segment = 1514;
        let mut status = None;
        let mut capabilities = 0;
        for d in items {
            match d {
                Descriptor::Interface(_) => break,
                Descriptor::Endpoint(e)
                    if e.input() && e.kind == endpoint::INTERRUPT && e.packet >= 8 =>
                {
                    status = Some(e)
                }
                Descriptor::Other([_, 0x24, 6, master, slave, ..]) if *master == i.number => {
                    data = Some(*slave)
                }
                Descriptor::Other([_, 0x24, 15, index, _, _, _, _, lo, hi, _, _, _, ..]) => {
                    mac = *index;
                    segment = u16::from_le_bytes([*lo, *hi]);
                }
                Descriptor::Other([_, 0x24, 0x1a, _, _, caps, ..]) => capabilities = *caps,
                _ => {}
            }
        }
        if protocol == Protocol::Rndis {
            data = data.or(i.number.checked_add(1))
        } else if mac == 0 || segment < 1514 {
            continue;
        }
        let mut scan = config.items;
        while let Some(d) = scan.next() {
            let Descriptor::Interface(iface) = d else {
                continue;
            };
            if Some(iface.number) != data || iface.number == i.number || iface.class != 10 {
                continue;
            }
            let mut bulk = scan
                .take_while(|d| !matches!(d, Descriptor::Interface(_)))
                .filter_map(|d| match d {
                    Descriptor::Endpoint(e) if e.kind == endpoint::BULK => Some(e),
                    _ => None,
                });
            let (Some(a), Some(b)) = (bulk.next(), bulk.next()) else {
                continue;
            };
            if a.input() == b.input() {
                continue;
            }
            let (input, output) = if a.input() { (a, b) } else { (b, a) };
            if status.is_some_and(|s| s.address == input.address) {
                continue;
            }
            let f = Function {
                protocol,
                control: i.number,
                data: iface,
                mac,
                segment,
                status,
                input,
                output,
                capabilities,
            };
            if best.is_none_or(|prev: Function| prev.protocol < protocol) {
                best = Some(f)
            }
            break;
        }
    }
    best
}

pub fn mac(s: &str) -> Option<[u8; 6]> {
    if !s.as_bytes().iter().all(u8::is_ascii_hexdigit) || s.len() != 12 {
        return None;
    }
    let mut addr = [0; 6];
    for (i, byte) in addr.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?
    }
    valid_mac(addr)
}

pub fn valid_mac(addr: [u8; 6]) -> Option<[u8; 6]> {
    (addr[0] & 1 == 0 && addr != [0; 6]).then_some(addr)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notification {
    Carrier(bool),
    Speed { down: u32, up: u32 },
}
pub fn notification(b: &[u8]) -> Option<Notification> {
    match b {
        [0xa1, 0, state @ 0..=1, 0, _, _, 0, 0] => Some(Notification::Carrier(*state != 0)),
        [0xa1, 0x2a, 0, 0, _, _, 8, 0, rates @ ..] if rates.len() == 8 => {
            Some(Notification::Speed {
                down: u32::from_le_bytes(rates[..4].try_into().ok()?),
                up: u32::from_le_bytes(rates[4..].try_into().ok()?),
            })
        }
        _ => None,
    }
}
