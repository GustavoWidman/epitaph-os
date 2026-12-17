//! Each length is checked against both the enclosing descriptor and
//! the actual transfer. Unknown class descriptors stay in the stream.
use alloc::string::String;

/// Values of bDescriptorType in descriptor headers and GET_DESCRIPTOR.
pub mod kind {
    pub const DEVICE: u8 = 1;
    pub const CONFIGURATION: u8 = 2;
    pub const STRING: u8 = 3;
    pub const INTERFACE: u8 = 4;
    pub const ENDPOINT: u8 = 5;
    pub const BOS: u8 = 15;
    pub const CAPABILITY: u8 = 16;
    pub const HID: u8 = 0x21;
    pub const REPORT: u8 = 0x22;
    pub const HUB: u8 = 0x29;
    pub const SS_HUB: u8 = 0x2a;
    pub const COMPANION: u8 = 0x30;
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn header(bytes: &[u8], kind: u8, min: usize) -> Option<&[u8]> {
    let raw = bytes.get(..usize::from(*bytes.first()?))?;
    (raw.len() >= min && raw[1] == kind).then_some(raw)
}

#[derive(Clone, Copy, Debug)]
pub struct Device {
    /// USB specification version in binary-coded decimal.
    pub version: u16,
    /// Device class code.
    pub class: u8,
    /// Device subclass code.
    pub subclass: u8,
    /// Device protocol code.
    pub protocol: u8,
    /// Endpoint zero packet size in bytes, or its base-two logarithm at SuperSpeed.
    pub packet: u8,
    /// Vendor ID.
    pub vendor: u16,
    /// Product ID.
    pub product: u16,
    /// Device revision in binary-coded decimal.
    pub revision: u16,
    /// Index of the manufacturer string.
    pub manufacturer: u8,
    /// Index of the product string.
    pub name: u8,
    /// Index of the serial number string.
    pub serial: u8,
    /// Number of available configurations.
    pub configurations: u8,
}
impl Device {
    /// Validates and decodes the descriptor within the received bytes.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = header(bytes, kind::DEVICE, 18)?;
        Some(Self {
            version: word(bytes, 2),
            class: bytes[4],
            subclass: bytes[5],
            protocol: bytes[6],
            packet: bytes[7],
            vendor: word(bytes, 8),
            product: word(bytes, 10),
            revision: word(bytes, 12),
            manufacturer: bytes[14],
            name: bytes[15],
            serial: bytes[16],
            configurations: bytes[17],
        })
    }
}

/// Decodes a USB string descriptor from UTF-16LE.
pub fn string(bytes: &[u8]) -> Option<String> {
    let raw = &header(bytes, kind::STRING, 2)?[2..];
    let (words, tail) = raw.as_chunks::<2>();
    tail.is_empty().then(|| {
        char::decode_utf16(words.iter().copied().map(u16::from_le_bytes))
            .map(|character| character.unwrap_or(char::REPLACEMENT_CHARACTER))
            .take_while(|&character| character != '\0')
            .collect()
    })
}

#[derive(Clone, Copy, Debug)]
pub struct Interface {
    /// Interface number within the configuration.
    pub number: u8,
    /// Alternate setting number.
    pub alternate: u8,
    /// Number of non-control endpoints.
    pub endpoints: u8,
    /// Interface class code.
    pub class: u8,
    /// Interface subclass code.
    pub subclass: u8,
    /// Interface protocol code.
    pub protocol: u8,
    /// Index of the interface string.
    pub name: u8,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct Companion {
    /// Maximum packets per burst minus one.
    pub burst: u8,
    /// Transfer-specific attributes.
    pub attributes: u8,
    /// Maximum bytes per service interval.
    pub bytes: u16,
}
#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    /// Endpoint number with direction in bit seven.
    pub address: u8,
    /// Transfer type from bmAttributes.
    pub kind: u8,
    /// Maximum packet size in bytes.
    pub packet: u16,
    /// Raw bInterval in frames or encoded microframes, depending on speed.
    pub interval: u8,
    /// Extra transactions per microframe at high speed.
    pub transactions: u8,
    /// SuperSpeed parameters following this endpoint.
    pub companion: Option<Companion>,
}
impl Endpoint {
    /// Whether this endpoint sends data to the host.
    pub fn input(self) -> bool {
        self.address & crate::endpoint::IN != 0
    }

    /// The xHCI device context index of this direction of the endpoint.
    pub fn dci(self) -> u8 {
        (self.address & 15) * 2 + (self.address >> 7)
    }
}
#[derive(Clone, Copy, Debug)]
pub enum Descriptor<'a> {
    Interface(Interface),
    Endpoint(Endpoint),
    Other(&'a [u8]),
}

#[derive(Clone, Copy)]
pub struct Descriptors<'a>(&'a [u8]);

impl<'a> Iterator for Descriptors<'a> {
    type Item = Descriptor<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let (bytes, rest) = self.0.split_at_checked(usize::from(*self.0.first()?))?;
        if bytes.len() < 2 {
            return None;
        }
        self.0 = rest;
        Some(match bytes[1] {
            kind::INTERFACE if bytes.len() >= 9 => Descriptor::Interface(Interface {
                number: bytes[2],
                alternate: bytes[3],
                endpoints: bytes[4],
                class: bytes[5],
                subclass: bytes[6],
                protocol: bytes[7],
                name: bytes[8],
            }),
            kind::ENDPOINT if bytes.len() >= 7 => {
                let size = word(bytes, 4);
                let packet = size & 2047;
                if bytes[2] & 0x70 != 0
                    || bytes[2] & 15 == 0
                    || !(1..=1024).contains(&packet)
                    || size >> 11 > 2
                {
                    return None;
                }
                let companion = if self.0.get(1) == Some(&kind::COMPANION) {
                    let capability = header(self.0, kind::COMPANION, 6)?;
                    if capability[2] > 15 {
                        return None;
                    }
                    self.0 = &self.0[capability.len()..];
                    Some(Companion {
                        burst: capability[2],
                        attributes: capability[3],
                        bytes: word(capability, 4),
                    })
                } else {
                    None
                };
                Descriptor::Endpoint(Endpoint {
                    address: bytes[2],
                    kind: bytes[3] & 3,
                    packet,
                    interval: bytes[6],
                    transactions: (size >> 11) as u8,
                    companion,
                })
            }
            kind::INTERFACE | kind::ENDPOINT | kind::COMPANION => return None,
            _ => Descriptor::Other(bytes),
        })
    }
}

#[derive(Clone, Copy)]
pub struct Configuration<'a> {
    /// Number of interfaces excluding alternate settings.
    pub interfaces: u8,
    /// Selector for SET_CONFIGURATION.
    pub value: u8,
    /// Power and remote wakeup flags.
    pub attributes: u8,
    /// Maximum bus draw in units of 2 mA or 8 mA at SuperSpeed.
    pub power: u8,
    /// Validated descriptors following the configuration header.
    pub items: Descriptors<'a>,
}
impl<'a> Configuration<'a> {
    /// Validates and decodes the descriptor within the received bytes.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let head = header(bytes, kind::CONFIGURATION, 9)?;
        let items = Descriptors(bytes.get(head.len()..word(head, 2) as usize)?);
        let mut check = items;
        let mut left = 0;
        let mut count = 0usize;
        while !check.0.is_empty() {
            match check.next()? {
                Descriptor::Interface(interface) if left == 0 => {
                    left = interface.endpoints;
                    count += usize::from(interface.alternate == 0);
                }
                Descriptor::Interface(_) => return None,
                Descriptor::Endpoint(_) => left = left.checked_sub(1)?,
                _ => {}
            }
        }
        (head[5] != 0 && left == 0 && count == usize::from(head[4])).then_some(Self {
            interfaces: head[4],
            value: head[5],
            attributes: head[7],
            power: head[8],
            items,
        })
    }
}

/// Device capabilities in a binary object store.
pub fn bos(bytes: &[u8]) -> Option<impl Iterator<Item = &[u8]>> {
    let head = header(bytes, kind::BOS, 5)?;
    let mut data = bytes.get(head.len()..word(head, 2) as usize)?;
    let start = data;
    for _ in 0..head[4] {
        let capability = header(data, kind::CAPABILITY, 3)?;
        data = &data[capability.len()..];
    }
    if !data.is_empty() {
        return None;
    }
    let mut data = start;
    Some(core::iter::from_fn(move || {
        let capability = header(data, kind::CAPABILITY, 3)?;
        data = &data[capability.len()..];
        Some(capability)
    }))
}

#[derive(Clone, Copy, Debug)]
pub struct Hub {
    /// Number of downstream ports.
    pub ports: u8,
    /// Transaction translator think time in units of eight full-speed bit times minus one.
    pub think: u8,
    /// Power stabilization interval in milliseconds.
    pub power_ms: u16,
    /// Whether this hub uses the SuperSpeed port protocol.
    pub super_speed: bool,
}
impl Hub {
    /// Validates and decodes the descriptor within the received bytes.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let ss = *bytes.get(1)? == kind::SS_HUB;
        let head = if ss {
            header(bytes, kind::SS_HUB, 12)?
        } else {
            header(bytes, kind::HUB, 7)?
        };
        (head[2] > 0 && (!ss || head[2] <= 15)).then_some(Self {
            ports: head[2],
            think: (head[3] >> 5) & 3,
            power_ms: u16::from(head[5]) * 2,
            super_speed: ss,
        })
    }
}
