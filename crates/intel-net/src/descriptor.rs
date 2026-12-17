//! Each descriptor is four little-endian words. DD on the last data
//! descriptor releases the context and all the pieces of a packet together.

const DD: u32 = 1;
const EOP: u32 = 1 << 1;
const IGNORE_CHECKSUM: u32 = 1 << 2;
const UDP_CHECKED: u32 = 1 << 4;
const TCP_CHECKED: u32 = 1 << 5;
const FRAME_ERRORS: u32 = 0x97 << 24;
const CHECKSUM_ERRORS: u32 = 0x60 << 24;

#[derive(Debug, PartialEq, Eq)]
pub struct Receive {
    pub length: usize,
    pub end: bool,
    pub valid: bool,
    pub checked: bool,
}

impl Receive {
    /// The upper half of an extended or advanced write-back.
    pub fn read(status: u32, length_vlan: u32, capacity: usize) -> Option<Self> {
        let length = length_vlan as u16 as usize;
        (status & DD != 0).then_some(Self {
            length,
            end: status & EOP != 0,
            valid: length > 0 && length <= capacity && status & FRAME_ERRORS == 0,
            checked: status & (IGNORE_CHECKSUM | CHECKSUM_ERRORS) == 0
                && status & (TCP_CHECKED | UDP_CHECKED) != 0,
        })
    }

    pub fn legacy(length_checksum: u32, flags: u32, capacity: usize) -> Option<Self> {
        const STATUS: u32 = 255;
        const ERRORS: u32 = 255 << 8;
        Self::read(
            (flags & STATUS) | ((flags & ERRORS) << 16),
            length_checksum,
            capacity,
        )
    }
}

const END: u32 = 1 << 24;
const FCS: u32 = 1 << 25;
const REPORT: u32 = 1 << 27;
const EXTENSION: u32 = 1 << 29;
const DATA: u32 = 1 << 20;
const SEGMENT: u32 = 1 << 26;
const TCP: u32 = 1 << 24;
const IPV4: u32 = 1 << 25;
const IP_SUM: u32 = 1 << 8;
const TRANSPORT_SUM: u32 = 1 << 9;
const ADV_CONTEXT: u32 = 2 << 20;
const ADV_DATA: u32 = 3 << 20;
const ADV_SEGMENT: u32 = 1 << 31;
const ADV_IPV4: u32 = 1 << 10;
const ADV_TCP: u32 = 1 << 11;
const PAYLOAD_SHIFT: u32 = 14;
const IP_CHECKSUM: u32 = 10;
const TCP_CHECKSUM: u32 = 16;
const UDP_CHECKSUM: u32 = 6;
pub const MAX_PIECE: usize = 1 << 14;

#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub mac: u8,
    pub ip: u8,
    pub transport: u8,
    pub ipv4: bool,
    pub tcp: bool,
    pub mss: u16,
}

impl Context {
    pub fn headers(self) -> u32 {
        u32::from(self.mac) + u32::from(self.ip) + u32::from(self.transport)
    }

    /// Takes out of `head`, the IP and TCP headers of a packet of `length`
    /// bytes, what the card writes into each segment it cuts from it: the IP
    /// length and checksum, and the length in the sum of the pseudo-header.
    pub fn leave_lengths(self, head: &mut [u8], length: usize) {
        if self.mss == 0 {
            return;
        }
        let ip = usize::from(self.ip);
        if self.ipv4 {
            head[2..4].fill(0);
            head[10..12].fill(0);
        } else {
            head[4..6].fill(0);
        }
        let at = ip + TCP_CHECKSUM as usize;
        let sum = u16::from_be_bytes([head[at], head[at + 1]]);
        let sum = without_length(sum, (length - ip) as u16);
        head[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    }

    pub fn encode(self, advanced: bool, frame: u32) -> Option<[u32; 4]> {
        let mac = u32::from(self.mac);
        let upper = mac + u32::from(self.ip);
        let checksum = upper + if self.tcp { TCP_CHECKSUM } else { UDP_CHECKSUM };
        let headers = self.headers();
        let payload = frame.checked_sub(headers)?;
        let tso = self.mss != 0;
        if headers > 255 || checksum + 2 > headers || (tso && (!self.tcp || payload == 0)) {
            return None;
        }
        let mss = u32::from(self.mss) << 16;
        if advanced {
            let kind = EXTENSION
                | ADV_CONTEXT
                | if self.ipv4 { ADV_IPV4 } else { 0 }
                | if self.tcp { ADV_TCP } else { 0 };
            return Some([
                (mac << 9) | u32::from(self.ip),
                0,
                kind,
                mss | (u32::from(self.transport) << 8),
            ]);
        }
        let ip = if self.ipv4 {
            mac | ((mac + IP_CHECKSUM) << 8) | ((upper - 1) << 16)
        } else {
            0
        };
        let kind = EXTENSION | if self.ipv4 { IPV4 } else { 0 } | if self.tcp { TCP } else { 0 };
        Some([
            ip,
            upper | (checksum << 8),
            kind | if tso { SEGMENT | payload } else { 0 },
            if tso { mss | (headers << 8) } else { 0 },
        ])
    }
}

pub fn data(
    advanced: bool,
    context: Option<Context>,
    frame: u32,
    address: u64,
    length: u16,
    last: bool,
) -> [u32; 4] {
    let mut command = FCS | u32::from(length);
    let mut options = 0;
    if last {
        command |= END | REPORT;
    }
    if advanced {
        command |= EXTENSION | ADV_DATA;
    }
    let mut payload = frame;
    if let Some(ctx) = context {
        if !advanced {
            command |= EXTENSION | DATA;
        }
        options |= TRANSPORT_SUM;
        if ctx.mss != 0 {
            payload = frame.saturating_sub(ctx.headers());
            command |= if advanced { ADV_SEGMENT } else { SEGMENT };
            if ctx.ipv4 {
                options |= IP_SUM;
            }
        }
    }
    if advanced {
        options |= payload << PAYLOAD_SHIFT;
    }
    [address as u32, (address >> 32) as u32, command, options]
}

pub fn done(status: u32) -> bool {
    status & DD != 0
}

/// Takes `length` out of the ones' complement sum of a pseudo-header.
fn without_length(sum: u16, length: u16) -> u16 {
    let value = u32::from(sum) + u32::from(!length);
    (value as u16).wrapping_add((value >> 16) as u16)
}
