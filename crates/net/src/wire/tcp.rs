//! The TCP header of RFC 9293 and its options: MSS, window scale and
//! timestamps of RFC 7323, and SACK of RFC 2018.

use super::{be16, be32, Malformed, Result};

pub const HEADER: usize = 20;
/// The longest header, with 40 bytes of options.
pub const MAX_HEADER: usize = 60;
/// The most SACK blocks a segment carries.
pub const MAX_SACK: usize = 4;
/// The largest window scale RFC 7323 allows.
pub const MAX_WINDOW_SCALE: u8 = 14;

/// Control bits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags(pub u8);

impl Flags {
    pub const FIN: Flags = Flags(0x01);
    pub const SYN: Flags = Flags(0x02);
    pub const RST: Flags = Flags(0x04);
    pub const PSH: Flags = Flags(0x08);
    pub const ACK: Flags = Flags(0x10);
    pub const URG: Flags = Flags(0x20);

    pub fn has(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for Flags {
    type Output = Flags;

    fn bitor(self, other: Flags) -> Flags {
        Flags(self.0 | other.0)
    }
}

/// The options TCP acts on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    /// `TSval` and `TSecr`.
    pub timestamp: Option<(u32, u32)>,
    /// SACK blocks as left and right edges.
    pub sack: [(u32, u32); MAX_SACK],
    pub sack_count: usize,
}

impl Options {
    pub fn sack_blocks(&self) -> &[(u32, u32)] {
        &self.sack[..self.sack_count]
    }

    /// Parses an option list. A malformed option ends the list, keeping
    /// what came before it, as Linux does.
    fn parse(mut bytes: &[u8]) -> Options {
        let mut options = Options::default();
        while let Some(&kind) = bytes.first() {
            match kind {
                0 => break,
                1 => {
                    bytes = &bytes[1..];
                    continue;
                }
                _ => {}
            }
            let Some(&length) = bytes.get(1) else {
                break;
            };
            let length = usize::from(length);
            if length < 2 || length > bytes.len() {
                break;
            }
            let body = &bytes[2..length];
            match (kind, length) {
                (2, 4) => options.mss = Some(be16(body, 0)),
                (3, 3) => options.window_scale = Some(body[0].min(MAX_WINDOW_SCALE)),
                (4, 2) => options.sack_permitted = true,
                (5, _) if (length - 2) % 8 == 0 && length > 2 => {
                    let blocks = body.as_chunks::<8>().0;
                    for (sack, block) in options.sack.iter_mut().zip(blocks) {
                        *sack = (be32(block, 0), be32(block, 4));
                    }
                    options.sack_count = blocks.len().min(MAX_SACK);
                }
                (8, 10) => options.timestamp = Some((be32(body, 0), be32(body, 4))),
                _ => {}
            }
            bytes = &bytes[length..];
        }
        options
    }

    /// The options' encoded length, padded to a multiple of four.
    pub fn len(&self) -> usize {
        let mut length = 0;
        if self.mss.is_some() {
            length += 4;
        }
        if self.window_scale.is_some() {
            length += 4;
        }
        match (self.sack_permitted, self.timestamp.is_some()) {
            (true, true) => length += 12,
            (false, true) => length += 12,
            (true, false) => length += 4,
            (false, false) => {}
        }
        if self.sack_count > 0 {
            length += 4 + 8 * self.sack_count;
        }
        length
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Encodes the options in Linux's layout, NOPs aligning each.
    fn emit(&self, out: &mut [u8]) {
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        if let Some(mss) = self.mss {
            let [high, low] = mss.to_be_bytes();
            put(&[2, 4, high, low]);
        }
        match (self.sack_permitted, self.timestamp) {
            (true, Some(_)) => put(&[4, 2, 8, 10]),
            (false, Some(_)) => put(&[1, 1, 8, 10]),
            (true, None) => put(&[1, 1, 4, 2]),
            (false, None) => {}
        }
        if let Some((value, echo)) = self.timestamp {
            put(&value.to_be_bytes());
            put(&echo.to_be_bytes());
        }
        if let Some(scale) = self.window_scale {
            put(&[1, 3, 3, scale]);
        }
        if self.sack_count > 0 {
            put(&[1, 1, 5, 2 + 8 * self.sack_count as u8]);
            for &(left, right) in self.sack_blocks() {
                put(&left.to_be_bytes());
                put(&right.to_be_bytes());
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: Flags,
    pub window: u16,
    pub urgent: u16,
    pub options: Options,
    /// The header's length with options.
    pub header_len: usize,
}

impl Header {
    /// Parses the header at the front of `bytes`; the segment is
    /// `segment_len` bytes long. The caller checks the checksum.
    pub fn parse(bytes: &[u8], segment_len: usize) -> Result<Header> {
        if bytes.len() < HEADER || segment_len < HEADER {
            return Err(Malformed::Truncated);
        }
        let header_len = usize::from(bytes[12] >> 4) * 4;
        if header_len < HEADER {
            return Err(Malformed::BadField);
        }
        if header_len > segment_len || header_len > bytes.len() {
            return Err(Malformed::Truncated);
        }
        Ok(Header {
            src_port: be16(bytes, 0),
            dst_port: be16(bytes, 2),
            seq: be32(bytes, 4),
            ack: be32(bytes, 8),
            flags: Flags(bytes[13] & 0x3f),
            window: be16(bytes, 14),
            urgent: be16(bytes, 18),
            options: Options::parse(&bytes[HEADER..header_len]),
            header_len,
        })
    }

    /// The encoded length of this header with its options.
    pub fn len(&self) -> usize {
        HEADER + self.options.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Writes the header with a zero checksum; returns its length.
    pub fn emit(&self, out: &mut [u8]) -> usize {
        let length = self.len();
        out[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        out[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        out[4..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..12].copy_from_slice(&self.ack.to_be_bytes());
        out[12] = ((length / 4) as u8) << 4;
        out[13] = self.flags.0;
        out[14..16].copy_from_slice(&self.window.to_be_bytes());
        out[16..18].fill(0);
        out[18..20].copy_from_slice(&self.urgent.to_be_bytes());
        self.options.emit(&mut out[HEADER..length]);
        length
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_round_trip() {
        let mut options = Options {
            mss: Some(1460),
            window_scale: Some(7),
            sack_permitted: true,
            timestamp: Some((1, 2)),
            ..Options::default()
        };
        let header = Header {
            src_port: 1,
            dst_port: 2,
            seq: 3,
            ack: 4,
            flags: Flags::SYN | Flags::ACK,
            window: 5,
            options,
            ..Header::default()
        };
        let mut bytes = [0u8; MAX_HEADER];
        let length = header.emit(&mut bytes);
        assert_eq!(length, 40);
        let parsed = Header::parse(&bytes, length).unwrap();
        assert_eq!(parsed.options, options);
        assert_eq!(parsed.header_len, 40);

        options = Options {
            timestamp: Some((9, 10)),
            sack: [(1, 2), (3, 4), (5, 6), (0, 0)],
            sack_count: 3,
            ..Options::default()
        };
        let header = Header { options, ..header };
        let length = header.emit(&mut bytes);
        assert_eq!(length, 20 + 12 + 28);
        assert_eq!(Header::parse(&bytes, length).unwrap().options, options);
    }

    #[test]
    fn malformed_options_end_the_list() {
        // An MSS, then an option whose length runs past the header.
        let bytes = [2, 4, 0x05, 0xb4, 8, 40, 0, 0];
        let options = Options::parse(&bytes);
        assert_eq!(options.mss, Some(1460));
        assert_eq!(options.timestamp, None);
        // A zero length would loop forever.
        assert_eq!(Options::parse(&[3, 0, 1, 1]), Options::default());
        // A window scale past 14 is cut to 14.
        assert_eq!(Options::parse(&[3, 3, 30, 0]).window_scale, Some(14));
        // An MSS of the wrong length is ignored.
        assert_eq!(Options::parse(&[2, 3, 1, 0]).mss, None);
    }

    #[test]
    fn data_offset_is_checked() {
        let mut bytes = [0u8; 24];
        bytes[12] = 4 << 4;
        assert_eq!(Header::parse(&bytes, 24), Err(Malformed::BadField));
        bytes[12] = 6 << 4;
        assert_eq!(Header::parse(&bytes, 23), Err(Malformed::Truncated));
        assert!(Header::parse(&bytes, 24).is_ok());
        bytes[12] = 15 << 4;
        assert_eq!(Header::parse(&bytes, 100), Err(Malformed::Truncated));
    }
}
