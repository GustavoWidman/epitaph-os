use core::fmt;

/// A GUID as it lies in memory: its first three fields are little-endian.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Guid(pub [u8; 16]);

/// Which byte each pair of digits of the text is.
const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

impl Guid {
    /// The length of the text: `12345678-1234-1234-1234-123456789abc`.
    pub const TEXT: usize = 36;

    pub const GLOBAL_VARIABLE: Self = Self::new("8be4df61-93ca-11d2-aa0d-00e098032b8c");
    /// The variables in which Linux keeps the log of a crash.
    pub const LINUX_CRASH: Self = Self::new("cfc8fc79-be2e-4ddc-97f0-9f98bfe298a0");
    /// The random seed that Linux keeps from programs.
    pub const LINUX_RANDOM_SEED: Self = Self::new("1ce1e5bc-7ceb-42f2-81e5-8aadf180f57b");

    /// The GUID that is written `text`, for constants.
    ///
    /// # Panics
    ///
    /// If the text is none.
    pub const fn new(text: &str) -> Self {
        match Self::parse(text.as_bytes()) {
            Some(guid) => guid,
            None => panic!("not a GUID"),
        }
    }

    /// Reads the text of a GUID, in digits of either case.
    pub const fn parse(text: &[u8]) -> Option<Self> {
        if text.len() != Self::TEXT {
            return None;
        }
        let mut bytes = [0; 16];
        let mut at = 0;
        let mut byte = 0;
        while byte < 16 {
            if matches!(byte, 4 | 6 | 8 | 10) {
                if text[at] != b'-' {
                    return None;
                }
                at += 1;
            }
            let (Some(high), Some(low)) = (digit(text[at]), digit(text[at + 1])) else {
                return None;
            };
            bytes[ORDER[byte]] = high << 4 | low;
            at += 2;
            byte += 1;
        }
        Some(Self(bytes))
    }
}

pub(crate) const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (byte, &place) in ORDER.iter().enumerate() {
            if matches!(byte, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{:02x}", self.0[place])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn the_first_fields_are_little_endian() {
        let guid = Guid::GLOBAL_VARIABLE;
        assert_eq!(
            guid.0[..8],
            [0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11]
        );
        assert_eq!(
            guid.0[8..],
            [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]
        );
        assert_eq!(guid.to_string(), "8be4df61-93ca-11d2-aa0d-00e098032b8c");
    }

    #[test]
    fn text_is_read_in_either_case_and_nothing_else() {
        let upper = b"8BE4DF61-93CA-11D2-AA0D-00E098032B8C";
        assert_eq!(Guid::parse(upper), Some(Guid::GLOBAL_VARIABLE));
        for bad in [
            "8be4df61-93ca-11d2-aa0d-00e098032b8",
            "8be4df61-93ca-11d2-aa0d-00e098032b8c0",
            "8be4df61093ca-11d2-aa0d-00e098032b8c",
            "8be4df61-93ca-11d2-aa0d-00e098032b8g",
        ] {
            assert_eq!(Guid::parse(bad.as_bytes()), None, "{bad}");
        }
    }
}
