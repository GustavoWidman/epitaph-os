//! The two checksums ext4 uses: CRC-32C for `metadata_csum` and the ANSI
//! CRC-16 for the older `gdt_csum` group descriptors.

pub(crate) use checksum::crc32c;

/// Continues the CRC-16 with the reflected polynomial 0x8005 over `data`
/// from `crc`, without a final inversion.
pub(crate) fn crc16(crc: u16, data: &[u8]) -> u16 {
    data.iter().fold(crc, |crc, &byte| {
        (crc >> 8) ^ CRC16[((crc ^ byte as u16) & 0xff) as usize]
    })
}

static CRC16: [u16; 256] = crc16_table();

const fn crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u16;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[byte] = crc;
        byte += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The catalogue's CRC-16/ARC (seed 0) and CRC-16/MODBUS (seed 0xFFFF).
    #[test]
    fn crc16_matches_the_catalogue() {
        assert_eq!(crc16(0, b"123456789"), 0xBB3D);
        assert_eq!(crc16(0xFFFF, b"123456789"), 0x4B37);
    }
}
