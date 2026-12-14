//! The two checksums ext4 uses: CRC-32C for `metadata_csum` and the ANSI
//! CRC-16 for the older `gdt_csum` group descriptors.

/// Continues CRC-32C (Castagnoli) over `data` from `crc`, without the
/// initial and final inversion. ext4 seeds with `!0` and stores the register
/// as is, so the standard CRC-32C of `data` is `!crc32c(!0, data)`.
pub(crate) fn crc32c(crc: u32, data: &[u8]) -> u32 {
    let mut crc = crc;
    let mut words = data.chunks_exact(8);
    for word in &mut words {
        let low = crc ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        crc = CRC32C[7][(low & 0xff) as usize]
            ^ CRC32C[6][((low >> 8) & 0xff) as usize]
            ^ CRC32C[5][((low >> 16) & 0xff) as usize]
            ^ CRC32C[4][(low >> 24) as usize]
            ^ CRC32C[3][word[4] as usize]
            ^ CRC32C[2][word[5] as usize]
            ^ CRC32C[1][word[6] as usize]
            ^ CRC32C[0][word[7] as usize];
    }
    for &byte in words.remainder() {
        crc = CRC32C[0][((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Continues the CRC-16 with the reflected polynomial 0x8005 over `data`
/// from `crc`, without a final inversion.
pub(crate) fn crc16(crc: u16, data: &[u8]) -> u16 {
    data.iter().fold(crc, |crc, &byte| {
        (crc >> 8) ^ CRC16[((crc ^ byte as u16) & 0xff) as usize]
    })
}

/// Slicing-by-8 tables: `CRC32C[k][b]` is the CRC of byte `b` followed by
/// `k` zero bytes.
static CRC32C: [[u32; 256]; 8] = crc32c_tables();

static CRC16: [u16; 256] = crc16_table();

const fn crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][byte] = crc;
        byte += 1;
    }
    let mut byte = 0;
    while byte < 256 {
        let mut k = 1;
        while k < 8 {
            let previous = tables[k - 1][byte];
            tables[k][byte] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
            k += 1;
        }
        byte += 1;
    }
    tables
}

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

    fn standard_crc32c(data: &[u8]) -> u32 {
        !crc32c(!0, data)
    }

    /// RFC 3720, appendix B.4.
    #[test]
    fn crc32c_matches_rfc_3720() {
        assert_eq!(standard_crc32c(&[0; 32]), 0x8A91_36AA);
        assert_eq!(standard_crc32c(&[0xFF; 32]), 0x62A8_AB43);
        let ascending: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(standard_crc32c(&ascending), 0x46DD_794E);
        let descending: [u8; 32] = core::array::from_fn(|i| 31 - i as u8);
        assert_eq!(standard_crc32c(&descending), 0x113F_DB5C);
        let read_pdu = [
            0x01, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14,
            0x00, 0x00, 0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(standard_crc32c(&read_pdu), 0xD996_3A56);
        assert_eq!(standard_crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn crc32c_continues_across_splits() {
        let data: [u8; 61] = core::array::from_fn(|i| (i * 37 + 11) as u8);
        let whole = crc32c(!0, &data);
        for split in 0..data.len() {
            let (head, tail) = data.split_at(split);
            assert_eq!(crc32c(crc32c(!0, head), tail), whole);
        }
    }

    /// The catalogue's CRC-16/ARC (seed 0) and CRC-16/MODBUS (seed 0xFFFF).
    #[test]
    fn crc16_matches_the_catalogue() {
        assert_eq!(crc16(0, b"123456789"), 0xBB3D);
        assert_eq!(crc16(0xFFFF, b"123456789"), 0x4B37);
    }
}
