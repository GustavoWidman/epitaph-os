//! A US keyboard, described by its physical rows and the two legends on each key.
use super::{symbol::*, Tables};
use alloc::{format, vec::Vec};

fn printable(code: u8, shift: bool) -> Option<u8> {
    let rows: &[(u8, &[u8], &[u8])] = &[
        (2, b"1234567890-=", b"!@#$%^&*()_+"),
        (16, b"qwertyuiop[]", b"QWERTYUIOP{}"),
        (30, b"asdfghjkl;'\x60", b"ASDFGHJKL:\"~"),
        (43, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
        (57, b" ", b" "),
    ];
    rows.iter().find_map(|&(first, plain, upper)| {
        let row = if shift { upper } else { plain };
        row.get(code.checked_sub(first)? as usize).copied()
    })
}

fn symbol(code: u8, table: u8) -> u16 {
    let shift = table & SHIFT_MASK != 0;
    let ctrl = table & CONTROL_MASK != 0;
    let alt = table & ALT_MASK != 0;
    if let Some(mut byte) = printable(code, shift) {
        if ctrl {
            byte = match byte {
                b' ' | b'2' => 0,
                b'3'..=b'7' => byte - b'3' + 27,
                b'8' | b'?' => 127,
                _ => byte & 31,
            };
        }
        let kind = if alt {
            META
        } else if byte.is_ascii_alphabetic() {
            LETTER
        } else {
            LATIN
        };
        return kind | u16::from(byte);
    }
    match code {
        1 => 27,
        14 if ctrl => 8,
        14 => 127,
        15 => 9,
        28 => ENTER,
        29 | 97 => CONTROL,
        42 | 54 => SHIFT_KEY,
        56 => ALT,
        100 => ALT_GR,
        58 => CAPS,
        59..=68 | 87 | 88 => {
            let key = u16::from(if code < 87 { code - 59 } else { code - 77 });
            if alt {
                CONSOLE + key
            } else {
                FUNCTION + key
            }
        }
        69 => NUM,
        70 => HOLD,
        71..=83 => PAD + [7, 8, 9, 11, 4, 5, 6, 10, 1, 2, 3, 0, 16][(code - 71) as usize],
        55 => PAD + 12,
        96 => PAD + 14,
        98 => PAD + 13,
        102 => FUNCTION + 20,
        103 => CURSOR + 3,
        104 if shift => SCROLL_BACK,
        104 => FUNCTION + 24,
        105 if alt => PREVIOUS,
        105 => CURSOR + 1,
        106 if alt => NEXT,
        106 => CURSOR + 2,
        107 => FUNCTION + 23,
        108 => CURSOR,
        109 if shift => SCROLL_FORWARD,
        109 => FUNCTION + 25,
        110 => FUNCTION + 21,
        111 if ctrl && alt => BOOT,
        111 => FUNCTION + 22,
        127 => COMPOSE,
        _ => HOLE,
    }
}

impl Tables {
    /// Build shift, AltGr, control and meta combinations from the US legends.
    pub fn us() -> Self {
        let mut tables = Self::default();
        for index in 0..16 {
            let keys = core::array::from_fn(|code| symbol(code as u8, index));
            tables.maps.insert(index, alloc::boxed::Box::new(keys));
        }
        for key in 0..5 {
            tables
                .functions
                .insert(key, alloc::vec![27, b'[', b'[', b'A' + key]);
        }
        for (key, parameter) in [17, 18, 19, 20, 21, 23, 24, 25, 26, 28, 29, 31, 32, 33, 34]
            .into_iter()
            .enumerate()
        {
            tables
                .functions
                .insert(5 + key as u8, format!("\x1b[{parameter}~").into_bytes());
        }
        for key in 1..=6 {
            tables
                .functions
                .insert(19 + key, format!("\x1b[{key}~").into_bytes());
        }
        let mut accents = Vec::new();
        for (mark, bases, results) in [
            ('\'', "aeiouy", "áéíóúý"),
            ('\x60', "aeiou", "àèìòù"),
            ('^', "aeiou", "âêîôû"),
            ('~', "ano", "ãñõ"),
            ('"', "aeiouy", "äëïöüÿ"),
            (',', "c", "ç"),
        ] {
            for (base, result) in bases.chars().zip(results.chars()) {
                accents.push([mark as u32, base as u32, result as u32]);
                accents.push([
                    mark as u32,
                    base.to_ascii_uppercase() as u32,
                    result.to_uppercase().next().unwrap() as u32,
                ]);
            }
        }
        tables.accents = accents;
        tables
    }
}
