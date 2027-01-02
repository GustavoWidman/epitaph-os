#![allow(dead_code)]

mod noise;

use buffer::Bytes;
pub use noise::Noise;

/// `bytes` in pieces of up to `most` each, some of them empty.
pub fn pieces(noise: &mut Noise, mut bytes: &[u8], most: usize) -> Vec<Bytes> {
    let mut pieces = Vec::new();
    while !bytes.is_empty() {
        let (piece, rest) = bytes.split_at(noise.below(most + 1).min(bytes.len()));
        pieces.push(Bytes::copy_from(piece));
        bytes = rest;
    }
    pieces
}

/// The bytes of a line of hexadecimal digits, with spaces anywhere.
pub fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|digit| !digit.is_whitespace())
        .map(|digit| digit.to_digit(16).expect("a digit") as u8)
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}
