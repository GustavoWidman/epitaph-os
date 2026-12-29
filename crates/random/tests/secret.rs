//! Bytes that are wiped before their memory goes back.

use random::{copy_key, copy_long_key, Secret};

/// A secret takes its bytes over, so that no copy of them stays behind.
#[test]
fn a_secret_copies_nothing() {
    let bytes = vec![7; 64];
    let at = bytes.as_ptr();
    let secret = Secret::new(bytes);
    assert_eq!(secret.as_ptr(), at);
    assert_eq!(secret[..], [7; 64]);
}

/// Of any length, and from any address, a key arrives whole, and nothing is
/// written around it.
#[test]
fn a_key_is_copied_whole() {
    let from: Vec<u8> = (1..=80).collect();
    for copy in [copy_key, copy_long_key] {
        for len in 0..=40 {
            for start in 0..8 {
                let mut to = [0; 64];
                copy(&mut to[9..9 + len], &from[start..start + len]);
                assert_eq!(to[9..9 + len], from[start..start + len]);
                assert!(to[..9].iter().chain(&to[9 + len..]).all(|&byte| byte == 0));
            }
        }
    }
}
