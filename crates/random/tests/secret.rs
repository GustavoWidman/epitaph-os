//! Bytes that are wiped before their memory goes back.

use random::Secret;

/// A secret takes its bytes over, so that no copy of them stays behind.
#[test]
fn a_secret_copies_nothing() {
    let bytes = vec![7; 64];
    let at = bytes.as_ptr();
    let secret = Secret::new(bytes);
    assert_eq!(secret.as_ptr(), at);
    assert_eq!(secret[..], [7; 64]);
}
