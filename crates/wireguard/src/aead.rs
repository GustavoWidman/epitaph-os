//! ChaCha20-Poly1305 (RFC 8439), and with the longer nonce of XChaCha20.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, XChaCha20Poly1305};

use crate::Secret;

/// What a sealed text is longer than the text.
pub const TAG: usize = 16;

/// The nonce of a message's counter.
fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Seals the text in front of the last [`TAG`] bytes of `text`, which take
/// the tag.
pub fn seal(key: &Secret<32>, counter: u64, beside: &[u8], text: &mut [u8]) {
    let (text, tag) = text.split_last_chunk_mut().expect("no room for the tag");
    let cipher = ChaCha20Poly1305::new((&**key).into());
    let nonce = nonce(counter);
    *tag = cipher
        .encrypt_inout_detached((&nonce).into(), beside, text.into())
        .expect("a text of hundreds of gigabytes")
        .into();
}

/// The text of `sealed`, which it replaces, if who sealed it had `key`.
pub fn open<'a>(
    key: &Secret<32>,
    counter: u64,
    beside: &[u8],
    sealed: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    let (text, tag) = sealed.split_last_chunk_mut::<TAG>()?;
    let cipher = ChaCha20Poly1305::new((&**key).into());
    let nonce = nonce(counter);
    cipher
        .decrypt_inout_detached((&nonce).into(), beside, (&mut *text).into(), (&*tag).into())
        .ok()?;
    Some(text)
}

/// As [`seal`], with a nonce long enough to be a random one.
pub fn seal_random(key: &Secret<32>, nonce: &[u8; 24], beside: &[u8], text: &mut [u8]) {
    let (text, tag) = text.split_last_chunk_mut().expect("no room for the tag");
    *tag = XChaCha20Poly1305::new((&**key).into())
        .encrypt_inout_detached(nonce.into(), beside, text.into())
        .expect("a text of hundreds of gigabytes")
        .into();
}

/// Opens what [`seal_random`] sealed.
pub fn open_random<'a>(
    key: &Secret<32>,
    nonce: &[u8; 24],
    beside: &[u8],
    sealed: &'a mut [u8],
) -> Option<&'a mut [u8]> {
    let (text, tag) = sealed.split_last_chunk_mut::<TAG>()?;
    XChaCha20Poly1305::new((&**key).into())
        .decrypt_inout_detached(nonce.into(), beside, (&mut *text).into(), (&*tag).into())
        .ok()?;
    Some(text)
}
