use alloc::boxed::Box;
use core::{fmt, ops::Deref};

use subtle::ConstantTimeEq;

/// Bytes that no one else may learn. They stay at one place, so that moving
/// them leaves no copy behind, and are wiped there when they are dropped.
/// How long a comparison takes says nothing about them.
pub struct Secret<const N: usize>(Box<[u8; N]>);

impl<const N: usize> Secret<N> {
    pub fn zero() -> Secret<N> {
        Secret(Box::new([0; N]))
    }

    /// What `fill` writes.
    pub fn with(fill: impl FnOnce(&mut [u8; N])) -> Secret<N> {
        let mut secret = Secret::zero();
        fill(&mut secret.0);
        secret
    }

    /// Of bytes that stay the caller's, who wipes them.
    pub fn copy(bytes: &[u8; N]) -> Secret<N> {
        Secret::with(|secret| random::copy_key(secret, bytes))
    }

    pub fn is_zero(&self) -> bool {
        self.0[..].ct_eq(&[0; N][..]).into()
    }
}

impl<const N: usize> Clone for Secret<N> {
    fn clone(&self) -> Secret<N> {
        Secret::copy(self)
    }
}

impl<const N: usize> Deref for Secret<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> PartialEq for Secret<N> {
    fn eq(&self, other: &Secret<N>) -> bool {
        self.0[..].ct_eq(&other.0[..]).into()
    }
}

impl<const N: usize> Eq for Secret<N> {}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Secret")
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        random::wipe(&mut self.0[..]);
    }
}
