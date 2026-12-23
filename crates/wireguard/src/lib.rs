#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
//! WireGuard, without packets, sockets or clocks.
//!
//! Two peers that know each other's public key agree on keys with a
//! [`handshake`] of two messages, `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`,
//! and seal packets with them ([`transport`]) for a few minutes until the
//! next handshake. A [`peer`] holds the keys in use, the packets that wait
//! for one, and the [`timers`] that say when to shake hands again, to give a
//! sign of life and to forget the keys. Who has not proven to know a
//! public key gets no answer, and who sends many handshakes has to prove
//! that it receives at its address ([`cookie`], [`limit`]). Which peer a
//! packet goes to, and which one it may come from, [`allowed`] says. Where
//! many interfaces share the threads that do all this, [`turns`] says whose
//! work is next, by [`chain`]s of those that wait, and [`share`] how much may
//! wait.
//!
//! The caller reads the clock, gives the random bytes, and moves the
//! messages. A [`Secret`] is wiped when it is dropped, and compared in
//! constant time. What the compiler and the primitives spill to the stack
//! while they compute is not wiped: BLAKE2s and X25519 leave words of their
//! last input there until other calls overwrite them.

extern crate alloc;

mod aead;
pub mod allowed;
pub mod chain;
pub mod cookie;
pub mod handshake;
pub mod inner;
pub mod limit;
pub mod message;
mod noise;
pub mod peer;
mod secret;
pub mod share;
pub mod timers;
pub mod transport;
pub mod turns;

pub use noise::public_key;
pub use secret::Secret;

/// A Curve25519 point: who a peer is.
pub type PublicKey = [u8; 32];

// A kernel must not change the vector registers of the program it
// interrupts, which these crates otherwise use wherever the CPU has them.
// `random::chacha` puts back what was there.
#[cfg(all(
    target_os = "none",
    not(all(
        chacha20_backend = "soft",
        poly1305_backend = "soft",
        curve25519_dalek_backend = "serial"
    ))
))]
compile_error!("a build for bare metal needs the primitives' portable backends");
