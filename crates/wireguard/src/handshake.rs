//! The handshake: a message each way, after which both have the same two
//! keys, know that the other has them, and know who the other is.
//!
//! The initiator is known by its static key, which goes sealed to the
//! responder's. A timestamp in the first message, which only ever grows,
//! makes a recorded one worthless. The preshared key goes in last; without
//! one it is zero.
//!
//! The steps that take long, those with a Diffie-Hellman exchange, are
//! apart from [`Handshake`] wherever a stranger can cause them, so that a
//! flood of messages that turn out to be worth nothing keeps no one waiting
//! for a peer's state.

use core::time::Duration;

use net::Instant;

use crate::{
    message::{Initiation, Response},
    noise::{agree, public_key, Symmetric},
    transport::Keypair,
    PublicKey, Secret,
};

/// More initiations than one in this time are not from an honest peer.
const BETWEEN_INITIATIONS: Duration = Duration::from_millis(20);

/// Seconds and nanoseconds, big-endian, in the TAI64N format.
pub type Timestamp = [u8; 12];

/// The timestamp for the time `now` since 1970. It tells the time only as
/// finely as a peer has to tell initiations apart.
fn timestamp(now: Duration) -> Timestamp {
    const EPOCH: u64 = 0x4000_0000_0000_000a;
    const GRAIN: u32 = 1 << 24;
    let mut stamp = [0; 12];
    stamp[..8].copy_from_slice(&EPOCH.wrapping_add(now.as_secs()).to_be_bytes());
    stamp[8..].copy_from_slice(&(now.subsec_nanos() / GRAIN * GRAIN).to_be_bytes());
    stamp
}

/// Who this side is.
pub struct Identity {
    private: Secret<32>,
    public: PublicKey,
}

impl Identity {
    /// Zeroes are no key.
    pub fn new(private: &Secret<32>) -> Option<Identity> {
        if private.is_zero() {
            return None;
        }
        // The curve takes no notice of these bits. They are cleared for who
        // asks for the key.
        let private = Secret::with(|clamped| {
            *clamped = **private;
            clamped[0] &= 0b1111_1000;
            clamped[31] = clamped[31] & 0b0111_1111 | 0b0100_0000;
        });
        Some(Identity {
            public: public_key(&private),
            private,
        })
    }

    pub fn private(&self) -> &Secret<32> {
        &self.private
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }
}

/// An initiation of someone who knows this side's public key.
pub struct Opened {
    /// Who says to have sent it, which is true if [`Handshake::accept`]
    /// takes it.
    pub from: PublicKey,
    state: Symmetric,
    message: Initiation,
}

impl Opened {
    pub fn new(identity: &Identity, message: Initiation) -> Option<Opened> {
        let mut state = Symmetric::new(&identity.public);
        state.mix_ephemeral(&message.ephemeral);
        let key = state.mix_key(&agree(&identity.private, &message.ephemeral)?);
        let from = state.open(&key, &message.identity)?;
        Some(Opened {
            from: *from.first_chunk().expect("a public key"),
            state,
            message,
        })
    }
}

/// An initiation on its way.
#[derive(Clone)]
pub struct Sent {
    index: u32,
    state: Symmetric,
    ephemeral: Secret<32>,
    preshared: Secret<32>,
}

impl Sent {
    /// The keys, if `answer` is by the peer the initiation went to.
    pub fn answered(self, identity: &Identity, answer: &Response, now: Instant) -> Option<Keypair> {
        let mut state = self.state;
        state.mix_ephemeral(&answer.ephemeral);
        state.mix_key(&agree(&self.ephemeral, &answer.ephemeral)?);
        state.mix_key(&agree(&identity.private, &answer.ephemeral)?);
        let key = state.mix_preshared(&self.preshared);
        state.open(&key, &answer.empty)?;
        Some(Keypair::new(true, self.index, answer.sender, state, now))
    }
}

/// An initiation that a response is due for.
struct Accepted {
    index: u32,
    state: Symmetric,
    ephemeral: PublicKey,
}

/// What the static keys of both sides agree on. It is worked out when a
/// handshake first needs it, so that an interface with very many peers may
/// change its key without a word to them.
struct Shared {
    /// The side it is of.
    own: PublicKey,
    secret: Option<Secret<32>>,
}

/// One side of the handshakes with a peer.
pub struct Handshake {
    remote: PublicKey,
    preshared: Secret<32>,
    shared: Option<Shared>,
    sent: Option<Sent>,
    accepted: Option<Accepted>,
    /// The highest timestamp that came.
    latest: Timestamp,
    last_accepted: Option<Instant>,
}

impl Handshake {
    pub fn new(remote: PublicKey) -> Handshake {
        Handshake {
            remote,
            preshared: Secret::zero(),
            shared: None,
            sent: None,
            accepted: None,
            latest: [0; 12],
            last_accepted: None,
        }
    }

    /// One that goes on where that of another kernel ended, which took no
    /// initiation after `latest` and took the last at `last`.
    pub fn again(
        remote: PublicKey,
        preshared: Secret<32>,
        latest: Timestamp,
        last: Option<Instant>,
    ) -> Handshake {
        Handshake {
            preshared,
            latest,
            last_accepted: last,
            ..Handshake::new(remote)
        }
    }

    /// The highest timestamp of an initiation that was accepted, and when the
    /// last one was. With these another kernel accepts none again.
    pub fn accepted_last(&self) -> (Timestamp, Option<Instant>) {
        (self.latest, self.last_accepted)
    }

    /// What `identity` and the peer agree on, if they can.
    fn shared(&mut self, identity: &Identity) -> Option<&Secret<32>> {
        let known = self.shared.take_if(|shared| shared.own == identity.public);
        let shared = known.unwrap_or_else(|| Shared {
            own: identity.public,
            secret: agree(&identity.private, &self.remote),
        });
        self.shared.insert(shared).secret.as_ref()
    }

    pub fn remote(&self) -> &PublicKey {
        &self.remote
    }

    pub fn preshared(&self) -> &Secret<32> {
        &self.preshared
    }

    /// Takes a secret of both sides besides their keys, or zeroes for none.
    pub fn preshare(&mut self, key: Secret<32>) {
        self.preshared = key;
    }

    /// Forgets what is under way.
    pub fn clear(&mut self) {
        self.sent = None;
        self.accepted = None;
    }

    /// Wipes all that is secret, also what is shared before a handshake.
    pub fn forget(&mut self) {
        self.clear();
        self.shared = None;
        self.preshared = Secret::zero();
    }

    /// The index of the initiation that waits for an answer.
    pub fn index(&self) -> Option<u32> {
        self.sent.as_ref().map(|sent| sent.index)
    }

    /// Starts a handshake, which takes the place of one under way. `index`
    /// is what the answer will name, `random` nothing that was ever used
    /// before, and `wall` the time since 1970.
    pub fn initiate(
        &mut self,
        identity: &Identity,
        index: u32,
        random: &Secret<32>,
        wall: Duration,
    ) -> Option<Initiation> {
        let ephemeral = public_key(random);
        let mut state = Symmetric::new(&self.remote);
        state.mix_ephemeral(&ephemeral);
        let key = state.mix_key(&agree(random, &self.remote)?);
        let sealed = state.seal(&key, &identity.public);
        let key = state.mix_key(self.shared(identity)?);
        let timestamp = state.seal(&key, &timestamp(wall));
        self.accepted = None;
        self.sent = Some(Sent {
            index,
            state,
            ephemeral: random.clone(),
            preshared: self.preshared.clone(),
        });
        Some(Initiation {
            sender: index,
            ephemeral,
            identity: sealed,
            timestamp,
        })
    }

    /// Takes an initiation to `identity` that this peer says to have sent, if
    /// it did, and after all that came before.
    pub fn accept(&mut self, identity: &Identity, opened: Opened, now: Instant) -> bool {
        let Opened {
            from,
            mut state,
            message,
        } = opened;
        if from != self.remote {
            return false;
        }
        let Some(shared) = self.shared(identity) else {
            return false;
        };
        let key = state.mix_key(shared);
        let Some(text) = state.open(&key, &message.timestamp) else {
            return false;
        };
        let stamp = *text.first_chunk().expect("a timestamp");
        let too_soon = |last| now < last + BETWEEN_INITIATIONS;
        if stamp <= self.latest || self.last_accepted.is_some_and(too_soon) {
            return false;
        }
        self.latest = stamp;
        self.last_accepted = Some(now);
        self.sent = None;
        self.accepted = Some(Accepted {
            index: message.sender,
            state,
            ephemeral: message.ephemeral,
        });
        true
    }

    /// Answers the initiation that was accepted. `index` is what the peer's
    /// packets will name.
    pub fn respond(
        &mut self,
        index: u32,
        random: &Secret<32>,
        now: Instant,
    ) -> Option<(Response, Keypair)> {
        let accepted = self.accepted.take()?;
        let ephemeral = public_key(random);
        let mut state = accepted.state;
        state.mix_ephemeral(&ephemeral);
        state.mix_key(&agree(random, &accepted.ephemeral)?);
        state.mix_key(&agree(random, &self.remote)?);
        let key = state.mix_preshared(&self.preshared);
        let response = Response {
            sender: index,
            receiver: accepted.index,
            ephemeral,
            empty: state.seal(&key, &[]),
        };
        let keypair = Keypair::new(false, index, accepted.index, state, now);
        Some((response, keypair))
    }

    /// The initiation that `answer` names, to work out what it is worth.
    pub fn sent(&self, answer: &Response) -> Option<Sent> {
        self.sent
            .as_ref()
            .filter(|sent| sent.index == answer.receiver)
            .cloned()
    }

    /// Ends the handshake that `keypair` came from. Returns whether it was
    /// still under way: of two answers to an initiation, one counts.
    pub fn complete(&mut self, keypair: &Keypair) -> bool {
        self.sent
            .take_if(|sent| sent.index == keypair.local())
            .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As wireguard-go's `tai64n_test.go`.
    #[test]
    fn a_timestamp_is_no_finer_than_it_has_to_be() {
        let start = Duration::from_nanos(123_456_789);
        let later = |add| timestamp(start + add) > timestamp(start);
        assert!(!later(Duration::from_nanos(10)));
        assert!(!later(Duration::from_micros(10)));
        assert!(!later(Duration::from_millis(1)));
        assert!(!later(Duration::from_millis(10)));
        assert!(later(Duration::from_millis(20)));
        assert_eq!(
            timestamp(Duration::from_secs(1))[..8],
            [0x40, 0, 0, 0, 0, 0, 0, 0x0b]
        );
    }
}
