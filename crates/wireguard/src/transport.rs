//! Sealed packets: the keys of a session, what they may still be used for,
//! and which packets have come already.

use core::{
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    time::Duration,
};

use net::Instant;

use crate::{
    aead,
    message::Data,
    noise::Symmetric,
    timers::{KEEPALIVE, REKEY_TIMEOUT},
    Secret,
};

/// A key that sealed more than this many packets, or that is older than
/// this, is due to be replaced.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// No key is used for more packets than this, or for longer.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - Window::SIZE - 1;
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

/// The two keys of a session.
pub struct Keypair {
    /// Whether this side asked for the handshake. It alone asks for the next
    /// one when time is up, so that not both do at once.
    initiator: bool,
    local: u32,
    remote: u32,
    born: Instant,
    sending: Secret<32>,
    receiving: Secret<32>,
    /// The counter of the next packet.
    next: AtomicU64,
    /// Whether the key may still seal.
    seals: AtomicBool,
}

impl Keypair {
    /// The keys that a handshake which came to `state` ends with.
    pub(crate) fn new(
        initiator: bool,
        local: u32,
        remote: u32,
        state: Symmetric,
        now: Instant,
    ) -> Keypair {
        let [first, second] = state.split();
        let (sending, receiving) = match initiator {
            true => (first, second),
            false => (second, first),
        };
        Keypair {
            initiator,
            local,
            remote,
            born: now,
            sending,
            receiving,
            next: AtomicU64::new(0),
            seals: AtomicBool::new(true),
        }
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// The index that the peer's packets name.
    pub fn local(&self) -> u32 {
        self.local
    }

    fn older(&self, than: Duration, now: Instant) -> bool {
        self.born + than <= now
    }

    /// Lets the key seal no more. It still opens.
    pub fn stop_sealing(&self) {
        self.seals.store(false, Relaxed);
    }

    /// Takes the counters of `count` packets, and returns the first. There
    /// is none when the key is used up.
    pub fn take(&self, count: u64, now: Instant) -> Option<u64> {
        if !self.seals.load(Relaxed) {
            return None;
        }
        let end = |first: u64| {
            first
                .checked_add(count)
                .filter(|end| *end <= REJECT_AFTER_MESSAGES)
        };
        let first = (!self.older(REJECT_AFTER_TIME, now))
            .then(|| self.next.try_update(Relaxed, Relaxed, end).ok())
            .flatten();
        if first.is_none() {
            self.stop_sealing();
        }
        first
    }

    /// Whether it is time for a new key, asked after a packet left.
    pub fn is_stale(&self, now: Instant) -> bool {
        let old = self.initiator && self.older(REKEY_AFTER_TIME, now);
        self.seals.load(Relaxed) && (old || self.next.load(Relaxed) > REKEY_AFTER_MESSAGES)
    }

    /// Whether a side that only receives has to ask for a new key now, so
    /// that it can still answer when this one ends.
    pub fn is_ending(&self, now: Instant) -> bool {
        let left = KEEPALIVE + REKEY_TIMEOUT;
        self.seals.load(Relaxed) && self.initiator && self.older(REJECT_AFTER_TIME - left, now)
    }

    /// Whether packets that come with this key still count.
    pub fn opens(&self, now: Instant) -> bool {
        !self.older(REJECT_AFTER_TIME, now)
    }

    /// Makes a message of `packet`: the text starts after the room for the
    /// header and ends before that for the tag.
    pub fn seal(&self, counter: u64, packet: &mut [u8]) {
        let (header, text) = packet
            .split_first_chunk_mut::<{ Data::LEN }>()
            .expect("no room for the header");
        *header = Data {
            receiver: self.remote,
            counter,
        }
        .write();
        aead::seal(&self.sending, counter, &[], text);
    }

    /// The text of `sealed`, what followed the header in a message with
    /// `counter`, if the peer sealed it. Whether it came before is for a
    /// [`Window`] to say.
    pub fn open<'a>(&self, counter: u64, sealed: &'a mut [u8]) -> Option<&'a mut [u8]> {
        aead::open(&self.receiving, counter, &[], sealed)
    }
}

const WORD: u64 = u64::BITS as u64;
const WORDS: u64 = 128;

/// Which counters came, of the last [`Window::SIZE`] up to the highest: the
/// ring of bits of RFC 6479, where the window moves by clearing whole words.
pub struct Window {
    /// The highest counter that came, and one.
    end: u64,
    came: [u64; WORDS as usize],
}

impl Window {
    /// One word is in part ahead of the window.
    pub const SIZE: u64 = (WORDS - 1) * WORD;

    pub const fn new() -> Window {
        Window {
            end: 0,
            came: [0; WORDS as usize],
        }
    }

    /// Takes `counter`, unless it came before or is too old to tell.
    pub fn take(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        let place = counter + 1;
        if place + Window::SIZE < self.end {
            return false;
        }
        let (word, last) = (place / WORD, self.end / WORD);
        if place > self.end {
            for ahead in last + 1..=word.min(last + WORDS) {
                self.came[(ahead % WORDS) as usize] = 0;
            }
            self.end = place;
        }
        let came = &mut self.came[(word % WORDS) as usize];
        let bit = 1 << (place % WORD);
        let new = *came & bit == 0;
        *came |= bit;
        new
    }
}

impl Default for Window {
    fn default() -> Window {
        Window::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PublicKey;

    fn pair(initiator: bool) -> Keypair {
        let start = Symmetric::new(&PublicKey::default());
        Keypair::new(initiator, 1, 2, start, Instant(0))
    }

    fn at(seconds: u64) -> Instant {
        Instant(0) + Duration::from_secs(seconds)
    }

    #[test]
    fn a_key_ends_with_its_time() {
        for initiator in [true, false] {
            let key = pair(initiator);
            assert_eq!(key.take(1, at(119)), Some(0));
            assert!(!key.is_stale(at(119)) && !key.is_ending(at(164)));
            assert_eq!(key.is_stale(at(120)), initiator);
            assert_eq!(key.is_ending(at(165)), initiator);
            assert_eq!(key.take(1, at(179)), Some(1));
            assert!(key.opens(at(179)) && !key.opens(at(180)));
            assert_eq!(key.take(1, at(180)), None);
            // It does not come back.
            assert_eq!(key.take(1, at(0)), None);
        }
    }

    #[test]
    fn a_key_ends_with_its_counters() {
        let key = pair(false);
        assert_eq!(key.take(REKEY_AFTER_MESSAGES, at(1)), Some(0));
        assert!(!key.is_stale(at(1)));
        assert_eq!(key.take(1, at(1)), Some(REKEY_AFTER_MESSAGES));
        assert!(key.is_stale(at(1)));
        let left = REJECT_AFTER_MESSAGES - REKEY_AFTER_MESSAGES - 1;
        assert_eq!(key.take(left, at(1)), Some(REKEY_AFTER_MESSAGES + 1));
        assert_eq!(key.take(1, at(1)), None);
        assert!(
            !key.is_stale(at(1)),
            "a key that seals no more is not stale"
        );

        let key = pair(false);
        assert_eq!(key.take(5, at(1)), Some(0));
        assert_eq!(key.take(u64::MAX, at(1)), None);
    }

    /// The cases of wireguard-go's `replay_test.go`.
    #[test]
    fn a_counter_counts_once() {
        const LIM: u64 = Window::SIZE + 1;
        const END: u64 = REJECT_AFTER_MESSAGES;
        let cases = [
            (0, true),
            (1, true),
            (1, false),
            (9, true),
            (8, true),
            (7, true),
            (7, false),
            (LIM, true),
            (LIM - 1, true),
            (LIM - 1, false),
            (LIM - 2, true),
            (2, true),
            (2, false),
            (LIM + 16, true),
            (3, false),
            (LIM + 16, false),
            (LIM * 4, true),
            (LIM * 4 - (LIM - 1), true),
            (10, false),
            (LIM * 4 - LIM, false),
            (LIM * 4 - (LIM + 1), false),
            (LIM * 4 - (LIM - 2), true),
            (LIM * 4 + 1 - LIM, false),
            (0, false),
            (END, false),
            (END - 1, true),
            (END, false),
            (END - 1, false),
            (END - 2, true),
            (END + 1, false),
            (END + 2, false),
            (END - 2, false),
            (END - 3, true),
            (0, false),
        ];
        let mut window = Window::new();
        for (at, (counter, new)) in cases.into_iter().enumerate() {
            assert_eq!(window.take(counter), new, "case {}", at + 1);
        }

        let all = |counters: &mut dyn Iterator<Item = u64>, then: &[(u64, bool)]| {
            let mut window = Window::new();
            counters.for_each(|counter| assert!(window.take(counter)));
            for &(counter, new) in then {
                assert_eq!(window.take(counter), new, "{counter} after a run");
            }
        };
        let size = Window::SIZE;
        all(&mut (1..=size), &[(0, true), (0, false)]);
        all(&mut (2..=size + 1), &[(1, true), (0, false)]);
        all(&mut (0..size + 1).rev(), &[]);
        all(&mut (1..size + 2).rev(), &[(0, false)]);
        all(&mut (1..size + 1).rev(), &[(size + 1, true), (0, false)]);
        all(&mut (1..size + 1).rev(), &[(0, true), (size + 1, true)]);
    }
}
