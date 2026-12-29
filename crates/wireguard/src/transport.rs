//! Sealed packets: the keys of a session, what they may still be used for,
//! and which packets have come already.

use core::{
    sync::atomic::{
        AtomicBool, AtomicU64, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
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

/// The counter of a key that is left to another kernel, of which no packet
/// gets one.
const LEFT: u64 = u64::MAX;

/// What another kernel needs to go on with a [`Keypair`]. `S` is a secret.
pub struct LeftKey<S> {
    pub initiator: bool,
    pub local: u32,
    pub remote: u32,
    pub born: Instant,
    /// None if the key only opens.
    pub sending: Option<S>,
    pub receiving: S,
    /// The counter of the next packet.
    pub next: u64,
}

impl<S> LeftKey<S> {
    /// The same with what `make` makes of each secret.
    pub fn map<T>(self, mut make: impl FnMut(S) -> T) -> LeftKey<T> {
        LeftKey {
            initiator: self.initiator,
            local: self.local,
            remote: self.remote,
            born: self.born,
            sending: self.sending.map(&mut make),
            receiving: make(self.receiving),
            next: self.next,
        }
    }
}

/// How many [`Keypair`]s there are, whoever has them.
static ALIVE: AtomicUsize = AtomicUsize::new(0);

/// Whether any [`Keypair`] is not wiped yet.
pub fn is_any_alive() -> bool {
    ALIVE.load(Acquire) != 0
}

/// Counts a [`Keypair`] for as long as it has its keys.
struct Alive;

impl Alive {
    fn new() -> Alive {
        ALIVE.fetch_add(1, Relaxed);
        Alive
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        ALIVE.fetch_sub(1, Release);
    }
}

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
    /// The counter of the next packet, or [`LEFT`].
    next: AtomicU64,
    /// Whether the key may still seal.
    seals: AtomicBool,
    /// What `next` was when the key was left.
    left: AtomicU64,
    /// The last field, as those before it are wiped first.
    _alive: Alive,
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
            left: AtomicU64::new(0),
            _alive: Alive::new(),
        }
    }

    /// The key that another kernel left.
    pub fn again(left: LeftKey<Secret<32>>) -> Keypair {
        let LeftKey {
            initiator,
            local,
            remote,
            born,
            sending,
            receiving,
            next,
        } = left;
        Keypair {
            initiator,
            local,
            remote,
            born,
            seals: AtomicBool::new(sending.is_some()),
            sending: sending.unwrap_or_else(Secret::zero),
            receiving,
            next: AtomicU64::new(next),
            left: AtomicU64::new(0),
            _alive: Alive::new(),
        }
    }

    /// Leaves the key to another kernel, which may seal with it if this one
    /// may and `seals` says so. From then on no packet gets a counter here
    /// before [`Keypair::stay`].
    ///
    /// Two messages with one counter give the key away. Each counter that a
    /// packet gets is taken from `next` in one step, and so is `next` itself
    /// here. So packets that took theirs before have lower ones than the other
    /// kernel begins with, whenever they are sealed, and none takes one after.
    ///
    /// Only one thread leaves a key or has it stay at a time.
    pub fn leave(&self, seals: bool) -> LeftKey<&Secret<32>> {
        let next = self.next.swap(LEFT, Relaxed);
        if next != LEFT {
            self.left.store(next, Relaxed);
        }
        LeftKey {
            initiator: self.initiator,
            local: self.local,
            remote: self.remote,
            born: self.born,
            sending: (seals && self.seals.load(Relaxed)).then_some(&self.sending),
            receiving: &self.receiving,
            next: self.left.load(Relaxed),
        }
    }

    /// Goes on with a key that was left, as no other kernel ever will.
    pub fn stay(&self) {
        if self.next.load(Relaxed) == LEFT {
            self.next.store(self.left.load(Relaxed), Relaxed);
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
        if !self.older(REJECT_AFTER_TIME, now) {
            match self.next.try_update(Relaxed, Relaxed, end) {
                Ok(first) => return Some(first),
                // It may come back.
                Err(LEFT) => return None,
                Err(_) => {}
            }
        }
        self.stop_sealing();
        None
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

    /// Where the window ends, which is all that another kernel gets of it.
    pub fn end(&self) -> u64 {
        self.end
    }

    /// The window that ends at `end`, where all counters below count as come.
    /// Packets that were overtaken are lost with it.
    pub fn again(end: u64) -> Window {
        let mut came = [u64::MAX; WORDS as usize];
        // Those of the last word that are ahead have not come.
        came[(end / WORD % WORDS) as usize] = u64::MAX >> (WORD - 1 - end % WORD);
        Window { end, came }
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

    /// A window that was left takes what is ahead of it as the one before
    /// does, and nothing else.
    #[test]
    fn a_window_that_was_left_takes_only_what_is_ahead() {
        let around = [0, 1, 2, WORD - 1, WORD, WORD + 1, 1000, Window::SIZE];
        let ends = around.iter().flat_map(|at| [*at, at + 5 * WORDS * WORD]);
        for end in ends {
            let mut old = Window::new();
            assert!(end == 0 || old.take(end - 1));
            assert_eq!(old.end(), end);
            let from = end.saturating_sub(Window::SIZE + 2 * WORD);
            assert!((from..end).all(|counter| !Window::again(end).take(counter)));
            for step in [1, 3, WORD, WORD + 1, Window::SIZE, 3 * Window::SIZE] {
                let (mut one, mut all) = (Window::again(end), Window::again(end));
                assert!(one.take(end + step) && !one.take(end + step));
                // What is overtaken only now still comes.
                assert!(step >= Window::SIZE || one.take(end + step - 1));
                assert!(end == 0 || !one.take(end - 1));
                assert!((end..end + step).all(|counter| all.take(counter)));
                assert!((end..end + step).all(|counter| !all.take(counter)));
            }
        }
        // The end of what a key can count.
        let last = REJECT_AFTER_MESSAGES - 1;
        assert!(Window::again(last).take(last));
        assert!(!Window::again(last + 1).take(last));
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
