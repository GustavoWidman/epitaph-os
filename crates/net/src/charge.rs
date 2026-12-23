//! What a socket's packets take of its send buffer while they are on their
//! way out: Linux's `sk_wmem_alloc`.
//!
//! A packet that waits behind others, in a queueing discipline for one, has
//! a [`Charge`], and whoever drops the packet gives the memory back with it.
//! A sender that finds its buffer full asks to be told of room. The first
//! charge that leaves enough of it tells, and no other one does until the
//! sender asks again, however many packets go at once.
//!
//! Packets are dropped under all kinds of locks, so a charge takes none, and
//! what it calls may take none that is ever held around a packet.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Who sends, and waits for room.
pub trait Sender: Send + Sync {
    /// There is as much room as it asked for. Whoever dropped a packet calls
    /// this, with any locks held.
    fn has_room(self: Arc<Self>);
}

/// What the packets of one sender take. It outlives the sender while there
/// are any, and keeps nothing of it.
pub struct SendMemory {
    taken: AtomicUsize,
    /// The sender waits until less than this is taken; zero if it does not.
    below: AtomicUsize,
    sender: Weak<dyn Sender>,
}

impl SendMemory {
    pub fn new(sender: Weak<dyn Sender>) -> Arc<SendMemory> {
        Arc::new(SendMemory {
            taken: AtomicUsize::new(0),
            below: AtomicUsize::new(0),
            sender,
        })
    }

    /// The bytes that packets take.
    pub fn taken(&self) -> usize {
        self.taken.load(Ordering::Relaxed)
    }

    /// Takes `bytes` for a packet, whether or not there is room.
    pub fn charge(self: &Arc<SendMemory>, bytes: usize) -> Charge {
        self.taken.fetch_add(bytes, Ordering::Relaxed);
        Charge {
            memory: self.clone(),
            bytes,
        }
    }

    /// Whether less than `below` bytes are taken. If not, the sender is told
    /// once that is so.
    pub fn is_below(&self, below: usize) -> bool {
        if self.taken() < below {
            return true;
        }
        self.below.fetch_max(below, Ordering::SeqCst);
        // Either this sees what a charge gave back, or the charge, which looks
        // for who waits after that, sees this one.
        self.taken.load(Ordering::SeqCst) < below
    }

    fn give_back(&self, bytes: usize) {
        let left = self.taken.fetch_sub(bytes, Ordering::SeqCst) - bytes;
        if left < self.below.load(Ordering::SeqCst) && self.below.swap(0, Ordering::SeqCst) != 0 {
            if let Some(sender) = self.sender.upgrade() {
                sender.has_room();
            }
        }
    }
}

/// The memory of one packet, given back when this is dropped.
pub struct Charge {
    memory: Arc<SendMemory>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.memory.give_back(self.bytes);
    }
}

/// Linux's `struct skb_shared_info` and `struct sk_buff`.
const SHARED_INFO: usize = 320;
const SK_BUFF: usize = 256;

/// What Linux counts for a packet of `len` bytes from its network header on,
/// its `truesize`: the buffer, whose size is a power of two and which also has
/// room for a link header and the list of further pieces, and the `sk_buff`.
/// So as many datagrams fit in a send buffer as there.
pub fn size_of(len: usize) -> usize {
    const LINK: usize = 31;
    const LINE: usize = 64;
    let buffer = (len + LINK).next_multiple_of(LINE) + SHARED_INFO;
    buffer.next_power_of_two() + SK_BUFF
}

/// What Linux counts for `len` bytes of a stream that leave as one packet:
/// they stay in pages, and the headers have a buffer beside them.
pub fn size_of_stream(len: usize) -> usize {
    const HEADERS: usize = 384;
    len + HEADERS + SHARED_INFO + SK_BUFF
}

/// [`size_of`] the pieces that a packet of `len` bytes is cut into for a link
/// of `mtu`, which Linux makes at once.
pub fn size_of_pieces(len: usize, mtu: usize) -> usize {
    let mtu = mtu.max(1);
    match (len / mtu, len % mtu) {
        (0, len) => size_of(len),
        (whole, 0) => whole * size_of(mtu),
        (whole, rest) => whole * size_of(mtu) + size_of(rest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Bytes, Packet};
    use alloc::vec::Vec;

    /// Counts how often it is told.
    #[derive(Default)]
    struct Told(AtomicUsize);

    impl Sender for Told {
        fn has_room(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn sender() -> (Arc<Told>, Arc<SendMemory>) {
        let told = Arc::new(Told::default());
        let weak: Weak<Told> = Arc::downgrade(&told);
        (told, SendMemory::new(weak))
    }

    fn packet(memory: &Arc<SendMemory>, bytes: usize) -> Packet {
        let mut packet = Packet::from_wire(Bytes::copy_from(&[0; 40]));
        packet.charge = Some(memory.charge(bytes));
        packet
    }

    #[test]
    fn a_packet_gives_back_what_it_took() {
        let (_told, memory) = sender();
        let packets: Vec<Packet> = (1..=3).map(|n| packet(&memory, n * 100)).collect();
        assert_eq!(memory.taken(), 600);
        drop(packets);
        assert_eq!(memory.taken(), 0);
    }

    #[test]
    fn a_copy_takes_nothing() {
        let (_told, memory) = sender();
        let packet = packet(&memory, 100);
        let copy = packet.clone();
        assert_eq!(memory.taken(), 100);
        drop(packet);
        assert_eq!(memory.taken(), 0);
        drop(copy);
        assert_eq!(memory.taken(), 0);
    }

    #[test]
    fn the_last_piece_of_a_cut_packet_has_its_charge() {
        let (_told, memory) = sender();
        let mut whole = packet(&memory, 100);
        let mut pieces: Vec<Packet> = (0..3).map(|_| whole.clone()).collect();
        whole.leave_charge_to(&mut pieces);
        drop(whole);
        pieces.remove(0);
        pieces.remove(0);
        assert_eq!(memory.taken(), 100);
        drop(pieces);
        assert_eq!(memory.taken(), 0);
        // Nothing came of it.
        packet(&memory, 100).leave_charge_to(&mut []);
        assert_eq!(memory.taken(), 0);
    }

    #[test]
    fn many_packets_dropped_at_once_tell_once() {
        let (told, memory) = sender();
        let packets: Vec<Packet> = (0..10_000).map(|_| packet(&memory, 100)).collect();
        assert!(!memory.is_below(500_000));
        drop(packets);
        assert_eq!(told.0.load(Ordering::Relaxed), 1);
        // Nobody asked again.
        drop(packet(&memory, 100));
        assert_eq!(told.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn nobody_is_told_before_there_is_enough_room() {
        let (told, memory) = sender();
        let mut packets: Vec<Packet> = (0..4).map(|_| packet(&memory, 100)).collect();
        assert!(memory.is_below(401));
        assert!(!memory.is_below(200));
        packets.truncate(2);
        assert_eq!(told.0.load(Ordering::Relaxed), 0);
        packets.truncate(1);
        assert_eq!(told.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn it_outlives_the_sender_and_keeps_nothing_of_it() {
        let (told, memory) = sender();
        let packet = packet(&memory, 100);
        assert!(!memory.is_below(50));
        let gone = Arc::downgrade(&told);
        drop((told, memory));
        assert!(gone.upgrade().is_none());
        drop(packet);
    }

    /// Whoever asks while others drop packets on another CPU is told, or sees
    /// the room itself.
    #[test]
    fn no_wait_is_forgotten() {
        for _ in 0..2_000 {
            let (told, memory) = sender();
            let packet = packet(&memory, 100);
            let dropper = std::thread::spawn(move || drop(packet));
            let sees = memory.is_below(100);
            dropper.join().unwrap();
            assert!(sees || told.0.load(Ordering::Relaxed) == 1);
        }
    }

    #[test]
    fn datagrams_count_as_on_linux() {
        // An empty one, and one that fills an Ethernet frame.
        assert_eq!(size_of(28), 768);
        assert_eq!(size_of(1500), 2304);
        assert_eq!(size_of_pieces(1500, 1500), 2304);
        assert_eq!(size_of_pieces(3028, 1500), 2 * 2304 + 768);
    }
}
