//! IPv4 fragment reassembly, bounded so that a hostile sender cannot grow
//! it without limit: a cap on datagrams in progress and on the bytes they
//! hold, a timeout, and overlapping fragments dropping their datagram, as
//! Linux does.

use alloc::vec::Vec;
use core::{net::Ipv4Addr, time::Duration};

use crate::{
    bytes::{Bytes, Packet},
    time::Instant,
    wire::{ipv4, Malformed},
};

/// How long a datagram may wait for its missing fragments, Linux's
/// `ipfrag_time`.
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// The most datagrams in progress at once.
pub const MAX_DATAGRAMS: usize = 64;
/// The most fragment bytes held at once, Linux's `ipfrag_high_thresh`.
pub const MAX_BYTES: usize = 4 << 20;
/// The most fragments one datagram may arrive in.
const MAX_FRAGMENTS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    id: u16,
}

struct Datagram {
    key: Key,
    /// The first fragment's header, once it has arrived.
    first: Option<ipv4::Header>,
    /// The fragments' data by offset, without overlaps.
    pieces: Vec<(usize, Bytes)>,
    /// The data's whole length, once the last fragment has arrived.
    total: Option<usize>,
    held: usize,
    expires: Instant,
}

/// Datagrams being put back together.
#[derive(Default)]
pub struct Reassembler {
    datagrams: Vec<Datagram>,
    held: usize,
}

impl Reassembler {
    pub const fn new() -> Reassembler {
        Reassembler {
            datagrams: Vec::new(),
            held: 0,
        }
    }

    /// Bytes of fragment data held.
    pub fn held(&self) -> usize {
        self.held
    }

    pub fn in_progress(&self) -> usize {
        self.datagrams.len()
    }

    /// Takes one fragment; returns the whole datagram as a packet once its
    /// last missing piece arrives.
    pub fn insert(
        &mut self,
        now: Instant,
        header: ipv4::Header,
        packet: &Packet,
    ) -> Result<Option<Packet>, Malformed> {
        self.expire(now);
        let mut data = packet.tail(header.header_len).ok_or(Malformed::BadField)?;
        let length = header.total_len - header.header_len;
        data.truncate(length);
        let data = data.contiguous();
        let offset = header.fragment_offset;
        let end = offset + length;
        // Every fragment but the last carries a multiple of eight bytes,
        // and none reaches past the largest datagram.
        if (header.more_fragments && !length.is_multiple_of(8))
            || end + ipv4::HEADER > ipv4::MAX_DATAGRAM
        {
            return Err(Malformed::BadField);
        }
        if length == 0 {
            return Err(Malformed::BadField);
        }
        let key = Key {
            src: header.src,
            dst: header.dst,
            protocol: header.protocol,
            id: header.id,
        };
        let index = match self.datagrams.iter().position(|d| d.key == key) {
            Some(index) => index,
            None => {
                if self.datagrams.len() == MAX_DATAGRAMS {
                    self.evict_oldest();
                }
                self.datagrams.push(Datagram {
                    key,
                    first: None,
                    pieces: Vec::new(),
                    total: None,
                    held: 0,
                    expires: now + TIMEOUT,
                });
                self.datagrams.len() - 1
            }
        };
        while self.held + data.len() > MAX_BYTES && self.datagrams.len() > 1 {
            let oldest = self.oldest_other_than(index);
            self.remove(oldest);
        }
        let index = self
            .datagrams
            .iter()
            .position(|d| d.key == key)
            .expect("the datagram stays");
        if self.held + data.len() > MAX_BYTES {
            self.remove(index);
            return Err(Malformed::BadField);
        }
        let datagram = &mut self.datagrams[index];
        let conflict = datagram.pieces.len() == MAX_FRAGMENTS
            || datagram
                .pieces
                .iter()
                .any(|(start, piece)| offset < start + piece.len() && *start < end)
            || match (header.more_fragments, datagram.total) {
                (false, Some(total)) => total != end,
                (false, None) => datagram.pieces.iter().any(|(s, p)| s + p.len() > end),
                (true, Some(total)) => end > total,
                (true, None) => false,
            };
        if conflict {
            self.remove(index);
            return Err(Malformed::BadField);
        }
        if !header.more_fragments {
            datagram.total = Some(end);
        }
        if offset == 0 {
            datagram.first = Some(header);
        }
        let at = datagram
            .pieces
            .partition_point(|(start, _)| *start < offset);
        datagram.held += data.len();
        self.held += data.len();
        datagram.pieces.insert(at, (offset, data));
        let complete = match (datagram.first, datagram.total) {
            (Some(_), Some(total)) => {
                datagram.pieces.iter().map(|(_, p)| p.len()).sum::<usize>() == total
            }
            _ => false,
        };
        if !complete {
            return Ok(None);
        }
        let datagram = self.remove(index);
        let first = datagram.first.expect("complete");
        let total = datagram.total.expect("complete");
        let mut bytes = alloc::vec![0u8; ipv4::HEADER + total];
        ipv4::Header {
            header_len: ipv4::HEADER,
            total_len: ipv4::HEADER + total,
            more_fragments: false,
            fragment_offset: 0,
            ..first
        }
        .emit(&mut bytes, false);
        for (offset, piece) in &datagram.pieces {
            let at = ipv4::HEADER + offset;
            bytes[at..at + piece.len()].copy_from_slice(piece.as_slice());
        }
        Ok(Some(Packet::from_wire(Bytes::from_vec(bytes))))
    }

    /// Drops datagrams whose time is up.
    pub fn expire(&mut self, now: Instant) {
        while let Some(index) = self.datagrams.iter().position(|d| d.expires <= now) {
            self.remove(index);
        }
    }

    fn oldest_other_than(&self, keep: usize) -> usize {
        (0..self.datagrams.len())
            .filter(|&index| index != keep)
            .min_by_key(|&index| self.datagrams[index].expires)
            .expect("another datagram")
    }

    fn evict_oldest(&mut self) {
        if let Some(index) = (0..self.datagrams.len()).min_by_key(|&i| self.datagrams[i].expires) {
            self.remove(index);
        }
    }

    fn remove(&mut self, index: usize) -> Datagram {
        let datagram = self.datagrams.swap_remove(index);
        self.held -= datagram.held;
        datagram
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bytes::Payload,
        ip::{self, Parsed},
    };

    fn fragment(id: u16, offset: usize, data: &[u8], more: bool) -> (ipv4::Header, Packet) {
        let header = ipv4::Header {
            tos: 0,
            header_len: ipv4::HEADER,
            total_len: ipv4::HEADER + data.len(),
            id,
            more_fragments: more,
            fragment_offset: offset,
            ttl: 64,
            protocol: 17,
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
        };
        let mut head = [0u8; ipv4::HEADER];
        header.emit(&mut head, false);
        let packet = Packet::new(&head, Payload::from_bytes(Bytes::copy_from(data)), false);
        let wire = Packet::from_wire(Bytes::from_vec(packet.to_wire()));
        match ip::parse(wire).unwrap() {
            Parsed::Fragment(header, packet) => (header, packet),
            Parsed::Datagram(_) => panic!("not a fragment"),
        }
    }

    fn data(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i * 7 + i / 256) as u8).collect()
    }

    #[test]
    fn reassembles_in_any_order() {
        let whole = data(3000);
        let pieces = [(0, 1200, true), (1200, 1200, true), (2400, 600, false)];
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let mut reassembler = Reassembler::new();
            let mut result = None;
            for (step, &index) in order.iter().enumerate() {
                let (offset, length, more) = pieces[index];
                let (header, packet) = fragment(9, offset, &whole[offset..offset + length], more);
                let out = reassembler.insert(Instant(0), header, &packet).unwrap();
                assert_eq!(out.is_some(), step == 2);
                result = out;
            }
            let Parsed::Datagram(datagram) = ip::parse(result.unwrap()).unwrap() else {
                panic!("a fragment");
            };
            assert_eq!(datagram.end, ipv4::HEADER + 3000);
            assert_eq!(datagram.upper_payload().to_vec(), whole);
            assert_eq!(reassembler.held(), 0);
            assert_eq!(reassembler.in_progress(), 0);
        }
    }

    #[test]
    fn overlaps_drop_the_datagram() {
        let whole = data(2000);
        let mut reassembler = Reassembler::new();
        let (header, packet) = fragment(1, 0, &whole[..1000], true);
        assert!(reassembler
            .insert(Instant(0), header, &packet)
            .unwrap()
            .is_none());
        let (header, packet) = fragment(1, 992, &whole[992..2000], false);
        assert!(reassembler.insert(Instant(0), header, &packet).is_err());
        assert_eq!(reassembler.in_progress(), 0);
        assert_eq!(reassembler.held(), 0);
    }

    #[test]
    fn bad_lengths_are_refused() {
        let mut reassembler = Reassembler::new();
        // Not a multiple of eight before the last fragment.
        let (header, packet) = fragment(2, 0, &data(100), true);
        assert!(reassembler.insert(Instant(0), header, &packet).is_err());
        // Past the largest datagram.
        let (header, packet) = fragment(2, 65528, &data(16), false);
        assert!(reassembler.insert(Instant(0), header, &packet).is_err());
        // Two different ends.
        let (header, packet) = fragment(3, 800, &data(200), false);
        assert!(reassembler
            .insert(Instant(0), header, &packet)
            .unwrap()
            .is_none());
        let (header, packet) = fragment(3, 1600, &data(200), false);
        assert!(reassembler.insert(Instant(0), header, &packet).is_err());
        assert_eq!(reassembler.in_progress(), 0);
    }

    #[test]
    fn bounded_by_count_bytes_and_time() {
        let mut reassembler = Reassembler::new();
        let piece = data(1480);
        for id in 0..1000u16 {
            let (header, packet) = fragment(id, 0, &piece, true);
            reassembler.insert(Instant(0), header, &packet).unwrap();
            assert!(reassembler.in_progress() <= MAX_DATAGRAMS);
        }
        // Many fragments of one datagram stop at the byte and count caps.
        let mut reassembler = Reassembler::new();
        let mut refused = false;
        for index in 0..4000usize {
            let (header, packet) = fragment(77, index * 1480, &piece, true);
            match reassembler.insert(Instant(0), header, &packet) {
                Ok(_) => assert!(reassembler.held() <= MAX_BYTES),
                Err(_) => refused = true,
            }
            if index * 1480 + 1480 + 20 > 65535 {
                break;
            }
        }
        assert!(refused);
        let (header, packet) = fragment(5, 0, &piece, true);
        reassembler.insert(Instant(0), header, &packet).unwrap();
        reassembler.expire(Instant(0) + TIMEOUT);
        assert_eq!(reassembler.in_progress(), 0);
        assert_eq!(reassembler.held(), 0);
    }
}
