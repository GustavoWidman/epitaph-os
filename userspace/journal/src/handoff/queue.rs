//! Charge whole records from admission until acknowledgement. A stalled
//! child can fill the queue but cannot grow it or hold up the manager.
use super::*;
use std::collections::VecDeque;
use unit::journal::{Fields, Identity, Record, Transport};

pub(super) const BYTES: usize = 2 << 20;
const RESERVE: usize = 128 << 10;
const RECORDS: usize = 4096;
const URGENT_SLOTS: usize = 64;
const PAYLOAD: usize = FRAME - HEADER - PART;

#[derive(Default, Debug, Clone, Copy)]
pub struct Loss {
    pub records: u64,
    pub bytes: u64,
    pub urgent: u64,
    pub uncertain: u64,
    pub first: u64,
    pub last: u64,
}

impl Loss {
    fn add(&mut self, seq: u64, size: usize, urgent: bool, uncertain: bool) {
        if self.records == 0 || seq < self.first {
            self.first = seq
        }
        self.last = self.last.max(seq);
        self.bytes = self.bytes.saturating_add(size as u64);
        self.records += 1;
        self.urgent += u64::from(urgent);
        self.uncertain += u64::from(uncertain);
    }
}

struct Pending {
    sequence: u64,
    urgent: bool,
    external: bool,
    kernel: bool,
    priority: u8,
    bytes: Box<[u8]>,
    charge: usize,
}

#[derive(Default)]
pub struct Queue {
    items: VecDeque<Pending>,
    frame: Vec<u8>,
    reserved: usize,
    sent: usize,
    offset: usize,
    charged: usize,
    pub through: Option<u64>,
    pub loss: Loss,
    /// How many records the writer has dealt with.
    pub acknowledged: u64,
    pub published: u64,
    pub synced: u64,
    pub last_errno: i32,
}

impl Queue {
    pub fn charged(&self) -> usize {
        self.charged
    }
    pub fn count(&self) -> usize {
        self.items.len() + self.reserved
    }
    pub fn pending(&self) -> bool {
        self.items
            .get(self.sent)
            .is_some_and(|p| self.through.is_none_or(|last| p.sequence <= last))
    }
    pub fn in_flight(&self) -> usize {
        self.sent + usize::from(self.offset != 0)
    }

    fn available(&self, urgent: bool) -> Option<usize> {
        let (budget, slots) = if urgent {
            (BYTES, RECORDS)
        } else {
            (BYTES - RESERVE, RECORDS - URGENT_SLOTS)
        };
        (self.count() < slots).then(|| budget.saturating_sub(self.charged))
    }

    pub fn push(&mut self, sequence: u64, record: &Record<'_>, identity: &Identity) {
        let entry = &record.entry;
        let urgent = entry.priority <= 2;
        // Emit fields once, including PID and clock formatting. When a
        // record cannot fit, keep counting for the loss report without
        // copying its remaining payload.
        let available = self.available(urgent).unwrap_or(0);
        // Leave room for the optional SYSLOG_FACILITY and SYSLOG_PID
        // fields without enlarging every native or stdout allocation.
        let overhead = if entry.facility.is_some() || entry.syslog_pid.is_some() {
            256
        } else {
            192
        };
        let shared = record.shared_fields(identity).map(Fields::bytes);
        let shared_len: usize = shared.clone().map(<[u8]>::len).sum();
        let expected = entry.message.len() + shared_len + overhead;
        let mut bytes = Vec::with_capacity(expected.min(available).max(MESSAGE));
        bytes.extend(entry.clock.realtime.to_le_bytes());
        bytes.extend(entry.clock.monotonic.to_le_bytes());
        bytes.push(entry.priority);
        match entry.origin {
            Origin::Process(sender) => {
                bytes.push(2);
                bytes.extend(sender.pid.to_le_bytes());
                bytes.extend(sender.uid.to_le_bytes());
                bytes.extend(sender.gid.to_le_bytes());
            }
            origin => {
                bytes.push(u8::from(origin == Origin::Manager));
                bytes.extend([0; 12]);
            }
        }
        let mut len = MESSAGE;
        record.own_fields(|key, value| {
            len = len.saturating_add(5 + key.len() + value.len());
            if len <= available {
                Fields::write(&mut bytes, key, value);
            }
        });
        len = len.saturating_add(shared_len);
        if len <= available {
            shared.for_each(|fields| bytes.extend(fields));
        }
        let charge = len
            .saturating_add(len.div_ceil(PAYLOAD) * (HEADER + PART))
            .saturating_add(size_of::<Pending>());
        if charge > available {
            self.loss.add(sequence, charge, urgent, false);
            return;
        }
        self.charged += charge;
        self.items.push_back(Pending {
            sequence,
            urgent,
            external: false,
            kernel: entry.transport == Transport::Kernel,
            priority: entry.priority,
            charge,
            bytes: bytes.into_boxed_slice(),
        });
    }

    /// Keep room for the descriptor, its attribution and a rejection.
    pub fn reserve(&mut self, charge: usize) -> bool {
        if self.available(false).is_none_or(|n| charge > n) {
            return false;
        }
        self.reserved += 1;
        self.charged += charge;
        true
    }
    pub fn release(&mut self, charge: usize) {
        self.reserved -= 1;
        self.charged -= charge;
    }
    pub fn boundary(&self) -> bool {
        self.offset == 0
    }

    pub fn accept(&mut self, token: u64, sequence: u64, entry: &unit::journal::Entry) -> bool {
        let bytes = Passed::Decide {
            token,
            sequence,
            clock: entry.clock,
        }
        .encode()
        .into_boxed_slice();
        let charge = bytes.len() + size_of::<Pending>();
        let urgent = entry.priority <= 2;
        if self.available(urgent).is_none_or(|n| charge > n) {
            self.loss.add(sequence, charge, urgent, false);
            return false;
        }
        self.charged += charge;
        self.items.push_back(Pending {
            sequence,
            urgent,
            priority: entry.priority,
            kernel: false,
            external: true,
            bytes,
            charge,
        });
        true
    }

    /// Commit offsets only after a complete atomic packet send. Never
    /// interleave fragments, and end the batch at an urgent record.
    pub fn transmit(&mut self, send: impl FnOnce(&[u8]) -> io::Result<()>) -> io::Result<()> {
        if !self.pending() {
            return Ok(());
        }
        // The link copies each complete packet on send. A retry rebuilds
        // it from the uncommitted offsets in the same bounded buffer.
        let frame = &mut self.frame;
        if frame.is_empty() {
            *frame = start(DATA);
            frame.reserve_exact(FRAME - HEADER);
        } else {
            frame.truncate(HEADER);
        }
        let mut offset = self.offset;
        let mut sent = self.sent;
        for item in self.items.iter().skip(self.sent).take(BATCH) {
            if self.through.is_some_and(|last| item.sequence > last) {
                break;
            }
            if item.external {
                if sent != self.sent {
                    break;
                }
                send(&item.bytes)?;
                self.sent += 1;
                return Ok(());
            }
            let size = item.bytes.len();
            if sent != self.sent && frame.len() + PART + size > FRAME {
                break;
            }
            let n = (size - offset).min(PAYLOAD);
            frame.extend(item.sequence.to_le_bytes());
            for value in [size, offset, n] {
                frame.extend((value as u32).to_le_bytes());
            }
            frame.extend(&item.bytes[offset..offset + n]);
            offset += n;
            if offset < size {
                break;
            }
            offset = 0;
            sent += 1;
            if size > PAYLOAD || item.urgent {
                break;
            }
        }
        set_length(frame);
        send(frame)?;
        self.sent = sent;
        self.offset = offset;
        Ok(())
    }

    fn pop(&mut self) -> Pending {
        let item = self.items.pop_front().unwrap();
        self.charged -= item.charge;
        item
    }

    pub fn acknowledge(&mut self, ack: Ack) -> io::Result<()> {
        if self.sent == 0 || self.items[0].sequence != ack.sequence {
            return Err(invalid());
        }
        let item = self.pop();
        self.sent -= 1;
        self.acknowledged += 1;
        if ack.published {
            self.published = ack.sequence
        } else {
            self.loss
                .add(item.sequence, item.charge, item.urgent, false)
        }
        if ack.synced {
            self.synced = ack.sequence
        }
        if ack.errno != 0 {
            self.last_errno = ack.errno
        }
        Ok(())
    }

    /// The writer ends and stored none of what it has not acknowledged, so
    /// the next one gets those records again.
    pub fn rewind(&mut self) {
        self.sent = 0;
        self.disconnect();
    }

    pub fn disconnect(&mut self) {
        // Only complete records could have been published. The next
        // decoder needs the entire partial record, starting at offset zero.
        for _ in 0..self.sent {
            let item = self.pop();
            self.loss.add(item.sequence, item.charge, item.urgent, true);
        }
        // An unsent acceptance refers to data owned by the dead child.
        self.items.retain(|item| {
            if item.external {
                self.loss
                    .add(item.sequence, item.charge, item.urgent, false);
                self.charged -= item.charge;
            }
            !item.external
        });
        self.sent = 0;
        self.offset = 0;
    }

    /// Apply the first admission policy before sending any buffered data.
    pub fn configure(&mut self, policy: Admission) {
        debug_assert_eq!(self.in_flight(), 0);
        self.items.retain(|item| {
            if policy.keeps(item.priority, item.kernel) {
                return true;
            }
            self.charged -= item.charge;
            false
        });
    }
}
