//! LIST and SAVE use the same multipart reply. Only the first message of
//! each set carries its header. Lists come last so restore can resolve names.

use super::*;

struct Entry {
    named: Named,
    set: Arc<Set>,
    references: u32,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.named.slot.dumps.fetch_sub(1, Relaxed);
    }
}

pub struct Dump {
    pub header: Header,
    proto: u8,
    flags: u32,
    now: u64,
    entries: LinkedList<Entry>,
    cursor: Cursor,
}

#[derive(Clone, Copy, Default)]
struct Cursor {
    part: usize,
    position: u64,
    started: bool,
}

impl Dump {
    pub(super) fn new(
        h: Header,
        proto: u8,
        flags: u32,
        entries: LinkedList<Named>,
        host: &dyn Host,
    ) -> Self {
        let now = host.now().0;
        let entries = entries
            .into_iter()
            .map(|named| {
                let set = named.slot.get();
                if set.config.timeout.is_some() {
                    set.purge(now, false);
                }
                // A dump takes no more for that.
                let _ = host.breathe();
                // The directory and open dumps do not count as rule or list references.
                let dumps = named.slot.dumps.fetch_add(1, Relaxed) + 1;
                let references = Arc::strong_count(&named.slot).saturating_sub(dumps + 1) as u32;
                Entry {
                    named,
                    set,
                    references,
                }
            })
            .collect();
        Self {
            header: Header {
                kind: message_type(SUBSYSTEM, command::LIST),
                flags: flags::MULTI,
                ..h
            },
            proto,
            flags,
            now,
            entries,
            cursor: Cursor::default(),
        }
    }

    /// True when only NLMSG_DONE remains to be sent.
    pub fn fill(&mut self, writer: &mut Writer) -> bool {
        while let Some(entry) = self.entries.front() {
            let mut cursor = self.cursor;
            let mut done = true;
            let body = Generic {
                family: 2,
                ..Generic::default()
            };
            if !writer.message(self.header, &body, |o| {
                o.u8(VERSION, self.proto);
                o.string(SETNAME, &entry.named.name);
                if self.flags & flag::LIST_SETNAME != 0 {
                    return;
                }
                if !cursor.started {
                    entry.set.config.describe(o);
                    if self.proto >= 7 {
                        o.be16(INDEX | ORDER, entry.named.slot.index);
                    }
                    o.nested(DATA | NESTED, |d| entry.describe(d));
                    cursor.started = true;
                }
                if self.flags & flag::LIST_HEADER == 0 {
                    o.nested(ADT | NESTED, |list| {
                        done = entry.elements(list, &mut cursor, self.now)
                    });
                }
            }) {
                return false;
            }
            if done {
                self.entries.pop_front();
                self.cursor = Cursor::default();
            } else {
                self.cursor = cursor;
            }
        }
        true
    }
}

fn address(o: &mut AttributeWriter, k: u16, value: u128, width: u8) {
    o.nested(k | NESTED, |ip| {
        if width == 32 {
            ip.be32(1 | ORDER, value as u32)
        } else {
            ip.bytes(2 | ORDER, &value.to_be_bytes())
        }
    });
}

impl Entry {
    fn describe(&self, o: &mut AttributeWriter) {
        let c = &self.set.config;
        if let Some((first, last)) = c.range {
            if c.fields() == [Port] {
                o.be16(PORT | ORDER, first as u16);
                o.be16(PORT_TO | ORDER, last as u16);
            } else {
                address(o, IP, first.into(), 32);
                address(o, IP_TO, last.into(), 32);
            }
        } else if c.list() {
            o.be32(SIZE | ORDER, c.max);
        } else {
            o.be32(HASHSIZE | ORDER, c.hashsize);
            o.be32(MAXELEM | ORDER, c.max);
            let bitmask = matches!(c.kind.name, b"hash:ip" | b"hash:ip,port" | b"hash:net,net");
            if c.revision >= c.kind.revision - u8::from(bitmask) {
                o.u8(BUCKETSIZE, c.bucketsize);
                o.be32(INITVAL | ORDER, c.initval);
            }
            if c.fields().contains(&Mark) {
                o.be32(MARKMASK | ORDER, c.markmask);
            }
        }
        if c.netmask != c.width() {
            o.u8(NETMASK, c.netmask);
        } else if c.mask != u128::MAX {
            address(o, BITMASK, c.mask, c.width());
        }
        if let Some(timeout) = c.timeout {
            o.be32(TIMEOUT | ORDER, timeout);
        }
        if c.flags != 0 {
            o.be32(FLAGS | ORDER, c.flags);
        }
        let state = self.set.state.lock();
        o.be32(24 | ORDER, state.count);
        o.be32(25 | ORDER, self.references);
        o.be32(26 | ORDER, state.cost as u32);
    }

    fn elements(&self, o: &mut AttributeWriter, cursor: &mut Cursor, now: u64) -> bool {
        let c = &self.set.config;
        // Even with maximum-length comments the nested length fits in u16.
        let mut left = if c.flags & COMMENT != 0 { 8 } else { 20 };
        if c.list() {
            let state = self.set.state.lock();
            for member in state.members.from(cursor.position as usize) {
                let (member, e) = &**member;
                if left == 0 {
                    return false;
                }
                o.nested(DATA | NESTED, |d| {
                    d.string(NAME, &member.name);
                    e.extensions(d, c, now);
                });
                cursor.position += 1;
                left -= 1;
            }
            return true;
        }
        while let Some(part) = self.set.parts.get(cursor.part) {
            if !part.lock().page(&mut cursor.position, &mut left, |_, e| {
                o.nested(DATA | NESTED, |d| {
                    e.describe(d, c);
                    e.extensions(d, c, now);
                })
            }) {
                return false;
            }
            cursor.part += 1;
            cursor.position = 0;
        }
        true
    }
}

impl Element {
    fn describe(&self, o: &mut AttributeWriter, c: &Config) {
        for (i, field) in c.fields().iter().enumerate() {
            match field {
                Ip | Net => {
                    let n = usize::from(i != 0);
                    address(o, [IP, IP2][n], self.key.ip[n], c.width());
                    if *field == Net {
                        o.u8([CIDR, CIDR2][n], self.key.prefix.0[n].saturating_sub(1));
                    }
                }
                Port => {
                    o.be16(PORT | ORDER, self.key.port);
                    if !c.bitmap() {
                        o.u8(PROTO, self.key.proto);
                    }
                }
                Mac => {
                    let mac = if i == 0 {
                        self.key.ip[0] as u64
                    } else {
                        self.mac.load(Relaxed)
                    };
                    if mac != 0 {
                        o.bytes(ETHER, &mac.to_be_bytes()[2..]);
                    }
                }
                Iface => {
                    let raw = self.key.ip[1].to_be_bytes();
                    o.string(IFACE, raw.split(|&b| b == 0).next().unwrap_or_default());
                }
                Mark => o.be32(MARK | ORDER, self.key.mark),
                Name => {}
            }
        }
        if self.flags != 0 {
            o.be32(FLAGS | ORDER, self.flags);
        }
    }

    fn extensions(&self, o: &mut AttributeWriter, c: &Config, now: u64) {
        if c.timeout.is_some() {
            let left = self.expires.saturating_sub(now).div_ceil(1_000_000_000);
            o.be32(TIMEOUT | ORDER, left as u32);
        }
        let Some(e) = &self.extra else { return };
        if c.flags & COUNTERS != 0 {
            o.be64(BYTES | ORDER, e.bytes.load(Relaxed));
            o.be64(PACKETS | ORDER, e.packets.load(Relaxed));
        }
        if !e.comment.is_empty() {
            o.string(TEXT, &e.comment);
        }
        if e.skb.mark != 0 {
            o.be64(SKBMARK | ORDER, e.skb.mark);
        }
        if e.skb.priority != 0 {
            o.be32(PRIORITY | ORDER, e.skb.priority);
        }
        if e.skb.queue != 0 {
            o.be16(QUEUE | ORDER, e.skb.queue);
        }
    }
}
