//! Build the same keys from packets as from the attributes of an element.

use super::*;
use crate::{conntrack::tuple, context::Context};

#[derive(Clone, Copy, Default)]
pub(crate) struct Options {
    pub flags: u32,
    pub packets: (u8, u64),
    pub bytes: (u8, u64),
}

pub(crate) struct Selector {
    pub slot: Arc<Slot>,
    pub dim: u8,
    pub flags: u8,
}

impl Selector {
    pub fn test(&self, ctx: &Context, options: Options) -> Option<Skb> {
        let result = self.slot.packet(ctx, self, options, None);
        if self.flags & 1 != 0 {
            result.is_none().then(Skb::default)
        } else {
            result
        }
    }
    pub fn change(&self, ctx: &Context, add: bool, flags: u32, timeout: u32) {
        self.slot.packet(
            ctx,
            self,
            Options {
                flags,
                ..Options::default()
            },
            Some((add, timeout)),
        );
    }
}

impl Slot {
    fn packet(
        &self,
        ctx: &Context,
        select: &Selector,
        options: Options,
        change: Option<(bool, u32)>,
    ) -> Option<Skb> {
        let mut local = self.local.own().lock();
        let Local { set, last } = &mut *local;
        let set = set.as_ref()?;
        let c = &set.config;
        if c.fields().len() > usize::from(select.dim) || (c.family != 0 && c.family != ctx.family())
        {
            return None;
        }
        let now = if c.timeout.is_some() {
            ctx.host.now().0
        } else {
            0
        };
        let size = ctx.datagram.packet.len() as u64;
        if c.list() {
            let state = set.state.lock();
            let mut sub = Options {
                flags: options.flags,
                ..Options::default()
            };
            if options.flags & 16 != 0 {
                sub.flags |= 8;
            }
            for (member, e) in &state.members {
                if e.expired(now) {
                    continue;
                }
                if let Some(skb) = member.slot.packet(ctx, select, sub, change) {
                    if change.is_some() || e.account(c, options, size) {
                        return Some(e.extra.as_ref().map_or(skb, |ext| ext.skb));
                    }
                }
            }
            return None;
        }
        let mut key = Key::default();
        let mut mac = 0;
        for (i, field) in c.fields().iter().enumerate() {
            let source = select.flags & (2 << i) != 0;
            match field {
                Ip | Net => {
                    let n = usize::from(i != 0);
                    key.ip[n] = tuple::address(if source {
                        ctx.datagram.src
                    } else {
                        ctx.datagram.dst
                    });
                    if *field == Net {
                        key.prefix.0[n] = c.width() + 1;
                    }
                }
                Port => {
                    let (proto, upper) = ctx.upper()?;
                    let tuple =
                        tuple::Tuple::read(ctx.datagram.src, ctx.datagram.dst, proto, upper)?;
                    if c.bitmap() && !matches!(proto, 6 | 17 | 33 | 132 | 136) {
                        return None;
                    }
                    if !c.bitmap() {
                        key.proto = proto;
                    }
                    key.port = if source && !matches!(proto, 1 | 58) {
                        tuple.sport
                    } else {
                        tuple.dport
                    };
                }
                Mark => key.mark = ctx.meta.mark,
                Mac => {
                    let at = if source { 6 } else { 0 };
                    let mut raw = [0; 8];
                    raw[2..].copy_from_slice(ctx.ethernet?.get(at..at + 6)?);
                    let address = u64::from_be_bytes(raw);
                    if i == 0 {
                        key.ip[0] = address.into()
                    } else {
                        mac = address;
                    }
                }
                Iface => {
                    let device = if source { ctx.iif } else { ctx.oif }?;
                    key.ip[1] = u128::from_be_bytes(device.name());
                    key.prefix.1 = 128;
                }
                Name => return None,
            }
        }
        c.normalize(&mut key).ok()?;
        if let Some((add, timeout)) = change {
            if c.fields().contains(&Net) {
                if let Some((&prefix, _)) = set.state.lock().prefixes.last_key_value() {
                    key.prefix.0 = prefix.0;
                    key = key.masked(key.prefix, c.width());
                }
            }
            let seconds = c.timeout.map_or(0, |default| {
                if timeout == u32::MAX {
                    default
                } else {
                    timeout
                }
            });
            let extra = (c.flags & (COUNTERS | SKBINFO) != 0).then(|| {
                Box::new(Extension {
                    packets: 1.into(),
                    bytes: size.into(),
                    ..Extension::default()
                })
            });
            let element = Element {
                key,
                expires: expires(now, seconds),
                extra,
                mac: mac.into(),
                flags: 0,
            };
            set.change(element, add, options.flags & 1 != 0, now).ok()?;
            return Some(Skb::default());
        }
        let cache = c.timeout.is_none()
            && c.flags & (COUNTERS | SKBINFO) == 0
            && mac == 0
            && options.flags & 128 == 0;
        let generation = set.generation.load(Acquire);
        if cache {
            if let Some((stamp, previous, answer)) = last {
                if *stamp == generation && *previous == key {
                    return answer.then(Skb::default);
                }
            }
        }
        let answer = set.lookup(key, mac, now, options, size);
        if cache {
            *last = Some((generation, key, answer.is_some()));
        }
        answer
    }
}

impl Element {
    fn account(&self, c: &Config, options: Options, size: u64) -> bool {
        let Some(ext) = &self.extra else { return true };
        if c.flags & COUNTERS == 0 || size == 0 {
            return true;
        }
        let holds = |count: &AtomicU64, inc, (op, value)| {
            let n = if options.flags & 8 != 0 {
                count.load(Relaxed)
            } else {
                count.fetch_add(inc, Relaxed).wrapping_add(inc)
            };
            match op {
                0 => true,
                1 => n == value,
                2 => n != value,
                3 => n < value,
                4 => n > value,
                _ => false,
            }
        };
        holds(&ext.packets, 1, options.packets) & holds(&ext.bytes, size, options.bytes)
    }
}

impl Set {
    pub(super) fn lookup(
        &self,
        key: Key,
        mac: u64,
        now: u64,
        options: Options,
        size: u64,
    ) -> Option<Skb> {
        let find = |key: Key| {
            let h = key.hash(self.secret);
            let map = self.part(h).lock();
            let e = map.get(h, |e| e.key == key)?;
            if e.expired(now) {
                return None;
            }
            if mac != 0 {
                let mut stored = e.mac.load(Relaxed);
                if stored == 0 && size != 0 {
                    stored = e
                        .mac
                        .compare_exchange(0, mac, Relaxed, Relaxed)
                        .err()
                        .unwrap_or(mac);
                }
                if stored != 0 && stored != mac {
                    return None;
                }
            }
            let negative = options.flags & 128 != 0 && self.config.fields().contains(&Net);
            let accept =
                e.account(&self.config, options, size) && (e.flags & NOMATCH != 0) == negative;
            Some(accept.then(|| e.extra.as_ref().map_or_else(Skb::default, |ext| ext.skb)))
        };
        if key.prefix == Prefix::default() {
            return find(key)?;
        }
        // TEST of a network asks about that exact network. A host (and
        // every packet) tries just the prefix pairs which have elements.
        let exact = key
            .prefix
            .0
            .iter()
            .any(|&bits| bits != 0 && bits != self.config.width() + 1);
        for (&prefix, _) in self.state.lock().prefixes.iter().rev() {
            if exact && prefix.0 != key.prefix.0 {
                continue;
            }
            if let Some(answer) = find(key.masked(prefix, self.config.width())) {
                return answer;
            }
        }
        None
    }
}
