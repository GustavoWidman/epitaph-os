//! A range of hosts is stepped by the set's netmask. A range of networks
//! is split into the largest aligned blocks it contains.

use super::*;

/// The most elements that one request may name by its ranges.
const MOST: usize = 1 << 20;

#[derive(Clone, Copy, Default)]
struct Range {
    first: u128,
    last: u128,
    prefix: u8,
    step: u128,
}

impl Range {
    fn parse(d: &Attrs, c: &Config, n: usize, network: bool, test: bool) -> Result<Self> {
        let (ip, to, cidr) = if n == 0 {
            (IP, IP_TO, CIDR)
        } else {
            (IP2, IP2_TO, CIDR2)
        };
        let width = c.width();
        let mut first = d.address(ip, width)?;
        let bits = if d.has(cidr) { d.byte(cidr)? } else { width };
        if bits > width || (bits == 0 && !c.fields().contains(&Iface)) {
            return Err(error::INVALID_CIDR);
        }
        let mut last = first;
        let mut prefix = 0;
        let mut step = 1;
        if d.has(to) && !test {
            if width != 32 {
                return Err(error::HASH_RANGE_UNSUPPORTED);
            }
            last = d.address(to, width)?;
            if first > last {
                core::mem::swap(&mut first, &mut last);
            }
            if network {
                if first == 0 && last == u32::MAX as u128 {
                    return Err(error::HASH_RANGE);
                }
                step = 0;
                prefix = 33;
            }
        } else if network {
            prefix = bits + 1;
            first &= mask(bits, width);
            last = first;
        } else if !test && bits < width {
            if width == 128 {
                return Err(error::HASH_RANGE_UNSUPPORTED);
            }
            first &= mask(bits, width);
            last = first | !mask(bits, width) & u128::from(u32::MAX);
        }
        if !network && n == 0 && c.netmask < width {
            first &= c.mask;
            last &= c.mask;
            step = 1 << (width - c.netmask);
        }
        Ok(Self {
            first,
            last,
            prefix,
            step,
        })
    }
    fn values(self) -> impl Iterator<Item = (u128, u8)> {
        let mut next = Some(self.first);
        core::iter::from_fn(move || {
            let ip = next.filter(|&i| i <= self.last)?;
            let (step, prefix) = if self.step == 0 && self.last > ip {
                let n = ip.trailing_zeros().min((self.last - ip + 1).ilog2());
                (1u128 << n, 33 - n as u8)
            } else {
                (self.step.max(1), self.prefix)
            };
            next = if ip == self.last {
                None
            } else {
                ip.checked_add(step)
            };
            Some((ip, prefix))
        })
    }
}

impl Element {
    fn parse(c: &Config, d: &Attrs, now: u64) -> Result<Self> {
        for (flag, kinds, refused) in [
            (COUNTERS, &[BYTES, PACKETS][..], error::COUNTER),
            (COMMENT, &[TEXT][..], error::COMMENT),
            (SKBINFO, &[SKBMARK, PRIORITY, QUEUE][..], error::SKBINFO),
        ] {
            if c.flags & flag == 0 && kinds.iter().any(|&k| d.has(k)) {
                return Err(refused);
            }
        }
        if c.timeout.is_none() && d.has(TIMEOUT) {
            return Err(error::TIMEOUT);
        }
        let timeout = d.number(TIMEOUT, c.timeout.unwrap_or(0))?;
        let extra = if c.flags & (COUNTERS | SKBINFO) != 0 || d.has(TEXT) {
            Some(Box::new(Extension {
                packets: d.large(PACKETS, u64::MAX)?.into(),
                bytes: d.large(BYTES, u64::MAX)?.into(),
                comment: if d.has(TEXT) {
                    d.string(TEXT, 255)?.into()
                } else {
                    Box::default()
                },
                skb: Skb {
                    mark: d.large(SKBMARK, 0)?,
                    priority: d.number(PRIORITY, 0)?,
                    queue: if d.has(QUEUE) { d.small(QUEUE)? } else { 0 },
                },
            }))
        } else {
            None
        };
        Ok(Element {
            flags: d.number(FLAGS, 0)?,
            expires: expires(now, timeout),
            extra,
            ..Element::default()
        })
    }
}

impl Set {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply(
        &self,
        sets: &Sets,
        d: &Attrs,
        cmd: u8,
        exist: bool,
        now: u64,
        host: &dyn Host,
        work: &mut usize,
    ) -> Result<()> {
        let c = &self.config;
        let test = cmd == command::TEST;
        if c.list() {
            return self.member(sets, d, cmd, exist, now);
        }
        let mut ranges = [Range::default(); 2];
        let mut key = Key::default();
        let mut mac = 0;
        let mut ports = 0..=0;
        let flags = d.number(FLAGS, 0)?;
        if flags & NOMATCH != 0 && !c.fields().contains(&Net) {
            return Err(PROTOCOL);
        }
        for (i, field) in c.fields().iter().enumerate() {
            match field {
                Ip | Net => {
                    let n = usize::from(i != 0);
                    ranges[n] = Range::parse(d, c, n, *field == Net, test)?;
                }
                Mark => {
                    if !d.has(MARK) {
                        return Err(PROTOCOL);
                    }
                    key.mark = d.number(MARK, 0)?;
                }
                Mac => {
                    if i != 0 && !d.has(ETHER) {
                        continue;
                    }
                    let mut raw = [0; 8];
                    raw[2..].copy_from_slice(&d.array::<6>(ETHER)?);
                    let address = u64::from_be_bytes(raw);
                    if i == 0 {
                        ranges[0].first = address.into();
                        ranges[0].last = address.into();
                    } else {
                        mac = address;
                    }
                }
                Iface => {
                    let name = d.string(IFACE, 15)?;
                    if name.is_empty() {
                        return Err(PROTOCOL);
                    }
                    let mut bytes = [0; 16];
                    bytes[..name.len()].copy_from_slice(name);
                    ranges[1].first = u128::from_be_bytes(bytes);
                    ranges[1].last = ranges[1].first;
                    key.prefix.1 = if flags & WILDCARD != 0 {
                        (name.len() * 8) as u8
                    } else {
                        128
                    };
                    key.mark = flags & PHYSDEV;
                }
                Port => {
                    let mut lo = d.small(PORT)?;
                    let mut hi = if !test && d.has(PORT_TO) {
                        d.small(PORT_TO)?
                    } else {
                        lo
                    };
                    if !c.bitmap() {
                        if !d.has(PROTO) {
                            return Err(error::MISSING_PROTO);
                        }
                        key.proto = d.byte(PROTO)?;
                        match key.proto {
                            0 => return Err(error::INVALID_PROTO),
                            6 | 17 | 33 | 132 | 136 => {}
                            1 | 58 => hi = lo,
                            _ => {
                                lo = 0;
                                hi = 0;
                            }
                        }
                    }
                    ports = lo.min(hi)..=lo.max(hi);
                }
                Name => return Err(PROTOCOL),
            }
        }
        for (first, x) in ranges[0].values() {
            for (second, y) in ranges[1].values() {
                for port in ports.clone() {
                    *work += 1;
                    if *work > MOST {
                        return Err(error::HASH_RANGE);
                    }
                    if (*work).is_multiple_of(256) {
                        host.breathe().map_err(|errno| errno as i32)?;
                    }
                    let mut k = Key {
                        ip: [first, second],
                        port,
                        ..key
                    };
                    k.prefix.0 = [x, y];
                    c.normalize(&mut k)?;
                    if test {
                        let options = Options {
                            flags: if flags & NOMATCH != 0 {
                                flag::RETURN_NOMATCH
                            } else {
                                0
                            },
                            ..Options::default()
                        };
                        let prefixes: Vec<Prefix> =
                            self.state.lock().prefixes.keys().rev().copied().collect();
                        return self
                            .lookup(k, &prefixes, mac, now, options, 0)
                            .map(|_| ())
                            .ok_or(EXIST);
                    }
                    let e = Element {
                        key: k,
                        mac: mac.into(),
                        ..Element::parse(c, d, now)?
                    };
                    if c.timeout.is_some() && *work == 1 && self.state.lock().count >= c.max {
                        self.purge(now, false);
                    }
                    self.change(e, cmd == command::ADD, exist, now)?;
                }
            }
        }
        Ok(())
    }

    fn member(&self, sets: &Sets, d: &Attrs, cmd: u8, exist: bool, now: u64) -> Result<()> {
        let name = d.name(NAME)?;
        let slot = sets.find(name).ok_or(error::LIST_NAME)?;
        if slot.get().config.list() {
            return Err(error::LIST_LOOP);
        }
        let before = d.number(FLAGS, 0)? & BEFORE != 0;
        if before && !d.has(REF) {
            return Err(error::LIST_BEFORE);
        }
        let reference = if d.has(REF) {
            Some(sets.find(d.name(REF)?).ok_or(error::LIST_NAMEREF)?)
        } else {
            None
        };
        if self.config.timeout.is_some() {
            self.purge(now, false)
        }
        let mut state = self.state.lock();
        let position = |s: &Slot| {
            state
                .members
                .iter()
                .position(|member| member.0.slot.index == s.index)
        };
        let found = position(&slot);
        let at = if let Some(r) = reference {
            let p = position(&r).ok_or(error::LIST_REF_EXIST)?;
            if cmd != command::ADD
                && found
                    != if before {
                        p.checked_sub(1)
                    } else {
                        Some(p + 1)
                    }
            {
                return Err(if cmd == command::TEST {
                    EXIST
                } else {
                    error::LIST_REF_EXIST
                });
            }
            p + usize::from(!before)
        } else {
            state.members.len()
        };
        match cmd {
            command::TEST => found.map(|_| ()).ok_or(EXIST),
            command::DEL => {
                if let Some(i) = found {
                    let member = state.members.remove(i);
                    self.forget(&mut state, &member.1);
                } else if !exist {
                    return Err(EXIST);
                }
                Ok(())
            }
            _ => {
                if found.is_some() && !exist {
                    return Err(EXIST);
                }
                if found.is_none() && state.count >= self.config.max {
                    return Err(error::LIST_FULL);
                }
                let e = Element::parse(&self.config, d, now)?;
                let old = found.map_or(0, |i| state.members[i].1.cost());
                if let Some(ext) = &e.extra {
                    for count in [&ext.bytes, &ext.packets] {
                        let _ = count.compare_exchange(u64::MAX, 0, Relaxed, Relaxed);
                    }
                }
                self.budget.change(old, e.cost(), self.limit)?;
                state.cost = state.cost - old + e.cost();
                let member = found.map(|i| state.members[i].clone());
                let replaced = member.as_ref().map(|member| &member.1);
                self.count_timed(&mut state, replaced, Some(&e));
                if let Some(i) = found {
                    let named = state.members[i].0.clone();
                    state.members[i] = Arc::new((named, e));
                } else {
                    let named = Named {
                        name: name.into(),
                        slot,
                    };
                    state.members.insert(at, Arc::new((named, e)));
                    state.count += 1;
                }
                Ok(())
            }
        }
    }
}
