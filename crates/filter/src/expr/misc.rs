//! Hashes, numbers and the log.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

use abi::Errno;
use net::{hash::Secret, netlink::AttributeWriter};

use super::{need_length, Build, Expression, Keeps};
use crate::{
    context::Context,
    data::{Reg, Registers, Verdict},
    log,
    ruleset::Table,
    wire::{Attrs, Put, Result},
};

/// Brings a number of 32 bits below `most`, evenly.
pub fn scale(value: u32, most: u32) -> u32 {
    ((u64::from(value) * u64::from(most)) >> 32) as u32
}

/// A modulus and an offset of what comes out, which must not overflow.
fn check_range(modulus: u32, offset: u32) -> Result<()> {
    if modulus == 0 {
        return Err(Errno::ERANGE.into());
    }
    match offset.checked_add(modulus - 1) {
        Some(_) => Ok(()),
        None => Err(Errno::EOVERFLOW.into()),
    }
}

/// Bob Jenkins' hash `lookup3` of `bytes`.
pub fn jenkins(bytes: &[u8], seed: u32) -> u32 {
    let start = 0xdead_beef_u32
        .wrapping_add(bytes.len() as u32)
        .wrapping_add(seed);
    let [mut a, mut b, mut c] = [start; 3];
    let word = |chunk: &[u8], at: usize| {
        (0..4).fold(0, |word, index| {
            word | u32::from(*chunk.get(at + index).unwrap_or(&0)) << (index * 8)
        })
    };
    let mut rest = bytes;
    while rest.len() > 12 {
        a = a.wrapping_add(word(rest, 0));
        b = b.wrapping_add(word(rest, 4));
        c = c.wrapping_add(word(rest, 8));
        for (shift_a, shift_b, shift_c) in [(4, 6, 8), (16, 19, 4)] {
            a = a.wrapping_sub(c) ^ c.rotate_left(shift_a);
            c = c.wrapping_add(b);
            b = b.wrapping_sub(a) ^ a.rotate_left(shift_b);
            a = a.wrapping_add(c);
            c = c.wrapping_sub(b) ^ b.rotate_left(shift_c);
            b = b.wrapping_add(a);
        }
        rest = &rest[12..];
    }
    if rest.is_empty() {
        return c;
    }
    a = a.wrapping_add(word(rest, 0));
    b = b.wrapping_add(word(rest, 4));
    c = c.wrapping_add(word(rest, 8));
    c = (c ^ b).wrapping_sub(b.rotate_left(14));
    a = (a ^ c).wrapping_sub(c.rotate_left(11));
    b = (b ^ a).wrapping_sub(a.rotate_left(25));
    c = (c ^ b).wrapping_sub(b.rotate_left(16));
    a = (a ^ c).wrapping_sub(c.rotate_left(4));
    b = (b ^ a).wrapping_sub(a.rotate_left(14));
    (c ^ b).wrapping_sub(b.rotate_left(24))
}

/// A number from a register, or from the ends of the packet, by its hash.
pub struct Hash {
    /// What to hash; nothing for the ends.
    from: Option<(Reg, usize)>,
    to: Reg,
    modulus: u32,
    seed: Option<u32>,
    /// The seed when none is given.
    chosen: u32,
    offset: u32,
}

impl Hash {
    const SOURCE: u16 = 1;
    const DESTINATION: u16 = 2;
    const LENGTH: u16 = 3;
    const MODULUS: u16 = 4;
    const SEED: u16 = 5;
    const OFFSET: u16 = 6;
    const KIND: u16 = 7;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Hash> {
        let modulus = attrs.need32(Self::MODULUS)?;
        let offset = attrs.be32(Self::OFFSET)?.unwrap_or(0);
        check_range(modulus, offset)?;
        let from = match attrs.be32(Self::KIND)?.unwrap_or(0) {
            0 => {
                let length = need_length(attrs, Self::LENGTH)?;
                Some((build.stored.load(attrs, Self::SOURCE, length)?, length))
            }
            1 => None,
            _ => return Err(Errno::EOPNOTSUPP.into()),
        };
        Ok(Hash {
            from,
            to: build.stored.store(attrs, Self::DESTINATION, 4)?,
            modulus,
            seed: attrs.be32(Self::SEED)?,
            chosen: build.batch.random(),
            offset,
        })
    }
}

impl Expression for Hash {
    fn name(&self) -> &'static str {
        "hash"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Number(self.chosen.into())
    }

    fn resume(&mut self, number: u64) {
        self.chosen = number as u32;
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        if let Some((reg, _)) = self.from {
            out.be32(Self::SOURCE, reg.raw());
        }
        out.be32(Self::DESTINATION, self.to.raw());
        if let Some((_, length)) = self.from {
            out.be32(Self::LENGTH, length as u32);
        }
        out.be32(Self::MODULUS, self.modulus);
        if let Some(seed) = self.seed {
            out.be32(Self::SEED, seed);
        }
        if self.offset != 0 {
            out.be32(Self::OFFSET, self.offset);
        }
        out.be32(Self::KIND, self.from.is_none().into());
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let seed = self.seed.unwrap_or(self.chosen);
        let hash = match self.from {
            Some((reg, length)) => jenkins(registers.value(reg, length).as_slice(), seed),
            None => {
                let mut flow = context.datagram.flow(0);
                // Both directions have the same one.
                if flow.src > Some(flow.dst) {
                    (flow.src, flow.dst) = (Some(flow.dst), flow.src.unwrap_or(flow.dst));
                    (flow.sport, flow.dport) = (flow.dport, flow.sport);
                }
                flow.spread(&Secret([seed.into(), 0]), true);
                flow.hash
            }
        };
        registers.set(self.to, scale(hash, self.modulus) + self.offset);
        Verdict::Continue
    }
}

/// The next number, or a random one.
pub struct Numgen {
    to: Reg,
    modulus: u32,
    random: bool,
    offset: u32,
    last: AtomicU32,
}

impl Numgen {
    const DESTINATION: u16 = 1;
    const MODULUS: u16 = 2;
    const KIND: u16 = 3;
    const OFFSET: u16 = 4;

    pub fn parse(attrs: &Attrs, build: &mut Build) -> Result<Numgen> {
        let modulus = attrs.need32(Self::MODULUS)?;
        let offset = attrs.be32(Self::OFFSET)?.unwrap_or(0);
        check_range(modulus, offset)?;
        let random = match attrs.need32(Self::KIND)? {
            0 => false,
            1 => true,
            _ => return Err(Errno::EINVAL.into()),
        };
        Ok(Numgen {
            to: build.stored.store(attrs, Self::DESTINATION, 4)?,
            modulus,
            random,
            offset,
            last: AtomicU32::new(modulus - 1),
        })
    }
}

impl Expression for Numgen {
    fn name(&self) -> &'static str {
        "numgen"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Number(self.last.load(Relaxed).into())
    }

    fn resume(&mut self, number: u64) {
        self.last = AtomicU32::new(number as u32);
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        out.be32(Self::DESTINATION, self.to.raw());
        out.be32(Self::MODULUS, self.modulus);
        out.be32(Self::KIND, self.random.into());
        out.be32(Self::OFFSET, self.offset);
    }

    fn run(&self, registers: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let next = |last: u32| match last + 1 < self.modulus {
            true => last + 1,
            false => 0,
        };
        let number = match self.random {
            true => scale(context.host.random(), self.modulus),
            false => {
                let old = self
                    .last
                    .try_update(Relaxed, Relaxed, |last| Some(next(last)));
                next(old.unwrap_or(0))
            }
        };
        registers.set(self.to, number + self.offset);
        Verdict::Continue
    }
}

/// Writes a kernel log line or sends a packet to an NFLOG group.
pub struct Log {
    prefix: Box<[u8]>,
    group: Option<u16>,
    length: Option<u32>,
    threshold: Option<u16>,
    level: u8,
    flags: u32,
}

impl Log {
    const GROUP: u16 = 1;
    const PREFIX: u16 = 2;
    const SNAPLEN: u16 = 3;
    const QTHRESHOLD: u16 = 4;
    const LEVEL: u16 = 5;
    const FLAGS: u16 = 6;
    /// `NF_LOG_PREFIXLEN`
    const LONGEST: usize = 128;
    const WARNING: u32 = 4;

    /// Reads the destination, prefix and optional limits in bytes and packets.
    pub fn parse(attrs: &Attrs) -> Result<Log> {
        let level = attrs.be32(Self::LEVEL)?;
        let group = attrs.be16(Self::GROUP)?;
        if group.is_some() && (level.is_some() || attrs.has(Self::FLAGS)) {
            return Err(Errno::EINVAL.into());
        }
        let level = level.unwrap_or(Self::WARNING);
        let flags = attrs.be32(Self::FLAGS)?.unwrap_or(0);
        if level > 7 || flags & !log::flag::ALL != 0 {
            return Err(Errno::EINVAL.into());
        }
        Ok(Log {
            group,
            length: attrs.be32(Self::SNAPLEN)?,
            threshold: attrs.be16(Self::QTHRESHOLD)?,
            prefix: attrs
                .string(Self::PREFIX, Self::LONGEST)?
                .unwrap_or_default()
                .into(),
            level: level as u8,
            flags,
        })
    }
}

impl Expression for Log {
    fn name(&self) -> &'static str {
        "log"
    }

    fn keeps(&self) -> Keeps {
        Keeps::Nothing
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        if !self.prefix.is_empty() {
            out.string(Self::PREFIX, &self.prefix);
        }
        if let Some(group) = self.group {
            out.be16(Self::GROUP, group);
            if let Some(length) = self.length {
                out.be32(Self::SNAPLEN, length);
            }
            if let Some(threshold) = self.threshold {
                out.be16(Self::QTHRESHOLD, threshold);
            }
            return;
        }
        out.be32(Self::LEVEL, self.level.into());
        if self.flags != 0 {
            out.be32(Self::FLAGS, self.flags);
        }
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        if let Some(group) = self.group {
            context
                .host
                .nflog(context, group, &self.prefix, self.length);
            return Verdict::Continue;
        }
        let line = log::line(context, &self.prefix, self.flags);
        context.host.log(self.level, line.as_bytes());
        Verdict::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `lookup3.c` says of itself.
    #[test]
    fn the_hash_is_lookup3() {
        assert_eq!(jenkins(b"", 0), 0xdead_beef);
        assert_eq!(jenkins(b"", 0xdead_beef), 0xbd5b_7dde);
        let text = b"Four score and seven years ago";
        assert_eq!(jenkins(text, 0), 0x1777_0551);
        assert_eq!(jenkins(text, 1), 0xcd62_8161);
    }

    #[test]
    fn numbers_scale_evenly() {
        assert_eq!(scale(0, 10), 0);
        assert_eq!(scale(u32::MAX, 10), 9);
        assert_eq!(scale(1 << 31, 10), 5);
    }
}
