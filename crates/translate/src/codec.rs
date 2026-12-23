//! Compact, bounded binary codec for persisted translation units.
//! Every decoded length and discriminant is checked against the remaining
//! input and its valid range so malformed files return `None` without panicking.

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::AtomicU64;

use crate::{
    ir::{Alu, Shift, ShiftKind},
    unit::{replay::Operand, Fixup, Link, Replay, Unit, MAX_NODES, THRESHOLD},
    Arch, Block, Division, Exit, Features, FlagSource, Fma, ShiftRecovery, Site, X87,
};

const MAX_ITEMS: usize = 65_536;

pub(crate) struct Writer<'a>(&'a mut Vec<u8>);

impl<'a> Writer<'a> {
    pub(crate) fn new(out: &'a mut Vec<u8>) -> Self {
        Self(out)
    }

    pub(crate) fn put_u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub(crate) fn put_bool(&mut self, v: bool) {
        self.put_u8(u8::from(v));
    }

    pub(crate) fn put_u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    pub(crate) fn put_u64(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push((v as u8) | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    pub(crate) fn put_usize(&mut self, v: usize) {
        self.put_u64(v as u64);
    }

    pub(crate) fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_usize(bytes.len());
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn put_opt<T>(&mut self, opt: Option<T>, f: impl FnOnce(&mut Self, T)) {
        match opt {
            None => self.put_u8(0),
            Some(v) => {
                self.put_u8(1);
                f(self, v);
            }
        }
    }

    pub(crate) fn put_slice<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.put_usize(items.len());
        for item in items {
            f(self, item);
        }
    }
}

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
    start: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self {
            rest: input,
            start: input.len(),
        }
    }

    pub(crate) fn consumed(&self) -> usize {
        self.start - self.rest.len()
    }

    pub(crate) fn get_u8(&mut self) -> Option<u8> {
        let (&first, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(first)
    }

    pub(crate) fn get_bool(&mut self) -> Option<bool> {
        match self.get_u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub(crate) fn get_u64(&mut self) -> Option<u64> {
        let mut out = 0u64;
        let mut shift = 0u32;
        loop {
            let b = self.get_u8()?;
            if shift == 63 && b > 1 {
                return None;
            }
            out |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return Some(out);
            }
            shift += 7;
        }
    }

    pub(crate) fn get_usize(&mut self) -> Option<usize> {
        usize::try_from(self.get_u64()?).ok()
    }

    pub(crate) fn get_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.rest.split_at_checked(N)?;
        self.rest = rest;
        head.try_into().ok()
    }

    pub(crate) fn get_bytes(&mut self, cap: usize) -> Option<Vec<u8>> {
        let n = self.get_usize()?;
        if n > cap {
            return None;
        }
        let (head, rest) = self.rest.split_at_checked(n)?;
        self.rest = rest;
        Some(head.to_vec())
    }

    pub(crate) fn get_opt<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<Option<T>> {
        match self.get_u8()? {
            0 => Some(None),
            1 => Some(Some(f(self)?)),
            _ => None,
        }
    }

    pub(crate) fn get_vec<T>(
        &mut self,
        cap: usize,
        mut f: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let n = self.get_usize()?;
        if n > cap || n > self.rest.len() {
            return None;
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(f(self)?);
        }
        Some(out)
    }
}

impl Arch {
    /// Append a canonical one-byte architecture tag.
    pub fn encode(self, out: &mut Vec<u8>) {
        out.push(match self {
            Self::X86 => 0,
            Self::Arm => 1,
        });
    }

    fn decode(r: &mut Reader<'_>) -> Option<Self> {
        match r.get_u8()? {
            0 => Some(Self::X86),
            1 => Some(Self::Arm),
            _ => None,
        }
    }
}

impl Features {
    /// Append every emitter feature bit and optional offset for cache headers.
    pub fn encode(self, out: &mut Vec<u8>) {
        let Self {
            relocatable,
            gated,
            checked,
            signal,
            guest_bit_counts,
            private_memory,
            tso,
            lse,
            rcpc,
            rcpc2,
            flagm,
            crc32,
            popcnt,
            ssse3,
            fma,
            carryless,
            aes,
            sha,
        } = self;
        let mut w = Writer::new(out);
        let flags = [
            relocatable,
            gated,
            checked,
            guest_bit_counts,
            private_memory,
            tso,
            lse,
            rcpc,
            rcpc2,
            flagm,
            crc32,
            popcnt,
            ssse3,
            fma,
            carryless,
            aes,
            sha,
        ];
        for flag in flags {
            w.put_bool(flag);
        }
        w.put_opt(signal, Writer::put_u16);
    }
}

fn encode_shift(w: &mut Writer<'_>, s: Shift) {
    w.put_u8(match s.kind {
        ShiftKind::Left => 0,
        ShiftKind::Right => 1,
        ShiftKind::SignedRight => 2,
        ShiftKind::RotateLeft => 3,
        ShiftKind::RotateRight => 4,
    });
    w.put_u8(s.bits);
    w.put_u8(s.reg);
    w.put_opt(s.count, Writer::put_u8);
}

fn decode_shift(r: &mut Reader<'_>) -> Option<Shift> {
    let kind = match r.get_u8()? {
        0 => ShiftKind::Left,
        1 => ShiftKind::Right,
        2 => ShiftKind::SignedRight,
        _ => return None,
    };
    let bits = r.get_u8()?;
    let reg = r.get_u8()?;
    let count = r.get_opt(Reader::get_u8)?;
    if !matches!(bits, 8 | 16 | 32 | 64) || reg >= 32 {
        return None;
    }
    Some(Shift {
        kind,
        bits,
        reg,
        count,
    })
}

fn encode_replay(w: &mut Writer<'_>, r: Replay) {
    w.put_u8(match r.op {
        Alu::Add => 0,
        Alu::Sub => 1,
        Alu::And => 2,
        Alu::Or => 3,
        Alu::Xor => 4,
        _ => unreachable!(),
    });
    w.put_u8(r.bits);
    w.put_u8(r.lhs);
    match r.rhs {
        Operand::Register(r) => {
            w.put_bool(true);
            w.put_u8(r);
        }
        Operand::Immediate(k) => {
            w.put_bool(false);
            w.put_u64(k as u64);
        }
    }
    w.put_bool(r.undo);
    w.put_bool(r.whole);
}

fn decode_replay(r: &mut Reader<'_>) -> Option<Replay> {
    let op = match r.get_u8()? {
        0 => Alu::Add,
        1 => Alu::Sub,
        2 => Alu::And,
        3 => Alu::Or,
        4 => Alu::Xor,
        _ => return None,
    };
    let bits = r.get_u8()?;
    let lhs = r.get_u8()?;
    let rhs = if r.get_bool()? {
        Operand::Register(r.get_u8()?)
    } else {
        Operand::Immediate(i32::try_from(r.get_u64()? as i64).ok()?)
    };
    let register = matches!(rhs, Operand::Register(16..));
    if !matches!(bits, 8 | 16 | 32 | 64) || lhs >= 16 || register {
        return None;
    }
    Some(Replay {
        op,
        bits,
        lhs,
        rhs,
        undo: r.get_bool()?,
        whole: r.get_bool()?,
    })
}

fn encode_flag_source(w: &mut Writer<'_>, f: FlagSource) {
    match f {
        FlagSource::Inverted => w.put_u8(0),
        FlagSource::Direct => w.put_u8(1),
        FlagSource::Product => w.put_u8(2),
        FlagSource::WideProduct => w.put_u8(3),
        FlagSource::Zero => w.put_u8(4),
        FlagSource::Shift(ShiftRecovery(s)) => {
            w.put_u8(5);
            encode_shift(w, s);
        }
        FlagSource::ArmCompare => w.put_u8(6),
        FlagSource::SavedRbx => w.put_u8(7),
        FlagSource::Replay(r) => {
            w.put_u8(8);
            encode_replay(w, r);
        }
    }
}

fn decode_flag_source(r: &mut Reader<'_>) -> Option<FlagSource> {
    match r.get_u8()? {
        0 => Some(FlagSource::Inverted),
        1 => Some(FlagSource::Direct),
        2 => Some(FlagSource::Product),
        3 => Some(FlagSource::WideProduct),
        4 => Some(FlagSource::Zero),
        5 => Some(FlagSource::Shift(ShiftRecovery(decode_shift(r)?))),
        6 => Some(FlagSource::ArmCompare),
        7 => Some(FlagSource::SavedRbx),
        8 => Some(FlagSource::Replay(decode_replay(r)?)),
        _ => None,
    }
}

fn encode_exit(w: &mut Writer<'_>, e: Exit) {
    match e {
        Exit::Direct(pc) => {
            w.put_u8(0);
            w.put_u64(pc);
        }
        Exit::Branch(a, b) => {
            w.put_u8(1);
            w.put_u64(a);
            w.put_u64(b);
        }
        Exit::Indirect => w.put_u8(2),
        Exit::Call(pc) => {
            w.put_u8(3);
            w.put_u64(pc);
        }
        Exit::Return => w.put_u8(4),
        Exit::Trap => w.put_u8(5),
        Exit::Breakpoint => w.put_u8(6),
        Exit::Counter(dst) => {
            w.put_u8(7);
            w.put_opt(dst, Writer::put_u8);
        }
        Exit::Flush(reg) => {
            w.put_u8(11);
            w.put_u8(reg);
        }
        Exit::Divide(d) => {
            w.put_u8(8);
            w.put_u8(d.bits);
            w.put_bool(d.signed);
            w.put_u64(d.next);
        }
        Exit::X87(x) => {
            w.put_u8(9);
            x.encode(w);
        }
        Exit::Fma(f) => {
            w.put_u8(10);
            f.encode(w);
        }
    }
}

fn decode_exit(r: &mut Reader<'_>) -> Option<Exit> {
    match r.get_u8()? {
        0 => Some(Exit::Direct(r.get_u64()?)),
        1 => Some(Exit::Branch(r.get_u64()?, r.get_u64()?)),
        2 => Some(Exit::Indirect),
        3 => Some(Exit::Call(r.get_u64()?)),
        4 => Some(Exit::Return),
        5 => Some(Exit::Trap),
        6 => Some(Exit::Breakpoint),
        7 => {
            let dst = r.get_opt(Reader::get_u8)?;
            if dst.is_some_and(|reg| reg >= 32) {
                return None;
            }
            Some(Exit::Counter(dst))
        }
        8 => {
            let bits = r.get_u8()?;
            let signed = r.get_bool()?;
            let next = r.get_u64()?;
            if !matches!(bits, 8 | 16 | 32 | 64) {
                return None;
            }
            Some(Exit::Divide(Division { bits, signed, next }))
        }
        9 => Some(Exit::X87(X87::decode(r)?)),
        10 => Some(Exit::Fma(Fma::decode(r)?)),
        11 => Some(Exit::Flush(r.get_u8().filter(|&reg| reg < 32)?)),
        _ => None,
    }
}

fn encode_site(w: &mut Writer<'_>, s: &Site) {
    encode_flag_source(w, s.flags);
    w.put_usize(s.offset);
    w.put_u64(s.pc);
}

fn decode_site(r: &mut Reader<'_>) -> Option<Site> {
    Some(Site {
        flags: decode_flag_source(r)?,
        offset: r.get_usize()?,
        pc: r.get_u64()?,
    })
}

fn encode_fixup(w: &mut Writer<'_>, &(offset, kind): &(usize, Fixup)) {
    w.put_usize(offset);
    match kind {
        Fixup::Guest(target) => {
            w.put_u8(0);
            w.put_u64(target);
        }
        Fixup::Counter => w.put_u8(1),
        Fixup::Token(index) => {
            w.put_u8(2);
            w.put_usize(index);
        }
    }
}

fn decode_fixup(r: &mut Reader<'_>) -> Option<(usize, Fixup)> {
    let offset = r.get_usize()?;
    let kind = match r.get_u8()? {
        0 => Fixup::Guest(r.get_u64()?),
        1 => Fixup::Counter,
        2 => Fixup::Token(r.get_usize()?),
        _ => return None,
    };
    Some((offset, kind))
}

impl Unit {
    /// Append this unit's binary representation to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut w = Writer::new(out);
        w.put_slice(&self.sources, |w, (pc, bytes)| {
            w.put_u64(*pc);
            w.put_bytes(bytes);
        });
        w.put_slice(&self.fixups, encode_fixup);
        w.put_bool(self.remaining.is_some());
        w.put_bytes(&self.text.code);
        w.put_slice(&self.text.sites, encode_site);
        encode_exit(&mut w, self.text.exit);
        w.put_usize(self.entry);
        w.put_slice(&self.links, |w, link| {
            w.put_usize(link.offset);
            w.put_u64(link.target);
        });
        w.put_slice(&self.exits, |w, offset| w.put_usize(*offset));
        w.put_slice(&self.alignment, |w, (offset, branch)| {
            w.put_usize(*offset);
            w.0.extend_from_slice(branch);
        });
        self.guest.encode(w.0);
        for local in self.locals {
            w.put_opt(local, Writer::put_u8);
        }
        w.put_slice(&self.stops, |w, exit| encode_exit(w, *exit));
        #[cfg(feature = "profile")]
        self.layout.encode(&mut w);
    }

    /// Decode a unit from the start of `bytes`, returning it and the number of
    /// bytes consumed. Rejects inputs exceeding `limit` or containing invalid
    /// discriminants, registers, or widths.
    pub fn decode(bytes: &[u8], limit: usize) -> Option<(Self, usize)> {
        let slice = if bytes.len() > limit {
            &bytes[..limit]
        } else {
            bytes
        };
        let mut r = Reader::new(slice);
        let cap = limit.min(MAX_ITEMS);
        let sources = r.get_vec(MAX_NODES, |r| {
            let pc = r.get_u64()?;
            let data = r.get_bytes(cap)?;
            Some((pc, data))
        })?;
        let fixups = r.get_vec(cap, decode_fixup)?;
        let remaining = r.get_bool()?.then(|| Box::new(AtomicU64::new(THRESHOLD)));
        let code = r.get_bytes(limit)?;
        let sites = r.get_vec(cap, decode_site)?;
        let exit = decode_exit(&mut r)?;
        let entry = r.get_usize()?;
        let links = r.get_vec(cap, |r| {
            Some(Link {
                offset: r.get_usize()?,
                target: r.get_u64()?,
            })
        })?;
        let exits = r.get_vec(cap, Reader::get_usize)?;
        let alignment = r.get_vec(cap, |r| Some((r.get_usize()?, r.get_array::<4>()?)))?;
        let guest = Arch::decode(&mut r)?;
        let mut locals = [None; 2];
        for slot in &mut locals {
            let reg = r.get_opt(Reader::get_u8)?;
            if reg.is_some_and(|v| v >= 32) {
                return None;
            }
            *slot = reg;
        }
        let stops = r.get_vec(MAX_NODES, decode_exit)?;
        #[cfg(feature = "profile")]
        let layout = crate::emit::profile::Layout::decode(&mut r, cap)?;
        let unit = Self {
            sources,
            fixups,
            remaining,
            text: Block { code, sites, exit },
            entry,
            links,
            exits,
            alignment,
            guest,
            locals,
            stops,
            #[cfg(feature = "profile")]
            layout,
        };
        Some((unit, r.consumed()))
    }

    /// Check that all offsets, alignments and flag recovery rules match `host`
    /// and the current `text.code` buffer before patching or installation.
    pub fn validate(&self, host: Arch) -> bool {
        let len = self.text.code.len();
        if len == 0 || self.entry >= len || self.stops.len() > MAX_NODES {
            return false;
        }
        let disp = usize::from(host == Arch::X86);
        let valid_link = |offset: usize| {
            offset.checked_add(disp + 4).is_some_and(|end| end <= len)
                && (offset + disp).is_multiple_of(4)
        };
        if self.remaining.is_some() && !valid_link(self.entry) {
            return false;
        }
        if !self.links.iter().all(|link| valid_link(link.offset)) {
            return false;
        }
        let jump = |offset: usize| {
            offset.checked_add(disp + 4).is_some_and(|end| end <= len)
                && (host == Arch::X86 || offset.is_multiple_of(4))
        };
        if !self.exits.iter().all(|&offset| jump(offset)) {
            return false;
        }
        if !self.alignment.iter().all(|&(offset, _)| offset < len)
            || !self.alignment.is_sorted_by_key(|a| a.0)
        {
            return false;
        }
        let fixup_width = if host == Arch::X86 { 8 } else { 16 };
        if !self.fixups.iter().all(|&(offset, kind)| {
            let in_bounds = offset
                .checked_add(fixup_width)
                .is_some_and(|end| end <= len)
                && (host == Arch::X86 || offset.is_multiple_of(4));
            if !in_bounds {
                return false;
            }
            match kind {
                Fixup::Guest(_) => true,
                Fixup::Counter => self.remaining.is_some(),
                Fixup::Token(i) => (1..=self.stops.len()).contains(&i),
            }
        }) {
            return false;
        }
        if !self.locals.iter().all(|local| local.is_none_or(|r| r < 32)) {
            return false;
        }
        if !self.text.sites.is_sorted_by_key(|s| s.offset) {
            return false;
        }
        let arm_x86 = host == Arch::Arm && self.guest == Arch::X86;
        self.text.sites.iter().all(|site| {
            site.offset <= len
                && !(arm_x86 && matches!(site.flags, FlagSource::ArmCompare | FlagSource::SavedRbx))
        })
    }
}
