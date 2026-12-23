//! Rebase a pristine unit before the dispatcher publishes any links.
use super::{Arch, Exit, Fixup, Unit, THRESHOLD};
use core::sync::atomic::Ordering;

impl Exit {
    fn in_range(self, limit: u64) -> bool {
        match self {
            Self::Direct(pc) | Self::Call(pc) => pc < limit,
            Self::Branch(a, b) => a < limit && b < limit,
            Self::Divide(d) => d.next < limit,
            Self::Indirect
            | Self::Return
            | Self::Trap
            | Self::Breakpoint
            | Self::Counter(_)
            | Self::Flush(_)
            | Self::X87(_)
            | Self::Fma(_) => true,
        }
    }

    fn preserves_order(self, root: u64, pc: u64, delta: u64) -> bool {
        let ok = |target: u64| target.cmp(&root) == target.wrapping_add(delta).cmp(&pc);
        match self {
            Self::Direct(t) => ok(t),
            Self::Branch(a, b) => ok(a) && ok(b),
            _ => true,
        }
    }

    fn rebase(&mut self, delta: u64) {
        let adjust = |pc: &mut u64| *pc = pc.wrapping_add(delta);
        match self {
            Self::Direct(pc) | Self::Call(pc) => adjust(pc),
            Self::Branch(a, b) => {
                adjust(a);
                adjust(b);
            }
            Self::Divide(d) => adjust(&mut d.next),
            Self::Indirect
            | Self::Return
            | Self::Trap
            | Self::Breakpoint
            | Self::Counter(_)
            | Self::Flush(_)
            | Self::X87(_)
            | Self::Fma(_) => {}
        }
    }
}

fn patch(code: &mut [u8], host: Arch, value: u64) -> Option<()> {
    match host {
        Arch::X86 => code.get_mut(..8)?.copy_from_slice(&value.to_le_bytes()),
        Arch::Arm => {
            for (half, bytes) in code
                .get_mut(..16)?
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .enumerate()
            {
                let word = u32::from_le_bytes(*bytes);
                let imm = (value >> (half * 16)) as u32 & 0xffff;
                bytes.copy_from_slice(&((word & !(0xffff << 5)) | (imm << 5)).to_le_bytes());
            }
        }
    }

    Some(())
}

impl Unit {
    /// Remove process pointers from a copy of the code suffix. The
    /// shared C prologue contains no address fields.
    pub fn clear_bindings(&self, host: Arch, start: usize, suffix: &mut [u8]) -> Option<()> {
        for &(offset, kind) in &self.fixups {
            if matches!(kind, Fixup::Token(_) | Fixup::Counter) {
                let at = offset.checked_sub(start)?;
                patch(suffix.get_mut(at..)?, host, 0)?;
            }
        }
        Some(())
    }

    /// Check that every source span, `Fixup::Guest`, and direct branch/call
    /// target stays below `limit` without wrapping around `u64`.
    pub fn targets_in_range(&self, limit: u64) -> bool {
        self.sources.iter().all(|(pc, bytes)| {
            pc.checked_add(bytes.len() as u64)
                .is_some_and(|end| end <= limit)
        }) && self
            .fixups
            .iter()
            .all(|&(_, kind)| !matches!(kind, Fixup::Guest(target) if target >= limit))
            && self.links.iter().all(|link| link.target < limit)
            && self.text.exit.in_range(limit)
            && self.stops.iter().all(|exit| exit.in_range(limit))
    }

    /// Patch an unlinked unit for a page-aligned slide and a fresh exit
    /// table. The caller must validate every rebased source before use.
    pub fn relocate(&mut self, host: Arch, pc: u64, base: usize) -> Option<()> {
        let root = self.sources.first()?.0;
        let delta = pc.wrapping_sub(root);
        if delta & 4095 != 0 || !self.validate(host) {
            return None;
        }
        if delta != 0 {
            let ok = |addr: u64| addr.cmp(&root) == addr.wrapping_add(delta).cmp(&pc);
            if !self.sources.iter().all(|(addr, bytes)| {
                ok(*addr)
                    && addr
                        .wrapping_add(delta)
                        .checked_add(bytes.len() as u64)
                        .is_some()
            }) || !self.links.iter().all(|link| ok(link.target))
                || !self
                    .fixups
                    .iter()
                    .all(|&(_, kind)| !matches!(kind, Fixup::Guest(target) if !ok(target)))
                || !self.text.exit.preserves_order(root, pc, delta)
                || !self
                    .stops
                    .iter()
                    .all(|exit| exit.preserves_order(root, pc, delta))
            {
                return None;
            }
        }
        let counter = self.remaining.as_ref().map(|n| {
            n.store(THRESHOLD, Ordering::Relaxed);
            n.as_ptr() as u64
        });
        for (offset, kind) in &mut self.fixups {
            let value = match kind {
                Fixup::Guest(_) if delta == 0 => continue,
                Fixup::Guest(target) => {
                    *target = target.wrapping_add(delta);
                    *target
                }
                Fixup::Token(i) if (1..=self.stops.len()).contains(i) => {
                    base.checked_add(*i)? as u64
                }
                Fixup::Token(_) => return None,
                Fixup::Counter => counter?,
            };
            patch(self.text.code.get_mut(*offset..)?, host, value)?;
        }
        if delta == 0 {
            return Some(());
        }
        for (addr, _) in &mut self.sources {
            *addr = addr.wrapping_add(delta);
        }
        for site in &mut self.text.sites {
            site.pc = site.pc.wrapping_add(delta);
        }
        for link in &mut self.links {
            link.target = link.target.wrapping_add(delta);
        }
        for exit in &mut self.stops {
            exit.rebase(delta);
        }
        self.text.exit.rebase(delta);
        Some(())
    }

    /// Release installation-only data after copying or saving the template.
    pub fn discard_inputs(&mut self) {
        self.sources = alloc::vec::Vec::new();
        self.fixups = alloc::vec::Vec::new();
        self.exits = alloc::vec::Vec::new();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::Fixup;
    use crate::{tiered_unit, Arch::*, Features, FlagSource, Link, Site, Tier, Unit};
    use alloc::{format, string::String, vec, vec::Vec};

    /// With the way in and out of the gate in its place, a unit for one is
    /// the unit that has its own.
    #[test]
    fn gated_unit_matches_one_with_its_own_way_in() {
        let x86 = [0x48u8, 0x8b, 0x07, 0x48, 0x85, 0xc0, 0x75, 0x10, 0x0f, 0x05];
        let arm = [0xf9400020u32, 0xb4000080, 0xd4000001].map(u32::to_le_bytes);
        for (guest, host) in [(X86, Arm), (Arm, X86), (X86, X86), (Arm, Arm)] {
            let bytes = if guest == X86 {
                &x86[..]
            } else {
                arm.as_flattened()
            };
            for tier in [Tier::Cold, Tier::Hot(&|_| 1), Tier::Eager] {
                let make = |gated| {
                    let features = Features {
                        gated,
                        relocatable: true,
                        ..Default::default()
                    };
                    let mut unit = tiered_unit(guest, host, features, 0, 0, tier, |pc| {
                        bytes.get(pc as usize..).filter(|bytes| !bytes.is_empty())
                    })
                    .unwrap();
                    // The address of a counter is not a part of the shape.
                    for &(at, kind) in &unit.fixups {
                        if matches!(kind, Fixup::Counter) {
                            super::patch(&mut unit.text.code[at..], host, 0).unwrap();
                        }
                    }
                    unit
                };
                let own = make(false);
                let mut unit = make(true);
                let gate = crate::gate(guest, host, Features::default());
                // Where one's own way in ends, the gate jumps to the unit.
                let way = gate.code.len() - if host == Arm { 8 } else { 6 };
                assert_eq!(gate.code[..way], own.text.code[..way]);
                assert!(own.exits.is_empty() && !unit.exits.is_empty());
                assert!(unit.entry < 4);
                if host == Arm {
                    for &offset in &unit.exits {
                        let jump = Link { offset, target: 0 };
                        let field = jump.field(host, own.entry + offset, Some(gate.leave));
                        unit.text.code[offset..offset + 4].copy_from_slice(&field.unwrap());
                    }
                    assert_eq!(unit.text.code, own.text.code[own.entry..]);
                } else {
                    // Padding before a link depends on where the unit begins.
                    let jump = |&at: &usize| unit.text.code[at..at + 5] == [0xe9, 0, 0, 0, 0];
                    assert!(unit.exits.iter().all(jump));
                }
            }
        }
    }

    #[test]
    fn saved_graph_matches_fresh_text_and_recovery() {
        let arm = [0x90000000u32, 0x10000041, 0x58000042, 0x94000010]
            .map(u32::to_le_bytes)
            .concat();
        let arm_trap = [0xd4000001u32].map(u32::to_le_bytes).concat();
        // A literal equal to the original PC, RIP-relative LEA, then CALL.
        let x86 = [
            0xb8, 0, 0x10, 0, 0, 0x48, 0x8d, 0x05, 0xfc, 0xff, 0xff, 0xff, 0xe8, 0, 0, 0, 0,
        ];
        for (guest, host, bytes) in [
            (Arm, X86, arm.as_slice()),
            (Arm, X86, &arm_trap),
            (X86, Arm, &x86),
            (X86, Arm, &[0x0f, 0x05]),
            (X86, Arm, &[0xf7, 0xf1, 0x75, 0xfc, 0xc3]),
            (X86, Arm, &[0xf3, 0xa6, 0xc3]),
            // The fault of the load finds its flags by a recipe.
            (X86, Arm, super::super::replay::SEARCH),
        ] {
            for tier in [Tier::Cold, Tier::Hot(&|_| 1)] {
                let compile = |pc, base| {
                    tiered_unit(
                        guest,
                        host,
                        Features {
                            relocatable: true,
                            signal: Some(128),
                            ..Default::default()
                        },
                        pc,
                        base,
                        tier,
                        |addr| bytes.get(addr.wrapping_sub(pc) as usize..),
                    )
                    .unwrap()
                };
                let old = compile(4096, 0x10000);
                let mut saved = alloc::vec::Vec::new();
                old.encode(&mut saved);
                let (mut restored, consumed) = Unit::decode(&saved, 1 << 20).unwrap();
                assert_eq!(consumed, saved.len());
                let pc = 0x7000_1234_0000;
                let mut fresh = compile(pc, 0x20000);
                // Give both templates the same counter address for the byte comparison.
                core::mem::swap(&mut restored.remaining, &mut fresh.remaining);
                restored.relocate(host, pc, 0x20000).unwrap();
                assert_eq!(restored.text.code, fresh.text.code, "{bytes:x?}");
                assert_eq!(restored.text.sites, fresh.text.sites);
                assert_eq!(restored.text.exit, fresh.text.exit);
                assert_eq!(restored.stops, fresh.stops);
                assert_eq!(restored.sources, fresh.sources);
                assert_eq!(restored.alignment, fresh.alignment);
                assert_eq!(restored.visits(), fresh.visits());
            }
        }
    }

    #[test]
    fn fuzz_relocation() {
        let mut seed: u64 = 0x1234_5678_9abc_def1;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut bad = std::collections::BTreeMap::<String, usize>::new();
        let pairs = [(Arm, X86), (X86, Arm), (X86, X86), (Arm, Arm)];
        let mut pair_tier = [[0usize; 3]; 4];
        let mut multi_source = [0usize; 4];
        let mut with_stops = [0usize; 4];
        for (pi, (guest, host)) in pairs.into_iter().enumerate() {
            for round in 0..12_000usize {
                let n = 8 + (rnd() % 64) as usize;
                let mut buf = vec![0u8; n * 4];
                if guest == Arm && !round.is_multiple_of(4) {
                    for word in buf.as_chunks_mut::<4>().0 {
                        let off = ((rnd() % 13) as i32) - 4;
                        let rd = (rnd() & 15) as u32;
                        let rn = (rnd() & 15) as u32;
                        let cond = (rnd() & 15) as u32;
                        let imm12 = (rnd() & 0xfff) as u32;
                        let insn = match rnd() % 16 {
                            0 | 1 => 0x1400_0000 | ((off as u32) & 0x03ff_ffff), // B
                            2 | 3 => 0x5400_0000 | (((off as u32) & 0x7ffff) << 5) | cond, // B.cond
                            4 => 0xb400_0000 | (((off as u32) & 0x7ffff) << 5) | rd, // CBZ
                            5 => 0xb500_0000 | (((off as u32) & 0x7ffff) << 5) | rd, // CBNZ
                            6 => 0x9400_0000 | ((off as u32) & 0x03ff_ffff),     // BL
                            7 => 0xd400_0001,                                    // SVC #0
                            8 => 0xd65f_03c0,                                    // RET
                            9 => 0x9100_0000 | (imm12 << 10) | (rn << 5) | rd,   // ADD
                            10 => 0xf100_0000 | (imm12 << 10) | (rn << 5) | rd,  // SUBS
                            11 => 0x1000_0000 | (((off as u32) & 0x7ffff) << 5) | rd, // ADR
                            12 => 0xd503_201f,                                   // NOP
                            13 => 0xd53b_e040 | rd,                              // MRS CNTVCT_EL0
                            _ => rnd() as u32,
                        };
                        *word = insn.to_le_bytes();
                    }
                } else {
                    for b in &mut buf {
                        *b = rnd() as u8;
                    }
                }
                let off = if guest == Arm { 0 } else { rnd() % 8 };
                let tier_kind = round % 3;
                let feats = Features {
                    relocatable: true,
                    signal: Some(128),
                    fma: round.is_multiple_of(5),
                    flagm: round.is_multiple_of(7),
                    lse: round.is_multiple_of(2),
                    ..Default::default()
                };
                let pc_old = 0x6000_4000_0000u64 + off + 4096 * (rnd() % 16);
                let pc_new = 0x7000_1234_0000u64 + off + 4096 * (rnd() % 16);
                let compile = |pc: u64, base: usize| {
                    let hot =
                        |t: u64| 1 + ((t.wrapping_sub(pc).wrapping_mul(0x9e37_79b9) >> 7) % 3);
                    let tier = match tier_kind {
                        0 => Tier::Cold,
                        1 => Tier::Hot(&hot),
                        _ => Tier::Eager,
                    };
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        tiered_unit(guest, host, feats, pc, base, tier, |addr| {
                            let o = addr.wrapping_sub(pc) as usize;
                            buf.get(o..)
                        })
                    }))
                };
                let (Ok(Ok(old)), Ok(Ok(mut fresh))) =
                    (compile(pc_old, 0x10000), compile(pc_new, 0x20000))
                else {
                    continue;
                };
                let mut encoded = Vec::new();
                old.encode(&mut encoded);
                let Some((mut restored, consumed)) = Unit::decode(&encoded, 1 << 20) else {
                    *bad.entry(format!("decode none {guest:?}->{host:?}"))
                        .or_default() += 1;
                    continue;
                };
                assert_eq!(consumed, encoded.len());
                core::mem::swap(&mut restored.remaining, &mut fresh.remaining);
                if restored.relocate(host, pc_new, 0x20000).is_none() {
                    *bad.entry(format!("relocate none {guest:?}->{host:?}"))
                        .or_default() += 1;
                    continue;
                }
                let mut why = Vec::new();
                if restored.text.code != fresh.text.code {
                    why.push("code");
                }
                if restored.text.sites != fresh.text.sites {
                    why.push("sites");
                }
                if restored.text.exit != fresh.text.exit {
                    why.push("exit");
                }
                if restored.entry != fresh.entry {
                    why.push("entry");
                }
                if restored.exits != fresh.exits {
                    why.push("exits");
                }
                if restored.alignment != fresh.alignment {
                    why.push("alignment");
                }
                if restored.locals != fresh.locals {
                    why.push("locals");
                }
                if restored.stops != fresh.stops {
                    why.push("stops");
                }
                if restored.sources != fresh.sources {
                    why.push("sources");
                }
                if format!("{:?}", restored.links) != format!("{:?}", fresh.links) {
                    why.push("links");
                }
                if format!("{:?}", restored.fixups) != format!("{:?}", fresh.fixups) {
                    why.push("fixups");
                }
                if why.is_empty() {
                    pair_tier[pi][tier_kind] += 1;
                    if restored.sources.len() > 1 {
                        multi_source[pi] += 1;
                    }
                    if !restored.stops.is_empty() {
                        with_stops[pi] += 1;
                    }
                } else {
                    *bad.entry(format!("{guest:?}->{host:?} tier{tier_kind} {why:?}"))
                        .or_default() += 1;
                }
            }
        }
        assert!(bad.is_empty(), "pair_tier={pair_tier:?} bad={bad:#?}");
        for (pi, (guest, host)) in pairs.into_iter().enumerate() {
            for (tier_kind, &count) in pair_tier[pi].iter().enumerate() {
                assert!(
                    count >= 200,
                    "low count for {guest:?}->{host:?} tier{tier_kind}: {count}"
                );
            }
            assert!(
                multi_source[pi] >= 100,
                "low multi_source for {guest:?}->{host:?}: {}",
                multi_source[pi]
            );
            assert!(
                with_stops[pi] >= 100,
                "low with_stops for {guest:?}->{host:?}: {}",
                with_stops[pi]
            );
        }
    }

    #[test]
    fn wrapping_branch_is_rejected() {
        const USER_LIMIT: u64 = 0x7f00_0000_0000;
        let compile = |disp: u32, pc: u64, base| {
            let mut bytes = vec![0xe9];
            bytes.extend(disp.to_le_bytes());
            bytes.extend([0xc3; 8]);
            tiered_unit(
                X86,
                Arm,
                Features {
                    relocatable: true,
                    signal: Some(128),
                    ..Default::default()
                },
                pc,
                base,
                Tier::Cold,
                |a| bytes.get(a.wrapping_sub(pc) as usize..),
            )
            .unwrap()
        };
        let mut wrapped = compile(0x976b_f010, 0x4000_0000, 0x10000);
        assert!(!wrapped.targets_in_range(USER_LIMIT));
        assert!(wrapped.relocate(Arm, 0x7000_1234_0000, 0x20000).is_none());

        for disp in [0x100u32, 0xffff_ff00u32] {
            let mut old = compile(disp, 0x4000_0000, 0x10000);
            assert!(old.targets_in_range(USER_LIMIT));
            let mut fresh = compile(disp, 0x7000_1234_0000, 0x20000);
            core::mem::swap(&mut old.remaining, &mut fresh.remaining);
            old.relocate(Arm, 0x7000_1234_0000, 0x20000).unwrap();
            assert_eq!(old.text.code, fresh.text.code);
        }
    }

    #[test]
    fn decode_and_validate_reject_malformed_units() {
        let arm = [
            0x9000_0000u32,
            0x1000_0041,
            0x5400_0040,
            0xd400_0001,
            0xd65f_03c0,
        ]
        .map(u32::to_le_bytes)
        .concat();
        let x86 = [
            0x48, 0x8d, 0x05, 0xf9, 0xff, 0xff, 0xff, 0x8b, 0x06, 0x75, 0x02, 0x0f, 0x05, 0xc3,
        ];
        let mut seeds = Vec::new();
        for (guest, host, bytes) in [
            (Arm, X86, arm.as_slice()),
            (X86, Arm, x86.as_slice()),
            (X86, X86, x86.as_slice()),
            (Arm, Arm, arm.as_slice()),
        ] {
            for tier in [Tier::Cold, Tier::Hot(&|_| 1), Tier::Eager] {
                let unit = tiered_unit(
                    guest,
                    host,
                    Features {
                        relocatable: true,
                        signal: Some(128),
                        rcpc: true,
                        ..Default::default()
                    },
                    0x4000,
                    0x10000,
                    tier,
                    |a| bytes.get(a.wrapping_sub(0x4000) as usize..),
                )
                .unwrap();
                let mut encoded = Vec::new();
                unit.encode(&mut encoded);
                seeds.push((host, encoded));
            }
        }
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut decoded = 0usize;
        let mut exercise = |host, data: &[u8]| {
            if let Some((mut unit, consumed)) = Unit::decode(data, 64 << 10) {
                assert!(consumed <= data.len());
                decoded += 1;
                let _ = unit.validate(Arm);
                let _ = unit.validate(X86);
                let _ = unit.targets_in_range(0x7f00_0000_0000);
                let _ = unit.relocate(host, 0x7000_1234_0000, 0x20000);
                let mut suffix = vec![0u8; unit.text.code.len().min(512)];
                for start in [0, 4, unit.entry, usize::MAX] {
                    let _ = unit.clear_bindings(host, start, &mut suffix);
                }
            }
        };
        let extremes = [0x00u8, 0x01, 0x7f, 0x80, 0x81, 0xfe, 0xff];
        for (host, base) in &seeds {
            for len in 0..=base.len() {
                exercise(*host, &base[..len]);
            }
            for i in 0..base.len() {
                let mut buf = base.clone();
                buf[i] ^= 1 << (i % 8);
                exercise(*host, &buf);
                buf[i] = extremes[i % extremes.len()];
                exercise(*host, &buf);
            }
            for _ in 0..256 {
                let mut buf = base.clone();
                let edits = 1 + (rnd() % 4) as usize;
                for _ in 0..edits {
                    let i = (rnd() as usize) % buf.len();
                    buf[i] = rnd() as u8;
                }
                exercise(*host, &buf);
            }
        }
        assert!(decoded >= 500, "too few mutated units decoded: {decoded}");

        let bytes = [0xc3u8];
        let mut unit = tiered_unit(
            X86,
            Arm,
            Features {
                relocatable: true,
                ..Default::default()
            },
            0x4000,
            0x10000,
            Tier::Cold,
            |a| bytes.get(a.wrapping_sub(0x4000) as usize..),
        )
        .unwrap();
        assert!(unit.validate(Arm));
        // Out-of-bounds and unaligned link offsets must fail validation.
        let code_len = unit.text.code.len();
        unit.links.push(Link {
            offset: code_len,
            target: 0x5000,
        });
        assert!(!unit.validate(Arm));
        unit.links.last_mut().unwrap().offset = 1;
        assert!(!unit.validate(Arm));
        unit.links.pop();
        // Unsorted sites must fail validation.
        let saved_sites = unit.text.sites.clone();
        unit.text.sites = vec![
            Site {
                flags: FlagSource::Inverted,
                offset: 8,
                pc: 0x4000,
            },
            Site {
                flags: FlagSource::Inverted,
                offset: 4,
                pc: 0x4001,
            },
        ];
        assert!(!unit.validate(Arm));
        unit.text.sites = saved_sites;
        // Unsorted alignment entries must fail validation.
        unit.alignment = vec![(8, [0; 4]), (4, [0; 4])];
        assert!(!unit.validate(Arm));
        unit.alignment.clear();
        // Out-of-bounds and unaligned fixup offsets must fail validation.
        unit.fixups.push((code_len, Fixup::Guest(0x5000)));
        assert!(!unit.validate(Arm));
        unit.fixups.last_mut().unwrap().0 = 2;
        assert!(!unit.validate(Arm));
        unit.fixups.pop();
        // Out-of-range Fixup::Guest must fail targets_in_range.
        unit.fixups.push((0, Fixup::Guest(0x7f00_0000_0000)));
        assert!(!unit.targets_in_range(0x7f00_0000_0000));
        unit.fixups.pop();
        // clear_bindings must return None instead of underflowing on offset < start.
        let mut suffix = unit.text.code.clone();
        assert!(unit.clear_bindings(Arm, usize::MAX, &mut suffix).is_none());
    }
}
