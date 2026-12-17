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

    /// Check that every source span and direct branch/call target stays below
    /// `limit` without wrapping around `u64`.
    pub fn targets_in_range(&self, limit: u64) -> bool {
        self.sources.iter().all(|(pc, bytes)| {
            pc.checked_add(bytes.len() as u64)
                .is_some_and(|end| end <= limit)
        }) && self.links.iter().all(|link| link.target < limit)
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
    }
}

#[cfg(test)]
mod tests {
    use crate::{tiered_unit, Arch::*, Features, Tier, Unit};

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
}
