//! Rebase a pristine unit before the dispatcher publishes any links.
use super::{Arch, Exit, Fixup, Unit, THRESHOLD};
use core::sync::atomic::Ordering;

impl Exit {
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
    pub fn clear_bindings(&self, host: Arch, start: usize, suffix: &mut [u8]) {
        for &(offset, kind) in &self.fixups {
            if matches!(kind, Fixup::Token(_) | Fixup::Counter) {
                patch(&mut suffix[offset - start..], host, 0).unwrap();
            }
        }
    }

    /// Patch an unlinked unit for a page-aligned slide and a fresh exit
    /// table. The caller must validate every rebased source before use.
    pub fn relocate(&mut self, host: Arch, pc: u64, base: usize) -> Option<()> {
        let delta = pc.wrapping_sub(self.sources.first()?.0);
        if delta & 4095 != 0
            || self.entry >= self.text.code.len()
            || self.stops.len() > super::MAX_NODES
        {
            return None;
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

#[cfg(all(test, feature = "persist"))]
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
                let config = bincode::config::standard();
                let saved = bincode::encode_to_vec(&old, config).unwrap();
                let (mut restored, _): (Unit, _) =
                    bincode::decode_from_slice(&saved, config).unwrap();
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
