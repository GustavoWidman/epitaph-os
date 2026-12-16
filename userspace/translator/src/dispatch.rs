use crate::memory::{Arena, CodePool, Text};
use std::collections::{BTreeMap, HashMap};
use std::io::Result;
use translate::{Exit, Link, State, Unit};

/// Keep generated addresses stable. Indices into text and stops are
/// valid only in this cache generation.
const SLOTS: usize = 4096;

#[derive(Default)]
pub(crate) struct Cache {
    lookup: Vec<[u64; 2]>,
    index: HashMap<u64, usize>,
    text: Vec<Text>,
    // Anonymous mappings can arrive in either order outside the pool.
    by_address: BTreeMap<u64, usize>,
    waiting: HashMap<u64, Vec<(usize, Link)>>,
    stops: Vec<Exit>,
    pool: CodePool,
}

fn slot(pc: u64) -> usize {
    (pc as usize >> 2) % SLOTS
}

impl Cache {
    pub(crate) fn reserved() -> Self {
        Self {
            pool: CodePool::reserve(),
            ..Self::default()
        }
    }
    pub(crate) fn len(&self) -> usize {
        self.text.len()
    }
    pub(crate) fn visits(&self, pc: u64) -> u64 {
        self.index
            .get(&pc)
            .map_or(0, |&i| self.text[i].unit.visits())
    }
    pub(crate) fn get(&mut self, pc: u64) -> Option<usize> {
        let index = *self.index.get(&pc)?;
        if self.text[index].unit.promote() {
            return None;
        }
        self.lookup[slot(pc)] = [pc, self.text[index].entry() as u64];
        Some(index)
    }

    pub(crate) fn base(&self) -> usize {
        self.stops.len()
    }

    pub(crate) fn flush(&mut self) {
        // No entry is executing and every link dies with its source.
        // Only indexed PCs can populate the indirect branch table. Avoid
        // writing all 64 KiB when discarding a handful of translations.
        if self.index.len() < SLOTS {
            for &pc in self.index.keys() {
                self.lookup[slot(pc)] = [0, 0];
            }
        } else {
            self.lookup.fill([0, 0]);
        }
        self.index.clear();
        self.waiting.clear();
        self.stops.clear();
        self.by_address.clear();
        self.text.clear();
        self.pool.clear();
    }

    pub(crate) fn insert(&mut self, pc: u64, unit: Unit) -> Result<usize> {
        let index = self.text.len();
        let text = Text::new(unit, &mut self.pool)?;
        if let Some(old) = self.index.insert(pc, index) {
            // Incoming direct links and return continuations may still
            // name old code. Redirect only the old linked entry, before
            // either unit loads local registers. Keep the old site map
            // and stop tokens until the generation is discarded.
            let old = &mut self.text[old];
            if old.unit.promote() {
                let link = Link {
                    offset: old.unit.entry,
                    target: pc,
                };
                old.patch(link, Some(text.entry()))?;
            }
        }
        self.stops.extend_from_slice(&text.unit.stops);
        self.by_address.insert(text.start(), index);
        for &edge in &text.unit.links {
            self.waiting
                .entry(edge.target)
                .or_default()
                .push((index, edge));
        }
        self.text.push(text);
        self.lookup.resize(SLOTS, [0, 0]);
        self.get(pc);
        self.resolve(pc)?;
        for i in 0..self.text[index].unit.links.len() {
            let target = self.text[index].unit.links[i].target;
            if self.index.contains_key(&target) {
                self.resolve(target)?;
            }
        }
        Ok(index)
    }

    fn resolve(&mut self, pc: u64) -> Result<()> {
        let addr = self.text[self.index[&pc]].entry();
        for (source, link) in self.waiting.remove(&pc).unwrap_or_default() {
            self.text[source].patch(link, Some(addr))?;
        }
        Ok(())
    }

    /// Find the preceding mapping without allocating in the signal
    /// handler. Text checks the upper bound to exclude padding and gaps.
    fn preceding(&self, host: u64) -> Option<&Text> {
        let (_, &index) = self.by_address.range(..=host).next_back()?;
        self.text.get(index)
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn align(&self, host: u64) -> bool {
        self.preceding(host).is_some_and(|t| t.align(host))
    }

    pub(crate) fn site(&self, host: u64) -> Option<(translate::Site, &Unit)> {
        let t = self.preceding(host)?;
        Some((t.site(host)?, &t.unit))
    }

    pub(crate) fn enter(&self, index: usize, state: &mut State, arena: &mut Arena) -> Exit {
        let token =
            crate::fault::during(self, || self.text[index].enter(state, arena, &self.lookup));
        if token == 0 {
            Exit::Indirect
        } else {
            self.stops[token - 1]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HOST;
    use translate::{unit, Arch, Features};

    #[test]
    fn indexed_faults_exclude_padding_and_expired_mappings() {
        for mut cache in [Cache::reserved(), Cache::default()] {
            let mut addresses = Vec::new();
            for pc in 1..=64 {
                let u = unit(
                    Arch::X86,
                    HOST,
                    Features::default(),
                    pc,
                    cache.base(),
                    |_| Some(&[0x0f, 0x05]),
                )
                .unwrap();
                let i = cache.insert(pc, u).unwrap();
                let text = &cache.text[i];
                let at = text.start() + text.unit.text.sites[0].offset as u64;
                let end = text.start() + text.unit.text.code.len() as u64;
                addresses.push((pc, at, end));
            }
            assert!(cache.site(0).is_none());
            assert!(cache.site(u64::MAX).is_none());
            for &(pc, at, end) in &addresses {
                assert_eq!(cache.site(at).unwrap().0.pc, pc);
                assert_eq!(cache.site(end - 1).unwrap().0.pc, pc);
                assert!(cache.site(end).is_none());
            }
            cache.flush();
            assert!(addresses.iter().all(|&(_, at, _)| cache.site(at).is_none()));
        }
    }

    #[test]
    fn reuse_code_pages_after_flush() {
        let mut cache = Cache::reserved();
        let mut arena = Arena::new();
        for value in [0x11223344u32, 0x98765432] {
            let mut bytes = vec![0xb8];
            bytes.extend(value.to_le_bytes());
            bytes.extend([0x0f, 0x05]);
            let u = unit(Arch::X86, HOST, Features::default(), 0, cache.base(), |p| {
                bytes.get(p as usize..)
            })
            .unwrap();
            let index = cache.insert(0, u).unwrap();
            let mut state = State::default();
            assert_eq!(cache.enter(index, &mut state, &mut arena), Exit::Trap);
            assert_eq!(state.r[0], u64::from(value));
            cache.flush();
        }
    }

    #[test]
    fn link_unlink_and_flush() {
        let mut cache = Cache::default();
        let mut arena = Arena::new();
        let mut state = State::default();
        // JMP +6 from 0 to 8, then SYSCALL.
        let source = unit(Arch::X86, HOST, Features::default(), 0, 0, |p| {
            (p == 0).then_some(&[0xeb, 6][..])
        })
        .unwrap();
        let edge = source.links[0];
        let i = cache.insert(0, source).unwrap();
        assert_eq!(cache.enter(i, &mut state, &mut arena), Exit::Indirect);
        assert_eq!(state.pc, 8);
        let dest = unit(Arch::X86, HOST, Features::default(), 8, cache.base(), |p| {
            (p == 8).then_some(&[0x0f, 0x05][..])
        })
        .unwrap();
        cache.insert(8, dest).unwrap();
        assert_eq!(cache.enter(i, &mut state, &mut arena), Exit::Trap);
        assert_eq!(state.pc, 10);
        cache.text[i].patch(edge, None).unwrap();
        assert_eq!(cache.enter(i, &mut state, &mut arena), Exit::Indirect);
        assert_eq!(state.pc, 8);
        // JMP RAX, including a tag collision in the same lookup slot.
        let indirect = unit(
            Arch::X86,
            HOST,
            Features::default(),
            16,
            cache.base(),
            |p| (p == 16).then_some(&[0xff, 0xe0][..]),
        )
        .unwrap();
        let jump = cache.insert(16, indirect).unwrap();
        state.r[0] = 8;
        assert_eq!(cache.enter(jump, &mut state, &mut arena), Exit::Trap);
        state.r[0] += (SLOTS * 4) as u64;
        assert_eq!(cache.enter(jump, &mut state, &mut arena), Exit::Indirect);
        assert_eq!(state.pc, state.r[0]);
        cache.flush();
        assert_eq!(cache.base(), 0);
        assert_eq!(cache.get(8), None);
        assert!(cache.lookup.iter().all(|slot| *slot == [0, 0]));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn patched_ordered_transfers_resume_with_the_right_pc() {
        let mut cache = Cache::default();
        let mut arena = Arena::new();
        let bytes = [0x48, 0x89, 0x06, 0x48, 0x8b, 0x0e];
        let u = unit(
            Arch::X86,
            HOST,
            Features {
                rcpc: true,
                ..Features::default()
            },
            0,
            0,
            |p| bytes.get(p as usize..),
        )
        .unwrap();
        let i = cache.insert(0, u).unwrap();
        let text = &cache.text[i];
        assert_eq!(text.unit.alignment.len(), 2);
        for (&(offset, _), pc) in text.unit.alignment.iter().zip([0, 3]) {
            let host = text.entry() + offset - text.unit.entry;
            assert_eq!(
                cache
                    .site(host as u64)
                    .map(|(site, u)| (site.pc, u.guest == Arch::X86)),
                Some((pc, true))
            );
            assert!(cache.align(host as u64));
        }
        let mut buffer = [0u8; 9];
        let mut state = State::default();
        state.r[0] = 0x123456789abcdef0;
        state.r[6] = buffer.as_mut_ptr().wrapping_add(1) as u64;
        assert_eq!(cache.enter(i, &mut state, &mut arena), Exit::Indirect);
        assert_eq!(state.r[1], state.r[0]);
        assert_eq!(buffer[1..], state.r[0].to_le_bytes());
        assert_eq!(state.pc, 6)
    }

    #[test]
    fn packed_registers_survive_links_and_aliases() {
        // PADDUSB XMM15,XMM14 followed by PUNPCKHBW XMM15,XMM15.
        let mut cache = Cache::default();
        for (pc, bytes) in [
            (0, [0x66, 0x45, 0x0f, 0xdc, 0xfe]),
            (5, [0x66, 0x45, 0x0f, 0x68, 0xff]),
        ] {
            let u = unit(
                Arch::X86,
                HOST,
                Features::default(),
                pc,
                cache.base(),
                |p| (p == pc).then_some(&bytes[..]),
            )
            .unwrap();
            cache.insert(pc, u).unwrap();
        }
        let mut state = State::default();
        state.v[14] = [11, 0x8080808080808080];
        state.v[15] = [22, 0x8877665544332211];
        assert_eq!(
            cache.enter(0, &mut state, &mut Arena::new()),
            Exit::Indirect
        );
        assert_eq!(state.v[15], [0xc4c4b3b3a2a29191, 0xfffff7f7e6e6d5d5]);
        assert_eq!(state.v[14], [11, 0x8080808080808080]);
        assert_eq!(state.pc, 10);
    }

    #[test]
    fn branch_conditions_and_flag_homes_agree() {
        let mut arena = Arena::new();
        for cc in 0..16 {
            // CMP RAX,RBX; Jcc +2. Both targets leave the unit.
            let bytes = [0x48, 0x39, 0xd8, 0x70 | cc, 2];
            let mut cache = Cache::default();
            let u = unit(Arch::X86, HOST, Features::default(), 0, 0, |p| {
                bytes.get(p as usize..)
            })
            .unwrap();
            let index = cache.insert(0, u).unwrap();
            for x in [0u64, 1, 16, 1 << 63, u64::MAX] {
                for y in [0u64, 1, 255, (1 << 63) - 1, u64::MAX] {
                    let mut s = State::default();
                    s.r[0] = x;
                    s.r[3] = y;
                    let z = x.wrapping_sub(y);
                    let overflow = (x as i64).overflowing_sub(y as i64).1;
                    let parity = (z as u8).count_ones().is_multiple_of(2);
                    let flags = [
                        x < y,
                        x == y,
                        z >> 63 != 0,
                        overflow,
                        parity,
                        x & 15 < y & 15,
                    ];
                    let predicates = [
                        overflow,
                        x < y,
                        x == y,
                        x <= y,
                        z >> 63 != 0,
                        parity,
                        (x as i64) < (y as i64),
                        (x as i64) <= (y as i64),
                    ];
                    let taken = predicates[cc as usize / 2] ^ (cc & 1 != 0);
                    assert_eq!(cache.enter(index, &mut s, &mut arena), Exit::Indirect);
                    assert_eq!(s.pc, if taken { 7 } else { 5 }, "cc {cc} {x} {y}");
                    assert_eq!(s.flags[..6], flags.map(u64::from), "cc {cc} {x} {y}");
                }
            }
        }
    }

    #[test]
    fn paired_return_checks_the_guest_destination() {
        let mut arena = Arena::new();
        for (ret, expected) in [(0xd65f03c0, 8), (0xd65f0000, 0x1000)] {
            let mut cache = Cache::default();
            // BL 8; SVC #0; RET X30 (or RET X0 after a non-local exit).
            for (pc, word) in [(0, 0x94000002u32), (4, 0xd4000001), (8, ret)] {
                let bytes = word.to_le_bytes();
                let u = unit(
                    Arch::Arm,
                    HOST,
                    Features::default(),
                    pc,
                    cache.base(),
                    |p| (p == pc).then_some(&bytes[..]),
                )
                .unwrap();
                cache.insert(pc, u).unwrap();
            }
            let mut state = State::default();
            state.r[0] = 0x1000;
            let result = cache.enter(0, &mut state, &mut arena);
            assert_eq!(state.pc, expected);
            assert_eq!(
                result,
                if expected == 8 {
                    Exit::Trap
                } else {
                    Exit::Indirect
                }
            );
        }
    }

    #[test]
    fn stack_aliases_and_indirect_calls_sample_old_rsp() {
        for tso in [false, true] {
            for target in [0, 4] {
                let mut cache = Cache::default();
                let mut stack = [0u64; 4];
                let sp = stack.as_mut_ptr().wrapping_add(stack.len()) as u64;
                let mut state = State::default();
                state.r[0] = 0x1234;
                state.r[4] = sp;
                // PUSH RSP, POP RSP, CALL RAX or CALL RSP. With no
                // prediction target in the table the PC must reach State.
                let bytes = [0x54, 0x5c, 0xff, 0xd0 | target];
                let u = unit(
                    Arch::X86,
                    HOST,
                    Features {
                        tso,
                        ..Features::default()
                    },
                    0,
                    0,
                    |p| bytes.get(p as usize..),
                )
                .unwrap();
                let i = cache.insert(0, u).unwrap();
                let exit = cache.enter(i, &mut state, &mut Arena::new());
                assert_eq!(exit, Exit::Indirect);
                assert_eq!(state.pc, if target == 4 { sp } else { 0x1234 });
                assert_eq!(state.r[4], sp - 8);
                assert_eq!(stack[3], 4);
            }
        }
    }

    #[test]
    fn deep_recursion_can_drop_predictions() {
        // DEC EAX; JZ ret; CALL start; RET. Guest stack depth can
        // exceed the bounded host prediction stack.
        let bytes = [0xff, 0xc8, 0x74, 5, 0xe8, 0xf7, 0xff, 0xff, 0xff, 0xc3];
        let mut cache = Cache::default();
        for pc in [0, 9] {
            let u = unit(
                Arch::X86,
                HOST,
                Features {
                    tso: true,
                    ..Features::default()
                },
                pc,
                cache.base(),
                |p| bytes.get(p as usize..),
            )
            .unwrap();
            cache.insert(pc, u).unwrap();
        }
        let mut arena = Arena::new();
        let mut stack = [0u64; 600];
        stack[599] = 0x1000;
        let mut state = State::default();
        state.r[0] = 600;
        state.r[4] = stack.as_mut_ptr().wrapping_add(599) as u64;
        assert_eq!(cache.enter(0, &mut state, &mut arena), Exit::Indirect);
        assert_eq!(state.r[0], 0);
        assert_eq!(state.pc, 0x1000);
        assert_eq!(state.r[4], stack.as_ptr().wrapping_add(600) as u64);
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
#[test]
fn checked_division_preserves_inputs_until_the_quotient_fits() {
    use translate::{unit, Arch, Features};
    let mut arena = Arena::new();
    for (wide, signed, hi, lo, divisor, slow, success) in [
        (true, false, 0, u64::MAX, 7, false, true),
        (true, true, u64::MAX, 1 << 63, 1, false, true),
        (true, true, u64::MAX, 1 << 63, u64::MAX, true, false),
        (true, true, 0, 1 << 63, 2, true, true),
        (true, false, 1, 0, 2, true, true),
        (true, false, 2, 0, 2, true, false),
        (false, false, 1, 0, 2, false, true),
        (false, false, 2, 0, 2, true, false),
        (false, true, 1 << 31, 0, u64::MAX, true, false),
        (false, true, u64::MAX, 1 << 31, u64::MAX, true, false),
        (false, true, 0, 1, 1 << 32, true, false),
    ] {
        let mut bytes = vec![0x90];
        if wide {
            bytes.push(0x48);
        }
        bytes.extend([0xf7, if signed { 0xf9 } else { 0xf1 }]);
        let mut cache = Cache::default();
        let u = unit(Arch::X86, crate::HOST, Features::default(), 0, 0, |pc| {
            bytes.get(pc as usize..)
        })
        .unwrap();
        let Exit::Divide(d) = u.text.exit else {
            unreachable!()
        };
        let i = cache.insert(0, u).unwrap();
        let mut state = State {
            flags: [1, 0, 1, 1, 0, 1, 0],
            ..State::default()
        };
        state.r[..3].copy_from_slice(&[lo, divisor, hi]);
        let mut expected = state.clone();
        expected.divisor = divisor;
        expected.pc = 1;
        assert_eq!(d.complete(&mut expected).is_some(), success);
        let exit = cache.enter(i, &mut state, &mut arena);
        if slow {
            assert_eq!(exit, Exit::Divide(d));
            assert_eq!(state.pc, 1);
            assert_eq!(state.r[..3], [lo, divisor, hi]);
            assert_eq!(d.complete(&mut state).is_some(), success);
        } else {
            assert_eq!(exit, Exit::Indirect);
        }
        state.divisor = 0;
        expected.divisor = 0;
        assert_eq!(state, expected);
    }
}
