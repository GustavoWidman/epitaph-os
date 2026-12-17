use crate::memory::Text;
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
}

fn slot(pc: u64) -> usize {
    (pc as usize >> 2) % SLOTS
}

impl Cache {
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
    }

    pub(crate) fn insert(&mut self, pc: u64, unit: Unit) -> Result<usize> {
        let index = self.text.len();
        let text = Text::new(unit)?;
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

    pub(crate) fn enter(&self, index: usize, state: &mut State) -> Exit {
        let token = crate::fault::during(self, || self.text[index].enter(state, &self.lookup));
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
        {
            let mut cache = Cache::default();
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
        let mut cache = Cache::default();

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
            assert_eq!(cache.enter(index, &mut state), Exit::Trap);
            assert_eq!(state.r[0], u64::from(value));
            cache.flush();
        }
    }

    #[test]
    fn link_unlink_and_flush() {
        let mut cache = Cache::default();

        let mut state = State::default();
        // JMP +6 from 0 to 8, then SYSCALL.
        let source = unit(Arch::X86, HOST, Features::default(), 0, 0, |p| {
            (p == 0).then_some(&[0xeb, 6][..])
        })
        .unwrap();
        let edge = source.links[0];
        let i = cache.insert(0, source).unwrap();
        assert_eq!(cache.enter(i, &mut state), Exit::Indirect);
        assert_eq!(state.pc, 8);
        let dest = unit(Arch::X86, HOST, Features::default(), 8, cache.base(), |p| {
            (p == 8).then_some(&[0x0f, 0x05][..])
        })
        .unwrap();
        cache.insert(8, dest).unwrap();
        assert_eq!(cache.enter(i, &mut state), Exit::Trap);
        assert_eq!(state.pc, 10);
        cache.text[i].patch(edge, None).unwrap();
        assert_eq!(cache.enter(i, &mut state), Exit::Indirect);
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
        assert_eq!(cache.enter(jump, &mut state), Exit::Trap);
        state.r[0] += (SLOTS * 4) as u64;
        assert_eq!(cache.enter(jump, &mut state), Exit::Indirect);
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
        assert_eq!(cache.enter(i, &mut state), Exit::Indirect);
        assert_eq!(state.r[1], state.r[0]);
        assert_eq!(buffer[1..], state.r[0].to_le_bytes());
        assert_eq!(state.pc, 6)
    }

    #[test]
    #[cfg(all(feature = "profile", target_arch = "aarch64"))]
    fn counted_register_operation() {
        let code = [0x48, 0x01, 0xc8, 0xcc]; // ADD RAX,RCX, then INT3.
        let mut unit = unit(Arch::X86, HOST, Features::default(), 0, 0, |p| {
            code.get(p as usize..)
        })
        .unwrap();
        let profile = translate::profile::instrument(&mut unit, HOST, &[]);
        let mut cache = Cache::default();
        let index = cache.insert(0, unit).unwrap();
        for n in 1..=64 {
            let mut state = State::default();
            state.r[0] = u64::MAX;
            state.r[1] = n;
            assert_eq!(cache.enter(index, &mut state), Exit::Breakpoint);
            assert_eq!(state.r[0], n - 1);
            assert_eq!(state.flags[0], 1);
            assert_eq!(profile.entries(), n);
        }
    }

    #[test]
    fn selected_memory_forms_and_high_halves() {
        fn run(bytes: &[u8], s: &mut State, features: Features) {
            let mut cache = Cache::default();
            // INT3 preserves RCX so paired loads and scaled indices remain observable.
            let code = [bytes, &[0xcc]].concat();
            let u = unit(Arch::X86, HOST, features, 0, cache.base(), |pc| {
                code.get(pc as usize..)
            })
            .unwrap();
            let entry = cache.insert(0, u).unwrap();
            s.pc = 0;
            assert_eq!(cache.enter(entry, s), Exit::Breakpoint);
            assert_eq!(s.pc, code.len() as u64);
        }
        let mut s = State::default();
        let private = Features {
            private_memory: true,
            ..Default::default()
        };
        let mut data = [0x1234u64, 0x4567, 0x789a, 0xbcde, 0xa, 0xb, 0xc, 0xd];
        s.r[6] = data.as_mut_ptr() as u64;
        // Repeated indexed loads can share their address only until EAX changes.
        run(
            &[
                0x0f, 0x10, 4, 6, 0x0f, 0x10, 12, 6, 0xb8, 8, 0, 0, 0, 0x0f, 0x10, 20, 6,
            ],
            &mut s,
            private,
        );
        assert_eq!(
            s.v[..3],
            [[data[0], data[1]], [data[0], data[1]], [data[1], data[2]]]
        );
        for (op, dup, local) in [
            (0x8b, false, true),
            (0x89, true, true),
            (0x8b, true, true),
            (0x89, false, false),
        ] {
            let mut code = Vec::new();
            s.r[..4].copy_from_slice(&[1, 2, 3, 4]);
            data = [8, 9, 10, 11, 12, 13, 14, 15];
            let mut registers = s.r;
            let mut memory = data;
            for n in 0..8 {
                let r = if dup { 0 } else { n % 4 };
                code.extend([0x48, op, 0x46 | (r << 3), n * 8]);
                if op == 0x8b {
                    registers[r as usize] = memory[n as usize];
                } else {
                    memory[n as usize] = registers[r as usize];
                }
            }
            s.r[6] = data.as_mut_ptr() as u64;
            run(
                &code,
                &mut s,
                Features {
                    private_memory: local,
                    ..Default::default()
                },
            );
            assert_eq!(s.r[..4], registers[..4]);
            assert_eq!(data, memory);
        }
        let mut page = vec![0u8; 0x8010];
        s.r[6] = page.as_mut_ptr() as u64;
        for (sib, scale) in [(0x8e, 4), (0xce, 8)] {
            s.r[1] = 3;
            page[3 * scale..3 * scale + 4].copy_from_slice(&0xfedc1234u32.to_le_bytes());
            run(&[0x8b, 0x0c, sib], &mut s, private);
            assert_eq!(s.r[1], 0xfedc1234);
        }
        for offset in [0x7ff8u32, 0x8000, 257] {
            let mut code = vec![0x48, 0x89, 0x86];
            code.extend(offset.to_le_bytes());
            s.r[0] = u64::from(offset) * 0x123456789;
            run(&code, &mut s, private);
            let start = offset as usize;
            assert_eq!(page[start..start + 8], s.r[0].to_le_bytes());
            code[1] = 0x8b;
            s.r[0] = 0;
            run(&code, &mut s, private);
            assert_eq!(s.r[0], u64::from(offset) * 0x123456789);
        }
        for n in [1, 8] {
            for half in [0, 16] {
                s.v[half] = [0xffff_ffff, 0x1234_5678_ffff_fffe];
                s.v[half + 1] = [1, 0x1000_0000_0000_0003];
            }
            run(&[0xc5, 0xfd, 0xfe, 0xc1].repeat(n), &mut s, private);
            for half in [0, 16] {
                assert_eq!(
                    s.v[half],
                    [
                        n as u64 - 1,
                        ((0x1234_5678 + n as u64 * 0x1000_0000) << 32) | (3 * n as u64 - 2)
                    ]
                );
                assert_eq!(s.v[half + 1], [1, 0x1000_0000_0000_0003]);
            }
        }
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
        assert_eq!(cache.enter(0, &mut state), Exit::Indirect);
        assert_eq!(state.v[15], [0xc4c4b3b3a2a29191, 0xfffff7f7e6e6d5d5]);
        assert_eq!(state.v[14], [11, 0x8080808080808080]);
        assert_eq!(state.pc, 10);
    }

    #[test]
    fn branch_conditions_and_flag_homes_agree() {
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
                    assert_eq!(cache.enter(index, &mut s), Exit::Indirect);
                    assert_eq!(s.pc, if taken { 7 } else { 5 }, "cc {cc} {x} {y}");
                    assert_eq!(s.flags[..6], flags.map(u64::from), "cc {cc} {x} {y}");
                }
            }
        }
    }

    #[test]
    fn paired_return_checks_the_guest_destination() {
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
            let result = cache.enter(0, &mut state);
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
                let exit = cache.enter(i, &mut state);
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

        let mut stack = [0u64; 600];
        stack[599] = 0x1000;
        let mut state = State::default();
        state.r[0] = 600;
        state.r[4] = stack.as_mut_ptr().wrapping_add(599) as u64;
        assert_eq!(cache.enter(0, &mut state), Exit::Indirect);
        assert_eq!(state.r[0], 0);
        assert_eq!(state.pc, 0x1000);
        assert_eq!(state.r[4], stack.as_ptr().wrapping_add(600) as u64);
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
#[test]
fn checked_division_preserves_inputs_until_the_quotient_fits() {
    use translate::{unit, Arch, Features};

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
        let exit = cache.enter(i, &mut state);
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

#[cfg(test)]
mod notifications {
    use super::*;
    use crate::HOST;
    use std::time::Instant;
    use translate::{unit, Arch, Features};

    // A scratch word inside State stands in for Area.state. These programs
    // have no FMA operations, so no other code touches that word.
    const OFFSET: u16 = std::mem::offset_of!(State, fma_input) as u16;
    // SUB RDX,1 / JNZ start / SYSCALL.
    const COUNT: &[u8] = &[0x48, 0x83, 0xea, 1, 0x75, 0xfa, 0x0f, 0x05];

    fn program(bytes: &[u8], poll: bool) -> Cache {
        let mut cache = Cache::default();
        let features = Features {
            signal: poll.then_some(OFFSET),
            ..Features::default()
        };
        let u = unit(Arch::X86, HOST, features, 0, 0, |pc| {
            bytes.get(pc as usize..)
        })
        .unwrap();
        cache.insert(0, u).unwrap();
        cache
    }

    #[test]
    fn pending_notification_leaves_with_the_target_pc() {
        for bytes in [COUNT, &[0xff, 0xe0]] {
            let mut cache = program(bytes, true);
            let mut state = State::default();
            state.r[2] = 27;
            state.fma_input[0] = 1;
            state.pc = 999;
            // Populate a table hit for JMP RAX. The target is this unit.
            assert_eq!(cache.get(0), Some(0));
            assert_eq!(cache.enter(0, &mut state), Exit::Indirect);
            assert_eq!(state.pc, 0);
            assert_eq!(state.r[2], 27);
        }
    }

    #[test]
    #[ignore = "times a generated loop on an idle host"]
    fn poll_cost() {
        const COUNTDOWN: u64 = 100_000_000;
        let versions = [program(COUNT, false), program(COUNT, true)];
        let mut samples = [Vec::new(), Vec::new()];
        for round in 0..12 {
            for n in [round % 2, 1 - round % 2] {
                let mut state = State::default();
                state.r[2] = COUNTDOWN;
                let start = Instant::now();
                assert_eq!(versions[n].enter(0, &mut state), Exit::Trap);
                let elapsed = start.elapsed();
                assert_eq!(state.r[2], 0);
                if round != 0 {
                    samples[n].push(elapsed.as_nanos());
                }
            }
        }
        for (i, times) in samples.iter_mut().enumerate() {
            times.sort_unstable();
            println!(
                "poll {} median {} ns per {COUNTDOWN} iterations",
                i,
                times[times.len() / 2]
            );
        }
    }
}
