//! Attribute dynamic host instruction counts to guest forms. Counters
//! and both disassemblers are absent from the ordinary executable.

use crate::{elf::Image, HOST};
use iced_x86::{Decoder as Intel, DecoderOptions, Formatter, IntelFormatter, OpKind};
use std::collections::BTreeMap;
use translate::{
    profile::{instrument, Profile},
    Arch, Exit, Unit,
};
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Operand};

const HOT: usize = 3;

#[derive(Default)]
pub(crate) struct Report {
    units: Vec<(u64, Profile)>,
    calls: u64,
    divisions: u64,
    x87: u64,
    dispatches: u64,
}

fn lengths(arch: Arch, code: &[u8]) -> Vec<usize> {
    match arch {
        Arch::Arm => vec![4; code.len() / 4],
        Arch::X86 => Intel::new(64, code, DecoderOptions::NONE)
            .into_iter()
            .map(|i| {
                assert!(!i.is_invalid());
                i.len()
            })
            .collect(),
    }
}

fn disassemble(arch: Arch, pc: u64, bytes: &[u8]) -> (String, String) {
    match arch {
        Arch::X86 => {
            let i = Intel::with_ip(64, bytes, pc, DecoderOptions::NONE).decode();
            let mut asm = String::new();
            IntelFormatter::new().format(&i, &mut asm);
            let memory = if i.op_kinds().any(|kind| kind == OpKind::Memory) {
                " mem"
            } else {
                ""
            };
            (format!("{:?}{memory}", i.code()), asm)
        }
        Arch::Arm => {
            let Ok(i) = InstDecoder::default().decode(&mut U8Reader::new(bytes)) else {
                return ("unknown".into(), format!("{:02x?}", &bytes[..4]));
            };
            let mut form = format!("{:?}", i.opcode);
            for op in i.operands {
                match op {
                    Operand::Nothing => break,
                    Operand::Register(size, _) | Operand::RegisterOrSP(size, _) => {
                        form.push_str(&format!(" {size:?}"))
                    }
                    Operand::RegShift(_, _, size, _) => form.push_str(&format!(" {size:?}shift")),
                    _ => {
                        let kind = format!("{op:?}");
                        form.push(' ');
                        form.push_str(kind.split('(').next().unwrap());
                    }
                }
            }
            (form, i.to_string())
        }
    }
}

impl Report {
    pub(crate) fn install(&mut self, pc: u64, mut unit: Unit) -> Unit {
        let sizes = lengths(HOST, &unit.text.code);
        self.units.push((pc, instrument(&mut unit, HOST, &sizes)));
        unit
    }

    pub(crate) fn exit(&mut self, exit: Exit) {
        self.dispatches += 1;
        match exit {
            Exit::Trap => self.calls += 1,
            Exit::Divide(_) => self.divisions += 1,
            Exit::X87(_) => self.x87 += 1,
            _ => {}
        }
    }

    pub(crate) fn print(&self, guest: Arch, image: &Image<'_>) {
        let mut pcs = BTreeMap::<u64, [u64; 2]>::new();
        let mut hosts = 0;
        let mut guests = 0;
        let mut direct = 0;
        let mut indirect = 0;
        let mut hot = Vec::new();
        for (pc, p) in &self.units {
            let [d, i] = p.exits();
            direct += d;
            indirect += i;
            let work: u64 = p
                .runs
                .iter()
                .map(|r| r.hits() * r.instructions as u64)
                .sum();
            hosts += work;
            hot.push((work, pc, p));
            for (idx, hits) in p.guest_counts() {
                guests += hits;
                pcs.entry(p.text.sites[idx].pc).or_default()[0] += hits;
            }
            let mut at = 0;
            let fallback = p
                .text
                .sites
                .get(p.guest_counts().count())
                .map_or(p.text.code.len(), |s| s.offset);
            for size in lengths(HOST, &p.text.code) {
                if at < p.body_end() || at >= fallback {
                    if let Some(pc) = p.text.guest_pc(at) {
                        pcs.entry(pc).or_default()[1] += p.at(at);
                    }
                }
                at += size;
            }
        }
        let ratio = |h, g: u64| h as f64 / g.max(1) as f64;
        let other = self.dispatches - self.calls - self.divisions - self.x87 - direct - indirect;
        eprintln!("profile guest={guests} host={hosts} host/guest={:.3} units={} indirect={indirect} unlinked={direct} divide={} x87={} syscall={} other={other}", ratio(hosts, guests), self.units.len(), self.divisions, self.x87, self.calls);
        let mut forms = BTreeMap::<String, [u64; 2]>::new();
        for (pc, [g, h]) in pcs {
            let form = disassemble(guest, pc, image.at(pc).unwrap()).0;
            let count = forms.entry(form).or_default();
            count[0] += g;
            count[1] += h;
        }
        let mut rows: Vec<_> = forms.into_iter().filter(|(_, [g, _])| *g != 0).collect();
        rows.sort_by_key(|(_, [g, h])| std::cmp::Reverse(h.saturating_sub(*g)));
        for (form, [g, h]) in rows {
            eprintln!(
                "profile form guest={g} host={h} host/guest={:.2} {form}",
                ratio(h, g)
            );
        }
        hot.sort_by_key(|(work, ..)| std::cmp::Reverse(*work));
        for (work, pc, p) in hot.into_iter().take(HOT) {
            eprintln!("profile unit {pc:#x} entries={} host={work}", p.entries());
            for (idx, hits) in p.guest_counts().filter(|(_, hits)| *hits != 0) {
                let site = p.text.sites[idx];
                let end = p
                    .text
                    .sites
                    .get(idx + 1)
                    .map_or(p.body_end(), |s| s.offset.min(p.body_end()));
                let code = &p.text.code[site.offset..end];
                let mut at = 0;
                let mut host = Vec::new();
                for size in lengths(HOST, code) {
                    host.push(disassemble(HOST, (site.offset + at) as u64, &code[at..]).1);
                    at += size;
                }
                let asm = disassemble(guest, site.pc, image.at(site.pc).unwrap()).1;
                eprintln!(
                    "profile {hits:10} {:#x} {asm:32} | {}",
                    site.pc,
                    host.join(" ; ")
                );
            }
        }
    }
}

#[test]
fn back_edge_preserves_flags_and_counts_taken_and_untaken_paths() {
    // MOV EBX,7; DEC EBX; JNZ -4; SYSCALL
    let bytes = [0xbb, 7, 0, 0, 0, 0xff, 0xcb, 0x75, 0xfc, 0x0f, 5];
    let u = translate::unit(Arch::X86, HOST, Default::default(), 0, 0, |p| {
        bytes.get(p as usize..)
    })
    .unwrap();
    let mut report = Report::default();
    let mut cache = crate::dispatch::Cache::default();
    let i = cache.insert(0, report.install(0, u)).unwrap();
    let mut s = translate::State::default();
    assert_eq!(cache.enter(i, &mut s, &mut crate::Arena::new()), Exit::Trap);
    assert_eq!(s.r[3], 0);
    assert_eq!(s.flags[1], 1);
    let p = &report.units[0].1;
    assert_eq!(p.guest_counts().map(|(_, n)| n).sum::<u64>(), 16);
    assert_eq!(p.exits(), [0, 0]);
}

#[test]
#[cfg(target_arch = "aarch64")]
fn repeated_stores_count_elements_and_empty_invocations() {
    // Record the final RCX in RDX before SYSCALL replaces RCX with RIP.
    let bytes = [0xf3, 0xaa, 0x48, 0x89, 0xca, 0x0f, 5];
    let u = translate::unit(Arch::X86, HOST, Default::default(), 0, 0, |p| {
        bytes.get(p as usize..)
    })
    .unwrap();
    let mut report = Report::default();
    let mut cache = crate::dispatch::Cache::default();
    let i = cache.insert(0, report.install(0, u)).unwrap();
    let mut buffer = [0u8; 9];
    for count in [0, 1, 9] {
        let mut s = translate::State::default();
        s.r[0] = 42;
        s.r[1] = count;
        s.r[7] = buffer.as_mut_ptr() as u64;
        assert_eq!(cache.enter(i, &mut s, &mut crate::Arena::new()), Exit::Trap);
        assert_eq!(s.r[2], 0);
        assert_eq!(s.r[1], bytes.len() as u64);
    }
    assert_eq!(buffer, [42; 9]);
    let p = &report.units[0].1;
    assert_eq!(p.guest_counts().map(|(_, n)| n).sum::<u64>(), 17);
}

#[test]
#[cfg(target_arch = "aarch64")]
fn scalar_nan_path_is_charged_to_the_arithmetic_instruction() {
    // ADDSD XMM0,XMM1 followed by ADD EAX,ECX and SYSCALL.
    let bytes = [0xf2, 0x0f, 0x58, 0xc1, 0x01, 0xc8, 0x0f, 5];
    let u = translate::unit(Arch::X86, HOST, Default::default(), 0, 0, |p| {
        bytes.get(p as usize..)
    })
    .unwrap();
    let mut report = Report::default();
    let mut cache = crate::dispatch::Cache::default();
    let i = cache.insert(0, report.install(0, u)).unwrap();
    let p = &report.units[0].1;
    let stub = p.text.sites[p.guest_counts().count()];
    assert_eq!(stub.pc, 0);
    for input in [1.0f64.to_bits(), 0x7ff0_0000_0000_00ff] {
        let mut s = translate::State::default();
        s.v[0] = [input, 42];
        assert_eq!(cache.enter(i, &mut s, &mut crate::Arena::new()), Exit::Trap);
        assert_eq!(
            s.v[0],
            [
                input
                    | if f64::from_bits(input).is_nan() {
                        1 << 51
                    } else {
                        0
                    },
                42
            ]
        );
    }
    assert_eq!(p.at(stub.offset), 1);
    assert_eq!(p.guest_counts().map(|(_, n)| n).sum::<u64>(), 6);
}

#[test]
#[cfg(target_arch = "aarch64")]
fn grouped_copies_count_elements_including_the_tail() {
    #[repr(align(16))]
    struct Buffer([u8; 64]);
    let mut data = Buffer([0; 64]);
    data.0[..32].fill(7);
    let bytes = [0xf3, 0x48, 0xa5, 0x0f, 5];
    let features = translate::Features {
        private_memory: true,
        ..Default::default()
    };
    let u = translate::unit(Arch::X86, HOST, features, 0, 0, |p| bytes.get(p as usize..)).unwrap();
    let mut report = Report::default();
    let mut cache = crate::dispatch::Cache::default();
    let i = cache.insert(0, report.install(0, u)).unwrap();
    for count in 0..=4 {
        let mut s = translate::State::default();
        s.r[1] = count;
        s.r[6] = data.0.as_mut_ptr() as u64;
        s.r[7] = s.r[6] + 32;
        assert_eq!(cache.enter(i, &mut s, &mut crate::Arena::new()), Exit::Trap);
        assert_eq!(s.r[6], data.0.as_ptr() as u64 + 8 * count);
    }
    assert_eq!(data.0, [7; 64]);
    let p = &report.units[0].1;
    assert_eq!(p.guest_counts().next(), Some((0, 11)));
}
