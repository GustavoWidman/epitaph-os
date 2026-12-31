//! What a guest has, in the structures that a program reads and writes.

use abi::kvm::{
    CpuidEntry2, Dtable, Regs, Segment as Given, Sregs, VcpuEvents,
    KVM_CPUID_FLAG_SIGNIFCANT_INDEX, KVM_VCPUEVENT_VALID_NMI_PENDING, KVM_VCPUEVENT_VALID_SHADOW,
};
use abi::Pod;

use crate::{
    control::{Control, CR0_ET},
    cpuid::Entry,
    events::Waiting,
    run::Registers,
    svm::{At, Segment},
    Refused,
};

/// `RFLAGS`: this bit is always one.
const FLAGS_ALWAYS: u64 = 1 << 1;

/// The attributes of a segment, as [`Segment`] has them.
const SYSTEM: u16 = 1 << 4;
const PRESENT: u16 = 1 << 7;
const AVAILABLE: u16 = 1 << 8;
/// The limit counts pages.
const IN_PAGES: u16 = 1 << 11;
/// Of a task: the CPU is in it.
const BUSY: u16 = 1 << 1;

/// The registers that say how the guest reads addresses and code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Special {
    /// In the order of [`At`].
    pub segments: [Segment; 10],
    pub control: Control,
    pub cr2: u64,
    /// The rank below which it takes no interrupts.
    pub cr8: u64,
}

impl Special {
    /// As after a reset, 16 bytes below 4 GiB with the instruction pointer
    /// [`RESET_RIP`].
    pub fn at_reset() -> Special {
        let segment = |kind: u16| Segment {
            attributes: kind | PRESENT,
            limit: 0xffff,
            ..Segment::default()
        };
        let mut segments = [segment(SYSTEM | 3); 10];
        segments[At::Cs as usize] = Segment {
            selector: 0xf000,
            base: 0xffff_0000,
            ..segment(SYSTEM | 11)
        };
        for table in [At::Gdt, At::Idt] {
            segments[table as usize] = Segment {
                limit: 0xffff,
                ..Segment::default()
            };
        }
        segments[At::Ldt as usize] = segment(2);
        segments[At::Task as usize] = segment(11);
        Special {
            segments,
            control: Control {
                // The caches are off, as far as anybody looks at that.
                cr0: CR0_ET | 0b11 << 29,
                cr3: 0,
                cr4: 0,
                efer: 0,
            },
            cr2: 0,
            cr8: 0,
        }
    }
}

pub const RESET_RIP: u64 = 0xfff0;

pub fn regs_of(registers: &Registers) -> Regs {
    let [rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15] =
        registers.general;
    Regs {
        rax,
        rbx,
        rcx,
        rdx,
        rsi,
        rdi,
        rsp,
        rbp,
        r8,
        r9,
        r10,
        r11,
        r12,
        r13,
        r14,
        r15,
        rip: registers.rip,
        rflags: registers.flags,
    }
}

pub fn registers_of(regs: &Regs) -> Registers {
    Registers {
        general: [
            regs.rax, regs.rcx, regs.rdx, regs.rbx, regs.rsp, regs.rbp, regs.rsi, regs.rdi,
            regs.r8, regs.r9, regs.r10, regs.r11, regs.r12, regs.r13, regs.r14, regs.r15,
        ],
        rip: regs.rip,
        flags: regs.rflags | FLAGS_ALWAYS,
    }
}

fn given_of(segment: &Segment) -> Given {
    let has = |bits: u16| u8::from(segment.attributes & bits != 0);
    // Not every CPU keeps the bit, which the limit tells as well.
    let in_pages = has(IN_PAGES) | u8::from(segment.limit > 0xf_ffff);
    Given {
        base: segment.base,
        limit: segment.limit,
        selector: segment.selector,
        kind: segment.attributes as u8 & 0xf,
        present: has(PRESENT),
        dpl: (segment.attributes >> 5) as u8 & 3,
        db: has(Segment::IS_32_BITS),
        s: has(SYSTEM),
        l: has(Segment::IS_LONG),
        g: in_pages,
        avl: has(AVAILABLE),
        unusable: 1 - has(PRESENT),
        padding: 0,
    }
}

fn segment_of(given: &Given) -> Segment {
    let bit = |value: u8, bit: u16| if value & 1 != 0 { bit } else { 0 };
    let is_there = given.present & !given.unusable;
    Segment {
        selector: given.selector,
        attributes: u16::from(given.kind & 0xf)
            | bit(given.s, SYSTEM)
            | u16::from(given.dpl & 3) << 5
            | bit(is_there, PRESENT)
            | bit(given.avl, AVAILABLE)
            | bit(given.l, Segment::IS_LONG)
            | bit(given.db, Segment::IS_32_BITS)
            | bit(given.g, IN_PAGES),
        limit: given.limit,
        base: given.base,
    }
}

/// `interrupt` is one that waits.
pub fn sregs_of(special: &Special, apic_base: u64, interrupt: Option<u8>) -> Sregs {
    let segment = |at: At| given_of(&special.segments[at as usize]);
    let table = |at: At| {
        let segment = &special.segments[at as usize];
        Dtable {
            base: segment.base,
            limit: segment.limit as u16,
            padding: [0; 3],
        }
    };
    let mut interrupt_bitmap = [0; 4];
    if let Some(vector) = interrupt {
        interrupt_bitmap[usize::from(vector / 64)] = 1 << (vector % 64);
    }
    Sregs {
        cs: segment(At::Cs),
        ds: segment(At::Ds),
        es: segment(At::Es),
        fs: segment(At::Fs),
        gs: segment(At::Gs),
        ss: segment(At::Ss),
        tr: segment(At::Task),
        ldt: segment(At::Ldt),
        gdt: table(At::Gdt),
        idt: table(At::Idt),
        cr0: special.control.cr0,
        cr2: special.cr2,
        cr3: special.control.cr3,
        cr4: special.control.cr4,
        cr8: special.cr8,
        efer: special.control.efer,
        apic_base,
        interrupt_bitmap,
    }
}

pub fn special_of(sregs: &Sregs) -> Special {
    let table = |table: &Dtable| Segment {
        limit: table.limit.into(),
        base: table.base,
        ..Segment::default()
    };
    let mut task = segment_of(&sregs.tr);
    task.attributes |= BUSY;
    let segments = [
        segment_of(&sregs.es),
        segment_of(&sregs.cs),
        segment_of(&sregs.ss),
        segment_of(&sregs.ds),
        segment_of(&sregs.fs),
        segment_of(&sregs.gs),
        table(&sregs.gdt),
        segment_of(&sregs.ldt),
        table(&sregs.idt),
        task,
    ];
    Special {
        segments,
        control: Control {
            cr0: sregs.cr0 | CR0_ET,
            cr3: sregs.cr3,
            cr4: sregs.cr4,
            efer: sregs.efer,
        },
        cr2: sregs.cr2,
        cr8: sregs.cr8,
    }
}

/// The interrupt that waits by `sregs`, which has at most one.
pub fn interrupt_of(sregs: &Sregs) -> Option<u8> {
    let words = sregs.interrupt_bitmap.iter().enumerate();
    let mut last = words.filter(|(_, word)| **word != 0);
    let (at, word) = last.next_back()?;
    Some((at * 64) as u8 + word.ilog2() as u8)
}

/// `shadow` is as [`crate::events::Open`] has it.
pub fn events_of(waiting: &Waiting, shadow: bool) -> VcpuEvents {
    let (exception, interrupt) = (waiting.exception, waiting.interrupt);
    let error = exception.and_then(|(_, error)| error);
    VcpuEvents {
        exception_injected: exception.is_some().into(),
        exception_nr: exception.map_or(0, |(vector, _)| vector),
        exception_has_error_code: error.is_some().into(),
        exception_error_code: error.unwrap_or(0),
        interrupt_injected: interrupt.is_some().into(),
        interrupt_nr: interrupt.unwrap_or(0),
        interrupt_shadow: shadow.into(),
        nmi_injected: waiting.has_nmi.into(),
        nmi_pending: waiting.nmis,
        nmi_masked: waiting.in_nmi.into(),
        flags: KVM_VCPUEVENT_VALID_NMI_PENDING | KVM_VCPUEVENT_VALID_SHADOW,
        ..VcpuEvents::zeroed()
    }
}

/// What waits by `events`, as `old` does where they do not say, and whether
/// there is a shadow, if they do. No CPU starts by the interrupt of another
/// here, and none has SMM. An exception that is only `pending` counts for
/// nothing, as in Linux without the flag that tells more of it.
pub fn waiting_of(events: &VcpuEvents, old: &Waiting) -> Result<(Waiting, Option<bool>), Refused> {
    let has = |flag: u32| events.flags & flag != 0;
    let known = KVM_VCPUEVENT_VALID_NMI_PENDING | KVM_VCPUEVENT_VALID_SHADOW;
    let vector = events.exception_nr;
    let has_exception = events.exception_injected != 0;
    let is_wrong = events.flags & !known != 0
        // An NMI has a flag of its own.
        || has_exception && (vector > 31 || vector == 2)
        || events.smi != [0; 4]
        || events.triple_fault_pending != 0;
    if is_wrong {
        return Err(Refused);
    }
    let error = (events.exception_has_error_code != 0).then_some(events.exception_error_code);
    let waiting = Waiting {
        exception: has_exception.then_some((vector, error)),
        interrupt: (events.interrupt_injected != 0).then_some(events.interrupt_nr),
        has_nmi: events.nmi_injected != 0,
        nmis: match has(KVM_VCPUEVENT_VALID_NMI_PENDING) {
            true => events.nmi_pending,
            false => old.nmis,
        },
        in_nmi: events.nmi_masked != 0,
    };
    let shadow = has(KVM_VCPUEVENT_VALID_SHADOW).then_some(events.interrupt_shadow != 0);
    Ok((waiting, shadow))
}

pub fn cpuid_of(entry: &Entry) -> CpuidEntry2 {
    let [eax, ebx, ecx, edx] = entry.words;
    CpuidEntry2 {
        function: entry.leaf,
        index: entry.part,
        flags: match entry.has_parts {
            true => KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
            false => 0,
        },
        eax,
        ebx,
        ecx,
        edx,
        padding: [0; 3],
    }
}

pub fn entry_of(given: &CpuidEntry2) -> Entry {
    Entry {
        leaf: given.function,
        part: given.index,
        has_parts: given.flags & KVM_CPUID_FLAG_SIGNIFCANT_INDEX != 0,
        words: [given.eax, given.ebx, given.ecx, given.edx],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes that all differ from their neighbours.
    fn counted<T: Pod>() -> T {
        let bytes: std::vec::Vec<u8> = (1..=size_of::<T>()).map(|at| at as u8).collect();
        T::read_from(&bytes).unwrap()
    }

    #[test]
    fn registers_come_back_as_they_were() {
        let regs: Regs = counted();
        let registers = registers_of(&regs);
        assert_eq!(registers.general[1], regs.rcx);
        assert_eq!(registers.general[3], regs.rbx);
        let always = Regs {
            rflags: regs.rflags | 2,
            ..regs
        };
        assert_eq!(regs_of(&registers), always);
    }

    #[test]
    fn segments_come_back_as_they_were() {
        let flat = Given {
            limit: u32::MAX,
            kind: 0xb,
            present: 1,
            dpl: 3,
            s: 1,
            l: 1,
            g: 1,
            selector: 0x33,
            ..Given::zeroed()
        };
        assert_eq!(segment_of(&flat).attributes, 0xafb);
        let none = Given {
            unusable: 1,
            ..Given::zeroed()
        };
        let small = Given {
            base: 0x1234_5678_9abc,
            limit: 0xffff,
            kind: 3,
            present: 1,
            s: 1,
            db: 1,
            avl: 1,
            ..Given::zeroed()
        };
        for given in [flat, none, small] {
            assert_eq!(given_of(&segment_of(&given)), given);
        }
        // Present and unusable is no segment, and the limit tells pages.
        let hidden = Given {
            unusable: 1,
            g: 0,
            ..flat
        };
        assert_eq!(
            given_of(&segment_of(&hidden)),
            Given {
                present: 0,
                g: 1,
                ..hidden
            }
        );
    }

    #[test]
    fn special_registers_come_back_as_they_were() {
        let mut sregs = Sregs::zeroed();
        let parts = [
            &mut sregs.cs,
            &mut sregs.ds,
            &mut sregs.es,
            &mut sregs.fs,
            &mut sregs.gs,
            &mut sregs.ss,
            &mut sregs.tr,
            &mut sregs.ldt,
        ];
        for (at, segment) in parts.into_iter().enumerate() {
            segment.base = 0x1000 * at as u64;
            segment.selector = 8 * at as u16;
            segment.present = 1;
            segment.kind = 0xb;
        }
        (sregs.gdt.base, sregs.gdt.limit) = (0x11, 0x12);
        (sregs.idt.base, sregs.idt.limit) = (0x21, 0x22);
        (sregs.cr0, sregs.cr2, sregs.cr3) = (0x11, 2, 3);
        (sregs.cr4, sregs.cr8, sregs.efer) = (4, 8, 0x500);
        sregs.apic_base = 0xfee0_0900;
        sregs.interrupt_bitmap[3] = 1 << 7;
        assert_eq!(interrupt_of(&sregs), Some(199));
        assert_eq!(sregs_of(&special_of(&sregs), 0xfee0_0900, Some(199)), sregs);
    }

    #[test]
    fn events_come_back_as_they_were() {
        let nothing = Waiting::default();
        let all = Waiting {
            exception: Some((14, Some(6))),
            interrupt: Some(0),
            has_nmi: true,
            nmis: 1,
            in_nmi: true,
        };
        let breakpoint = Waiting {
            exception: Some((3, None)),
            ..nothing
        };
        for waiting in [nothing, all, breakpoint] {
            let events = events_of(&waiting, true);
            assert_eq!(waiting_of(&events, &nothing), Ok((waiting, Some(true))));
        }
        // What the flags leave out stays.
        let events = VcpuEvents {
            flags: 0,
            nmi_pending: 0,
            ..events_of(&all, true)
        };
        assert_eq!(waiting_of(&events, &all), Ok((all, None)));
        let events = VcpuEvents {
            exception_pending: 1,
            exception_nr: 14,
            ..events_of(&nothing, true)
        };
        assert_eq!(waiting_of(&events, &all), Ok((nothing, Some(true))));

        let fine = events_of(&all, false);
        let changes: [fn(&mut VcpuEvents); 5] = [
            |events| events.flags |= 1 << 31,
            |events| events.exception_nr = 32,
            |events| events.exception_nr = 2,
            |events| events.smi[1] = 1,
            |events| events.triple_fault_pending = 1,
        ];
        for change in changes {
            let mut events = fine;
            change(&mut events);
            assert_eq!(waiting_of(&events, &all), Err(Refused));
        }
    }

    #[test]
    fn a_reset_leaves_the_registers_of_real_mode() {
        let special = Special::at_reset();
        let sregs = sregs_of(&special, 0, None);
        assert_eq!(special_of(&sregs), special);
        assert_eq!((sregs.cs.kind, sregs.ss.kind), (11, 3));
        assert_eq!((sregs.tr.kind, sregs.ldt.kind, sregs.tr.s), (11, 2, 0));
        assert_eq!(sregs.cs.base + RESET_RIP, 0xffff_fff0);
        assert_eq!((sregs.cr0, sregs.idt.limit), (0x6000_0010, 0xffff));
    }

    #[test]
    fn what_cpuid_says_comes_back_as_it_was() {
        for has_parts in [false, true] {
            let entry = Entry {
                leaf: 7,
                part: 1,
                has_parts,
                words: [1, 2, 3, 4],
            };
            assert_eq!(entry_of(&cpuid_of(&entry)), entry);
        }
    }
}
