//! What AMD's CPUs share with a kernel that has them run a guest: the control
//! block, the maps of what the guest may do without it, and the tags of its
//! translations.

use core::mem::{offset_of, size_of};

use crate::{cpuid::Allowed, events::Event, msr::Own};

/// Why the CPU left a guest. Most of these are at the same time the number of
/// the bit that has it do so, see [`Control::intercept`].
pub mod exit {
    /// The first of 16 for reads of control registers, and of 16 for writes.
    pub const READ_CR: u64 = 0x00;
    pub const WRITE_CR: u64 = 0x10;
    /// The first of 32.
    pub const EXCEPTION: u64 = 0x40;
    pub const INTERRUPT: u64 = 0x60;
    pub const NMI: u64 = 0x61;
    pub const SMI: u64 = 0x62;
    /// The guest takes interrupts.
    pub const OPEN: u64 = 0x64;
    /// A write of `CR0` that changes more than `TS` and `MP`.
    pub const WRITE_CR0: u64 = 0x65;
    pub const RDPMC: u64 = 0x6f;
    pub const CPUID: u64 = 0x72;
    pub const RSM: u64 = 0x73;
    pub const IRET: u64 = 0x74;
    pub const INVD: u64 = 0x76;
    pub const HLT: u64 = 0x78;
    pub const INVLPGA: u64 = 0x7a;
    pub const PORT: u64 = 0x7b;
    pub const MSR: u64 = 0x7c;
    pub const TASK_SWITCH: u64 = 0x7d;
    pub const SHUTDOWN: u64 = 0x7f;
    pub const VMRUN: u64 = 0x80;
    pub const VMMCALL: u64 = 0x81;
    pub const VMLOAD: u64 = 0x82;
    pub const VMSAVE: u64 = 0x83;
    pub const STGI: u64 = 0x84;
    pub const CLGI: u64 = 0x85;
    pub const SKINIT: u64 = 0x86;
    pub const WBINVD: u64 = 0x89;
    pub const MONITOR: u64 = 0x8a;
    pub const MWAIT: u64 = 0x8b;
    pub const MWAIT_ARMED: u64 = 0x8c;
    pub const XSETBV: u64 = 0x8d;
    pub const RDPRU: u64 = 0x8e;
    /// The guest's memory is not there, or not so.
    pub const MEMORY: u64 = 0x400;
    /// The CPU does not enter a guest that is like this.
    pub const REFUSED: u64 = !0;

    /// Always. What the guest does by itself is not here: page faults, `CR3`,
    /// `invlpg`, `rdtsc` and `pause`.
    ///
    /// A guest could have the CPU deliver an alignment check or a debug
    /// exception inside itself for ever, and no interrupt would get through.
    pub(super) const ALWAYS: [u64; 31] = [
        WRITE_CR + 4,
        EXCEPTION + super::DEBUG as u64,
        EXCEPTION + super::ALIGNMENT as u64,
        EXCEPTION + super::MACHINE_CHECK as u64,
        INTERRUPT,
        NMI,
        SMI,
        WRITE_CR0,
        RDPMC,
        CPUID,
        RSM,
        INVD,
        HLT,
        INVLPGA,
        PORT,
        MSR,
        TASK_SWITCH,
        SHUTDOWN,
        VMRUN,
        VMMCALL,
        VMLOAD,
        VMSAVE,
        STGI,
        CLGI,
        SKINIT,
        WBINVD,
        MONITOR,
        MWAIT,
        MWAIT_ARMED,
        XSETBV,
        RDPRU,
    ];
}

/// In `RFLAGS`: the guest takes interrupts.
pub const FLAGS_INTERRUPTS: u64 = 1 << 9;

pub const DEBUG: u8 = 1;
pub const ALIGNMENT: u8 = 17;
pub const MACHINE_CHECK: u8 = 18;

/// In [`Control::exit_info`] of [`exit::MEMORY`]: the guest wanted to store.
pub const MEMORY_STORE: u64 = 1 << 1;
/// The same: the CPU was in the guest's page tables, and not at what they lead
/// to.
pub const MEMORY_OF_TABLES: u64 = 1 << 33;

/// The control block. The CPU reads the first part when it enters the guest and
/// writes why it left it. The second it loads and stores.
#[repr(C, align(4096))]
pub struct Block {
    pub control: Control,
    pub state: State,
    _unused: [u64; 291],
}

#[repr(C)]
pub struct Control {
    intercepts: [u32; 6],
    _unused_18: [u32; 9],
    pause_threshold: u16,
    pause_count: u16,
    /// Where the maps are, of [`PORT_MAP`] and [`MSR_MAP`] bytes.
    pub ports: u64,
    pub msrs: u64,
    pub tsc_offset: u64,
    /// The tag of the guest's translations. The kernel's is 0.
    pub tag: u32,
    /// 1 has the CPU drop all translations, of every tag.
    pub flush: u32,
    interrupt_control: u32,
    interrupt_vector: u32,
    /// The first bit is that the guest is right behind an instruction that no
    /// interrupt comes behind.
    shadow: u64,
    pub exit_code: u64,
    pub exit_info: [u64; 2],
    broken_off: u64,
    /// The first bit is that [`Control::root`] counts.
    nested: u64,
    _unused_98: [u64; 2],
    inject: u64,
    /// The first table of the guest's memory.
    pub root: u64,
    extensions: u64,
    /// The parts that did not change since the CPU had them: none.
    clean: u64,
    /// What comes after the instruction that the guest was left for, on a CPU
    /// that says so.
    pub next_rip: u64,
    _unused_d0: [u64; 102],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub selector: u16,
    /// The bits 40 to 47 and 52 to 55 of a descriptor.
    pub attributes: u16,
    pub limit: u32,
    pub base: u64,
}

impl Segment {
    /// The code runs with 64 bits.
    pub const IS_LONG: u16 = 1 << 9;
    /// Code or a stack of 32 bits, and not 16.
    pub const IS_32_BITS: u16 = 1 << 10;
    /// Those that there are.
    pub const ATTRIBUTES: u16 = 0xfff;
}

/// The segments, as [`State::segments`] has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
    Gdt,
    Ldt,
    Idt,
    Task,
}

#[repr(C)]
pub struct State {
    pub segments: [Segment; 10],
    _unused_a0: [u8; 43],
    /// How privileged the code is, from 0 to 3.
    pub level: u8,
    _unused_cc: [u8; 4],
    pub efer: u64,
    _unused_d8: [u64; 14],
    pub cr4: u64,
    pub cr3: u64,
    pub cr0: u64,
    pub dr7: u64,
    pub dr6: u64,
    pub rflags: u64,
    pub rip: u64,
    _unused_180: [u64; 11],
    pub rsp: u64,
    _unused_1e0: [u64; 3],
    pub rax: u64,
    star: u64,
    long_star: u64,
    compat_star: u64,
    flag_mask: u64,
    kernel_gs_base: u64,
    sysenter_cs: u64,
    sysenter_esp: u64,
    sysenter_eip: u64,
    pub cr2: u64,
    _unused_248: [u64; 4],
    pub pat: u64,
    _unused_270: [u64; 14],
    speculation: u64,
}

const _: () = {
    assert!(size_of::<Block>() == 4096);
    assert!(size_of::<Control>() == 0x400 && offset_of!(Block, state) == 0x400);
    assert!(offset_of!(Control, ports) == 0x40);
    assert!(offset_of!(Control, tag) == 0x58);
    assert!(offset_of!(Control, exit_code) == 0x70);
    assert!(offset_of!(Control, broken_off) == 0x88);
    assert!(offset_of!(Control, inject) == 0xa8);
    assert!(offset_of!(Control, next_rip) == 0xc8);
    assert!(offset_of!(State, level) == 0xcb);
    assert!(offset_of!(State, efer) == 0xd0);
    assert!(offset_of!(State, cr4) == 0x148);
    assert!(offset_of!(State, rip) == 0x178);
    assert!(offset_of!(State, rsp) == 0x1d8);
    assert!(offset_of!(State, rax) == 0x1f8);
    assert!(offset_of!(State, cr2) == 0x240);
    assert!(offset_of!(State, pat) == 0x268);
    assert!(offset_of!(State, speculation) == 0x2e0);
};

/// In `interrupt_control`: an interrupt waits that only [`exit::OPEN`] sees.
/// It has the highest rank, whatever `CR8` says.
const WAITS: u32 = 1 << 8 | 0xf << 16 | 1 << 20;
const CR8: u32 = 0xf;
/// The kernel's `RFLAGS.IF` decides about interrupts, not the guest's.
const KERNEL_MASKS: u32 = 1 << 24;

const IS_VALID: u64 = 1 << 31;
const HAS_ERROR: u64 = 1 << 11;
const KIND: u64 = 7 << 8;
const INTERRUPT: u64 = 0 << 8;
const NMI: u64 = 2 << 8;
const EXCEPTION: u64 = 3 << 8;
const NMI_VECTOR: u64 = 2;
/// Of `int3` and `into`, which are instructions.
const OF_INSTRUCTIONS: [u8; 2] = [3, 4];

impl Control {
    /// What holds for every guest, in a block of zeros.
    pub fn set_up(&mut self) {
        for code in exit::ALWAYS {
            self.intercept(code, true);
        }
        self.interrupt_control = KERNEL_MASKS;
        self.nested = 1;
    }

    /// Whether the CPU leaves the guest for `code`.
    pub fn intercept(&mut self, code: u64, is_on: bool) {
        let word = &mut self.intercepts[code as usize / 32];
        let bit = 1 << (code % 32);
        *word = if is_on { *word | bit } else { *word & !bit };
    }

    /// Leaves the guest once it takes interrupts.
    pub fn leave_when_open(&mut self, is_on: bool) {
        self.intercept(exit::OPEN, is_on);
        self.interrupt_control &= !WAITS;
        if is_on {
            self.interrupt_control |= WAITS;
        }
    }

    /// The rank below which the guest takes no interrupts.
    pub fn cr8(&self) -> u64 {
        u64::from(self.interrupt_control & CR8)
    }

    pub fn set_cr8(&mut self, rank: u64) {
        self.interrupt_control = self.interrupt_control & !CR8 | rank as u32 & CR8;
    }

    pub fn has_shadow(&self) -> bool {
        self.shadow & 1 != 0
    }

    pub fn set_shadow(&mut self, is_there: bool) {
        self.shadow = is_there.into();
    }

    /// The guest is past the instruction that no interrupt comes behind.
    pub fn end_shadow(&mut self) {
        self.shadow = 0;
    }

    /// Has the guest start with the handler of `event`.
    pub fn inject(&mut self, event: Option<Event>) {
        self.inject = event.map_or(0, |event| {
            IS_VALID
                | match event {
                    Event::Interrupt(vector) => INTERRUPT | u64::from(vector),
                    Event::Nmi => NMI | NMI_VECTOR,
                    Event::Exception(vector, None) => EXCEPTION | u64::from(vector),
                    Event::Exception(vector, Some(error)) => {
                        EXCEPTION | HAS_ERROR | u64::from(vector) | u64::from(error) << 32
                    }
                }
        });
    }

    /// The event on whose way to the handler the guest was left. One that an
    /// instruction made comes again with it.
    pub fn broken_off(&self) -> Option<Event> {
        let what = self.broken_off;
        if what & IS_VALID == 0 {
            return None;
        }
        let vector = what as u8;
        match what & KIND {
            INTERRUPT => Some(Event::Interrupt(vector)),
            NMI => Some(Event::Nmi),
            EXCEPTION if !OF_INSTRUCTIONS.contains(&vector) => {
                let error = (what & HAS_ERROR != 0).then_some((what >> 32) as u32);
                Some(Event::Exception(vector, error))
            }
            _ => None,
        }
    }
}

impl State {
    pub fn segment(&mut self, at: At) -> &mut Segment {
        &mut self.segments[at as usize]
    }

    /// The register that the CPU switches for the guest.
    pub fn own(&self, register: Own) -> u64 {
        match register {
            Own::SysenterCs => self.sysenter_cs,
            Own::SysenterEsp => self.sysenter_esp,
            Own::SysenterEip => self.sysenter_eip,
            Own::SpecCtrl => self.speculation,
            Own::Star => self.star,
            Own::LongStar => self.long_star,
            Own::CompatStar => self.compat_star,
            Own::FlagMask => self.flag_mask,
            Own::KernelGsBase => self.kernel_gs_base,
            Own::FsBase => self.segments[At::Fs as usize].base,
            Own::GsBase => self.segments[At::Gs as usize].base,
        }
    }

    pub fn own_mut(&mut self, register: Own) -> &mut u64 {
        match register {
            Own::SysenterCs => &mut self.sysenter_cs,
            Own::SysenterEsp => &mut self.sysenter_esp,
            Own::SysenterEip => &mut self.sysenter_eip,
            Own::SpecCtrl => &mut self.speculation,
            Own::Star => &mut self.star,
            Own::LongStar => &mut self.long_star,
            Own::CompatStar => &mut self.compat_star,
            Own::FlagMask => &mut self.flag_mask,
            Own::KernelGsBase => &mut self.kernel_gs_base,
            Own::FsBase => &mut self.segments[At::Fs as usize].base,
            Own::GsBase => &mut self.segments[At::Gs as usize].base,
        }
    }
}

/// How large the map of ports is, and that of registers, in bytes.
pub const PORT_MAP: usize = 3 * 4096;
pub const MSR_MAP: usize = 2 * 4096;

/// Lets a guest that is `allowed` this get to the registers that the CPU
/// switches, in a `map` that is all ones: two bits for each, the first for
/// reads.
pub fn open_own(map: &mut [u8], allowed: &Allowed) {
    let there = Own::ALL.iter().filter(|(_, own)| own.is_there(allowed));
    for (number, _) in there {
        // 8192 registers of each of three ranges.
        let start = match number >> 13 {
            0 => 0,
            0x6_0000 => 0x800,
            _ => 0x1000,
        };
        let at = (number & 0x1fff) as usize;
        map[start + at / 4] &= !(0b11 << (at % 4 * 2));
    }
}

/// The tags that one CPU has given out. Under a tag that no guest had yet
/// there are no translations, so whoever needs a flush takes a new one.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tags {
    /// Counts how often all were given out. The first time around the CPU may
    /// still have something of whoever had it before.
    round: u64,
    next: u32,
}

/// The tag that a guest's CPU has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tag {
    cpu: usize,
    round: u64,
    number: u32,
    /// What [`Tags::enter`] was told that the translations are from.
    changes: u64,
}

impl Tags {
    /// The tag for a guest with `tag` that enters on `cpu`, whose tags these
    /// are, `count` with the kernel's 0. Translations from before the last of
    /// the `changes` are wrong. Also says whether to drop those of all tags.
    pub fn enter(&mut self, tag: &mut Tag, cpu: usize, changes: u64, count: u32) -> (u32, bool) {
        let is_true =
            tag.number != 0 && (tag.cpu, tag.round, tag.changes) == (cpu, self.round, changes);
        if is_true {
            return (tag.number, false);
        }
        let is_over = self.round == 0 || self.next >= count;
        if is_over {
            self.round += 1;
            self.next = 1;
        }
        *tag = Tag {
            cpu,
            round: self.round,
            number: self.next,
            changes,
        };
        self.next += 1;
        (tag.number, is_over)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{boxed::Box, collections::HashSet, vec};

    fn block() -> Box<Block> {
        let words = [0_u64; 102];
        let segment = Segment::default();
        Box::new(Block {
            control: Control {
                intercepts: [0; 6],
                _unused_18: [0; 9],
                pause_threshold: 0,
                pause_count: 0,
                ports: 0,
                msrs: 0,
                tsc_offset: 0,
                tag: 0,
                flush: 0,
                interrupt_control: 0,
                interrupt_vector: 0,
                shadow: 0,
                exit_code: 0,
                exit_info: [0; 2],
                broken_off: 0,
                nested: 0,
                _unused_98: [0; 2],
                inject: 0,
                root: 0,
                extensions: 0,
                clean: 0,
                next_rip: 0,
                _unused_d0: words,
            },
            state: State {
                segments: [segment; 10],
                _unused_a0: [0; 43],
                level: 0,
                _unused_cc: [0; 4],
                efer: 0,
                _unused_d8: [0; 14],
                cr4: 0,
                cr3: 0,
                cr0: 0,
                dr7: 0,
                dr6: 0,
                rflags: 0,
                rip: 0,
                _unused_180: [0; 11],
                rsp: 0,
                _unused_1e0: [0; 3],
                rax: 0,
                star: 0,
                long_star: 0,
                compat_star: 0,
                flag_mask: 0,
                kernel_gs_base: 0,
                sysenter_cs: 0,
                sysenter_esp: 0,
                sysenter_eip: 0,
                cr2: 0,
                _unused_248: [0; 4],
                pat: 0,
                _unused_270: [0; 14],
                speculation: 0,
            },
            _unused: [0; 291],
        })
    }

    #[test]
    fn events_come_back_as_they_went() {
        let mut block = block();
        let events = [
            Event::Interrupt(0x20),
            Event::Interrupt(255),
            Event::Nmi,
            Event::Exception(6, None),
            Event::Exception(14, Some(0xffff_ffff)),
            Event::Exception(8, Some(0)),
        ];
        for event in events {
            block.control.inject(Some(event));
            block.control.broken_off = block.control.inject;
            assert_eq!(block.control.broken_off(), Some(event));
        }
        // `int 0x80` and `int3` are instructions.
        for what in [4 << 8 | 0x80, EXCEPTION | 3, EXCEPTION | 4] {
            block.control.broken_off = IS_VALID | what;
            assert_eq!(block.control.broken_off(), None);
        }
        block.control.inject(None);
        assert_eq!(block.control.inject, 0);
    }

    #[test]
    fn asking_for_interrupts_leaves_the_rest() {
        let mut block = block();
        let control = &mut block.control;
        control.set_up();
        control.set_cr8(5);
        let before = (control.intercepts, control.interrupt_control);
        control.leave_when_open(true);
        assert_ne!(before.0, control.intercepts);
        assert_eq!(control.cr8(), 5);
        control.leave_when_open(false);
        assert_eq!(before, (control.intercepts, control.interrupt_control));
        // `vmrun`, without which the CPU enters no guest.
        assert_eq!(control.intercepts[4] & 1, 1);
        assert_eq!(control.intercepts[2], 1 << 1 | 1 << 17 | 1 << 18);
        assert_eq!(control.intercepts[0], 1 << 20);
    }

    #[test]
    fn a_guest_gets_to_its_own_registers_alone() {
        let has_speculation = Allowed {
            speculation: 1,
            ..Allowed::default()
        };
        for (allowed, count) in [(Allowed::default(), 10), (has_speculation, 11)] {
            let mut map = vec![0xff; MSR_MAP];
            open_own(&mut map, &allowed);
            let open: u32 = map.iter().map(|byte| byte.count_zeros()).sum();
            assert_eq!(open, 2 * count);
            // `LSTAR` in the second range, `SYSENTER_CS` in the first.
            assert_eq!(map[0x800 + 0x82 / 4] >> 4 & 0b11, 0);
            assert_eq!(map[0x174 / 4] & 0b11, 0);
            // `EFER` is not among them.
            assert_eq!(map[0x800 + 0x80 / 4] & 0b11, 0b11);
        }
    }

    #[test]
    fn a_tag_has_the_translations_of_one_guest_since_one_change() {
        const COUNT: u32 = 5;
        let mut cpus = [Tags::default(); 2];
        let mut guests = [Tag::default(); 4];
        let mut given = [HashSet::new(), HashSet::new()];
        let mut step = 7_u64;
        for round in 0..2000 {
            step = step.wrapping_mul(25).wrapping_add(11) % 65_537;
            let (cpu, guest) = (step as usize % 2, step as usize / 2 % 4);
            let changes = round / 7;
            let (number, drops_all) = cpus[cpu].enter(&mut guests[guest], cpu, changes, COUNT);
            assert!((1..COUNT).contains(&number));
            if drops_all {
                given[cpu].clear();
            }
            // Whoever had the number since the last drop is the same.
            let others = given[cpu]
                .iter()
                .any(|&(other, by, at)| other == number && (by, at) != (guest, changes));
            assert!(!others);
            given[cpu].insert((number, guest, changes));
            // Nothing changed, so the translations stay.
            let again = cpus[cpu].enter(&mut guests[guest], cpu, changes, COUNT);
            assert_eq!(again, (number, false));
        }
    }
}
