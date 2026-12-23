//! Long linked programs with a real protection fault at their final
//! store. The handler snapshots the interrupted registers and lets the
//! same instruction retry. The native wrapper supplies the reference.

use super::{
    dispatch::Cache, fault, host, memory, Arch, Case, Exit, Random, State, DATA, HOST, MEMORY,
    PAGE, SEED,
};
use std::{
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

const GUARD: usize = DATA + PAGE;
const VECTOR_BYTES: usize = 16;
const PROTECTED_BYTES: usize = 32;
const SENTINEL: u8 = 0x55;
const SEGMENTS: usize = 16;
static SNAPSHOT: AtomicPtr<State> = AtomicPtr::new(ptr::null_mut());
static PARTIAL: AtomicBool = AtomicBool::new(false);
static FAULTED: AtomicBool = AtomicBool::new(false);

extern "C" fn resume(_: i32, _: *const abi::Siginfo, frame: *const fault::Ucontext) {
    // SAFETY: SA_SIGINFO supplies this frame. The single test thread
    // owns both pages and the output buffer until execution returns.
    unsafe {
        let out = SNAPSHOT.load(Ordering::Acquire);
        if !out.is_null() && fault::recover(&*frame).is_some() {
            #[cfg(target_arch = "aarch64")]
            let state = (*frame).uc_mcontext.regs[0];
            #[cfg(target_arch = "x86_64")]
            let state = (*frame).uc_mcontext.rdi;
            ptr::copy_nonoverlapping(state as *const State, out, 1);
        }
        for byte in GUARD - PROTECTED_BYTES..GUARD {
            if (byte as *const u8).read_volatile() != SENTINEL {
                PARTIAL.store(true, Ordering::Release);
            }
        }
        FAULTED.store(true, Ordering::Release);
        memory::mprotect(GUARD as *mut _, PAGE, memory::READ | memory::WRITE);
    }
}

fn protect(out: *mut State) {
    fault::install_with(resume).unwrap();
    FAULTED.store(false, Ordering::Release);
    PARTIAL.store(false, Ordering::Release);
    SNAPSHOT.store(out, Ordering::Release);
    // SAFETY: vectors reserves these two consecutive pages before
    // running any case. No guest is active during the protection change.
    unsafe {
        ptr::write_bytes(
            (GUARD - PROTECTED_BYTES) as *mut u8,
            SENTINEL,
            2 * PROTECTED_BYTES,
        );
        assert_eq!(memory::mprotect(GUARD as *mut _, PAGE, 0), 0);
    }
}

fn completed<const N: usize>(split: usize, value: [u64; N]) {
    SNAPSHOT.store(ptr::null_mut(), Ordering::Release);
    assert!(FAULTED.load(Ordering::Acquire));
    assert!(
        !PARTIAL.load(Ordering::Acquire),
        "partial store at split {split}"
    );
    // SAFETY: The retry completed and both private pages are readable.
    let actual = unsafe { ((GUARD - split) as *const [u64; N]).read_unaligned() };
    assert_eq!(actual, value);
}

fn x86(c: &mut Case, rng: &mut Random, split: usize, stack: bool) -> usize {
    c.before.r[4] = (DATA + PAGE / 2) as u64;
    for _ in 0..SEGMENTS {
        for _ in 0..12 {
            let width = [8, 16, 32, 64][rng.next() as usize & 3];
            c.x86(
                (rng.next() % 20) as usize,
                (rng.next() % 3) as u8,
                (rng.next() % 3) as u8,
                (rng.next() % MEMORY as u64) as u8,
                width,
            );
        }
        if stack {
            // Balance the native wrapper's stack on both branch paths.
            // The two destinations can alias either source or each other.
            let mut reg = || (rng.next() & 3) as u8;
            c.bytes
                .extend([0x50 | reg(), 0x50 | reg(), 0x58 | reg(), 0x58 | reg()]);
        }
        // ADD; MOV across a fault boundary; Jcc skips INC; CALL a
        // carry consumer. Both INC and the call must preserve CF.
        c.bytes.extend([
            0x48,
            0x01,
            0xc8,
            0x48,
            0x8b,
            0x56,
            8,
            0x70 | (rng.next() as u8 & 15),
            2,
            0xff,
            0xc2,
            0xe8,
            2,
            0,
            0,
            0,
            0xeb,
            4,
            0x48,
            0x11,
            0xd0,
            0xc3,
            0x48,
            0x89,
            0x46,
            16,
        ]);
    }
    let pc = c.bytes.len();
    c.bytes.extend([0xf3, 0x0f, 0x7f, 0x86]); // MOVDQU [RSI+disp32],XMM0
    c.bytes.extend(((PAGE - split) as u32).to_le_bytes());
    pc
}

fn arm(c: &mut Case, rng: &mut Random, split: usize) -> usize {
    c.before.r[30] = 0;
    for _ in 0..SEGMENTS {
        for _ in 0..12 {
            let op = [
                0xab000000, 0xeb000000, 0xca000000, 0xba000000, 0xfa000000, 0xaa000000,
            ][rng.next() as usize % 6];
            let mut reg = || 1 + (rng.next() % 3) as u32;
            let word = op | reg() << 16 | reg() << 5 | reg();
            c.bytes.extend(word.to_le_bytes());
        }
        // ADDS; LDR; B.cond; ADD; BL; B; ADCS; RET; STR.
        for word in [
            0xab020021,
            0xf94004c3,
            0x54000040 | (rng.next() as u32 % 14),
            0x91000463,
            0x94000002,
            0x14000003,
            0xba030021,
            0xd65f03c0,
            0xf90008c1,
        ] {
            c.bytes.extend(word.to_le_bytes());
        }
    }
    c.bytes.extend(0xaa1f03feu32.to_le_bytes()); // MOV X30,XZR
    c.bytes
        .extend((0x910000c2 | ((PAGE - split) as u32) << 10).to_le_bytes()); // ADD X2,X6,#offset
    let pc = c.bytes.len();
    c.bytes.extend(0x3d800040u32.to_le_bytes()); // STR Q0,[X2]
    pc
}

fn linked(c: &Case, split: usize) -> (State, [u64; MEMORY], State) {
    let mut features = host::features();
    let result = run_units(c, split, features);
    if c.arch == Arch::X86 && HOST == Arch::Arm {
        features.private_memory = true;
        assert_eq!(
            result,
            run_units(c, split, features),
            "private split {split}"
        );
    }
    result
}

fn run_units(
    c: &Case,
    split: usize,
    features: translate::Features,
) -> (State, [u64; MEMORY], State) {
    let mut cache = Cache::default();
    let mut pending = vec![0];
    while let Some(pc) = pending.pop() {
        if pc == c.bytes.len() as u64 || cache.get(pc).is_some() {
            continue;
        }
        let u = translate::unit(c.arch, HOST, features, pc, cache.base(), |at| {
            c.bytes.get(at as usize..)
        })
        .unwrap();
        pending.extend(u.links.iter().map(|link| link.target));
        cache.insert(pc, u).unwrap();
    }
    assert!(cache.len() > SEGMENTS);
    let mut data = c.memory;
    let mut state = c.before.clone();
    let mut snapshot = State::default();
    // SAFETY: DATA is the process-private test page and the copies
    // never overlap the Rust array. Only guest code runs between them.
    unsafe { ptr::copy_nonoverlapping(data.as_ptr(), DATA as *mut u64, MEMORY) };
    protect(&mut snapshot);
    assert_eq!(cache.enter(0, &mut state), Exit::Indirect);
    completed(split, c.before.v[0]);
    // SAFETY: The guest has returned and DATA is still readable.
    unsafe { ptr::copy_nonoverlapping(DATA as *const u64, data.as_mut_ptr(), MEMORY) };
    (state, data, snapshot)
}

pub(super) fn check() {
    programs(false);
    programs(true);
    fault::install().unwrap();
}

fn programs(stack: bool) {
    let mut rng = Random(SEED ^ 0xdab5);
    for split in 1..VECTOR_BYTES {
        for arch in [Arch::X86, Arch::Arm] {
            if stack && arch == Arch::Arm {
                continue;
            }
            let mut c = Case::generate(arch, &mut rng, 0);
            c.bytes.clear();
            let pc = match arch {
                Arch::X86 => x86(&mut c, &mut rng, split, stack),
                Arch::Arm => arm(&mut c, &mut rng, split),
            };
            c.auxiliary = true;
            let (state, data, mut snapshot) = linked(&c, split);
            assert_eq!(state.pc, c.bytes.len() as u64);
            assert_eq!(snapshot.pc, pc as u64);
            snapshot.pc = state.pc;
            assert_eq!(snapshot, state, "{arch:?} split {split}");
            if arch == HOST {
                protect(ptr::null_mut());
                let native = c.execute(true);
                completed(split, c.before.v[0]);
                assert_eq!((state, data), native, "{arch:?} split {split}");
            }
            if arch == Arch::Arm {
                // Use the same two halves through integer registers.
                // No base writeback is allowed on a fault.
                c.bytes.truncate(pc);
                c.bytes.extend(0x9e660001u32.to_le_bytes()); // FMOV X1,D0
                c.bytes.extend(0x9eae0003u32.to_le_bytes()); // FMOV X3,V0.D[1]
                let pair_pc = c.bytes.len();
                c.bytes.extend(0xa9000c41u32.to_le_bytes()); // STP X1,X3,[X2]
                let (state, data, mut snapshot) = linked(&c, split);
                assert_eq!(snapshot.pc, pair_pc as u64);
                snapshot.pc = state.pc;
                assert_eq!(snapshot, state, "STP split {split}");
                if HOST == Arch::Arm {
                    protect(ptr::null_mut());
                    let native = c.execute(true);
                    completed(split, c.before.v[0]);
                    assert_eq!((state, data), native, "STP split {split}");
                }
            }
        }
    }
}

pub(super) fn shift_faults() {
    if HOST != Arch::Arm {
        return;
    }
    let mut rng = Random(SEED ^ 0x45c1);
    for wide in [false, true] {
        for group in [4, 5, 7] {
            for variable in [false, true] {
                for count in [0, 1, 4, 31, 32, 63, 64, 255] {
                    let mut c = super::integer::sample(Arch::X86, &mut rng);
                    c.before.r[1] = (rng.next() & !255) | u64::from(count);
                    if wide {
                        c.bytes.push(0x48);
                    }
                    c.bytes
                        .extend([if variable { 0xd3 } else { 0xc1 }, 0xc0 | (group << 3)]);
                    if !variable {
                        c.bytes.push(count);
                    }
                    // The shift alone must publish flags on exit. In
                    // the longer block only a fault can observe them.
                    let (expected, _) = c.execute(false);
                    // Compute the defined flags one bit at a time so
                    // recovery and ordinary emission cannot agree on
                    // the same erroneous barrel shift.
                    let bits = if wide { 64 } else { 32 };
                    let sign = 1u64 << (bits - 1);
                    let mask = sign | (sign - 1);
                    let mut value = c.before.r[0] & mask;
                    let mut carry = c.before.flags[0];
                    let steps = count & (bits - 1);
                    for _ in 0..steps {
                        if group == 4 {
                            carry = u64::from(value & sign != 0);
                            value = (value << 1) & mask;
                        } else {
                            carry = value & 1;
                            value = (value >> 1) | if group == 7 { value & sign } else { 0 };
                        }
                    }
                    assert_eq!(expected.r[0], value);
                    if steps == 0 {
                        assert_eq!(expected.flags, c.before.flags);
                    } else {
                        assert_eq!(expected.flags[0], carry);
                        assert_eq!(expected.flags[1], u64::from(value == 0));
                        assert_eq!(expected.flags[2], u64::from(value & sign != 0));
                        assert_eq!(
                            expected.flags[4],
                            u64::from((value as u8).count_ones().is_multiple_of(2))
                        );
                        if steps == 1 {
                            assert_eq!(
                                expected.flags[3],
                                u64::from((value ^ c.before.r[0]) & sign != 0)
                            );
                        }
                    }
                    // MOV EBX,[RSI+4096]; CMP EAX,EDX
                    c.bytes.extend([0x8b, 0x9e, 0, 0x10, 0, 0, 0x39, 0xd0]);
                    for private_memory in [false, true] {
                        let mut snapshot = State::default();
                        protect(&mut snapshot);
                        c.linked_with(translate::Features {
                            private_memory,
                            ..host::features()
                        });
                        let sentinel = u64::from_le_bytes([SENTINEL; 8]);
                        completed(8, [sentinel; 2]);
                        assert_eq!(snapshot, expected, "{:02x?}", c.bytes);
                    }
                }
            }
        }
    }
    fault::install().unwrap();
}

/// A data-dependent diamond followed by a loop. The final iteration
/// faults at a load in the join block after promotion. Compare the
/// interrupted state with the eager graph and the output with the CPU.
pub(super) fn promotions() {
    use translate::{tiered_unit, Tier};
    let mut rng = Random(SEED ^ 0xaf3d);
    for _ in 0..32 {
        let mut c = super::integer::sample(Arch::X86, &mut rng);
        c.before.r[0] = (PAGE / 8 - 128) as u64;
        c.before.r[1] = 129;
        c.bytes.extend([
            0x48, 0x01, 0xc2, // ADD RDX,RAX
            0xf6, 0xc2, 1, // TEST DL,1
            0x74, 3, // JZ load
            0x48, 0x31, 0xda, // XOR RDX,RBX
            0x48, 0x8b, 0x1c, 0xc6, // MOV RBX,[RSI+8*RAX]
            0x48, 0xff, 0xc0, // INC RAX
            0xff, 0xc9, // DEC ECX
            0x75, 0xea, // JNZ start
            0xff, 0xe6, // JMP RSI (untranslated)
        ]);
        let mut expected = State::default();
        let sentinel = u64::from_le_bytes([SENTINEL; 8]);
        // SAFETY: the test owns both writable pages between fault runs.
        unsafe { ptr::write_bytes(DATA as *mut u8, 0, PAGE * 2) };
        protect(&mut expected);
        let result = c.linked_with(host::features()).0;
        // Model the diamond independently. The final load faults
        // before replacing RBX and resumes with the sentinel.
        let mut dx = c.before.r[2];
        let mut bx = c.before.r[3];
        for i in PAGE / 8 - 128..=PAGE / 8 {
            dx = dx.wrapping_add(i as u64);
            if dx & 1 != 0 {
                dx ^= bx;
            }
            if i == PAGE / 8 {
                assert_eq!(expected.r[..4], [i as u64, 1, dx, bx]);
            }
            bx = if i >= (PAGE - PROTECTED_BYTES) / 8 {
                sentinel
            } else {
                0
            };
        }
        assert_eq!(result.r[..4], [(PAGE / 8 + 1) as u64, 0, dx, bx]);
        completed(8, [sentinel; 2]);
        assert_eq!(expected.pc, 11);
        let mut snapshot = State::default();
        let mut cache = Cache::default();
        let mut state = c.before.clone();
        let mut promoted = false;
        protect(&mut snapshot);
        for _ in 0..16 {
            let pc = state.pc;
            if pc == DATA as u64 {
                break;
            }
            let index = cache.get(pc).unwrap_or_else(|| {
                let visits = |target| cache.visits(target);
                let tier = if visits(pc) == 0 {
                    Tier::Cold
                } else {
                    promoted = true;
                    Tier::Hot(&visits)
                };
                let u = tiered_unit(
                    Arch::X86,
                    HOST,
                    host::features(),
                    pc,
                    cache.base(),
                    tier,
                    |p| c.bytes.get(p as usize..),
                )
                .unwrap();
                cache.insert(pc, u).unwrap()
            });
            assert_eq!(cache.enter(index, &mut state), Exit::Indirect);
        }
        completed(8, [sentinel; 2]);
        assert!(promoted);
        assert_eq!(snapshot, expected);
        assert_eq!(state, result);
        if HOST == Arch::X86 {
            c.bytes.truncate(c.bytes.len() - 2);
            let (mut native, _) = c.execute(true);
            native.pc = DATA as u64;
            assert_eq!(state, native);
        }
    }
    fault::install().unwrap();
}

/// Pairing is valid within one private page. At the boundary the first
/// pop can succeed before the second faults. The retry must not undo it.
pub(super) fn stack_runs() {
    if HOST != Arch::Arm {
        return;
    }
    let mut rng = Random(SEED ^ 0x5a8);
    let features = translate::Features {
        private_memory: true,
        ..host::features()
    };
    for n in 0..64 {
        let mut c = super::integer::sample(Arch::X86, &mut rng);
        c.before.r[4] = DATA as u64 + 128 + rng.next() % 128;
        let mut registers = [0, 1, 2, 3, 0, 1, 2, 3];
        registers.rotate_left(n % 4);
        for &r in &registers {
            c.bytes.push(0x50 + r);
        }
        if n % 2 == 1 {
            // A direct edge starts the pops at another unit label.
            c.bytes.extend([0xeb, 0]);
        }
        for &r in registers.iter().rev() {
            c.bytes.push(0x58 + r);
        }
        let (mut expected, output) = (c.before.clone(), c.memory);
        expected.pc = c.bytes.len() as u64;
        assert_eq!(c.linked_with(features), (expected, output));
    }
    for _ in 0..64 {
        let mut c = super::integer::sample(Arch::X86, &mut rng);
        c.before.r[4] = DATA as u64;
        let mut expected = c.before.clone();
        for word in c.memory {
            let r = (rng.next() & 3) as usize;
            c.bytes.push(0x58 + r as u8);
            expected.r[r] = word;
        }
        expected.pc = c.bytes.len() as u64;
        expected.r[4] += 64;
        assert_eq!(c.linked_with(features), (expected, c.memory));
    }
    for offset in [-8i64, 128] {
        let mut c = super::integer::sample(Arch::X86, &mut rng);
        c.before.r[4] = (GUARD as i64 + offset) as u64;
        c.bytes
            .extend([0x58, 0x59, 0x5a, 0x5b, 0x58, 0x59, 0x5a, 0x5b]);
        let mut snapshot = State::default();
        protect(&mut snapshot);
        c.linked_with(features);
        let sentinel = u64::from_le_bytes([SENTINEL; 8]);
        completed(8, [sentinel; 2]);
        let mut expected = c.before;
        if offset < 0 {
            expected.pc = 1;
            expected.r[4] += 8;
            expected.r[0] = sentinel;
        }
        assert_eq!(snapshot, expected);
    }
    fault::install().unwrap();
}

/// The target of BLR X30 is the old link register, including on a
/// lookup miss. A matched return must restore the host continuation.
pub(super) fn indirect_links() {
    let mut rng = Random(SEED ^ 0xb17);
    for base in [0, 1u64 << 36] {
        for r in 0..=30 {
            let mut cache = Cache::default();
            let target = base + 8;
            for (offset, word) in [
                (0, 0xd63f0000u32 | (r as u32) << 5),
                (4, 0xd4000001),
                (8, 0xd65f03c0),
            ] {
                let pc = base + offset;
                let bytes = word.to_le_bytes();
                let unit =
                    translate::unit(Arch::Arm, HOST, host::features(), pc, cache.base(), |p| {
                        (p == pc).then_some(&bytes[..])
                    })
                    .unwrap();
                cache.insert(pc, unit).unwrap();
            }
            for hit in [false, true] {
                let mut state = super::integer::sample(Arch::Arm, &mut rng).before;
                state.pc = base;
                state.r[r] = if hit { target } else { target + 0x10000 };
                let mut expected = state.clone();
                expected.pc = state.r[r];
                expected.r[30] = base + 4;
                let exit = cache.enter(0, &mut state);
                assert_eq!(exit, if hit { Exit::Trap } else { Exit::Indirect });
                assert_eq!(state, expected);
            }
        }
    }
}

#[path = "program/loops.rs"]
pub(super) mod loops;
#[path = "program/vector.rs"]
pub(super) mod vector;

/// REP MOVSB has to commit all preceding bytes on either a source
/// or a destination fault. A single unaligned vector access would
/// instead leave the count and both pointers at the start of the group.
pub(super) fn string_faults() {
    if HOST != Arch::Arm {
        return;
    }
    let mut rng = Random(SEED ^ 0x6e4);
    let fill = u64::from_le_bytes([SENTINEL; 8]);
    for split in 1..16 {
        for reg in [6, 7] {
            let mut c = super::integer::sample(Arch::X86, &mut rng);
            c.before.r[1] = 16;
            c.before.r[reg] = (GUARD - split) as u64;
            c.before.r[13 - reg] = DATA as u64;
            c.before.flags[6] = 0;
            c.memory.fill(fill);
            c.bytes.extend([0xf3, 0xa4]);
            let mut snapshot = State::default();
            protect(&mut snapshot);
            let (after, _) = c.linked_with(translate::Features {
                private_memory: true,
                ..host::features()
            });
            completed(split, [fill; 2]);
            let mut expected = c.before;
            expected.r[1] -= split as u64;
            expected.r[6] += split as u64;
            expected.r[7] += split as u64;
            assert_eq!(snapshot, expected);
            assert_eq!(after.r[1], 0);
        }
    }
    fault::install().unwrap();
}

/// The fault follows a zero idiom or a multiply. Its signal frame
/// must include the deferred flags for both fitting and overflowing
/// signed products, including when the destination aliases its input.
pub(super) fn product_faults() {
    if HOST != Arch::Arm {
        return;
    }
    let mut rng = Random(SEED ^ 0x319);
    let sentinel = u64::from_le_bytes([SENTINEL; 8]);
    for n in 0..128 {
        let mut c = super::integer::sample(Arch::X86, &mut rng);
        if n % 2 == 0 {
            c.before.r[0] = (rng.next() as i32 as i64) as u64;
        }
        c.bytes = match n % 5 {
            0 => vec![0x31, 0xc0],
            1 => vec![0x48, 0x29, 0xc0],
            2 => vec![0x48, 0x0f, 0xaf, 0xc0],
            3 => vec![0x48, 0x0f, 0xaf, 0xd0],
            _ => vec![0x48, 0x6b, 0xc0, 0x38],
        };
        let expected = c.execute(false).0;
        // ADD RAX,[RSI+4096] would overwrite all flags after a load.
        c.bytes.extend([0x48, 0x03, 0x86, 0, 0x10, 0, 0]);
        let mut snapshot = State::default();
        protect(&mut snapshot);
        c.linked_with(translate::Features {
            private_memory: n % 3 == 0,
            ..host::features()
        });
        completed(8, [sentinel; 2]);
        assert_eq!(snapshot, expected, "{:02x?}", c.bytes);
    }
    fault::install().unwrap();
}
