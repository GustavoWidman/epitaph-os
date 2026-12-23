use abi::aarch64::cache::{self, DIC};
use abi::aarch64::hwcap::{Register::*, Registers, Source, FEATURES};
use abi::AuxType;
use cases::memory::{Region, MAP_ANONYMOUS, MAP_PRIVATE};
use std::arch::asm;
use std::ffi::c_int;
use std::time::{Duration, Instant};
use std::{fs, mem};

pub const FIELD: &str = "Features";

/// `CTR_EL0.IDC`: the data caches need no cleaning before new code runs.
const IDC: u64 = 1 << 28;

fn auxv() -> [u64; 3] {
    unsafe extern "C" {
        fn getauxval(kind: u64) -> u64;
    }
    let bytes = fs::read("/proc/self/auxv").unwrap();
    let (entries, tail) = bytes.as_chunks::<16>();
    assert!(tail.is_empty());
    let word = |b: &[u8]| u64::from_ne_bytes(b.try_into().unwrap());
    [AuxType::AT_HWCAP, AuxType::AT_HWCAP2, AuxType::AT_HWCAP3].map(|kind| {
        let pair = entries.iter().find(|p| word(&p[..8]) == kind.0).unwrap();
        let value = word(&pair[8..]);
        // SAFETY: getauxval accepts any tag.
        assert_eq!(value, unsafe { getauxval(kind.0) });
        value
    })
}

fn registers(section: &str) -> Registers {
    macro_rules! read {
        ($reg:literal) => {{
            let value: u64;
            // SAFETY: CPUID promises a read of the emulated ID register.
            unsafe { asm!(concat!("mrs {}, ", $reg), out(reg) value) };
            value
        }};
    }
    let midr = read!("midr_el1");
    let hex = |name| {
        u64::from_str_radix(super::field(section, name).trim_start_matches("0x"), 16).unwrap()
    };
    assert_eq!(hex("CPU implementer"), midr >> 24 & 255);
    assert_eq!(hex("CPU variant"), midr >> 20 & 15);
    assert_eq!(hex("CPU part"), midr >> 4 & 4095);
    assert_eq!(
        super::field(section, "CPU revision")
            .parse::<u64>()
            .unwrap(),
        midr & 15
    );
    let mut ids = Registers::default();
    ids.set(Pfr0, read!("id_aa64pfr0_el1"));
    ids.set(Pfr1, read!("id_aa64pfr1_el1"));
    ids.set(Pfr2, read!("S3_0_C0_C4_2"));
    ids.set(Zfr0, read!("S3_0_C0_C4_4"));
    ids.set(Smfr0, read!("S3_0_C0_C4_5"));
    ids.set(Fpfr0, read!("S3_0_C0_C4_7"));
    ids.set(Dfr0, read!("id_aa64dfr0_el1"));
    ids.set(Isar0, read!("id_aa64isar0_el1"));
    ids.set(Isar1, read!("id_aa64isar1_el1"));
    ids.set(Isar2, read!("S3_0_C0_C6_2"));
    ids.set(Isar3, read!("S3_0_C0_C6_3"));
    ids.set(Mmfr0, read!("id_aa64mmfr0_el1"));
    ids.set(Mmfr1, read!("id_aa64mmfr1_el1"));
    ids.set(Mmfr2, read!("id_aa64mmfr2_el1"));
    ids.set(Mmfr3, read!("S3_0_C0_C7_3"));
    assert_eq!(read!("id_aa64dfr1_el1"), 0);
    assert_eq!(read!("S3_0_C0_C6_7"), 0);
    ids
}

/// What `CTR_EL0` tells of the caches holds for the CPU, and code that is
/// written over other code runs once what it asks for is done.
fn check_caches() {
    let (ctr, midr): (u64, u64);
    // SAFETY: a program may read both.
    unsafe { asm!("mrs {}, ctr_el0", "mrs {}, midr_el1", out(reg) ctr, out(reg) midr) };
    let shown = cache::for_programs(ctr, midr);
    assert_eq!(ctr, shown, "CTR_EL0 of a CPU with MIDR {midr:#x}");

    const READ_WRITE_RUN: c_int = 7;
    let page = Region::map(1, READ_WRITE_RUN, MAP_PRIVATE | MAP_ANONYMOUS, -1).unwrap();
    let code = page.at;
    // SAFETY: the page holds the function alone, whose lines the caches are
    // told of.
    unsafe {
        let function: extern "C" fn() -> u32 = mem::transmute(code);
        for value in 0..1000u32 {
            // movz w0, value; ret
            code.cast::<[u32; 2]>()
                .write_volatile([0x5280_0000 | value << 5, 0xd65f_03c0]);
            if ctr & IDC == 0 {
                asm!("dc cvau, {}", in(reg) code);
            }
            asm!("dsb ish");
            if ctr & DIC == 0 {
                asm!("ic ivau, {}", "dsb ish", in(reg) code);
            }
            asm!("isb");
            assert_eq!(function(), value);
        }
    }
    page.unmap(0..1);
}

/// A program that waits for an interrupt goes on at once: thousands of waits
/// for the next tick would take much longer than this.
fn wait_often(what: &str, wait: impl Fn()) {
    let start = Instant::now();
    for count in 1..=10_000 {
        wait();
        let taken = start.elapsed();
        assert!(taken < Duration::from_secs(2), "{count} {what}: {taken:?}");
    }
}

pub fn check(section: &str, flags: &[&str]) -> Registers {
    check_caches();
    // SAFETY: it changes nothing.
    wait_often("WFI", || unsafe { asm!("wfi") });
    let words = auxv();
    assert_ne!(words[0] & (1 << 11), 0);
    let ids = registers(section);
    assert_eq!(ids.0[Pfr0 as usize] & 0xffff, 0x11);
    assert_eq!(ids.0[Dfr0 as usize], 6);
    assert_eq!(ids.0[Mmfr0 as usize] & (u64::MAX >> 4), 0x0111_ff00_0000);
    assert_eq!(ids.0[Isar0 as usize] & 0x0f00_0000_0f00_000f, 0);
    let mut named = [0u64; 3];
    for f in FEATURES {
        let bit = 1u64 << f.bit;
        let present = words[f.word - 1] & bit != 0;
        assert_eq!(flags.contains(&f.name), present, "cpuinfo {}", f.name);
        if !matches!(f.source, Source::EventStream) {
            assert_eq!(ids.supports(f.source), present, "MRS {}", f.name);
        }
        if present {
            named[f.word - 1] |= bit;
            exercise(f.name);
        }
    }
    assert_eq!(named, words);
    assert_eq!(
        flags.len(),
        words
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum::<usize>()
    );
    ids
}

/// Run only after checking the corresponding bit in the process's auxv.
/// Instructions that use memory get a private, aligned object.
fn exercise(name: &str) {
    #[repr(align(64))]
    struct Line([u64; 8]);
    let mut line = Line([7; 8]);
    let p = line.0.as_mut_ptr();
    let result: u64;

    // Start with a zero accumulator and two equal operands. Check the low
    // lane, including the upper bytes when a scalar result clears them.
    macro_rules! vector {
        ($insn:literal, $input:expr, $expected:expr) => {{
            let input: u64 = $input;
            asm!(
                ".arch armv8.6-a+crypto+sha3+sm4+fp16fml",
                "movi v0.16b, #0", "dup v1.2d, {input}", "mov v2.16b, v1.16b",
                $insn, "fmov {result}, d0",
                input = in(reg) input, result = lateout(reg) result,
                out("v0") _, out("v1") _, out("v2") _,
            );
            assert_eq!(result, $expected, "{name}");
        }};
    }

    // SAFETY: each block uses only the named extension, registers listed
    // as operands, and memory within line. Restore any control bits changed.
    unsafe {
        match name {
            "fp" => vector!("fadd d0, d1, d2", 1f64.to_bits(), 2f64.to_bits()),
            "asimd" => vector!("add v0.2d, v1.2d, v2.2d", 3, 6),
            "aes" => vector!("aese v0.16b, v1.16b", 0, 0x6363_6363_6363_6363),
            "pmull" => vector!("pmull v0.1q, v1.1d, v2.1d", 3, 5),
            "sha1" => vector!("sha1h s0, s1", 4, 1),
            "sha2" => vector!(
                "mov v0.16b, v1.16b\nsha256su0 v0.4s, v1.4s",
                1,
                0x0200_4000_0000_0001
            ),
            "sha512" => vector!(
                "mov v0.16b, v1.16b\nsha512su0 v0.2d, v1.2d",
                1,
                0x8100_0000_0000_0001
            ),
            "sha3" => vector!("eor3 v0.16b, v1.16b, v2.16b, v1.16b", 23, 23),
            "sm3" => vector!("sm3partw1 v0.4s, v1.4s, v2.4s", 0, 0),
            "sm4" => {
                // First round with zero keys and input: the S-box maps zero to 0xd6.
                asm!(".arch_extension sm4", "movi v0.16b, #0", "sm4e v0.4s, v0.4s",
                    "fmov {:w}, s0", out(reg) result, out("v0") _);
                assert_eq!(result, 0x5b5b_5b5b);
            }
            "crc32" => {
                asm!(".arch_extension crc", "crc32b {r:w}, wzr, {n:w}", r = out(reg) result, n = in(reg) 1u64);
                assert_eq!(result, 0x7707_3096);
            }
            "atomics" => {
                asm!(".arch_extension lse", "ldadd {n}, {r}, [{p}]", r = out(reg) result, p = in(reg) p, n = in(reg) 3u64);
                assert_eq!((result, line.0[0]), (7, 10));
            }
            "fphp" => vector!("fadd h0, h1, h2", 0x3c00, 0x4000),
            "asimdhp" => vector!("fadd v0.4h, v1.4h, v2.4h", 0x3c00, 0x4000),
            "asimdrdm" => vector!("sqrdmlah v0.4h, v1.4h, v2.4h", 0x4000, 0x2000),
            "jscvt" => {
                asm!(".arch armv8.3-a", "fjcvtzs {r:w}, d0", r = out(reg) result, in("d0") 7.0f64);
                assert_eq!(result, 7);
            }
            "fcma" => vector!("fcmla v0.2s, v1.2s, v2.2s, #0", 0x4000_0000, 0x4080_0000),
            "lrcpc" => {
                asm!(".arch armv8.3-a", "ldapr {}, [{}]", out(reg) result, in(reg) p);
                assert_eq!(result, 7);
            }
            "ilrcpc" => {
                asm!(".arch armv8.4-a", "ldapur {}, [{}, #8]", out(reg) result, in(reg) p);
                assert_eq!(result, 7);
            }
            "dcpop" => asm!(".arch armv8.2-a", "dc cvap, {}", "dsb ish", in(reg) p),
            "dcpodp" => asm!(".arch armv8.5-a", "dc cvadp, {}", "dsb ish", in(reg) p),
            "asimddp" => vector!("udot v0.2s, v1.8b, v2.8b", 3, 9),
            "asimdfhm" => vector!("fmlal v0.2s, v1.2h, v2.2h", 0x4000, 0x4080_0000),
            "dit" => {
                asm!("mrs {}, S3_3_C4_C2_5", out(reg) result);
                assert_eq!(result & !(1 << 24), 0);
            }
            "ssbs" => {
                asm!("mrs {}, S3_3_C4_C2_6", out(reg) result);
                assert_eq!(result & !(1 << 12), 0);
            }
            "uscat" => {
                // A 16-byte aligned load pair has single-copy atomicity.
                let high: u64;
                asm!("ldp {}, {}, [{}]", out(reg) result, out(reg) high, in(reg) p);
                assert_eq!((result, high), (7, 7));
            }
            "flagm" => {
                asm!(".arch armv8.4-a", "setf8 {n:w}", "cset {r}, mi", n = in(reg) 128u64, r = out(reg) result);
                assert_eq!(result, 1);
            }
            "flagm2" => {
                asm!(".arch armv8.5-a", "cmp xzr, xzr", "axflag", "cset {}, eq", out(reg) result);
                assert_eq!(result, 1);
            }
            "sb" => asm!(".arch_extension sb", "sb"),
            "frint" => vector!("frint32z d0, d1", 1.5f64.to_bits(), 1f64.to_bits()),
            "i8mm" => vector!("ummla v0.4s, v1.16b, v2.16b", 2, 0x0000_0004_0000_0004),
            "bf16" => vector!("bfcvt h0, s1", 0x3f80_0000, 0x3f80),
            "dgh" => asm!(".arch armv8.6-a", "dgh"),
            "rng" => {
                // RNDR may be temporarily empty. Failure must return zero.
                let empty: u64;
                asm!("mrs {}, S3_3_C2_C4_0", "cset {}, eq", out(reg) result, out(reg) empty);
                assert!(empty == 0 || result == 0);
            }
            "ecv" => {
                let later: u64;
                asm!("mrs {}, S3_3_C14_C0_6", "isb", "mrs {}, cntvct_el0", out(reg) result, out(reg) later);
                assert!(result <= later);
            }
            "afp" | "ebf16" => {
                let bit = if name == "afp" { 1u64 << 1 } else { 1 << 13 };
                let saved: u64;
                asm!("mrs {old}, fpcr", "orr {r}, {old}, {bit}", "msr fpcr, {r}",
                    "mrs {r}, fpcr", "msr fpcr, {old}",
                    old = out(reg) saved, r = out(reg) result, bit = in(reg) bit);
                assert_eq!(result, saved | bit);
            }
            "rpres" => {
                let estimate: f32;
                asm!("frecpe s0, s0", inout("s0") 1.0f32 => estimate);
                assert!((0.99..=1.0).contains(&estimate));
            }
            "wfxt" => {
                asm!(".arch armv8.7-a", "wfet xzr");
                // The moment it names never comes.
                wait_often("WFIT", || {
                    asm!(".arch armv8.7-a", "wfit {}", in(reg) u64::MAX);
                });
            }
            "cssc" => {
                asm!(".arch_extension cssc", "cnt {}, {}", out(reg) result, in(reg) 0x31u64);
                assert_eq!(result, 3);
            }
            "rprfm" => asm!("rprfm pldkeep, xzr, [{}]", in(reg) p),
            "hbc" => {
                asm!(".arch_extension hbc", "mov {r}, #1", "cmp xzr, xzr", "bc.eq 2f", "mov {r}, #0", "2:", r = out(reg) result);
                assert_eq!(result, 1);
            }
            "lrcpc3" => {
                let high: u64;
                asm!(".arch_extension rcpc3", "ldiapp {}, {}, [{}]", out(reg) result, out(reg) high, in(reg) p);
                assert_eq!((result, high), (7, 7));
            }
            "lse128" => {
                asm!(".arch_extension lse128", "swpp x0, x1, [{}]", in(reg) p, inout("x0") 1u64 => result, inout("x1") 2u64 => _);
                assert_eq!((result, line.0[0], line.0[1]), (7, 1, 2));
            }
            // LUTI2 v0.16b, {v1.16b}, v2[0]. Every table entry holds one.
            "lut" => vector!(
                ".inst 0x4e821020",
                0x0101_0101_0101_0101,
                0x0101_0101_0101_0101
            ),
            // FAMAX v0.2s, v1.2s, v2.2s.
            "faminmax" => vector!(".inst 0x0ea2dc20", 0x4000_0000, 0x4000_0000),
            // FMMLA to half and single precision, and FDOT from half precision.
            "f16mm" => vector!(".inst 0x4ec2ec20", 0, 0),
            "f16f32mm" => vector!(".inst 0x4e42ec20", 0, 0),
            "f16f32dot" => vector!(".inst 0x4e82fc20", 0, 0),
            "fprcvt" => vector!(".arch_extension fprcvt\nfcvtzs s0, d1", 7.5f64.to_bits(), 7),
            "lsfe" => {
                let old: f32;
                line.0[0] = 1f32.to_bits().into();
                // LDFADD s0, s1, [x0].
                asm!(".inst 0xbc200001", in("x0") p, in("s0") 2f32, out("s1") old);
                assert_eq!(old, 1f32);
                assert_eq!(line.0[0], u64::from(3f32.to_bits()));
            }
            "cmpbr" => {
                asm!(".arch_extension cmpbr", "mov {r}, #1", "cbeq {r}, {r}, 2f", "mov {r}, #0", "2:", r = out(reg) result);
                assert_eq!(result, 1);
            }
            "mops" => {
                asm!(".arch_extension mops", "setp [{p}]!, {n}!, {v}",
                    "setm [{p}]!, {n}!, {v}", "sete [{p}]!, {n}!, {v}",
                    p = inout(reg) p => _, n = inout(reg) 64u64 => _, v = in(reg) 0u64);
                assert_eq!(line.0, [0; 8]);
            }
            "bti" => asm!("bti c"),
            "paca" => {
                asm!(".arch_extension pauth", "pacia {0}, sp", "autia {0}, sp", inout(reg) 42u64 => result);
                assert_eq!(result, 42);
            }
            "pacg" => {
                asm!(".arch_extension pauth", "pacga {}, xzr, sp", out(reg) result);
                assert_eq!(result as u32, 0);
            }
            // The reads above exercise CPUID. The event stream has no
            // instruction of its own. Other Linux-only capabilities can
            // require process setup, for example a tagged mapping.
            "cpuid" | "evtstrm" => {}
            _ => assert!(
                FEATURES
                    .iter()
                    .any(|f| f.name == name && matches!(f.source, Source::Managed(..))),
                "missing probe for {name}"
            ),
        }
    }
}
