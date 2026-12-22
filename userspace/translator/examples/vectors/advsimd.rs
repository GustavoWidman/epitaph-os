//! Every register-only word of Armv8.0's floating point and Advanced SIMD
//! that the translator takes, run as emitted code: a block and a linked
//! unit, with the host's instructions and without. An Arm host compares
//! registers and flags with those of its own CPU. Both hosts compare them
//! with `tests/translate/simd.txt`, a digest for each mnemonic that an Arm
//! CPU recorded.
//!
//! `EPITAPH_RECORD_SIMD` names a file to write the digests to,
//! `EPITAPH_SIMD_EXPECT` one to compare with, and `EPITAPH_SIMD_BY_WORD`
//! keeps a digest for each word, to find the one that differs.
//! `EPITAPH_ARM_ROUNDS` multiplies the inputs compared with the CPU.

use super::{dispatch, host, Arch, Code, Exit, State, HOST};
use arm_host::{baseline::form, Registers};
use std::collections::{BTreeMap, BTreeSet};
use std::env::var_os;
use translate::{translate, Features};

const INPUTS: u64 = 64;

/// Rd and Rn. Comparisons and immediates keep an opcode in one of them.
const REGISTERS: [(u32, u32); 4] = [(0, 1), (8, 0), (16, 1), (24, 0)];

/// The words, with registers from V0 to V3 for the other operands.
fn words() -> impl Iterator<Item = (u32, &'static str)> {
    REGISTERS.into_iter().flat_map(|(rd, rn)| {
        (0..1u32 << 22).filter_map(move |upper| {
            let word = upper << 10 | rn << 5 | rd;
            let form = form(word).filter(|f| !f.memory)?;
            let other = |shift: u32| (form.registers >> shift & 1 == 0, word >> shift & 31);
            let (no_rm, rm) = other(16);
            let (no_ra, ra) = other(10);
            if !(no_rm || rm < 3) || !(no_ra || ra == 0 || ra == 3) {
                return None;
            }
            let in_registers = form.name.starts_with("fcmp")
                || form.name.starts_with("fccmp")
                || word >> 24 == 0x1e && word & 0x1c00 == 0x1000 && form.name == "fmov";
            ((rd, rn) == (0, 1) || in_registers).then_some((word, form.name))
        })
    })
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick(&mut self, values: &[u64]) -> u64 {
        values[(self.next() % values.len() as u64) as usize]
    }

    /// Zeros, ones, infinities, NaNs of both kinds, subnormals, the ends
    /// of the normal range and values halfway between integers.
    fn float(&mut self, bits: u32) -> u64 {
        let magnitude = match bits {
            16 => self.pick(&[
                0, 0x3c00, 0x7c00, 0x7e01, 0x7d01, 1, 0x03ff, 0x0400, 0x7bff, 0x3e00, 0x4100,
                0x3800, 0x3c01,
            ]),
            32 => self.pick(&[
                0,
                0x3f80_0000,
                0x7f80_0000,
                0x7fc0_0001,
                0x7f80_0001,
                1,
                0x007f_ffff,
                0x0080_0000,
                0x7f7f_ffff,
                0x3fc0_0000,
                0x4020_0000,
                0x3f00_0000,
                0x4f00_0000,
                0x4f80_0000,
                0x5f00_0000,
                0x5f80_0000,
                0x4effffff,
                0x477f_e000,
                0x477f_f000,
                0x3880_0000,
                0x3300_0000,
                0x3f80_1000,
            ]),
            _ => self.pick(&[
                0,
                0x3ff0_0000_0000_0000,
                0x7ff0_0000_0000_0000,
                0x7ff8_0000_0000_0001,
                0x7ff0_0000_0000_0001,
                1,
                0x000f_ffff_ffff_ffff,
                0x0010_0000_0000_0000,
                0x7fef_ffff_ffff_ffff,
                0x3ff8_0000_0000_0000,
                0x4004_0000_0000_0000,
                0x3fe0_0000_0000_0000,
                0x41e0_0000_0000_0000,
                0x41f0_0000_0000_0000,
                0x43e0_0000_0000_0000,
                0x43f0_0000_0000_0000,
                0x41df_ffff_ffc0_0000,
                0x3810_0000_0000_0000,
                0x36a0_0000_0000_0000,
                0x3ff0_0000_1000_0000,
                0x3ff0_0000_3000_0000,
                0x47ef_ffff_f000_0000,
            ]),
        };
        magnitude | (self.next() & 1) << (bits - 1)
    }

    fn lane(&mut self, bits: u32) -> u64 {
        let all = u64::MAX >> (64 - bits);
        let sign = 1 << (bits - 1);
        match self.next() % 4 {
            0 => self.pick(&[0, 1, 2, all, all - 1, sign, sign + 1, sign - 1, sign - 2]),
            1 if bits > 8 => self.float(bits),
            // Shift counts and table indices.
            2 => (self.next() % 141).wrapping_sub(70) & all,
            _ => self.next() & all,
        }
    }

    fn register(&mut self) -> u64 {
        let bits = 8 << (self.next() % 4);
        (0..64)
            .step_by(bits as usize)
            .fold(0, |word, at| word | self.lane(bits) << at)
    }
}

fn input(word: u32, index: u64) -> State {
    let mut random = Random(0x9e37_79b9_7f4a_7c15 ^ u64::from(word) ^ index << 32);
    for _ in 0..4 {
        random.next();
    }
    let mut state = State {
        // Rounding modes, FZ, DN and AHP.
        fpcr: (index & 31) << 22,
        fpsr: random.next() & 0x0800_009f,
        ..Default::default()
    };
    for r in &mut state.r[..4] {
        *r = random.register();
    }
    for flag in &mut state.flags[..4] {
        *flag = random.next() & 1;
    }
    for n in 0..32 {
        state.v[n] = [random.register(), random.register()];
        // Equal operands.
        if n > 0 && random.next().is_multiple_of(4) {
            state.v[n] = state.v[n - 1];
        }
    }
    state
}

fn registers(state: &State) -> Registers {
    Registers {
        r: state.r,
        v: state.v,
        flags: state.flags[..4].try_into().unwrap(),
        fpcr: state.fpcr,
        fpsr: state.fpsr,
    }
}

/// Execute a register-only word on this CPU. `code` is the word and RET.
#[cfg(target_arch = "aarch64")]
fn execute(code: &Code, state: &mut State) {
    let mut flags = (state.flags.iter().zip([29, 30, 31, 28]))
        .fold(0, |packed, (flag, at)| packed | (flag & 1) << at);
    let mut control = state.fpcr;
    let mut status = state.fpsr;
    // SAFETY: the word touches at most X0 to X3, the vector registers,
    // NZCV and the floating-point status, and the page returns after it.
    // Exceptions stay masked and the caller's control registers return.
    unsafe {
        std::arch::asm!(
            "mrs {old_control}, fpcr", "mrs {old_status}, fpsr",
            "msr fpcr, {control}", "msr fpsr, {status}", "msr nzcv, {flags}",
            "ldp q0, q1, [{v}, #0]", "ldp q2, q3, [{v}, #32]",
            "ldp q4, q5, [{v}, #64]", "ldp q6, q7, [{v}, #96]",
            "ldp q8, q9, [{v}, #128]", "ldp q10, q11, [{v}, #160]",
            "ldp q12, q13, [{v}, #192]", "ldp q14, q15, [{v}, #224]",
            "ldp q16, q17, [{v}, #256]", "ldp q18, q19, [{v}, #288]",
            "ldp q20, q21, [{v}, #320]", "ldp q22, q23, [{v}, #352]",
            "ldp q24, q25, [{v}, #384]", "ldp q26, q27, [{v}, #416]",
            "ldp q28, q29, [{v}, #448]", "ldp q30, q31, [{v}, #480]",
            "blr {code}",
            "stp q0, q1, [{v}, #0]", "stp q2, q3, [{v}, #32]",
            "stp q4, q5, [{v}, #64]", "stp q6, q7, [{v}, #96]",
            "stp q8, q9, [{v}, #128]", "stp q10, q11, [{v}, #160]",
            "stp q12, q13, [{v}, #192]", "stp q14, q15, [{v}, #224]",
            "stp q16, q17, [{v}, #256]", "stp q18, q19, [{v}, #288]",
            "stp q20, q21, [{v}, #320]", "stp q22, q23, [{v}, #352]",
            "stp q24, q25, [{v}, #384]", "stp q26, q27, [{v}, #416]",
            "stp q28, q29, [{v}, #448]", "stp q30, q31, [{v}, #480]",
            "mrs {flags}, nzcv", "mrs {status}, fpsr", "mrs {control}, fpcr",
            "msr fpsr, {old_status}", "msr fpcr, {old_control}",
            v = in(reg) state.v.as_mut_ptr(),
            code = in(reg) code.address,
            control = inout(reg) control,
            status = inout(reg) status,
            flags = inout(reg) flags,
            old_control = out(reg) _,
            old_status = out(reg) _,
            inout("x0") state.r[0], inout("x1") state.r[1],
            inout("x2") state.r[2], inout("x3") state.r[3],
            out("x30") _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
        )
    }
    for (flag, at) in state.flags.iter_mut().zip([29, 30, 31, 28]) {
        *flag = flags >> at & 1;
    }
    state.fpcr = control;
    state.fpsr = status;
}

/// The four ways a word runs: a block and a unit for each feature set.
struct Emitted {
    blocks: [(Code, Exit); 2],
    units: [usize; 2],
    caches: [dispatch::Cache; 2],
}

impl Emitted {
    fn new(word: u32, mut caches: [dispatch::Cache; 2]) -> Option<Self> {
        let bytes = word.to_le_bytes();
        let features = [host::features(), Features::default()];
        let mut units = [0; 2];
        let blocks = features.map(|f| {
            let block = translate(Arch::Arm, HOST, f, 0, &bytes).ok()?;
            Some((Code::new(&block.code), block.exit))
        });
        let [Some(first), Some(second)] = blocks else {
            return None;
        };
        for ((unit, cache), f) in units.iter_mut().zip(&mut caches).zip(features) {
            cache.flush();
            let code = translate::unit(Arch::Arm, HOST, f, 0, cache.base(), |pc| {
                bytes.get(pc as usize..)
            })
            .unwrap();
            *unit = cache.insert(0, code).unwrap();
        }
        Some(Self {
            blocks: [first, second],
            units,
            caches,
        })
    }

    fn run(&self, way: usize, state: &mut State) {
        let exit = if way < 2 {
            let (code, exit) = &self.blocks[way];
            // SAFETY: the translation of a register-only word accesses
            // nothing but the State.
            unsafe { code.run(state) };
            *exit
        } else {
            self.caches[way - 2].enter(self.units[way - 2], state)
        };
        if let Exit::Fma(op) = exit {
            op.complete(state);
        }
    }
}

fn difference(got: &State, want: &State) -> String {
    for n in 0..32 {
        if got.v[n] != want.v[n] {
            return format!("v{n} {:016x?} not {:016x?}", got.v[n], want.v[n]);
        }
    }
    if got.r != want.r {
        return format!("x {:x?} not {:x?}", &got.r[..4], &want.r[..4]);
    }
    format!(
        "flags {:?} fpsr {:x} not {:?} {:x}",
        &got.flags[..4],
        got.fpsr,
        &want.flags[..4],
        want.fpsr
    )
}

#[cfg_attr(test, test)]
pub(super) fn replay() {
    let by_word = var_os("EPITAPH_SIMD_BY_WORD").is_some();
    let rounds: u64 = std::env::var("EPITAPH_ARM_ROUNDS").map_or(1, |s| s.parse().unwrap());
    let inputs = if cfg!(target_arch = "aarch64") {
        INPUTS * rounds.max(1)
    } else {
        INPUTS
    };
    let mut digests = BTreeMap::new();
    let mut failures = Vec::new();
    let mut caches: [dispatch::Cache; 2] = Default::default();
    for (word, name) in words() {
        let Some(emitted) = Emitted::new(word, std::mem::take(&mut caches)) else {
            continue;
        };
        #[cfg(target_arch = "aarch64")]
        let native = Code::new(&[word.to_le_bytes(), 0xd65f_03c0u32.to_le_bytes()].concat());
        let key = if by_word {
            format!("{name} {word:08x}")
        } else {
            name.to_string()
        };
        let digest = digests.entry(key).or_insert(0);
        let mut differs = false;
        for index in 0..inputs {
            let before = input(word, index);
            #[cfg(target_arch = "aarch64")]
            let want = {
                let mut state = before.clone();
                execute(&native, &mut state);
                state
            };
            #[cfg(target_arch = "x86_64")]
            let want = {
                let mut state = before.clone();
                emitted.run(0, &mut state);
                state
            };
            for way in 0..4 {
                let mut got = before.clone();
                emitted.run(way, &mut got);
                if registers(&got) != registers(&want) && !differs {
                    differs = true;
                    failures.push(format!(
                        "{name} {word:08x} input {index} way {way} fpcr {:x}: {}; v1 {:x?} v2 {:x?}",
                        before.fpcr,
                        difference(&got, &want),
                        before.v[1],
                        before.v[2],
                    ));
                }
            }
            if index < INPUTS {
                *digest = registers(&want).digest(*digest ^ u64::from(word));
            }
        }
        caches = emitted.caches;
    }
    assert!(
        failures.is_empty(),
        "{} words differ, among them:\n{}",
        failures.len(),
        failures
            .iter()
            .step_by(failures.len() / 40 + 1)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    check(&digests);
}

fn check(digests: &BTreeMap<String, u64>) {
    let text: String = digests
        .iter()
        .map(|(name, digest)| format!("{name} {digest:016x}\n"))
        .collect();
    if let Some(path) = var_os("EPITAPH_RECORD_SIMD") {
        assert_eq!(HOST, Arch::Arm, "only an Arm CPU gives the results");
        std::fs::write(path, text).unwrap();
        return;
    }
    let expected = match var_os("EPITAPH_SIMD_EXPECT") {
        Some(path) => std::fs::read_to_string(path).unwrap(),
        None => include_str!("../../../../tests/translate/simd.txt").to_string(),
    };
    let recorded: BTreeSet<&str> = expected.lines().collect();
    let computed: BTreeSet<&str> = text.lines().collect();
    let differ: Vec<_> = recorded.symmetric_difference(&computed).collect();
    assert!(differ.is_empty(), "differ from the recording: {differ:#?}");
}
