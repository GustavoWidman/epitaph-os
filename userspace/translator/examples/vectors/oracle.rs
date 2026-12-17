//! Native results indexed by instruction bytes, register inputs and data.
//! Only the deterministic generators supply executable bytes.
use super::{Arch, Case, State, HOST, MEMORY};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    OnceLock,
};

type ResultImage = (State, [u64; MEMORY]);
static RECORD: AtomicBool = AtomicBool::new(false);

pub(super) fn header() {
    assert_eq!(HOST, Arch::X86);
    let cpu = std::fs::read_to_string("/proc/cpuinfo").unwrap();
    let field = |key: &str| {
        cpu.lines()
            .filter_map(|s| s.split_once(':'))
            .find(|(k, _)| k.trim() == key)
            .unwrap()
            .1
            .trim()
    };
    println!(
        "# Native x86_64 Linux, {} {}",
        field("vendor_id"),
        field("model name")
    );
}

pub(super) fn record() {
    header();
    RECORD.store(true, Ordering::Relaxed);
    eprintln!("recording integer");
    super::integer::check();
    eprintln!("recording extensions");
    super::extensions::register_shuffles(&mut super::Random(super::SEED ^ 0xa16));
    eprintln!("recording mxcsr");
    super::mxcsr::check();
    eprintln!("recording families");
    super::families::lanes();
    eprintln!("recording families");
    super::families::check(512);
    eprintln!("recording x87");
    super::x87::check();
    eprintln!("recording division");
    super::division::check();
}

fn digest(seed: u64, words: impl IntoIterator<Item = u64>) -> u64 {
    words
        .into_iter()
        .fold(seed, |h, x| (h ^ x).wrapping_mul(0x100000001b3))
}

fn image(seed: u64, s: &State, data: &[u64; MEMORY]) -> u64 {
    digest(
        seed,
        s.r.into_iter()
            .chain(s.flags)
            .chain(s.v.into_iter().flatten())
            .chain([s.mxcsr.0, s.pc])
            .chain(data.iter().copied()),
    )
}

impl Case {
    fn key(&self) -> u64 {
        let start = digest(
            0xcbf29ce484222325,
            self.bytes.iter().copied().map(u64::from),
        );
        image(start, &self.before, &self.memory)
    }
    pub(super) fn verify(&self, actual: &ResultImage) {
        self.verify_flags(actual, &[]);
    }

    // Undefined flags are specified by the individual instruction test.
    pub(super) fn verify_flags(&self, actual: &ResultImage, undefined: &[usize]) {
        self.check_native(actual, undefined, false);
    }

    pub(super) fn divide_error(&self, state: &State) {
        self.check_native(&(state.clone(), self.memory), &[], true);
    }
    fn check_native(&self, actual: &ResultImage, undefined: &[usize], error: bool) {
        assert_eq!(self.arch, Arch::X86);
        let key = self.key();
        let normalize = |(s, data): &ResultImage| {
            let mut s = s.clone();
            for &i in undefined {
                s.flags[i] = 0;
            }
            (s, *data)
        };
        let (s, data) = normalize(actual);
        let fault = |signal, pc, registers: [u64; 32]| {
            digest(key, [signal, pc].into_iter().chain(registers))
        };
        let got = if error {
            fault(8, s.pc, s.r)
        } else {
            image(key, &s, &data)
        };
        // Use the hardware recording for FPREM1 even when TCG omits
        // quotient bits. The x87 suite also checks their exact value.
        let recorded_remainder = self.bytes.get(10..12) == Some(&[0xd9, 0xf5]);
        if HOST == Arch::X86 && (!(recorded_remainder || error) || RECORD.load(Ordering::Relaxed)) {
            if error {
                #[cfg(target_arch = "x86_64")]
                {
                    let frame = self.require_sigfpe();
                    let native = fault(frame.signal as u64, frame.pc, frame.registers);
                    println!("{key:016x} {native:016x}");
                    assert_eq!(native, got);
                }
                return;
            }
            let input = self.clone();
            #[cfg(target_arch = "x86_64")]
            let input = {
                let mut input = input;
                if matches!(input.bytes.first(), Some(0xc4 | 0xc5)) {
                    super::inventory::wrap_ymm(&mut input.bytes);
                }
                input
            };
            let (mut native, output) = normalize(&input.execute(true));
            native.pc = self.bytes.len() as u64;
            if RECORD.load(Ordering::Relaxed) {
                println!("{key:016x} {:016x}", image(key, &native, &output));
            }
            assert_eq!(
                (s.r, s.flags, s.v, s.mxcsr, s.pc, data),
                (
                    native.r,
                    native.flags,
                    native.v,
                    native.mxcsr,
                    native.pc,
                    output
                ),
                "{:02x?}",
                self.bytes
            );
        } else {
            assert_eq!(
                results().get(&key),
                Some(&got),
                "native case {key:016x} {:02x?}",
                self.bytes
            );
        }
    }
}

impl Case {
    // The recorder is a single-threaded Linux process. Run a faulting
    // instruction in a child so a real #DE is distinct from a bad result.
    #[cfg(target_arch = "x86_64")]
    fn require_sigfpe(&self) -> super::fault::divide::Frame {
        let mut offset = 0;
        let code = super::Code::new(&self.original_at(&mut offset));
        let mut state = self.before.clone();
        state.r[4] = 2;
        // SAFETY: the recorder owns DATA and runs a single DIV or IDIV
        // in the child with RSI pointing into that page.
        unsafe {
            std::ptr::copy_nonoverlapping(self.memory.as_ptr(), super::DATA as *mut u64, MEMORY);
            super::fault::divide::run(&self.before, (code.address + offset) as u64, || {
                code.run(&mut state)
            })
        }
    }
}

#[cfg(any(test, target_arch = "x86_64"))]
pub(super) fn check_overflow(run: impl FnOnce()) {
    unsafe extern "C" {
        fn fork() -> i32;
        fn waitpid(pid: i32, status: *mut i32, flags: i32) -> i32;
        fn _exit(code: i32) -> !;
    }
    let mut status = 0;
    // SAFETY: the recorder runs single-threaded. Only the child runs
    // the faulting instruction, and waitpid receives writable storage.
    unsafe {
        let pid = fork();
        assert!(pid >= 0);
        if pid == 0 {
            run();
            _exit(0);
        }
        assert_eq!(waitpid(pid, &mut status, 0), pid);
    }
    assert_eq!(status & 127, 8, "expected SIGFPE");
}

pub(super) fn boundaries() {
    let mut rng = super::Random(super::SEED ^ 0x7581);
    let mut cache = super::dispatch::Cache::default();
    tiny_results(&mut cache);
    for rc in 0..4 {
        for flush in [0, 0x40, 0x8000, 0x8040] {
            for [a, b, c] in [
                [0x3f7ff800, 0x00800400, 0],
                [1, 0x3f800000, 0],
                [0x00800000, 0x3f000000, 0],
                [0x3f800001, 0x3f7fffff, 0xbf800000],
                [0x7f800001, 0x7fc00001, 0],
            ] {
                let mut case = super::integer::sample(Arch::X86, &mut rng);
                case.before.mxcsr.0 |= rc << 13 | flush;
                for (lane, value) in [c, a, b].into_iter().enumerate() {
                    case.before.v[lane][0] = value;
                }
                case.bytes.extend([0xc4, 0xe2, 0x71, 0xb9, 0xc2]); // VFMADD231SS XMM0,XMM1,XMM2
                if HOST != Arch::X86 || has_fma() {
                    case.verify(&super::x87::translated(&case, &mut cache));
                }
                case.bytes = vec![0xf3, 0x0f, 0x59, 0xca]; // MULSS XMM1,XMM2
                case.verify(&case.execute(false));
            }
        }
    }
    for bytes in [
        &[0x9b, 0xd9, 0xd0][..],
        &[0x86, 0xe0],
        &[0x0f, 0xc0, 0xe0],
        &[0x0f, 0xb1, 0xca],
        &[0xf0, 0x11, 0x06],
        &[0xf0, 0x19, 0x06],
        &[0xf0, 0xf7, 0x16],
        &[0xf0, 0xf7, 0x1e],
        &[0x63, 0xc1],
        &[0x0f, 0x1e, 0xc0],
        &[0x0f, 0x18, 0x26],
    ] {
        let mut case = super::integer::sample(Arch::X86, &mut rng);
        case.bytes.extend(bytes);
        case.verify(&case.execute(false));
    }
}

fn has_fma() -> bool {
    #[cfg(target_arch = "x86_64")]
    return std::is_x86_feature_detected!("fma");
    #[cfg(not(target_arch = "x86_64"))]
    false
}

#[test]
#[should_panic(expected = "expected SIGFPE")]
fn returning_from_a_faulting_divide_fails_outside_recording() {
    check_overflow(|| {});
}

fn results() -> &'static HashMap<u64, u64> {
    static RESULTS: OnceLock<HashMap<u64, u64>> = OnceLock::new();
    RESULTS.get_or_init(|| {
        include_str!("../../../../tests/translate/native.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|line| {
                let (key, value) = line.split_once(' ').unwrap();
                (
                    u64::from_str_radix(key, 16).unwrap(),
                    u64::from_str_radix(value, 16).unwrap(),
                )
            })
            .collect()
    })
}
// The native CPU supplies both the rounded value and accrued flags.
// Emulators can disagree on underflow and the x87 C1 bit, so both
// host architectures replay these cases from the same recording.
fn tiny_results(cache: &mut super::dispatch::Cache) {
    let mut rng = super::Random(super::SEED ^ 0x8172);
    for rc in 0..4 {
        for (pc, precision) in [(0, 24), (2, 53), (3, 64)] {
            let mut case = super::integer::sample(Arch::X86, &mut rng);
            // FLDCW, FLD m80 twice, FMULP, FNSTSW, FSTP m80.
            case.memory[0] = 0x7f | pc << 8 | rc << 10;
            case.memory[1] = 1 << 63;
            case.memory[2] = 1;
            case.memory[3] = u64::MAX << (64 - precision);
            case.memory[4] = 0x3ffe;
            case.bytes.extend([
                0xdb, 0xe3, 0xd9, 0x2e, 0xdb, 0x6e, 8, 0xdb, 0x6e, 24, 0xde, 0xc9, 0xdf, 0xe0,
                0xdb, 0x7e, 40, 0xdb, 0xe3,
            ]);
            case.boundary(cache, true);
        }
        for flush in [0, 0x8000] {
            for (double, min, one, sign) in [
                (false, 1u64 << 23, 127u64 << 23, 1u64 << 31),
                (true, 1 << 52, 1023 << 52, 1 << 63),
            ] {
                let prefix = if double { 0xf2 } else { 0xf3 };
                let w = if double { 0x80 } else { 0 };
                for (a, b, op) in [
                    (one - 1, min, 0x59),
                    (one - 2, min + 1, 0x59),
                    (2 * min - 1, one + min, 0x5e),
                    (min, one + 1, 0x5e),
                ] {
                    for negative in [0, sign] {
                        let mut case = super::integer::sample(Arch::X86, &mut rng);
                        case.before.mxcsr.0 = 0x1f80 | rc << 13 | flush;
                        case.before.v[0] = [0; 2];
                        case.before.v[1] = [a | negative, 0];
                        case.before.v[2] = [b, 0];
                        case.bytes = vec![prefix, 0x0f, op, 0xca];
                        case.boundary(cache, false);
                        case.bytes = vec![0xc5, if double { 0xf3 } else { 0xf2 }, op, 0xc2];
                        case.boundary(cache, false);
                        if op == 0x59 {
                            case.bytes = vec![0xc4, 0xe2, 0x71 | w, 0xb9, 0xc2];
                            case.boundary(cache, true);
                        }
                    }
                }
            }
            for x in [0x380fffffe0000000, 0x380fffffffffffff] {
                let mut case = super::integer::sample(Arch::X86, &mut rng);
                case.before.mxcsr.0 = 0x1f80 | rc << 13 | flush;
                case.before.v[1][0] = x;
                case.bytes.extend([0xf2, 0x0f, 0x5a, 0xc1]);
                case.boundary(cache, false);
            }
        }
    }
}

impl Case {
    fn boundary(&self, cache: &mut super::dispatch::Cache, dispatched: bool) {
        if RECORD.load(Ordering::Relaxed) {
            #[cfg(target_arch = "x86_64")]
            {
                let mut input = self.clone();
                if matches!(input.bytes.first(), Some(0xc4 | 0xc5)) {
                    super::inventory::wrap_ymm(&mut input.bytes);
                }
                let (mut native, memory) = input.execute(true);
                native.pc = self.bytes.len() as u64;
                let key = self.key();
                println!("{key:016x} {:016x}", image(key, &native, &memory));
            }
            return;
        }
        let (s, data) = if dispatched {
            super::x87::translated(self, cache)
        } else {
            self.execute(false)
        };
        let key = self.key();
        assert_eq!(
            results().get(&key),
            Some(&image(key, &s, &data)),
            "boundary {:02x?} {:x?} {:x?} mxcsr {:x} -> {:x} v0 {:x} v1 {:x} ax {:x}",
            self.bytes,
            self.before.v[1],
            self.before.v[2],
            self.before.mxcsr.0,
            s.mxcsr.0,
            s.v[0][0],
            s.v[1][0],
            s.r[0]
        );
    }
}
