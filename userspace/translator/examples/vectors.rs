//! Run random single instructions and short blocks directly and through
//! the translator. On x86_64, `vectors record COUNT` writes the reference
//! results. `vectors replay FILE` uses them on either architecture.

#[path = "vectors/advsimd.rs"]
mod advsimd;
#[path = "vectors/aes.rs"]
mod aes;
#[cfg(test)]
#[path = "../src/archive"]
mod archive {
    mod format;
    mod records;
}
#[path = "vectors/arm.rs"]
mod arm;
#[path = "vectors/bmi.rs"]
mod bmi;
#[cfg(not(target_os = "macos"))]
#[path = "../src/cache.rs"]
mod cache;
#[cfg(target_os = "macos")]
mod cache {
    #[cfg(target_arch = "aarch64")]
    pub(crate) fn publish(write: usize, execute: usize, len: usize) {
        debug_assert_eq!(write, execute);
        unsafe extern "C" {
            fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
        }
        // SAFETY: The text owner has exclusive access to this range.
        unsafe { sys_icache_invalidate(execute as *mut _, len) }
    }
}
#[path = "vectors/dispatch.rs"]
mod dispatch;
#[path = "vectors/division.rs"]
mod division;
#[path = "vectors/extensions.rs"]
mod extensions;
#[path = "vectors/families.rs"]
mod families;
#[path = "vectors/fault.rs"]
mod fault;
#[path = "vectors/host.rs"]
mod host;
#[path = "vectors/integer.rs"]
mod integer;
#[path = "vectors/inventory.rs"]
mod inventory;
#[path = "vectors/memory.rs"]
mod memory;
#[path = "vectors/mxcsr.rs"]
mod mxcsr;
#[path = "vectors/oracle.rs"]
mod oracle;
#[path = "vectors/ordering.rs"]
mod ordering;
#[path = "vectors/packed_strings.rs"]
mod packed_strings;
#[path = "vectors/program.rs"]
mod program;
#[path = "vectors/sha.rs"]
mod sha;
#[path = "vectors/x87.rs"]
mod x87;

use std::{env, fs, ptr};
use translate::{translate, Arch, Exit, State};

const HOST: Arch = if cfg!(target_arch = "x86_64") {
    Arch::X86
} else {
    Arch::Arm
};
const DATA: usize = 0x100000;
const PAGE: usize = 4096;
const DEFAULT: usize = 512;
const SEED: u64 = 0x74da_28c0_8953_1aef;
const STATUS: [u32; 6] = [0, 6, 7, 11, 2, 4];
const NZCV: [u32; 4] = [29, 30, 31, 28];
const BASE: usize = 6;
const MEMORY: usize = 8;

use memory::{mmap, mprotect, munmap};

/// A test function mapped writable while being built, then executable.
struct Code {
    address: usize,
    size: usize,
}
impl Code {
    fn new(bytes: &[u8]) -> Self {
        let size = bytes.len();
        // SAFETY: The copy fits in a fresh private mapping. It has no
        // other users until after the protection change.
        unsafe {
            let address = mmap(ptr::null_mut(), size, 3, memory::ANON | 2, -1, 0) as usize;
            assert_ne!(address, usize::MAX);
            ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, size);
            #[cfg(target_arch = "aarch64")]
            cache::publish(address, address, size);
            assert_eq!(mprotect(address as *mut _, size, 5), 0);
            Self { address, size }
        }
    }
    /// The bytes must implement the C ABI and may access only the test
    /// page and the supplied State.
    unsafe fn run(&self, state: &mut State) {
        // SAFETY: The caller supplies a valid test function. The code
        // stays mapped until the borrow ends.
        let run: extern "C" fn(*mut State) = unsafe { std::mem::transmute(self.address) };
        run(state)
    }
}
impl Drop for Code {
    fn drop(&mut self) {
        // SAFETY: Code owns this mapping and all calls have returned.
        assert_eq!(unsafe { munmap(self.address as *mut _, self.size) }, 0)
    }
}

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[derive(Clone)]
struct Case {
    arch: Arch,
    before: State,
    memory: [u64; MEMORY],
    bytes: Vec<u8>,
    auxiliary: bool,
}

impl Case {
    fn generate(arch: Arch, rng: &mut Random, index: usize) -> Self {
        let mut before = State::default();
        for x in &mut before.r {
            *x = rng.next()
        }
        for x in &mut before.flags {
            *x = rng.next() & 1
        }
        for pair in &mut before.v {
            *pair = [rng.next(), rng.next()]
        }
        before.r[BASE] = DATA as u64;
        let mut case = Self {
            arch,
            before,
            memory: std::array::from_fn(|_| rng.next()),
            bytes: Vec::new(),
            auxiliary: true,
        };
        let len = if index.is_multiple_of(2) {
            1
        } else {
            2 + rng.next() % 7
        };
        for _ in 0..len {
            let op = (rng.next() % 20) as usize;
            let dst = (rng.next() % 3) as u8;
            let src = (rng.next() % 3) as u8;
            let offset = (rng.next() % MEMORY as u64) as u8;
            match arch {
                Arch::X86 => {
                    let width = [8, 16, 32, 64][(rng.next() & 3) as usize];
                    case.x86(op, dst, src, offset, width);
                }
                Arch::Arm => {
                    // X1 to X3, X6 as the base. The arithmetic forms set NZCV.
                    let mut word = [
                        0xab000000u32,
                        0xeb000000,
                        0xea000000,
                        0xaa000000,
                        0xca000000,
                        0xf9400000,
                        0xf9000000,
                        0xba000000, // ADCS
                        0xfa000000, // SBCS
                        0x9ac02000, // variable shifts
                        0x9ac02400,
                        0x9ac02800,
                        0x9ac02c00,
                        0x9b007c00, // MUL
                        0x9ac00800, // UDIV
                        0x9ac00c00, // SDIV
                        0x9a800000, // CSEL EQ
                        0xda801400, // CSNEG NE
                        0xdac01000, // CLZ
                        0xdac00000, // RBIT
                    ][op];
                    let d = u32::from(dst) + 1;
                    let s = u32::from(src) + 1;
                    if matches!(op, 5 | 6) {
                        word |= (u32::from(offset) << 10) | (6 << 5) | d
                    } else {
                        word |= (d << 5) | d;
                        if op < 18 {
                            word |= s << 16
                        }
                    }
                    if rng.next() & 1 != 0 {
                        word &= if !matches!(op, 5 | 6) {
                            0x7fffffff
                        } else {
                            0xbfffffff
                        }
                    }
                    case.bytes.extend(word.to_le_bytes())
                }
            }
        }
        case
    }

    // RAX, RCX, RDX and eight words addressed through RSI. Only
    // single-bit shifts and rotates have a defined overflow flag.
    fn x86(&mut self, op: usize, dst: u8, src: u8, offset: u8, width: u8) {
        let byte = u8::from(width == 8);
        match width {
            64 => self.bytes.push(0x48),
            16 => self.bytes.push(0x66),
            _ => {}
        }
        let (opcode, reg) = match op {
            0..=10 => (
                [
                    0x01, 0x29, 0x21, 0x09, 0x31, 0x8b, 0x89, 0x11, 0x19, 0x39, 0x85,
                ][op],
                src,
            ),
            11..=15 => (0xd1, [4, 5, 7, 0, 1][op - 11]),
            16 | 17 => (0xff, (op - 16) as u8),
            18 | 19 => (0xf7, (op - 16) as u8),
            _ => unreachable!(),
        };
        self.bytes.push(opcode - byte);
        if matches!(op, 5 | 6) {
            let r = if op == 5 { dst } else { src };
            self.bytes.extend([0x46 | (r << 3), offset * 8]);
        } else {
            self.bytes.push(0xc0 | (reg << 3) | dst);
            // Logic, TEST and nonzero shifts leave AF undefined (AMD
            // APM volume 3). Rotates and NOT preserve its prior status.
            match op {
                2..=4 | 10..=13 => self.auxiliary = false,
                14 | 15 | 18 => {}
                _ => self.auxiliary = true,
            }
        }
    }

    fn slots(&self) -> [usize; 3] {
        if self.arch == Arch::Arm {
            [1, 2, 3]
        } else {
            [0, 1, 2]
        }
    }
    fn flags(&self) -> &'static [u32] {
        if self.arch == Arch::Arm {
            &NZCV
        } else {
            &STATUS
        }
    }

    /// The wrapper is independent of the translator. Its argument points
    /// at State.r. Slots four (x86) and five (Arm) carry the packed flags.
    fn original(&self) -> Vec<u8> {
        self.original_at(&mut 0)
    }

    fn original_at(&self, offset: &mut usize) -> Vec<u8> {
        let mut code = Vec::new();
        match self.arch {
            Arch::X86 => {
                let mxcsr = std::mem::offset_of!(State, mxcsr) as u32;
                code.extend([0x50, 0x0f, 0xae, 0x1c, 0x24]); // Save the caller's MXCSR.
                code.extend([0x0f, 0xae, 0x97]);
                code.extend(mxcsr.to_le_bytes());
                code.push(0x53); // Preserve the host RBX.
                for n in [0, 1, 2, 3, 6] {
                    code.extend([0x48, 0x8b, 0x47 | (n << 3), n * 8])
                }
                let vectors = |code: &mut Vec<u8>, op| {
                    for n in 0..8 {
                        code.extend([0xf3, 0x0f, op, 0x87 | (n << 3)]);
                        let offset = std::mem::offset_of!(State, v) + 16 * n as usize;
                        code.extend((offset as u32).to_le_bytes());
                    }
                };
                vectors(&mut code, 0x6f);
                code.extend([0xff, 0x77, 32, 0x9d]);
                *offset = code.len();
                code.extend(&self.bytes);
                code.extend([0x9c, 0x8f, 0x47, 32]);
                vectors(&mut code, 0x7f);
                for n in [0, 1, 2, 3] {
                    code.extend([0x48, 0x89, 0x47 | (n << 3), n * 8])
                }
                code.extend([0x0f, 0xae, 0x9f]);
                code.extend(mxcsr.to_le_bytes());
                code.extend([0x5b, 0x0f, 0xae, 0x14, 0x24, 0x58, 0xc3])
            }
            Arch::Arm => {
                for n in [1, 2, 3, 4, 6] {
                    code.extend((0xf9400000u32 | (n << 10) | n).to_le_bytes())
                }
                let vectors = |code: &mut Vec<u8>, load: bool| {
                    let offset = std::mem::offset_of!(State, v) as u32;
                    code.extend((0x91000005 | (offset << 10)).to_le_bytes()); // ADD X5,X0,#v
                    for n in 0..8 {
                        code.extend(
                            (0x3d8000a0 | (u32::from(load) << 22) | (n << 10) | n).to_le_bytes(),
                        );
                    }
                };
                vectors(&mut code, true);
                let control = (std::mem::offset_of!(State, fpcr) as u32 / 8) << 10;
                code.extend(0xd53b4405u32.to_le_bytes()); // MRS X5,FPCR
                code.extend(0xd53b4427u32.to_le_bytes()); // MRS X7,FPSR
                code.extend(0xa9bf1fe5u32.to_le_bytes()); // STP X5,X7,[SP,#-16]!
                code.extend((0xf9400005 | control).to_le_bytes());
                code.extend(0xd51b4405u32.to_le_bytes()); // MSR FPCR,X5
                let status = (std::mem::offset_of!(State, fpsr) as u32 / 8) << 10;
                code.extend((0xf9400005 | status).to_le_bytes());
                code.extend(0xd51b4425u32.to_le_bytes()); // MSR FPSR,X5
                code.extend(0xf9401405u32.to_le_bytes()); // LDR X5,[X0,#40]
                code.extend(0xd51b4205u32.to_le_bytes()); // MSR NZCV,X5
                code.extend(0xf81f0ffeu32.to_le_bytes()); // STR X30,[SP,#-16]!
                code.extend(&self.bytes);
                code.extend(0xf84107feu32.to_le_bytes()); // LDR X30,[SP],#16
                code.extend(0xd53b4205u32.to_le_bytes()); // MRS X5,NZCV
                code.extend(0xf9001405u32.to_le_bytes()); // STR X5,[X0,#40]
                code.extend(0xd53b4425u32.to_le_bytes()); // MRS X5,FPSR
                code.extend((0xf9000005 | status).to_le_bytes());
                code.extend(0xd53b4405u32.to_le_bytes()); // MRS X5,FPCR
                code.extend((0xf9000005 | control).to_le_bytes());
                code.extend(0xa8c11fe5u32.to_le_bytes()); // LDP X5,X7,[SP],#16
                code.extend(0xd51b4405u32.to_le_bytes()); // MSR FPCR,X5
                code.extend(0xd51b4427u32.to_le_bytes()); // MSR FPSR,X7
                vectors(&mut code, false);
                for n in [1, 2, 3, 4] {
                    code.extend((0xf9000000u32 | (n << 10) | n).to_le_bytes())
                }
                code.extend(0xd65f03c0u32.to_le_bytes())
            }
        }
        code
    }

    fn linked(&self) -> (State, [u64; MEMORY]) {
        let mut features = host::features();
        let result = self.linked_with(features);
        if self.arch == Arch::X86 && HOST == Arch::Arm {
            features.private_memory = true;
            assert_eq!(
                result,
                self.linked_with(features),
                "private {:02x?}",
                self.bytes
            );
        }
        result
    }

    fn linked_with(&self, features: translate::Features) -> (State, [u64; MEMORY]) {
        thread_local! {
            static CACHE:std::cell::RefCell<dispatch::Cache>=std::cell::RefCell::new(dispatch::Cache::default());
        }
        CACHE.with_borrow_mut(|cache| {
            let unit = translate::unit(self.arch, HOST, features, 0, cache.base(), |pc| {
                self.bytes.get(pc as usize..)
            })
            .unwrap();
            let mut linked = self.before.clone();
            let mut output = self.memory;
            let index = cache.insert(0, unit).unwrap();
            assert_eq!(cache.len(), 1);
            // SAFETY: DATA is the private test page. No Rust references to
            // it survive entry and only the test thread uses this page.
            unsafe { ptr::copy_nonoverlapping(output.as_ptr(), DATA as *mut u64, MEMORY) };
            assert_eq!(cache.enter(index, &mut linked), Exit::Indirect);
            // SAFETY: The unit has returned and the page remains readable.
            unsafe { ptr::copy_nonoverlapping(DATA as *const u64, output.as_mut_ptr(), MEMORY) };
            cache.flush();
            assert_eq!(cache.get(0), None);
            (linked, output)
        })
    }

    fn execute(&self, direct: bool) -> (State, [u64; MEMORY]) {
        self.execute_with(direct, host::features())
    }

    fn execute_with(&self, direct: bool, features: translate::Features) -> (State, [u64; MEMORY]) {
        let mut state = self.before.clone();
        let len = self.bytes.len() as u64;
        let packed = if self.arch == Arch::Arm { 5 } else { 4 };
        let code = if direct {
            assert_eq!(self.arch, HOST);
            state.r[packed] = self
                .flags()
                .iter()
                .zip(state.flags)
                .fold(0, |bits, (i, v)| bits | (v << i));
            self.original()
        } else {
            let block = translate(self.arch, HOST, features, 0, &self.bytes).unwrap();
            assert_eq!(block.exit, Exit::Direct(len), "{:02x?}", self.bytes);
            block.code
        };
        let mut data = self.memory;
        // Repeated encodings with different inputs can execute from
        // the same immutable pages. Generate and compare every byte
        // before reuse, and bound memory even for large random runs.
        thread_local! {
            static FUNCTIONS: std::cell::RefCell<std::collections::HashMap<Vec<u8>, Code>> =
                std::cell::RefCell::new(std::collections::HashMap::new());
        }
        FUNCTIONS.with_borrow_mut(|functions| {
            if functions.len() == 256 {
                functions.clear();
            }
            let mapping = functions
                .entry(code)
                .or_insert_with_key(|bytes| Code::new(bytes));
            // SAFETY: Inputs only address the reserved page. Both wrappers
            // preserve the ABI, including the stack and direction flag. No
            // bytes read from a recording ever become code or an address.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), DATA as *mut u64, MEMORY);
                mapping.run(&mut state);
                ptr::copy_nonoverlapping(DATA as *const u64, data.as_mut_ptr(), MEMORY);
            }
        });
        if !direct {
            let (linked, output) = self.linked();
            assert_eq!(
                (&linked, output),
                (&state, data),
                "linked {:02x?}",
                self.bytes
            );
        }
        if direct {
            for (slot, i) in self.flags().iter().enumerate() {
                state.flags[slot] = (state.r[packed] >> i) & 1
            }
            state.r[packed] = self.before.r[packed];
            state.pc = len;
        }
        if !self.auxiliary {
            state.flags[5] = 0
        }
        (state, data)
    }

    fn record(&self) {
        let (s, data) = self.execute(true);
        let packed = s
            .flags
            .iter()
            .enumerate()
            .fold(0, |bits, (i, v)| bits | (v << i));
        print!("vector");
        for n in self
            .slots()
            .map(|i| s.r[i])
            .into_iter()
            .chain([packed])
            .chain(data)
        {
            print!(" {n:016x}")
        }
        println!()
    }
    fn replay(&self, line: &str) -> (State, [u64; MEMORY]) {
        let mut fields = line.split_ascii_whitespace();
        assert_eq!(fields.next(), Some("vector"));
        let mut word = || u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let mut state = self.before.clone();
        for slot in self.slots() {
            state.r[slot] = word()
        }
        let flags = word();
        for (i, f) in state.flags.iter_mut().enumerate() {
            *f = (flags >> i) & 1
        }
        state.pc = self.bytes.len() as u64;
        let data = std::array::from_fn(|_| word());
        assert!(fields.next().is_none());
        (state, data)
    }
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    let mut rng = Random(SEED);
    // SAFETY: This is an anonymous page reserved for the whole process.
    // MAP_FIXED_NOREPLACE refuses a collision. Check the address as well.
    assert_eq!(
        unsafe { mmap(DATA as *mut _, PAGE * 2, 3, 0x100022, -1, 0) as usize },
        DATA
    );
    if !matches!(
        args.first().map(String::as_str),
        Some("ordering" | "record" | "native-record")
    ) {
        fault::install().unwrap();
    }
    match args.first().map(String::as_str) {
        Some("native-record") => oracle::record(),
        Some("aes") => aes::check(),
        Some("lanes") => {
            arm::replay();
            advsimd::replay();
            families::lanes();
        }
        Some("families") => families::check(args[1].parse().unwrap()),
        Some("integer") => integer::check(),
        Some("packed-strings") => packed_strings::check(),
        Some("extensions") => extensions::check(),
        Some("floats") => {
            mxcsr::check();
            mxcsr::half_precision();
        }
        Some("loops") => program::loops::check(),
        Some(kind @ ("inventory" | "avx")) => {
            inventory::check(args.get(1).is_some_and(|s| s == "record"), kind == "avx")
        }
        Some("ordering") => ordering::check(args[1].parse().unwrap()),
        Some("replay") => {
            let file = fs::read_to_string(&args[1]).unwrap();
            let mut lines = file.lines().filter(|s| !s.starts_with('#'));
            let count: usize = lines
                .next()
                .unwrap()
                .strip_prefix("x86-2 ")
                .unwrap()
                .parse()
                .unwrap();
            assert_ne!(count, 0);
            let requested = args.get(2).map_or(count, |n| n.parse::<usize>().unwrap());
            for index in 0..requested.min(count) {
                let case = Case::generate(Arch::X86, &mut rng, index);
                assert_eq!(
                    case.execute(false),
                    case.replay(lines.next().unwrap()),
                    "case {index}: {:02x?}",
                    case.bytes
                )
            }
            assert_eq!(lines.count(), count.saturating_sub(requested));
        }
        mode => {
            let count = args.get(1).map_or(DEFAULT, |n| n.parse().unwrap());
            if mode == Some("check") {
                families::lanes();
                families::check(count);
                integer::check();
            }
            if matches!(mode, Some("check" | "blocks")) {
                division::check();
                x87::check();
                program::check();
                let other = if HOST == Arch::Arm {
                    Arch::X86
                } else {
                    Arch::Arm
                };
                let mut cross = Random(SEED);
                for index in 0..count {
                    Case::generate(other, &mut cross, index).execute(false);
                }
            }
            if mode == Some("record") {
                assert_eq!(HOST, Arch::X86);
                oracle::header();
                println!("x86-2 {count}")
            }
            for index in 0..count {
                let case = Case::generate(HOST, &mut rng, index);
                if mode == Some("record") {
                    case.record()
                } else {
                    assert_eq!(
                        case.execute(false),
                        case.execute(true),
                        "case {index}: {:02x?}",
                        case.bytes
                    )
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../src/sources.rs"]
mod sources;
