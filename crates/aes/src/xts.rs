//! XTS over runs of sectors.

use alloc::boxed::Box;
use core::{arch::naked_asm, ptr};

use crate::{
    secret::{copy, on_wiped_stack, wipe_values},
    soft::{Keys, WIDTH},
    BLOCK, ROUNDS,
};

/// What encrypts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    /// The AES instructions of the CPU.
    Hardware,
    Software,
}

/// The 512 bytes that disks count in.
const SECTOR: usize = 512;
/// The bytes the assembly works on at once.
const PASS: usize = 8 * BLOCK;

/// A run of units that are encrypted each on its own, one after the other in
/// memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// The number of the first unit, from which its tweak is made: 64 bits,
    /// low byte first (`plain64`).
    pub number: u64,
    /// How far apart the numbers of two units are.
    pub step: u64,
    /// The bytes of a unit, a multiple of 512.
    pub unit: usize,
    pub units: usize,
}

/// The two keys of AES-XTS.
pub struct Xts(Schedule);

enum Schedule {
    Hardware(Box<Instructions>),
    Software(Soft),
}

struct Soft {
    data: Keys,
    tweak: Keys,
}

/// The round keys of one direction, those of the tweak after those of the
/// data. Both end at the last place.
#[repr(C, align(16))]
struct Rounds {
    data: [[u8; BLOCK]; ROUNDS + 1],
    tweak: [[u8; BLOCK]; ROUNDS + 1],
}

struct Instructions {
    encrypt: Rounds,
    decrypt: Rounds,
    rounds: usize,
}

impl Drop for Instructions {
    fn drop(&mut self) {
        for rounds in [&mut self.encrypt, &mut self.decrypt] {
            wipe_values(rounds.data.as_flattened_mut());
            wipe_values(rounds.tweak.as_flattened_mut());
        }
    }
}

/// What the assembly is to do.
#[repr(C)]
struct Work {
    src: *const u8,
    dst: *mut u8,
    units: u64,
    /// Passes over a unit.
    passes: u64,
    number: u64,
    step: u64,
    rounds: u64,
}

impl Instructions {
    fn new(data: &Keys, tweak: &Keys) -> Box<Instructions> {
        const NONE: [[u8; BLOCK]; ROUNDS + 1] = [[0; BLOCK]; ROUNDS + 1];
        const EMPTY: Rounds = Rounds {
            data: NONE,
            tweak: NONE,
        };
        let rounds = data.rounds();
        let mut all = Box::new(Instructions {
            encrypt: EMPTY,
            decrypt: EMPTY,
            rounds,
        });
        let first = ROUNDS - rounds;
        for round in 0..=rounds {
            all.encrypt.data[first + round] = data.round(round);
            all.encrypt.tweak[first + round] = tweak.round(round);
            all.decrypt.tweak[first + round] = tweak.round(round);
            all.decrypt.data[ROUNDS - round] = match round {
                0 => data.round(round),
                _ if round == rounds => data.round(round),
                _ => data.unmixed(round),
            };
        }
        all
    }
}

impl Xts {
    /// The keys in `key`: 32 bytes for AES-128 or 64 for AES-256, half for
    /// the data and half for the tweak. `None` for any other length. With
    /// [`Engine::Hardware`], every CPU it runs on has the instructions.
    pub fn new(key: &[u8], engine: Engine) -> Option<Xts> {
        let (data, tweak) = key.split_at(key.len() / 2);
        if data.len() != tweak.len() {
            return None;
        }
        // What it returns points to the keys and has no part of them.
        on_wiped_stack(|| {
            let soft = Soft {
                data: Keys::new(data)?,
                tweak: Keys::new(tweak)?,
            };
            Some(Xts(match engine {
                Engine::Software => Schedule::Software(soft),
                Engine::Hardware => Schedule::Hardware(Instructions::new(&soft.data, &soft.tweak)),
            }))
        })
    }

    /// How long the key is that it was made of, in bytes.
    pub fn key_len(&self) -> usize {
        2 * BLOCK * self.blocks()
    }

    /// The blocks of each of the two keys.
    fn blocks(&self) -> usize {
        let rounds = match &self.0 {
            Schedule::Hardware(keys) => keys.rounds,
            Schedule::Software(soft) => soft.data.rounds(),
        };
        match rounds {
            ROUNDS => 2,
            _ => 1,
        }
    }

    /// Writes the key that it was made of to `key`, which the caller wipes. AES
    /// takes that itself for the first rounds, so nothing else has to keep it.
    ///
    /// # Panics
    ///
    /// If `key` has not [as many bytes](Xts::key_len).
    pub fn write_key(&self, key: &mut [u8]) {
        assert_eq!(key.len(), self.key_len(), "a key of another length");
        let (data, tweak) = key.split_at_mut(key.len() / 2);
        on_wiped_stack(|| {
            let rounds = data
                .as_chunks_mut()
                .0
                .iter_mut()
                .zip(tweak.as_chunks_mut().0);
            for (round, (data, tweak)) in rounds.enumerate() {
                match &self.0 {
                    Schedule::Hardware(keys) => {
                        let at = ROUNDS - keys.rounds + round;
                        copy(data, &keys.encrypt.data[at]);
                        copy(tweak, &keys.encrypt.tweak[at]);
                    }
                    Schedule::Software(soft) => {
                        copy(data, &soft.data.round(round));
                        copy(tweak, &soft.tweak.round(round));
                    }
                }
            }
        });
    }

    pub fn engine(&self) -> Engine {
        match self.0 {
            Schedule::Hardware(_) => Engine::Hardware,
            Schedule::Software(_) => Engine::Software,
        }
    }

    /// Encrypts `run` from `src` to `dst`, which may be the same.
    ///
    /// # Safety
    ///
    /// `src` is valid for reads and `dst` for writes of all of the run. What
    /// changes at `src` meanwhile is encrypted as it was before or after.
    pub unsafe fn encrypt(&self, run: Run, src: *const u8, dst: *mut u8) {
        // SAFETY: the caller's promise.
        unsafe { self.apply(run, src, dst, true) }
    }

    /// Decrypts `run` from `src` to `dst`, which may be the same.
    ///
    /// # Safety
    ///
    /// That of [`Xts::encrypt`].
    pub unsafe fn decrypt(&self, run: Run, src: *const u8, dst: *mut u8) {
        // SAFETY: the caller's promise.
        unsafe { self.apply(run, src, dst, false) }
    }

    unsafe fn apply(&self, run: Run, src: *const u8, dst: *mut u8, encrypt: bool) {
        assert!(run.unit != 0 && run.unit.is_multiple_of(SECTOR));
        if run.units == 0 {
            return;
        }
        match &self.0 {
            Schedule::Software(soft) => {
                for at in 0..run.units {
                    let number = run.number.wrapping_add(run.step.wrapping_mul(at as u64));
                    let from = at * run.unit;
                    // SAFETY: the unit is inside the run.
                    unsafe { soft.unit(number, run.unit, src.add(from), dst.add(from), encrypt) };
                }
            }
            Schedule::Hardware(keys) => {
                let work = Work {
                    src,
                    dst,
                    units: run.units as u64,
                    passes: (run.unit / PASS) as u64,
                    number: run.number,
                    step: run.step,
                    rounds: keys.rounds as u64,
                };
                // SAFETY: the memory is the caller's promise, there is at
                // least one unit of at least one pass, and who made the keys
                // for the hardware said that the CPU has the instructions.
                unsafe {
                    match encrypt {
                        true => encrypt_run(&keys.encrypt, &work),
                        false => decrypt_run(&keys.decrypt, &work),
                    }
                }
            }
        }
    }
}

impl Soft {
    /// # Safety
    ///
    /// `src` and `dst` are valid for `len` bytes.
    unsafe fn unit(&self, number: u64, len: usize, src: *const u8, dst: *mut u8, encrypt: bool) {
        let mut first = [0; WIDTH];
        first[..8].copy_from_slice(&number.to_le_bytes());
        self.tweak.encrypt(&mut first);
        let mut tweak = [0; BLOCK];
        tweak.copy_from_slice(&first[..BLOCK]);
        let mut tweak = u128::from_le_bytes(tweak);
        for at in (0..len).step_by(WIDTH) {
            let mut tweaks = [0; WIDTH];
            for bytes in tweaks.as_chunks_mut().0 {
                *bytes = tweak.to_le_bytes();
                tweak = (tweak << 1) ^ ((tweak >> 127) * 0x87);
            }
            let mut blocks = [0; WIDTH];
            // SAFETY: `len` is a multiple of `WIDTH`, so the blocks are
            // inside the unit.
            unsafe { ptr::copy_nonoverlapping(src.add(at), blocks.as_mut_ptr(), WIDTH) };
            xor(&mut blocks, &tweaks);
            match encrypt {
                true => self.data.encrypt(&mut blocks),
                false => self.data.decrypt(&mut blocks),
            }
            xor(&mut blocks, &tweaks);
            // SAFETY: as above.
            unsafe { ptr::copy_nonoverlapping(blocks.as_ptr(), dst.add(at), WIDTH) };
        }
    }
}

fn xor(blocks: &mut [u8; WIDTH], with: &[u8; WIDTH]) {
    for (byte, with) in blocks.iter_mut().zip(with) {
        *byte ^= with;
    }
}

/// Encrypts `work`, of at least one unit.
///
/// A kernel that keeps the user's vector registers in the CPU may call it
/// anywhere, an interrupt handler included: it puts back every register it
/// used, which also leaves no key material in them.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn encrypt_run(keys: *const Rounds, work: *const Work) {
    naked_asm!(
        include_str!("xts/aarch64.S"),
        "xts_run aese, aesmc",
        include_str!("xts/aarch64_end.S"),
        options(raw)
    )
}

/// Decrypts `work`, as [`encrypt_run`] encrypts it.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn decrypt_run(keys: *const Rounds, work: *const Work) {
    naked_asm!(
        include_str!("xts/aarch64.S"),
        "xts_run aesd, aesimc",
        include_str!("xts/aarch64_end.S"),
        options(raw)
    )
}

/// As on aarch64.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn encrypt_run(keys: *const Rounds, work: *const Work) {
    naked_asm!(
        include_str!("xts/x86_64.S"),
        "xts_run aesenc, aesenclast",
        include_str!("xts/x86_64_end.S"),
        options(raw)
    )
}

/// As on aarch64.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn decrypt_run(keys: *const Rounds, work: *const Work) {
    naked_asm!(
        include_str!("xts/x86_64.S"),
        "xts_run aesdec, aesdeclast",
        include_str!("xts/x86_64_end.S"),
        options(raw)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;

    /// The caller's vector registers come through a call as they were, which
    /// a kernel that leaves a program's in the CPU counts on.
    #[test]
    fn vector_registers_are_put_back() {
        #[cfg(target_arch = "aarch64")]
        let able = std::arch::is_aarch64_feature_detected!("aes");
        #[cfg(target_arch = "x86_64")]
        let able = std::arch::is_x86_feature_detected!("aes");
        if !able {
            return;
        }
        let soft = Keys::new(&[7; 32]).unwrap();
        let keys = Instructions::new(&soft, &soft);
        let mut data = [3u8; 1024];
        let work = Work {
            src: data.as_ptr(),
            dst: data.as_mut_ptr(),
            units: 2,
            passes: 4,
            number: 1,
            step: 1,
            rounds: 14,
        };
        let before: [[u64; 2]; 32] =
            core::array::from_fn(|i| [0x0101_0101_0101_0101 * (i as u64 + 1), !(i as u64)]);
        for (run, keys) in [
            (encrypt_run as unsafe extern "C" fn(_, _), &keys.encrypt),
            (decrypt_run, &keys.decrypt),
        ] {
            let mut after = [[0u64; 2]; 32];
            #[cfg(target_arch = "aarch64")]
            // SAFETY: the arguments are those that the run takes, and every
            // register that changes is named.
            unsafe {
                core::arch::asm!(
                    ".macro every op, base",
                    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
                    "\\op q\\n, [\\base, #16 * \\n]",
                    ".endr",
                    ".irp n, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31",
                    "\\op q\\n, [\\base, #16 * \\n]",
                    ".endr",
                    ".endm",
                    "every ldr, x20",
                    "blr x22",
                    "every str, x21",
                    ".purgem every",
                    in("x20") before.as_ptr(),
                    in("x21") after.as_mut_ptr(),
                    in("x22") run,
                    in("x0") keys,
                    in("x1") &work,
                    out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                    out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                    clobber_abi("C"),
                );
            }
            #[cfg(target_arch = "x86_64")]
            // SAFETY: as on aarch64.
            unsafe {
                core::arch::asm!(
                    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
                    "movups xmm\\n, [r12 + 16 * \\n]",
                    ".endr",
                    "call r14",
                    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
                    "movups [r13 + 16 * \\n], xmm\\n",
                    ".endr",
                    in("r12") before.as_ptr(),
                    in("r13") after.as_mut_ptr(),
                    in("r14") run,
                    in("rdi") keys,
                    in("rsi") &work,
                    clobber_abi("C"),
                );
            }
            let count = if cfg!(target_arch = "aarch64") {
                32
            } else {
                16
            };
            assert_eq!(after[..count], before[..count]);
        }
    }
}
