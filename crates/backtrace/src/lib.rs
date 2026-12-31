#![no_std]
#![forbid(unsafe_code)]
//! Finds the calls a stack holds without frame pointers or unwind tables,
//! which no build of the kernel has: a word on the stack counts as a return
//! address when it points into the kernel's code right behind a call.
//!
//! A stack also keeps what earlier calls left in frames that never wrote
//! over it, so the calls found may include some that have returned.

/// How a machine's calls are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    Aarch64,
}

/// A program's code, at the address it runs from.
#[derive(Clone, Copy)]
pub struct Text<'a> {
    pub machine: Machine,
    pub base: u64,
    pub bytes: &'a [u8],
}

impl<'a> Text<'a> {
    /// Those of `words`, from the stack pointer up, that are return
    /// addresses: the innermost call first.
    pub fn calls(
        self,
        words: impl IntoIterator<Item = u64> + 'a,
    ) -> impl Iterator<Item = u64> + 'a {
        words
            .into_iter()
            .filter(move |&word| self.follows_call(word))
    }

    pub fn contains(&self, address: u64) -> bool {
        self.offset(address).is_some()
    }

    /// Whether the instruction before `address` is a call, to a place in
    /// this code if it names one.
    pub fn follows_call(&self, address: u64) -> bool {
        let Some(at) = self.offset(address) else {
            return false;
        };
        let before = &self.bytes[..at];
        match self.machine {
            Machine::X86_64 => self.follows_x86_64_call(address, before),
            Machine::Aarch64 => self.follows_aarch64_call(address, before),
        }
    }

    fn offset(&self, address: u64) -> Option<usize> {
        let at = usize::try_from(address.checked_sub(self.base)?).ok()?;
        (at < self.bytes.len()).then_some(at)
    }

    fn follows_x86_64_call(&self, address: u64, before: &[u8]) -> bool {
        // `call rel32`.
        if let Some([0xe8, distance @ ..]) = before.last_chunk::<5>() {
            let distance = i64::from(i32::from_le_bytes(*distance));
            if self.contains(address.wrapping_add_signed(distance)) {
                return true;
            }
        }
        // `call r/m64`: FF /2, then a SIB byte and a displacement as the
        // ModRM byte says.
        [2, 3, 4, 6, 7].into_iter().any(|len| {
            let Some(at) = before.len().checked_sub(len) else {
                return false;
            };
            let (opcode, modrm) = (before[at], before[at + 1]);
            let (mode, operation, register) = (modrm >> 6, modrm >> 3 & 7, modrm & 7);
            let sib = usize::from(mode != 3 && register == 4);
            let displacement = match mode {
                0 if register == 5 => 4,
                1 => 1,
                2 => 4,
                _ => 0,
            };
            opcode == 0xff && operation == 2 && len == 2 + sib + displacement
        })
    }

    fn follows_aarch64_call(&self, address: u64, before: &[u8]) -> bool {
        if !address.is_multiple_of(4) {
            return false;
        }
        let Some(instruction) = before.last_chunk().copied().map(u32::from_le_bytes) else {
            return false;
        };
        if instruction & 0xfc00_0000 == 0x9400_0000 {
            // `bl`, its 26 bits of distance counted in instructions.
            let distance = i64::from((instruction << 6) as i32 >> 6) * 4;
            return self.contains((address - 4).wrapping_add_signed(distance));
        }
        // `blr`.
        instruction & 0xffff_fc1f == 0xd63f_0000
    }
}
